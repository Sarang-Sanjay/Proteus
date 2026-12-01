/**
 * @file morph_engine.c
 * @brief Layer 2 runtime polymorphic rotation engine, 64B cache-line aligned
 *        ENDBR64+INT3 BTR-isolated W^X trampolines, and cadence worker.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "proteus/morph.h"
#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <errno.h>
#include <linux/prctl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <time.h>

/* =========================================================================
 * Part 1: 64B-Aligned ENDBR64 + INT3 BTR Trampoline Pool (Strict W^X)
 * ========================================================================= */

/**
 * @brief Emits a single 64-byte cache-line aligned BTR-isolated trampoline:
 *        - Bytes [0..3]:   ENDBR64 (F3 0F 1E FA)
 *        - Bytes [4..13]:  MOVABS <slot_active_fn_ptr_addr>, %r11 (49 BB <imm64>)
 *        - Bytes [14..16]: MOV (%r11), %r11 (4D 8B 1B)
 *        - Bytes [17..19]: JMPQ *%r11 (41 FF E3) -- CET IBT tracked (no 3E prefix)
 *        - Bytes [20..63]: INT3 sled (44 x 0xCC)
 */
static void proteus_emit_btr_trampoline(uint8_t *dst, const void *active_fn_slot_addr) {
    uint64_t ptr_addr = (uint64_t)(uintptr_t)active_fn_slot_addr;

    memset(dst, 0xCC, PROTEUS_BTR_TRAMPOLINE_SIZE);

    /* ENDBR64 */
    dst[0] = 0xF3U;
    dst[1] = 0x0FU;
    dst[2] = 0x1EU;
    dst[3] = 0xFAU;

    /* movabsq $ptr_addr, %r11 */
    dst[4] = 0x49U;
    dst[5] = 0xBBU;
    memcpy(&dst[6], &ptr_addr, sizeof(ptr_addr));

    /* movq (%r11), %r11 */
    dst[14] = 0x4DU;
    dst[15] = 0x8BU;
    dst[16] = 0x1BU;

    /* jmpq *%r11 (CET-enforced indirect branch) */
    dst[17] = 0x41U;
    dst[18] = 0xFFU;
    dst[19] = 0xE3U;
}

/**
 * @brief Releases the RX trampoline pool and 64B-aligned RW dispatch slots.
 */
static void proteus_trampoline_pool_destroy(proteus_morph_engine_t *engine) {
    if (engine == NULL) {
        return;
    }
    if (engine->trampoline_pool != NULL && engine->trampoline_pool_size > 0U) {
        (void)munmap(engine->trampoline_pool, engine->trampoline_pool_size);
        engine->trampoline_pool = NULL;
        engine->trampoline_pool_size = 0U;
    }
    if (engine->slots != NULL) {
        explicit_bzero(engine->slots,
                       (size_t)engine->slot_count * sizeof(*engine->slots));
        free(engine->slots);
        engine->slots = NULL;
    }
    engine->slot_count = 0U;
    engine->btr_hardening_enabled = false;
}

/**
 * @brief Allocates RW dispatch slots and constructs the page-backed W^X (r-xp)
 *        64B-aligned ENDBR64+INT3 trampoline pool for all registered descriptors.
 */
static proteus_status_t proteus_trampoline_pool_init(proteus_morph_engine_t *engine) {
    uint32_t count = proteus_morph_registry_count();
    size_t pool_bytes = 0U;
    void *rw_slots_ptr = NULL;
    void *rx_pool = MAP_FAILED;

    if (engine == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    engine->trampoline_pool = NULL;
    engine->trampoline_pool_size = 0U;
    engine->slots = NULL;
    engine->slot_count = 0U;
    engine->btr_hardening_enabled = false;

    if (count == 0U) {
        engine->btr_hardening_enabled = true;
        return PROTEUS_OK;
    }

    if (posix_memalign(&rw_slots_ptr,
                       PROTEUS_CACHE_LINE_SIZE,
                       (size_t)count * sizeof(proteus_morph_trampoline_t)) != 0 ||
        rw_slots_ptr == NULL) {
        return PROTEUS_ERR_NOMEM;
    }
    engine->slots = (proteus_morph_trampoline_t *)rw_slots_ptr;
    memset(engine->slots, 0, (size_t)count * sizeof(proteus_morph_trampoline_t));
    engine->slot_count = count;

    pool_bytes = ((size_t)count * PROTEUS_BTR_TRAMPOLINE_SIZE + PROTEUS_PAGE_SIZE - 1UL) &
                 ~(PROTEUS_PAGE_SIZE - 1UL);
    rx_pool = mmap(NULL, pool_bytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rx_pool == MAP_FAILED) {
        proteus_trampoline_pool_destroy(engine);
        return PROTEUS_ERR_NOMEM;
    }
    engine->trampoline_pool = rx_pool;
    engine->trampoline_pool_size = pool_bytes;

    /* Fill unused tail of the page(s) with 0xCC (INT3) traps. */
    memset(rx_pool, 0xCC, pool_bytes);

    for (uint32_t i = 0U; i < count; ++i) {
        const proteus_morph_desc_t *desc = proteus_morph_registry_get(i);
        uint8_t *slot_code = (uint8_t *)rx_pool + ((size_t)i * PROTEUS_BTR_TRAMPOLINE_SIZE);
        uint32_t init_var = 0U;

        if (desc == NULL || desc->slot.variants[0] == NULL) {
            proteus_trampoline_pool_destroy(engine);
            return PROTEUS_ERR_INVALID;
        }
        init_var = (desc->slot.active_variant < PROTEUS_MAX_VARIANTS &&
                    desc->slot.variants[desc->slot.active_variant] != NULL)
                       ? desc->slot.active_variant
                       : 0U;

        engine->slots[i].desc = desc;
        engine->slots[i].active_variant = init_var;
        engine->slots[i].active_fn_ptr = desc->slot.variants[init_var];
        engine->slots[i].rotations_per_variant[init_var] = 1ULL;
        engine->slots[i].rx_entry = (void *)slot_code;

        proteus_emit_btr_trampoline(slot_code,
                                    (const void *)&engine->slots[i].active_fn_ptr);
    }

    /* Strict W^X: seal trampoline pool to PROT_READ | PROT_EXEC (never RWX). */
    if (mprotect(rx_pool, pool_bytes, PROT_READ | PROT_EXEC) != 0) {
        proteus_trampoline_pool_destroy(engine);
        return PROTEUS_ERR_SYSCALL;
    }
    __builtin___clear_cache((char *)rx_pool, (char *)rx_pool + pool_bytes);
    proteus_lfence();

    engine->btr_hardening_enabled = true;
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 2: Lock-Free Atomic Variant Rotation & SHSTK-Safe Dispatch
 * ========================================================================= */

/**
 * @brief Internal rotation helper; caller must hold @c engine->lock.
 */
static proteus_status_t proteus_morph_rotate_locked(proteus_morph_engine_t *engine) {
    if (engine == NULL || !engine->initialized) {
        return PROTEUS_ERR_INVALID;
    }

    for (uint32_t i = 0U; i < engine->slot_count; ++i) {
        proteus_morph_trampoline_t *slot = &engine->slots[i];
        const proteus_morph_desc_t *desc = slot->desc;
        uint32_t cur = __atomic_load_n(&slot->active_variant, __ATOMIC_ACQUIRE);
        uint32_t next = cur;
        void *next_fn = NULL;

        if (desc == NULL) {
            continue;
        }

        for (uint32_t step = 1U; step <= PROTEUS_MAX_VARIANTS; ++step) {
            uint32_t cand = (cur + step) % PROTEUS_MAX_VARIANTS;
            if (desc->slot.variants[cand] != NULL) {
                next = cand;
                next_fn = desc->slot.variants[cand];
                break;
            }
        }

        if (next_fn != NULL) {
            __atomic_store_n(&slot->active_fn_ptr, next_fn, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->active_variant, next, __ATOMIC_RELEASE);
            (void)__atomic_add_fetch(&slot->rotations_per_variant[next],
                                     1ULL,
                                     __ATOMIC_RELAXED);
        }
    }

    proteus_lfence();
    (void)__atomic_add_fetch(&engine->rotation_count, 1ULL, __ATOMIC_RELEASE);
    return PROTEUS_OK;
}

proteus_status_t proteus_morph_rotate_now(proteus_morph_engine_t *engine) {
    proteus_status_t rc;

    if (engine == NULL || !__atomic_load_n(&engine->initialized, __ATOMIC_ACQUIRE)) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&engine->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    rc = proteus_morph_rotate_locked(engine);
    (void)pthread_mutex_unlock(&engine->lock);
    return rc;
}

void *proteus_morph_dispatch(const proteus_morph_engine_t *engine, uint32_t fn_id) {
    uint32_t count;

    if (engine == NULL || !__atomic_load_n(&engine->initialized, __ATOMIC_ACQUIRE)) {
        return NULL;
    }

    count = engine->slot_count;
    for (uint32_t i = 0U; i < count; ++i) {
        const proteus_morph_trampoline_t *slot = &engine->slots[i];
        if (slot->desc != NULL && slot->desc->fn_id == fn_id) {
            return slot->rx_entry;
        }
    }
    return NULL;
}

proteus_status_t proteus_morph_get_active_variant(const proteus_morph_engine_t *engine,
                                                  uint32_t fn_id,
                                                  uint32_t *out_variant) {
    uint32_t count;

    if (engine == NULL || out_variant == NULL ||
        !__atomic_load_n(&engine->initialized, __ATOMIC_ACQUIRE)) {
        return PROTEUS_ERR_INVALID;
    }

    count = engine->slot_count;
    for (uint32_t i = 0U; i < count; ++i) {
        const proteus_morph_trampoline_t *slot = &engine->slots[i];
        if (slot->desc != NULL && slot->desc->fn_id == fn_id) {
            *out_variant = __atomic_load_n(&slot->active_variant, __ATOMIC_ACQUIRE);
            return PROTEUS_OK;
        }
    }
    return PROTEUS_ERR_INVALID;
}

uint64_t proteus_morph_rotation_count(const proteus_morph_engine_t *engine) {
    if (engine == NULL || !__atomic_load_n(&engine->initialized, __ATOMIC_ACQUIRE)) {
        return 0ULL;
    }
    return __atomic_load_n(&engine->rotation_count, __ATOMIC_ACQUIRE);
}

/* =========================================================================
 * Part 3: One-Time prctl Indirect-Branch Hardening & LFENCE BTR Barrier
 * ========================================================================= */

proteus_status_t proteus_morph_btr_barrier(bool enable_thread_ibpb) {
    proteus_lfence();

    if (!enable_thread_ibpb) {
        return PROTEUS_OK;
    }

#if defined(PR_GET_SPECULATION_CTRL) && defined(PR_SET_SPECULATION_CTRL) && \
    defined(PR_SPEC_INDIRECT_BRANCH) && defined(PR_SPEC_DISABLE)
    int cur = prctl(PR_GET_SPECULATION_CTRL, PR_SPEC_INDIRECT_BRANCH, 0UL, 0UL, 0UL);
    if (cur >= 0 && ((unsigned int)cur & PR_SPEC_DISABLE) != 0U) {
        proteus_lfence();
        return PROTEUS_OK;
    }

    if (prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE, 0UL, 0UL) != 0) {
        if (errno == EPERM || errno == ENXIO || errno == EINVAL) {
            return PROTEUS_ERR_UNSUPPORTED;
        }
        return PROTEUS_ERR_SYSCALL;
    }
    proteus_lfence();
    return PROTEUS_OK;
#else
    return PROTEUS_ERR_UNSUPPORTED;
#endif
}

/* =========================================================================
 * Part 4: Background Cadence Worker Thread & Engine Lifecycle
 * ========================================================================= */

static void proteus_add_us_to_timespec(struct timespec *ts, uint32_t us) {
    uint64_t ns = (uint64_t)ts->tv_nsec + ((uint64_t)us * 1000ULL);
    ts->tv_sec += (time_t)(ns / 1000000000ULL);
    ts->tv_nsec = (long)(ns % 1000000000ULL);
}

static void *proteus_morph_worker(void *arg) {
    proteus_morph_engine_t *engine = (proteus_morph_engine_t *)arg;

    /* Ensure PKEY 1 remains sealed on the background rotation thread. */
    proteus_thread_seal_pkru();
    if (engine->ibpb_thread_enabled) {
        (void)proteus_morph_btr_barrier(true);
    }

    if (pthread_mutex_lock(&engine->lock) != 0) {
        return NULL;
    }

    while (!engine->stop_requested) {
        int wait_rc = 0;

        if (engine->cadence_us == 0U) {
            wait_rc = pthread_cond_wait(&engine->cond, &engine->lock);
            (void)wait_rc;
        } else {
            struct timespec deadline;
            if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
                break;
            }
            proteus_add_us_to_timespec(&deadline, engine->cadence_us);
            wait_rc = pthread_cond_timedwait(&engine->cond, &engine->lock, &deadline);
            if (!engine->stop_requested && wait_rc == ETIMEDOUT) {
                (void)proteus_morph_rotate_locked(engine);
            }
        }
    }

    (void)pthread_mutex_unlock(&engine->lock);
    return NULL;
}

proteus_status_t proteus_morph_engine_init(proteus_morph_engine_t *engine,
                                           uint32_t cadence_us,
                                           bool enable_thread_ibpb) {
    pthread_condattr_t cond_attr;
    proteus_status_t rc;
    proteus_status_t btr_rc;

    if (engine == NULL ||
        (cadence_us != 0U && cadence_us < PROTEUS_MORPH_MIN_CADENCE_US)) {
        return PROTEUS_ERR_INVALID;
    }

    explicit_bzero(engine, sizeof(*engine));

    if (pthread_mutex_init(&engine->lock, NULL) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    if (pthread_condattr_init(&cond_attr) != 0) {
        (void)pthread_mutex_destroy(&engine->lock);
        return PROTEUS_ERR_SYSCALL;
    }
    if (pthread_condattr_setclock(&cond_attr, CLOCK_MONOTONIC) != 0 ||
        pthread_cond_init(&engine->cond, &cond_attr) != 0) {
        (void)pthread_condattr_destroy(&cond_attr);
        (void)pthread_mutex_destroy(&engine->lock);
        return PROTEUS_ERR_SYSCALL;
    }
    (void)pthread_condattr_destroy(&cond_attr);

    rc = proteus_trampoline_pool_init(engine);
    if (rc != PROTEUS_OK) {
        (void)pthread_cond_destroy(&engine->cond);
        (void)pthread_mutex_destroy(&engine->lock);
        explicit_bzero(engine, sizeof(*engine));
        return rc;
    }

    btr_rc = proteus_morph_btr_barrier(enable_thread_ibpb);
    engine->ibpb_thread_enabled = (enable_thread_ibpb && btr_rc == PROTEUS_OK);
    engine->cadence_us = cadence_us;
    engine->stop_requested = false;
    engine->worker_running = false;
    __atomic_store_n(&engine->initialized, true, __ATOMIC_RELEASE);

    if (cadence_us > 0U) {
        if (pthread_create(&engine->worker_thread, NULL, proteus_morph_worker, engine) != 0) {
            __atomic_store_n(&engine->initialized, false, __ATOMIC_RELEASE);
            proteus_trampoline_pool_destroy(engine);
            (void)pthread_cond_destroy(&engine->cond);
            (void)pthread_mutex_destroy(&engine->lock);
            explicit_bzero(engine, sizeof(*engine));
            return PROTEUS_ERR_SYSCALL;
        }
        engine->worker_running = true;
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "morph_engine_init: slots=%u cadence_us=%u ibpb=%d btr=%d",
                  engine->slot_count,
                  engine->cadence_us,
                  engine->ibpb_thread_enabled ? 1 : 0,
                  engine->btr_hardening_enabled ? 1 : 0);
    return PROTEUS_OK;
}

proteus_status_t proteus_morph_set_cadence_us(proteus_morph_engine_t *engine,
                                              uint32_t cadence_us) {
    if (engine == NULL ||
        !__atomic_load_n(&engine->initialized, __ATOMIC_ACQUIRE) ||
        (cadence_us != 0U && cadence_us < PROTEUS_MORPH_MIN_CADENCE_US)) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&engine->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    engine->cadence_us = cadence_us;
    if (cadence_us > 0U && !engine->worker_running) {
        engine->stop_requested = false;
        if (pthread_create(&engine->worker_thread, NULL, proteus_morph_worker, engine) != 0) {
            (void)pthread_mutex_unlock(&engine->lock);
            return PROTEUS_ERR_SYSCALL;
        }
        engine->worker_running = true;
    } else {
        (void)pthread_cond_signal(&engine->cond);
    }

    (void)pthread_mutex_unlock(&engine->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_morph_engine_destroy(proteus_morph_engine_t *engine) {
    bool join_worker = false;
    uint64_t final_rotations = 0ULL;

    if (engine == NULL) {
        return PROTEUS_ERR_INVALID;
    }
    if (!__atomic_load_n(&engine->initialized, __ATOMIC_ACQUIRE)) {
        return PROTEUS_OK;
    }

    if (pthread_mutex_lock(&engine->lock) == 0) {
        engine->stop_requested = true;
        join_worker = engine->worker_running;
        (void)pthread_cond_broadcast(&engine->cond);
        (void)pthread_mutex_unlock(&engine->lock);
    }

    if (join_worker) {
        (void)pthread_join(engine->worker_thread, NULL);
    }

    final_rotations = __atomic_load_n(&engine->rotation_count, __ATOMIC_ACQUIRE);
    __atomic_store_n(&engine->initialized, false, __ATOMIC_RELEASE);

    proteus_trampoline_pool_destroy(engine);
    (void)pthread_cond_destroy(&engine->cond);
    (void)pthread_mutex_destroy(&engine->lock);
    explicit_bzero(engine, sizeof(*engine));

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "morph_engine_destroy: total_rotations=%llu",
                  (unsigned long long)final_rotations);
    return PROTEUS_OK;
}
