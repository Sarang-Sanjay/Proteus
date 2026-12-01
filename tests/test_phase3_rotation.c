/**
 * @file test_phase3_rotation.c
 * @brief Phase 3 verification suite: 64B ENDBR64+INT3 BTR trampolines, W^X
 *        /proc/self/maps proof, 10,000+ concurrent calls under 100us live
 *        rotation, topology-aware P-core/LP E-core air-gap, and VERW scrub.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "proteus/compiler_rt.h"
#include "proteus/morph.h"
#include "proteus/pkru_cet.h"
#include "proteus/proteus_abi.h"
#include "proteus/smt_airgap.h"
#include "proteus/trace.h"

#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PROTEUS_ASSERT(cond, msg)                                              \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s (%s)\n",                         \
                    __FILE__, __LINE__, (msg), #cond);                         \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t rot_scalar_mix(uint64_t a, uint64_t b) {
    const uint64_t x = a * 0x9E3779B97F4A7C15ULL;
    const uint64_t y = b + 0xBF58476D1CE4E5B9ULL;
    return (x ^ (y >> 13U)) + (a ^ b);
}

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t rot_buffer_checksum(const uint8_t *buf, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0U; i < len; ++i) {
        hash ^= (uint64_t)buf[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

PROTEUS_MORPH_ATTR __attribute__((noinline))
static uint64_t rot_ptr_load_add(const uint64_t *ptr, uint64_t delta) {
    return (*ptr) + delta;
}

static const proteus_morph_desc_t *find_desc_by_name(const char *name) {
    const uint32_t count = proteus_morph_registry_count();
    for (uint32_t i = 0U; i < count; ++i) {
        const proteus_morph_desc_t *desc = proteus_morph_registry_get(i);
        if (desc != NULL && desc->fn_name != NULL &&
            strcmp(desc->fn_name, name) == 0) {
            return desc;
        }
    }
    return NULL;
}

static void test_1_trampoline_alignment_and_btr_sled(void) {
    proteus_morph_engine_t engine;
    const proteus_morph_desc_t *d_mix = find_desc_by_name("rot_scalar_mix");
    const proteus_morph_desc_t *d_ck = find_desc_by_name("rot_buffer_checksum");
    const proteus_morph_desc_t *d_ptr = find_desc_by_name("rot_ptr_load_add");

    PROTEUS_ASSERT(d_mix != NULL && d_ck != NULL && d_ptr != NULL,
                   "All 3 Phase 3 morph descriptors must be registered");

    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, 0U, true) == PROTEUS_OK,
                   "proteus_morph_engine_init(manual) must succeed");
    PROTEUS_ASSERT(engine.btr_hardening_enabled, "BTR hardening must be enabled");
    PROTEUS_ASSERT(engine.slot_count >= 3U, "At least 3 trampoline slots expected");

    for (uint32_t i = 0U; i < engine.slot_count; ++i) {
        const proteus_morph_trampoline_t *slot = &engine.slots[i];
        const uint8_t *code = (const uint8_t *)slot->rx_entry;

        PROTEUS_ASSERT((((uintptr_t)slot) & (PROTEUS_CACHE_LINE_SIZE - 1U)) == 0U,
                       "RW dispatch slot must be 64-byte cache-line aligned");
        PROTEUS_ASSERT(code != NULL, "RX trampoline entry must be non-NULL");
        PROTEUS_ASSERT((((uintptr_t)code) & (PROTEUS_BTR_TRAMPOLINE_SIZE - 1U)) == 0U,
                       "RX trampoline must be 64-byte cache-line aligned");

        /* Verify ENDBR64 (F3 0F 1E FA) + MOVABS (49 BB) + MOV (4D 8B 1B) + JMP (41 FF E3). */
        PROTEUS_ASSERT(code[0] == 0xF3U && code[1] == 0x0FU &&
                           code[2] == 0x1EU && code[3] == 0xFAU,
                       "RX trampoline must start with ENDBR64");
        PROTEUS_ASSERT(code[4] == 0x49U && code[5] == 0xBBU,
                       "RX trampoline must load slot addr via movabsq %r11");
        PROTEUS_ASSERT(code[14] == 0x4DU && code[15] == 0x8BU && code[16] == 0x1BU,
                       "RX trampoline must dereference active_fn_ptr via movq (%r11), %r11");
        PROTEUS_ASSERT(code[17] == 0x41U && code[18] == 0xFFU && code[19] == 0xE3U,
                       "RX trampoline must use CET-tracked jmpq *%r11");

        /* Verify remaining 44 bytes of cache line are 0xCC (INT3) traps. */
        for (size_t b = 20U; b < PROTEUS_BTR_TRAMPOLINE_SIZE; ++b) {
            PROTEUS_ASSERT(code[b] == 0xCCU,
                           "Unused trampoline bytes must be 0xCC INT3 sled");
        }

        PROTEUS_ASSERT(proteus_morph_dispatch(&engine, slot->desc->fn_id) == slot->rx_entry,
                       "proteus_morph_dispatch must return 64B RX trampoline");
    }

    /* Smoke-test calling all 3 morphed functions through their BTR trampolines. */
    typedef uint64_t (*mix_fn_t)(uint64_t, uint64_t);
    typedef uint64_t (*cksum_fn_t)(const uint8_t *, size_t);
    typedef uint64_t (*ptr_fn_t)(const uint64_t *, uint64_t);
    mix_fn_t fn_mix = (mix_fn_t)proteus_morph_dispatch(&engine, d_mix->fn_id);
    cksum_fn_t fn_ck = (cksum_fn_t)proteus_morph_dispatch(&engine, d_ck->fn_id);
    ptr_fn_t fn_ptr = (ptr_fn_t)proteus_morph_dispatch(&engine, d_ptr->fn_id);
    const uint8_t sample[4] = {1U, 2U, 3U, 4U};
    const uint64_t val = 99ULL;

    PROTEUS_ASSERT(fn_mix != NULL && fn_ck != NULL && fn_ptr != NULL,
                   "All 3 dispatch pointers must be non-NULL");
    PROTEUS_ASSERT(fn_mix(17ULL, 42ULL) == rot_scalar_mix(17ULL, 42ULL),
                   "Trampoline rot_scalar_mix must match original output");
    PROTEUS_ASSERT(fn_ck(sample, sizeof(sample)) == rot_buffer_checksum(sample, sizeof(sample)),
                   "Trampoline rot_buffer_checksum must match original output");
    PROTEUS_ASSERT(fn_ptr(&val, 5ULL) == rot_ptr_load_add(&val, 5ULL),
                   "Trampoline rot_ptr_load_add must match original output");

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 1 PASS: %u 64B ENDBR64+INT3 trampolines verified",
                  engine.slot_count);
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "proteus_morph_engine_destroy must succeed");
}

static void test_2_proc_maps_wx_proof(void) {
    proteus_morph_engine_t engine;
    FILE *fp = NULL;
    char line[512];
    uintptr_t pool_addr = 0U;
    bool found_mapping = false;

    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, 0U, false) == PROTEUS_OK,
                   "proteus_morph_engine_init must succeed");
    pool_addr = (uintptr_t)engine.trampoline_pool;
    PROTEUS_ASSERT(pool_addr != 0U && engine.trampoline_pool_size >= PROTEUS_PAGE_SIZE,
                   "Trampoline pool must be page-backed");

    fp = fopen("/proc/self/maps", "r");
    PROTEUS_ASSERT(fp != NULL, "fopen(/proc/self/maps) must succeed");

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        uintptr_t start = 0U;
        uintptr_t end = 0U;
        char perms[8] = {0};

        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s", &start, &end, perms) == 3) {
            if (pool_addr >= start && pool_addr < end) {
                found_mapping = true;
                PROTEUS_ASSERT(perms[0] == 'r' && perms[1] == '-' && perms[2] == 'x',
                               "Trampoline pool must be strict W^X (r-xp, never writable)");
                PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                              "Test 2 PASS: trampoline_pool=0x%" PRIxPTR " perms=%s",
                              pool_addr, perms);
                break;
            }
        }
    }
    (void)fclose(fp);

    PROTEUS_ASSERT(found_mapping, "Trampoline pool mapping must appear in /proc/self/maps");
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "proteus_morph_engine_destroy must succeed");
}

static void test_3_manual_rotation_and_all_variants(void) {
    proteus_morph_engine_t engine;
    const proteus_morph_desc_t *d_mix = find_desc_by_name("rot_scalar_mix");
    const proteus_morph_desc_t *d_ck = find_desc_by_name("rot_buffer_checksum");
    const proteus_morph_desc_t *d_ptr = find_desc_by_name("rot_ptr_load_add");
    uint32_t seen_mask = 0U;

    typedef uint64_t (*mix_fn_t)(uint64_t, uint64_t);
    typedef uint64_t (*cksum_fn_t)(const uint8_t *, size_t);
    typedef uint64_t (*ptr_fn_t)(const uint64_t *, uint64_t);

    PROTEUS_ASSERT(d_mix != NULL && d_ck != NULL && d_ptr != NULL,
                   "Descriptors must be present");
    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, 0U, true) == PROTEUS_OK,
                   "Engine init must succeed");

    mix_fn_t fn_mix = (mix_fn_t)proteus_morph_dispatch(&engine, d_mix->fn_id);
    cksum_fn_t fn_ck = (cksum_fn_t)proteus_morph_dispatch(&engine, d_ck->fn_id);
    ptr_fn_t fn_ptr = (ptr_fn_t)proteus_morph_dispatch(&engine, d_ptr->fn_id);

    const uint8_t payload[8] = {0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U};
    const uint64_t expected_mix = rot_scalar_mix(12345ULL, 67890ULL);
    const uint64_t expected_ck = rot_buffer_checksum(payload, sizeof(payload));
    const uint64_t base_val = 0xCAFE0000ULL;
    const uint64_t expected_ptr = rot_ptr_load_add(&base_val, 0xBABEULL);

    for (uint32_t step = 0U; step < 8U; ++step) {
        uint32_t var = UINT32_MAX;
        PROTEUS_ASSERT(proteus_morph_get_active_variant(&engine, d_mix->fn_id, &var) == PROTEUS_OK,
                       "get_active_variant must succeed");
        PROTEUS_ASSERT(var == (step % PROTEUS_MAX_VARIANTS),
                       "Variant must cycle 0->1->2->3->0");
        seen_mask |= (1U << var);

        PROTEUS_ASSERT(fn_mix(12345ULL, 67890ULL) == expected_mix,
                       "Variant output mismatch on rot_scalar_mix");
        PROTEUS_ASSERT(fn_ck(payload, sizeof(payload)) == expected_ck,
                       "Variant output mismatch on rot_buffer_checksum");
        PROTEUS_ASSERT(fn_ptr(&base_val, 0xBABEULL) == expected_ptr,
                       "Variant output mismatch on rot_ptr_load_add");

        PROTEUS_ASSERT(proteus_morph_rotate_now(&engine) == PROTEUS_OK,
                       "proteus_morph_rotate_now must succeed");
    }

    PROTEUS_ASSERT(seen_mask == 0xFU, "All 4 variants v0..v3 must be visited");
    PROTEUS_ASSERT(proteus_morph_rotation_count(&engine) == 8ULL,
                   "Global rotation count must equal 8");

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 3 PASS: manual rotation cycled all 4 variants (count=%llu)",
                  (unsigned long long)proteus_morph_rotation_count(&engine));
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "proteus_morph_engine_destroy must succeed");
}

typedef struct rotation_worker_ctx {
    proteus_morph_engine_t *engine;
    uint32_t fn_id_mix;
    uint32_t fn_id_ck;
    uint32_t fn_id_ptr;
    uint32_t iterations;
    uint64_t thread_seed;
    uint64_t *shared_calls;
    uint64_t *shared_variant_hits;
} rotation_worker_ctx_t;

static void *rotation_worker_main(void *arg) {
    rotation_worker_ctx_t *ctx = (rotation_worker_ctx_t *)arg;

    typedef uint64_t (*mix_fn_t)(uint64_t, uint64_t);
    typedef uint64_t (*cksum_fn_t)(const uint8_t *, size_t);
    typedef uint64_t (*ptr_fn_t)(const uint64_t *, uint64_t);

    proteus_thread_seal_pkru();
    (void)proteus_morph_btr_barrier(true);

    mix_fn_t fn_mix = (mix_fn_t)proteus_morph_dispatch(ctx->engine, ctx->fn_id_mix);
    cksum_fn_t fn_ck = (cksum_fn_t)proteus_morph_dispatch(ctx->engine, ctx->fn_id_ck);
    ptr_fn_t fn_ptr = (ptr_fn_t)proteus_morph_dispatch(ctx->engine, ctx->fn_id_ptr);

    PROTEUS_ASSERT(fn_mix != NULL && fn_ck != NULL && fn_ptr != NULL,
                   "Worker dispatch pointers must be non-NULL");

    for (uint32_t i = 0U; i < ctx->iterations; ++i) {
        uint64_t a = ctx->thread_seed + (uint64_t)i;
        uint64_t b = (ctx->thread_seed * 3ULL) ^ (uint64_t)i;
        uint8_t buf[16];
        uint32_t active_var = 0U;

        for (size_t k = 0U; k < sizeof(buf); ++k) {
            buf[k] = (uint8_t)((a + k) & 0xFFU);
        }

        PROTEUS_ASSERT(fn_mix(a, b) == rot_scalar_mix(a, b),
                       "Concurrent rot_scalar_mix mismatch under live rotation");
        PROTEUS_ASSERT(fn_ck(buf, sizeof(buf)) == rot_buffer_checksum(buf, sizeof(buf)),
                       "Concurrent rot_buffer_checksum mismatch under live rotation");
        PROTEUS_ASSERT(fn_ptr(&a, b) == rot_ptr_load_add(&a, b),
                       "Concurrent rot_ptr_load_add mismatch under live rotation");

        if (proteus_morph_get_active_variant(ctx->engine, ctx->fn_id_mix, &active_var) == PROTEUS_OK &&
            active_var < PROTEUS_MAX_VARIANTS) {
            (void)__atomic_add_fetch(&ctx->shared_variant_hits[active_var], 1ULL, __ATOMIC_RELAXED);
        }
        (void)__atomic_add_fetch(ctx->shared_calls, 1ULL, __ATOMIC_RELAXED);

        if ((i & 0xFFU) == 0U) {
            struct timespec tiny = {.tv_sec = 0, .tv_nsec = 150000L}; /* 150 us */
            (void)nanosleep(&tiny, NULL);
        }
    }
    return NULL;
}

static void test_4_concurrent_100us_live_rotation(void) {
    enum { NUM_WORKERS = 4, ITERS_PER_WORKER = 3000 };
    proteus_morph_engine_t engine;
    pthread_t threads[NUM_WORKERS];
    rotation_worker_ctx_t ctxs[NUM_WORKERS];
    uint64_t total_calls = 0ULL;
    uint64_t variant_hits[PROTEUS_MAX_VARIANTS] = {0ULL, 0ULL, 0ULL, 0ULL};

    const proteus_morph_desc_t *d_mix = find_desc_by_name("rot_scalar_mix");
    const proteus_morph_desc_t *d_ck = find_desc_by_name("rot_buffer_checksum");
    const proteus_morph_desc_t *d_ptr = find_desc_by_name("rot_ptr_load_add");

    PROTEUS_ASSERT(d_mix != NULL && d_ck != NULL && d_ptr != NULL,
                   "All 3 descriptors must be registered");

    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, PROTEUS_MORPH_DEFAULT_CADENCE_US, true) == PROTEUS_OK,
                   "Engine init at default 5ms cadence must succeed");
    PROTEUS_ASSERT(proteus_morph_set_cadence_us(&engine, 100U) == PROTEUS_OK,
                   "Dynamic cadence update to 100us must succeed");

    for (int t = 0; t < NUM_WORKERS; ++t) {
        ctxs[t].engine = &engine;
        ctxs[t].fn_id_mix = d_mix->fn_id;
        ctxs[t].fn_id_ck = d_ck->fn_id;
        ctxs[t].fn_id_ptr = d_ptr->fn_id;
        ctxs[t].iterations = ITERS_PER_WORKER;
        ctxs[t].thread_seed = (uint64_t)(t + 1) * 0x10001ULL;
        ctxs[t].shared_calls = &total_calls;
        ctxs[t].shared_variant_hits = variant_hits;

        PROTEUS_ASSERT(pthread_create(&threads[t], NULL, rotation_worker_main, &ctxs[t]) == 0,
                       "pthread_create for rotation worker must succeed");
    }

    for (int t = 0; t < NUM_WORKERS; ++t) {
        PROTEUS_ASSERT(pthread_join(threads[t], NULL) == 0,
                       "pthread_join for rotation worker must succeed");
    }

    const uint64_t rotations = proteus_morph_rotation_count(&engine);
    PROTEUS_ASSERT(total_calls == (uint64_t)NUM_WORKERS * (uint64_t)ITERS_PER_WORKER,
                   "All 12,000 concurrent dispatch iterations must complete");
    PROTEUS_ASSERT(rotations >= 4ULL,
                   "100us live rotation must complete at least 4 global rotations");

    for (uint32_t v = 0U; v < PROTEUS_MAX_VARIANTS; ++v) {
        PROTEUS_ASSERT(variant_hits[v] > 0ULL,
                       "All 4 variants v0..v3 must be observed during concurrent execution");
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 4 PASS: calls=%llu rotations=%llu hits=[%llu,%llu,%llu,%llu]",
                  (unsigned long long)total_calls,
                  (unsigned long long)rotations,
                  (unsigned long long)variant_hits[0],
                  (unsigned long long)variant_hits[1],
                  (unsigned long long)variant_hits[2],
                  (unsigned long long)variant_hits[3]);
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "proteus_morph_engine_destroy must succeed");
}

typedef struct airgap_thread_ctx {
    const proteus_cpu_topology_t *topo;
    proteus_reality_domain_t domain;
    int observed_cpu;
    proteus_status_t pin_rc;
    proteus_status_t verify_rc;
    proteus_status_t scrub_rc;
} airgap_thread_ctx_t;

static void *airgap_worker(void *arg) {
    airgap_thread_ctx_t *ctx = (airgap_thread_ctx_t *)arg;

    proteus_thread_seal_pkru();
    if (ctx->domain == PROTEUS_DOMAIN_CANONICAL) {
        ctx->pin_rc = proteus_airgap_pin_canonical(ctx->topo);
    } else {
        ctx->pin_rc = proteus_airgap_pin_shadow(ctx->topo);
    }

    ctx->verify_rc = proteus_airgap_verify_isolation(ctx->topo, ctx->domain, &ctx->observed_cpu);
    if (ctx->domain == PROTEUS_DOMAIN_SHADOW) {
        ctx->scrub_rc = proteus_airgap_scrub_buffers();
    } else {
        ctx->scrub_rc = PROTEUS_OK;
    }
    return NULL;
}

static void test_5_topology_airgap_and_verw(void) {
    proteus_cpu_topology_t topo;
    pthread_t th_can;
    pthread_t th_shd;
    airgap_thread_ctx_t ctx_can = {.topo = &topo, .domain = PROTEUS_DOMAIN_CANONICAL, .observed_cpu = -1};
    airgap_thread_ctx_t ctx_shd = {.topo = &topo, .domain = PROTEUS_DOMAIN_SHADOW, .observed_cpu = -1};

    PROTEUS_ASSERT(proteus_topology_discover(&topo) == PROTEUS_OK,
                   "proteus_topology_discover must succeed");
    PROTEUS_ASSERT(topo.discovered && topo.online_count >= 1U,
                   "Topology must report >= 1 online CPU");
    PROTEUS_ASSERT(CPU_COUNT(&topo.canonical_mask) >= 1 && CPU_COUNT(&topo.shadow_mask) >= 1,
                   "Both canonical and shadow CPU masks must be non-empty");

    PROTEUS_ASSERT(pthread_create(&th_can, NULL, airgap_worker, &ctx_can) == 0,
                   "pthread_create(canonical) must succeed");
    PROTEUS_ASSERT(pthread_create(&th_shd, NULL, airgap_worker, &ctx_shd) == 0,
                   "pthread_create(shadow) must succeed");
    PROTEUS_ASSERT(pthread_join(th_can, NULL) == 0, "pthread_join(canonical) must succeed");
    PROTEUS_ASSERT(pthread_join(th_shd, NULL) == 0, "pthread_join(shadow) must succeed");

    PROTEUS_ASSERT(ctx_can.pin_rc == PROTEUS_OK && ctx_can.verify_rc == PROTEUS_OK,
                   "Canonical thread must be pinned inside canonical_mask");
    PROTEUS_ASSERT(ctx_shd.pin_rc == PROTEUS_OK && ctx_shd.verify_rc == PROTEUS_OK,
                   "Shadow thread must be pinned inside shadow_mask");

    if (topo.has_hybrid_l3_isolation) {
        PROTEUS_ASSERT(ctx_can.observed_cpu != ctx_shd.observed_cpu,
                       "Canonical and Shadow must execute on distinct CPUs");
        PROTEUS_ASSERT(!CPU_ISSET((size_t)ctx_shd.observed_cpu,
                                  &topo.sibling_masks[ctx_can.observed_cpu]),
                       "Canonical and Shadow must not share an SMT physical core");
    }

    if (topo.md_clear_supported) {
        PROTEUS_ASSERT(ctx_shd.scrub_rc == PROTEUS_OK,
                       "VERW buffer scrub must succeed when MD_CLEAR is supported");
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 5 PASS: can_cpu=%d shadow_cpu=%d isolated=%d md_clear=%d",
                  ctx_can.observed_cpu,
                  ctx_shd.observed_cpu,
                  topo.has_hybrid_l3_isolation ? 1 : 0,
                  topo.md_clear_supported ? 1 : 0);
}

static int cmp_u64(const void *a, const void *b) {
    const uint64_t va = *(const uint64_t *)a;
    const uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static uint64_t timespec_diff_ns(const struct timespec *start, const struct timespec *end) {
    return ((uint64_t)(end->tv_sec - start->tv_sec) * 1000000000ULL) +
           (uint64_t)(end->tv_nsec - start->tv_nsec);
}

static double bench_cadence_throughput(proteus_morph_engine_t *engine,
                                       uint32_t fn_id,
                                       uint32_t cadence_us) {
    typedef uint64_t (*mix_fn_t)(uint64_t, uint64_t);
    mix_fn_t fn = (mix_fn_t)proteus_morph_dispatch(engine, fn_id);
    struct timespec t0, t1;
    volatile uint64_t sink = 0ULL;
    const uint32_t calls = 50000U;

    PROTEUS_ASSERT(proteus_morph_set_cadence_us(engine, cadence_us) == PROTEUS_OK,
                   "set_cadence_us must succeed");
    (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
    for (uint32_t i = 0U; i < calls; ++i) {
        sink ^= fn((uint64_t)i, 0x55ULL);
    }
    (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
    (void)sink;

    const double secs = (double)timespec_diff_ns(&t0, &t1) / 1e9;
    return (secs > 0.0) ? ((double)calls / secs) : 0.0;
}

static void test_6_latency_and_throughput_telemetry(void) {
    enum { SAMPLES = 1000 };
    proteus_morph_engine_t engine;
    const proteus_morph_desc_t *d_mix = find_desc_by_name("rot_scalar_mix");
    typedef uint64_t (*mix_fn_t)(uint64_t, uint64_t);
    uint64_t lat_dispatch[SAMPLES];
    uint64_t lat_rotate[SAMPLES];
    uint64_t lat_verw[SAMPLES];
    volatile uint64_t sink = 0ULL;

    PROTEUS_ASSERT(d_mix != NULL, "rot_scalar_mix descriptor must exist");
    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, 0U, false) == PROTEUS_OK,
                   "Engine init must succeed");

    mix_fn_t fn_mix = (mix_fn_t)proteus_morph_dispatch(&engine, d_mix->fn_id);
    PROTEUS_ASSERT(fn_mix != NULL, "Dispatch pointer must be non-NULL");

    for (int i = 0; i < SAMPLES; ++i) {
        struct timespec t0, t1;
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        sink ^= fn_mix((uint64_t)i, 0xAAULL);
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        lat_dispatch[i] = timespec_diff_ns(&t0, &t1);
    }

    for (int i = 0; i < SAMPLES; ++i) {
        struct timespec t0, t1;
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        (void)proteus_morph_rotate_now(&engine);
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        lat_rotate[i] = timespec_diff_ns(&t0, &t1);
    }

    for (int i = 0; i < SAMPLES; ++i) {
        struct timespec t0, t1;
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        (void)proteus_airgap_scrub_buffers();
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        lat_verw[i] = timespec_diff_ns(&t0, &t1);
    }
    (void)sink;

    qsort(lat_dispatch, SAMPLES, sizeof(uint64_t), cmp_u64);
    qsort(lat_rotate, SAMPLES, sizeof(uint64_t), cmp_u64);
    qsort(lat_verw, SAMPLES, sizeof(uint64_t), cmp_u64);

    const double tput_20ms = bench_cadence_throughput(&engine, d_mix->fn_id, 20000U);
    const double tput_5ms = bench_cadence_throughput(&engine, d_mix->fn_id, 5000U);
    const double tput_100us = bench_cadence_throughput(&engine, d_mix->fn_id, 100U);

    printf("[TELEMETRY] {\"dispatch_ns\":{\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"rotate_ns\":{\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"verw_ns\":{\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"throughput_cps\":{\"20ms\":%.0f,\"5ms\":%.0f,\"100us\":%.0f}}\n",
           (unsigned long long)lat_dispatch[(SAMPLES * 50) / 100],
           (unsigned long long)lat_dispatch[(SAMPLES * 95) / 100],
           (unsigned long long)lat_dispatch[(SAMPLES * 99) / 100],
           (unsigned long long)lat_rotate[(SAMPLES * 50) / 100],
           (unsigned long long)lat_rotate[(SAMPLES * 95) / 100],
           (unsigned long long)lat_rotate[(SAMPLES * 99) / 100],
           (unsigned long long)lat_verw[(SAMPLES * 50) / 100],
           (unsigned long long)lat_verw[(SAMPLES * 95) / 100],
           (unsigned long long)lat_verw[(SAMPLES * 99) / 100],
           tput_20ms, tput_5ms, tput_100us);

    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "proteus_morph_engine_destroy must succeed");
}

static sigjmp_buf g_wx_jmp;
static volatile int g_wx_si_code = 0;

static void wx_segv_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    g_wx_si_code = info->si_code;
    siglongjmp(g_wx_jmp, 1);
}

static void test_7_wx_segv_accerr_and_airgap_guards(void) {
    proteus_morph_engine_t engine;
    proteus_cpu_topology_t topo;
    struct sigaction sa;
    struct sigaction old_sa;
    int cpu = -1;

    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, 0U, false) == PROTEUS_OK,
                   "Engine init must succeed");
    PROTEUS_ASSERT(engine.slot_count >= 1U, "At least 1 slot required");

    volatile uint8_t *rx = (volatile uint8_t *)engine.slots[0].rx_entry;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = wx_segv_handler;
    sa.sa_flags = SA_SIGINFO;
    PROTEUS_ASSERT(sigemptyset(&sa.sa_mask) == 0, "sigemptyset must succeed");
    PROTEUS_ASSERT(sigaction(SIGSEGV, &sa, &old_sa) == 0, "sigaction must succeed");

    g_wx_si_code = 0;
    if (sigsetjmp(g_wx_jmp, 1) == 0) {
        *rx = 0x90U;
        PROTEUS_ASSERT(0, "Writing to RX trampoline must fault with SEGV_ACCERR");
    }
    PROTEUS_ASSERT(sigaction(SIGSEGV, &old_sa, NULL) == 0, "sigaction restore must succeed");
    PROTEUS_ASSERT(g_wx_si_code == SEGV_ACCERR, "Fault code must be SEGV_ACCERR");
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "Engine destroy must succeed");

    memset(&topo, 0, sizeof(topo));
    PROTEUS_ASSERT(proteus_airgap_pin_shadow(&topo) == PROTEUS_ERR_INVALID,
                   "Uninit topology pin must return PROTEUS_ERR_INVALID");
    PROTEUS_ASSERT(proteus_topology_discover(&topo) == PROTEUS_OK,
                   "Topology discover must succeed");
    PROTEUS_ASSERT(proteus_airgap_verify_isolation(&topo, (proteus_reality_domain_t)99, &cpu) ==
                       PROTEUS_ERR_INVALID,
                   "Invalid domain must return PROTEUS_ERR_INVALID");

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 7 PASS: W^X SEGV_ACCERR (si_code=%d) & airgap guards verified",
                  g_wx_si_code);
}

int main(void) {
    proteus_register_fork_guard();
    test_1_trampoline_alignment_and_btr_sled();
    test_2_proc_maps_wx_proof();
    test_3_manual_rotation_and_all_variants();
    test_4_concurrent_100us_live_rotation();
    test_5_topology_airgap_and_verw();
    test_6_latency_and_throughput_telemetry();
    test_7_wx_segv_accerr_and_airgap_guards();
    printf("[PASS] ALL 7 PHASE 3 TESTS PASSED\n");
    return 0;
}
