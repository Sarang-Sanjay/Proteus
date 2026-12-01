/**
 * @file timeline_fork.c
 * @brief Layer 1 hardware timeline forking, lazy CoW page promotion,
 *        optimistic canonical version validation, and virtualized PKEY
 *        multiplexing with LRU eviction.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "proteus/timeline.h"
#include "proteus/pkru_cet.h"
#include "proteus/signal_guard.h"
#include "proteus/smt_airgap.h"
#include "proteus/trace.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Part 1: Manager Init/Destroy, Nonce Generation & Canonical Version Table
 * ========================================================================= */

static inline uintptr_t proteus_page_align(const void *addr) {
    return (uintptr_t)addr & ~(PROTEUS_PAGE_SIZE - 1UL);
}

static proteus_nonce_t proteus_generate_nonce(void) {
    proteus_nonce_t nonce = 0ULL;
    ssize_t rc = getrandom(&nonce, sizeof(nonce), 0U);

    if (rc == (ssize_t)sizeof(nonce) && nonce != 0ULL) {
        return nonce;
    }

    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    uint64_t x = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
                 ((uint64_t)(uintptr_t)&ts);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    return (x * 0x2545F4914F6CDD1DULL) | 1ULL;
}

static proteus_page_version_entry_t *proteus_version_lookup_locked(
    proteus_timeline_mgr_t *mgr,
    uintptr_t page_va,
    bool create) {
    const uint64_t hash =
        ((uint64_t)(page_va >> PROTEUS_PAGE_SHIFT) * 11400714819323198485ULL);
    const uint32_t start = (uint32_t)(hash % PROTEUS_TIMELINE_VERSION_SLOTS);

    for (uint32_t step = 0U; step < PROTEUS_TIMELINE_VERSION_SLOTS; ++step) {
        const uint32_t idx = (start + step) % PROTEUS_TIMELINE_VERSION_SLOTS;
        proteus_page_version_entry_t *ent = &mgr->version_table[idx];

        if (!ent->valid) {
            if (!create) {
                return NULL;
            }
            ent->canonical_page = page_va;
            ent->version = 1ULL;
            ent->valid = true;
            return ent;
        }
        if (ent->canonical_page == page_va) {
            return ent;
        }
    }
    return NULL;
}

proteus_status_t proteus_timeline_mgr_init(proteus_timeline_mgr_t *mgr,
                                           proteus_slab_t *slab) {
    if (mgr == NULL || slab == NULL || slab->base == NULL || slab->total_pages == 0U) {
        return PROTEUS_ERR_INVALID;
    }

    explicit_bzero(mgr, sizeof(*mgr));

    if (pthread_mutex_init(&mgr->lock, NULL) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    mgr->slab = slab;
    mgr->next_timeline_id = 1ULL;
    mgr->lru_clock = 1ULL;
    mgr->active_vpkey_id = UINT32_MAX;
    mgr->initialized = true;

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "timeline_mgr_init: slab_pages=%zu", slab->total_pages);
    return PROTEUS_OK;
}

proteus_status_t proteus_timeline_mgr_destroy(proteus_timeline_mgr_t *mgr) {
    if (mgr == NULL) {
        return PROTEUS_ERR_INVALID;
    }
    if (!mgr->initialized) {
        return PROTEUS_OK;
    }

    mgr->initialized = false;
    (void)pthread_mutex_destroy(&mgr->lock);
    explicit_bzero(mgr, sizeof(*mgr));
    return PROTEUS_OK;
}

proteus_status_t proteus_timeline_bump_canonical_version(proteus_timeline_mgr_t *mgr,
                                                         const void *canonical_addr,
                                                         uint64_t *out_version) {
    uintptr_t page_va = 0U;
    proteus_page_version_entry_t *ent = NULL;

    if (mgr == NULL || !mgr->initialized || canonical_addr == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    page_va = proteus_page_align(canonical_addr);
    if (pthread_mutex_lock(&mgr->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    ent = proteus_version_lookup_locked(mgr, page_va, true);
    if (ent == NULL) {
        (void)pthread_mutex_unlock(&mgr->lock);
        return PROTEUS_ERR_NOMEM;
    }

    ++ent->version;
    if (out_version != NULL) {
        *out_version = ent->version;
    }

    (void)pthread_mutex_unlock(&mgr->lock);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 2: Virtualized PKEY Multiplexer with LRU Eviction & PROT_NONE Seal
 * ========================================================================= */

static void proteus_seal_timeline_pages_locked(proteus_timeline_t *tl, bool seal) {
    if (tl == NULL) {
        return;
    }

    for (uint32_t i = 0U; i < tl->cow_count; ++i) {
        proteus_cow_page_t *pg = &tl->cow_pages[i];
        if (!pg->promoted || pg->shadow_page == NULL) {
            continue;
        }
        if (seal && !pg->prot_none_sealed) {
            if (mprotect(pg->shadow_page, PROTEUS_PAGE_SIZE, PROT_NONE) == 0) {
                pg->prot_none_sealed = true;
            }
        } else if (!seal && pg->prot_none_sealed) {
            if (pkey_mprotect(pg->shadow_page,
                              PROTEUS_PAGE_SIZE,
                              PROT_READ | PROT_WRITE,
                              tl->hw_pkey) == 0) {
                pg->prot_none_sealed = false;
            }
        }
    }
}

static void proteus_vpkey_evict_lru_locked(proteus_timeline_mgr_t *mgr,
                                           uint32_t exclude_vpkey_id) {
    uint32_t victim = UINT32_MAX;
    uint64_t oldest_epoch = UINT64_MAX;

    for (uint32_t i = 0U; i < PROTEUS_VPKEY_MAX_LOGICAL; ++i) {
        const proteus_vpkey_entry_t *ent = &mgr->vpkey_table[i];
        if (i == exclude_vpkey_id || !ent->in_use || !ent->active) {
            continue;
        }
        if (ent->lru_epoch < oldest_epoch) {
            oldest_epoch = ent->lru_epoch;
            victim = i;
        }
    }

    if (victim != UINT32_MAX) {
        proteus_vpkey_entry_t *vent = &mgr->vpkey_table[victim];
        proteus_seal_timeline_pages_locked(mgr->timelines[victim], true);
        vent->active = false;
        vent->sealed = true;
        if (mgr->active_vpkey_id == victim) {
            mgr->active_vpkey_id = UINT32_MAX;
        }
        ++mgr->stat_vpkey_evictions;
        proteus_pkey1_lock();
    }
}

proteus_status_t proteus_vpkey_acquire(proteus_timeline_mgr_t *mgr,
                                       proteus_timeline_t *tl,
                                       uint32_t *out_vpkey_id) {
    if (mgr == NULL || !mgr->initialized || out_vpkey_id == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&mgr->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    for (uint32_t i = 0U; i < PROTEUS_VPKEY_MAX_LOGICAL; ++i) {
        proteus_vpkey_entry_t *ent = &mgr->vpkey_table[i];
        if (!ent->in_use) {
            ent->vpkey_id = i;
            ent->hw_pkey = mgr->slab->pkey;
            ent->lru_epoch = ++mgr->lru_clock;
            ent->in_use = true;
            ent->active = false;
            ent->sealed = true;
            mgr->timelines[i] = tl;
            *out_vpkey_id = i;
            (void)pthread_mutex_unlock(&mgr->lock);
            return PROTEUS_OK;
        }
    }

    (void)pthread_mutex_unlock(&mgr->lock);
    return PROTEUS_ERR_NOMEM;
}

static proteus_status_t proteus_vpkey_activate_locked(proteus_timeline_mgr_t *mgr,
                                                      uint32_t vpkey_id) {
    proteus_vpkey_entry_t *ent = &mgr->vpkey_table[vpkey_id];
    if (!ent->in_use) {
        return PROTEUS_ERR_INVALID;
    }

    proteus_vpkey_evict_lru_locked(mgr, vpkey_id);
    proteus_seal_timeline_pages_locked(mgr->timelines[vpkey_id], false);
    ent->active = true;
    ent->sealed = false;
    ent->lru_epoch = ++mgr->lru_clock;
    mgr->active_vpkey_id = vpkey_id;
    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_vpkey_activate(proteus_timeline_mgr_t *mgr,
                                        uint32_t vpkey_id) {
    proteus_status_t rc;

    if (mgr == NULL || !mgr->initialized || vpkey_id >= PROTEUS_VPKEY_MAX_LOGICAL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&mgr->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    rc = proteus_vpkey_activate_locked(mgr, vpkey_id);
    (void)pthread_mutex_unlock(&mgr->lock);
    return rc;
}

proteus_status_t proteus_vpkey_release(proteus_timeline_mgr_t *mgr,
                                       uint32_t vpkey_id) {
    proteus_vpkey_entry_t *ent = NULL;

    if (mgr == NULL || !mgr->initialized || vpkey_id >= PROTEUS_VPKEY_MAX_LOGICAL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&mgr->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    ent = &mgr->vpkey_table[vpkey_id];
    if (!ent->in_use) {
        (void)pthread_mutex_unlock(&mgr->lock);
        return PROTEUS_ERR_INVALID;
    }

    if (mgr->active_vpkey_id == vpkey_id) {
        mgr->active_vpkey_id = UINT32_MAX;
    }
    mgr->timelines[vpkey_id] = NULL;
    explicit_bzero(ent, sizeof(*ent));

    (void)pthread_mutex_unlock(&mgr->lock);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 3: Zero-Copy Timeline Fork & Shadow Reality Entry
 * ========================================================================= */

proteus_status_t proteus_timeline_fork(proteus_timeline_mgr_t *mgr,
                                       proteus_timeline_t *tl) {
    uint32_t vpkey_id = 0U;
    proteus_status_t rc;

    if (mgr == NULL || !mgr->initialized || tl == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    explicit_bzero(tl, sizeof(*tl));
    tl->pinned_cpu = -1;
    tl->memfd = -1;
    tl->mgr = mgr;

    rc = proteus_vpkey_acquire(mgr, tl, &vpkey_id);
    if (rc != PROTEUS_OK) {
        return rc;
    }

    rc = proteus_vpkey_activate(mgr, vpkey_id);
    if (rc != PROTEUS_OK) {
        (void)proteus_vpkey_release(mgr, vpkey_id);
        return rc;
    }

    if (pthread_mutex_lock(&mgr->lock) != 0) {
        (void)proteus_vpkey_release(mgr, vpkey_id);
        return PROTEUS_ERR_SYSCALL;
    }
    tl->timeline_id = mgr->next_timeline_id++;
    ++mgr->stat_forks;
    (void)pthread_mutex_unlock(&mgr->lock);

    tl->nonce = proteus_generate_nonce();
    tl->vpkey_id = vpkey_id;
    tl->hw_pkey = mgr->slab->pkey;
    tl->state = PROTEUS_TL_SHADOW;

    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), tl->active_variant, tl->nonce, 0U,
                  "timeline_fork: id=%llu vpkey=%u hw_pkey=%d",
                  (unsigned long long)tl->timeline_id,
                  tl->vpkey_id,
                  tl->hw_pkey);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 4: Lazy CoW Page Promotion & Shadow R/W Accessors
 * ========================================================================= */

static proteus_cow_page_t *proteus_find_cow_page(proteus_timeline_t *tl,
                                                 uintptr_t page_va) {
    for (uint32_t i = 0U; i < tl->cow_count; ++i) {
        if (tl->cow_pages[i].canonical_page == page_va) {
            return &tl->cow_pages[i];
        }
    }
    return NULL;
}

static proteus_status_t proteus_timeline_promote_page_locked(
    proteus_timeline_t *tl,
    void *canonical_addr,
    proteus_cow_page_t **out_entry) {
    uintptr_t page_va = 0U;
    proteus_cow_page_t *existing = NULL;
    void *shadow_page = NULL;
    proteus_page_version_entry_t *ver_ent = NULL;
    uint64_t base_ver = 0ULL;
    proteus_status_t rc;

    rc = proteus_vpkey_activate_locked(tl->mgr, tl->vpkey_id);
    if (rc != PROTEUS_OK) {
        proteus_pkey1_lock();
        return rc;
    }

    page_va = proteus_page_align(canonical_addr);
    existing = proteus_find_cow_page(tl, page_va);
    if (existing != NULL && existing->promoted) {
        if (out_entry != NULL) {
            *out_entry = existing;
        }
        proteus_pkey1_lock();
        return PROTEUS_OK;
    }

    if (tl->cow_count >= PROTEUS_TIMELINE_MAX_COW_PAGES) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_NOMEM;
    }

    rc = proteus_slab_alloc_page(tl->mgr->slab, &shadow_page);
    if (rc != PROTEUS_OK) {
        proteus_pkey1_lock();
        return rc;
    }

    ver_ent = proteus_version_lookup_locked(tl->mgr, page_va, true);
    if (ver_ent == NULL) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_NOMEM;
    }
    base_ver = ver_ent->version;
    ++tl->mgr->stat_promotions;

    proteus_pkey1_unlock();
    memcpy(shadow_page, (const void *)page_va, PROTEUS_PAGE_SIZE);
    proteus_pkey1_lock();

    proteus_cow_page_t *slot = &tl->cow_pages[tl->cow_count++];
    slot->canonical_page = page_va;
    slot->shadow_page = shadow_page;
    slot->alias_page = NULL;
    slot->base_version = base_ver;
    slot->promoted = true;
    slot->dirty = false;
    slot->alias_mapped = false;
    slot->prot_none_sealed = false;

    if (out_entry != NULL) {
        *out_entry = slot;
    }
    return PROTEUS_OK;
}

proteus_status_t proteus_timeline_promote_page(proteus_timeline_t *tl,
                                               void *canonical_addr,
                                               proteus_cow_page_t **out_entry) {
    proteus_status_t rc;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW || canonical_addr == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&tl->mgr->lock) != 0) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_SYSCALL;
    }

    rc = proteus_timeline_promote_page_locked(tl, canonical_addr, out_entry);
    (void)pthread_mutex_unlock(&tl->mgr->lock);
    return rc;
}

proteus_status_t proteus_timeline_read(proteus_timeline_t *tl,
                                       const void *canonical_addr,
                                       void *out_buf,
                                       size_t len) {
    size_t remaining = len;
    uintptr_t cur_va = (uintptr_t)canonical_addr;
    uint8_t *dst = (uint8_t *)out_buf;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW || canonical_addr == NULL ||
        (len > 0U && out_buf == NULL)) {
        return PROTEUS_ERR_INVALID;
    }
    if (len == 0U) {
        return PROTEUS_OK;
    }

    while (remaining > 0U) {
        const uintptr_t page_va = cur_va & ~(PROTEUS_PAGE_SIZE - 1UL);
        const size_t page_off = (size_t)(cur_va - page_va);
        const size_t avail = PROTEUS_PAGE_SIZE - page_off;
        const size_t chunk = (remaining < avail) ? remaining : avail;
        proteus_cow_page_t *pg = proteus_find_cow_page(tl, page_va);

        if (pg != NULL && pg->promoted && pg->shadow_page != NULL) {
            if (pthread_mutex_lock(&tl->mgr->lock) != 0) {
                proteus_pkey1_lock();
                return PROTEUS_ERR_SYSCALL;
            }
            const proteus_status_t rc =
                proteus_vpkey_activate_locked(tl->mgr, tl->vpkey_id);
            if (rc != PROTEUS_OK) {
                (void)pthread_mutex_unlock(&tl->mgr->lock);
                proteus_pkey1_lock();
                return rc;
            }
            proteus_pkey1_unlock();
            memcpy(dst, (const uint8_t *)pg->shadow_page + page_off, chunk);
            proteus_pkey1_lock();
            (void)pthread_mutex_unlock(&tl->mgr->lock);
        } else {
            memcpy(dst, (const void *)cur_va, chunk);
        }

        cur_va += chunk;
        dst += chunk;
        remaining -= chunk;
    }

    return PROTEUS_OK;
}

proteus_status_t proteus_timeline_cow_write(proteus_timeline_t *tl,
                                            void *canonical_addr,
                                            const void *data,
                                            size_t len) {
    size_t remaining = len;
    uintptr_t cur_va = (uintptr_t)canonical_addr;
    const uint8_t *src = (const uint8_t *)data;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW || canonical_addr == NULL ||
        (len > 0U && data == NULL)) {
        return PROTEUS_ERR_INVALID;
    }
    if (len == 0U) {
        return PROTEUS_OK;
    }

    while (remaining > 0U) {
        const uintptr_t page_va = cur_va & ~(PROTEUS_PAGE_SIZE - 1UL);
        const size_t page_off = (size_t)(cur_va - page_va);
        const size_t avail = PROTEUS_PAGE_SIZE - page_off;
        const size_t chunk = (remaining < avail) ? remaining : avail;
        proteus_cow_page_t *pg = NULL;

        if (pthread_mutex_lock(&tl->mgr->lock) != 0) {
            proteus_pkey1_lock();
            return PROTEUS_ERR_SYSCALL;
        }

        const proteus_status_t rc =
            proteus_timeline_promote_page_locked(tl, (void *)page_va, &pg);
        if (rc != PROTEUS_OK) {
            (void)pthread_mutex_unlock(&tl->mgr->lock);
            proteus_pkey1_lock();
            return rc;
        }

        proteus_pkey1_unlock();
        memcpy((uint8_t *)pg->shadow_page + page_off, src, chunk);
        proteus_pkey1_lock();

        if (!pg->dirty) {
            pg->dirty = true;
            ++tl->dirty_count;
        }
        (void)pthread_mutex_unlock(&tl->mgr->lock);

        cur_va += chunk;
        src += chunk;
        remaining -= chunk;
    }

    return PROTEUS_OK;
}

/* =========================================================================
 * Part 5: Optimistic Version Validation & Atomic Canonical Commit
 * ========================================================================= */

static proteus_status_t proteus_timeline_validate_locked(proteus_timeline_t *tl) {
    for (uint32_t i = 0U; i < tl->cow_count; ++i) {
        const proteus_cow_page_t *pg = &tl->cow_pages[i];
        proteus_page_version_entry_t *ent = NULL;

        if (!pg->promoted) {
            continue;
        }
        ent = proteus_version_lookup_locked(tl->mgr, pg->canonical_page, false);
        if (ent == NULL || ent->version != pg->base_version) {
            return PROTEUS_ERR_CONFLICT;
        }
    }
    return PROTEUS_OK;
}

static void proteus_vpkey_release_locked(proteus_timeline_mgr_t *mgr,
                                         uint32_t vpkey_id) {
    if (vpkey_id >= PROTEUS_VPKEY_MAX_LOGICAL) {
        return;
    }
    if (mgr->active_vpkey_id == vpkey_id) {
        mgr->active_vpkey_id = UINT32_MAX;
    }
    mgr->timelines[vpkey_id] = NULL;
    explicit_bzero(&mgr->vpkey_table[vpkey_id], sizeof(mgr->vpkey_table[vpkey_id]));
}

proteus_status_t proteus_timeline_validate(proteus_timeline_t *tl) {
    proteus_status_t rc;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&tl->mgr->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    rc = proteus_timeline_validate_locked(tl);
    (void)pthread_mutex_unlock(&tl->mgr->lock);
    return rc;
}

proteus_status_t proteus_timeline_commit_canonical(proteus_timeline_t *tl) {
    proteus_timeline_mgr_t *mgr = NULL;
    proteus_status_t rc;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW) {
        return PROTEUS_ERR_INVALID;
    }

    mgr = tl->mgr;
    if (pthread_mutex_lock(&mgr->lock) != 0) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_SYSCALL;
    }

    rc = proteus_vpkey_activate_locked(mgr, tl->vpkey_id);
    if (rc != PROTEUS_OK) {
        (void)pthread_mutex_unlock(&mgr->lock);
        proteus_pkey1_lock();
        return rc;
    }

    tl->state = PROTEUS_TL_CONVERGING;
    rc = proteus_timeline_validate_locked(tl);
    if (rc != PROTEUS_OK) {
        tl->state = PROTEUS_TL_SHADOW;
        ++mgr->stat_conflicts;
        (void)pthread_mutex_unlock(&mgr->lock);
        proteus_pkey1_lock();
        return rc;
    }

    proteus_pkey1_unlock();
    for (uint32_t i = 0U; i < tl->cow_count; ++i) {
        proteus_cow_page_t *pg = &tl->cow_pages[i];
        if (!pg->promoted || pg->shadow_page == NULL) {
            continue;
        }
        if (pg->dirty) {
            proteus_page_version_entry_t *ent =
                proteus_version_lookup_locked(mgr, pg->canonical_page, true);
            memcpy((void *)pg->canonical_page, pg->shadow_page, PROTEUS_PAGE_SIZE);
            if (ent != NULL) {
                ++ent->version;
            }
        }
        explicit_bzero(pg->shadow_page, PROTEUS_PAGE_SIZE);
        (void)proteus_slab_free_page(mgr->slab, pg->shadow_page);
        pg->shadow_page = NULL;
        pg->promoted = false;
        pg->dirty = false;
    }
    proteus_pkey1_lock();

    tl->dirty_count = 0U;
    tl->state = PROTEUS_TL_CANONICAL;
    ++mgr->stat_commits;
    proteus_vpkey_release_locked(mgr, tl->vpkey_id);

    (void)pthread_mutex_unlock(&mgr->lock);

    PROTEUS_TRACE(proteus_rdpkru(), tl->active_variant, tl->nonce, 0U,
                  "timeline_commit: id=%llu pages=%u",
                  (unsigned long long)tl->timeline_id,
                  tl->cow_count);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 6: Instant Timeline Evaporation & VERW Buffer Scrubbing
 * ========================================================================= */

proteus_status_t proteus_timeline_evaporate(proteus_timeline_t *tl) {
    uint32_t wiped_pages = 0U;

    if (tl == NULL) {
        return PROTEUS_ERR_INVALID;
    }
    if (tl->state == PROTEUS_TL_EVAPORATED) {
        return PROTEUS_OK;
    }
    if (tl->mgr == NULL || !tl->mgr->initialized) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&tl->mgr->lock) == 0) {
        if (tl->cow_count > 0U) {
            (void)proteus_vpkey_activate_locked(tl->mgr, tl->vpkey_id);

            proteus_pkey1_unlock();
            for (uint32_t i = 0U; i < tl->cow_count; ++i) {
                proteus_cow_page_t *pg = &tl->cow_pages[i];
                if (pg->promoted && pg->shadow_page != NULL) {
                    explicit_bzero(pg->shadow_page, PROTEUS_PAGE_SIZE);
                    (void)proteus_slab_free_page(tl->mgr->slab, pg->shadow_page);
                    ++wiped_pages;
                }
                pg->shadow_page = NULL;
                pg->promoted = false;
                pg->dirty = false;
                pg->prot_none_sealed = false;
            }
            proteus_pkey1_lock();
        }
        proteus_vpkey_release_locked(tl->mgr, tl->vpkey_id);
        ++tl->mgr->stat_evaporations;
        (void)pthread_mutex_unlock(&tl->mgr->lock);
    }

    if (tl->shadow_view != NULL && tl->dual_view_size > 0U) {
        (void)munmap(tl->shadow_view, tl->dual_view_size);
        tl->shadow_view = NULL;
    }
    if (tl->canonical_view != NULL && tl->dual_view_size > 0U) {
        (void)munmap(tl->canonical_view, tl->dual_view_size);
        tl->canonical_view = NULL;
    }
    if (tl->memfd >= 0) {
        (void)close(tl->memfd);
        tl->memfd = -1;
    }
    tl->dual_view_size = 0U;

    (void)proteus_airgap_scrub_buffers();
    proteus_pkey1_lock();

    tl->dirty_count = 0U;
    tl->cow_count = 0U;
    tl->state = PROTEUS_TL_EVAPORATED;

    PROTEUS_TRACE(proteus_rdpkru(), tl->active_variant, tl->nonce, 0U,
                  "timeline_evaporate: id=%llu wiped_pages=%u",
                  (unsigned long long)tl->timeline_id,
                  wiped_pages);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 7: memfd Dual-View Transparent SIGSEGV CoW Trap
 * ========================================================================= */

proteus_status_t proteus_timeline_protect_range(proteus_timeline_t *tl,
                                                size_t size_bytes,
                                                void **out_canonical_view,
                                                void **out_shadow_view) {
    size_t aligned_size = 0U;
    int fd = -1;
    void *c_view = MAP_FAILED;
    void *s_view = MAP_FAILED;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW || size_bytes == 0U ||
        tl->memfd >= 0) {
        return PROTEUS_ERR_INVALID;
    }

    aligned_size = (size_bytes + PROTEUS_PAGE_SIZE - 1UL) & ~(PROTEUS_PAGE_SIZE - 1UL);
    fd = memfd_create("proteus_cow", MFD_CLOEXEC);
    if (fd < 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    if (ftruncate(fd, (off_t)aligned_size) != 0) {
        (void)close(fd);
        return PROTEUS_ERR_SYSCALL;
    }

    c_view = mmap(NULL, aligned_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (c_view == MAP_FAILED) {
        (void)close(fd);
        return PROTEUS_ERR_NOMEM;
    }

    s_view = mmap(NULL, aligned_size, PROT_READ, MAP_SHARED, fd, 0);
    if (s_view == MAP_FAILED) {
        (void)munmap(c_view, aligned_size);
        (void)close(fd);
        return PROTEUS_ERR_NOMEM;
    }

    tl->memfd = fd;
    tl->canonical_view = c_view;
    tl->shadow_view = s_view;
    tl->dual_view_size = aligned_size;

    if (out_canonical_view != NULL) {
        *out_canonical_view = c_view;
    }
    if (out_shadow_view != NULL) {
        *out_shadow_view = s_view;
    }
    return PROTEUS_OK;
}

proteus_status_t proteus_timeline_handle_cow_fault(proteus_timeline_t *tl,
                                                   void *fault_addr,
                                                   ucontext_t *uctx) {
    uintptr_t fault_page = 0U;
    uintptr_t view_start = 0U;
    uintptr_t view_end = 0U;
    uintptr_t canon_page = 0U;
    void *mapped = MAP_FAILED;
    proteus_page_version_entry_t *ver_ent = NULL;
    uint64_t base_ver = 1ULL;

    if (tl == NULL || tl->mgr == NULL || !tl->mgr->initialized ||
        tl->state != PROTEUS_TL_SHADOW || tl->shadow_view == NULL ||
        tl->canonical_view == NULL || fault_addr == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    fault_page = proteus_page_align(fault_addr);
    view_start = (uintptr_t)tl->shadow_view;
    view_end = view_start + tl->dual_view_size;
    if (fault_page < view_start || fault_page >= view_end) {
        return PROTEUS_ERR_INVALID;
    }

    if (tl->cow_count >= PROTEUS_TIMELINE_MAX_COW_PAGES) {
        return PROTEUS_ERR_NOMEM;
    }

    canon_page = (uintptr_t)tl->canonical_view + (fault_page - view_start);

    mapped = mmap((void *)fault_page,
                  PROTEUS_PAGE_SIZE,
                  PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                  -1,
                  0);
    if (mapped == MAP_FAILED || mapped != (void *)fault_page) {
        return PROTEUS_ERR_SYSCALL;
    }

    if (pkey_mprotect((void *)fault_page,
                      PROTEUS_PAGE_SIZE,
                      PROT_READ | PROT_WRITE,
                      tl->hw_pkey) != 0) {
        return PROTEUS_ERR_PKEY;
    }

    if (pthread_mutex_lock(&tl->mgr->lock) == 0) {
        ver_ent = proteus_version_lookup_locked(tl->mgr, canon_page, true);
        if (ver_ent != NULL) {
            base_ver = ver_ent->version;
        }
        ++tl->mgr->stat_promotions;
        (void)pthread_mutex_unlock(&tl->mgr->lock);
    }

    proteus_pkey1_unlock();
    memcpy((void *)fault_page, (const void *)canon_page, PROTEUS_PAGE_SIZE);
    proteus_pkey1_lock();

    proteus_cow_page_t *slot = &tl->cow_pages[tl->cow_count++];
    slot->canonical_page = canon_page;
    slot->shadow_page = (void *)fault_page;
    slot->alias_page = (void *)fault_page;
    slot->base_version = base_ver;
    slot->promoted = true;
    slot->dirty = true;
    slot->alias_mapped = true;
    slot->prot_none_sealed = false;
    ++tl->dirty_count;

    if (uctx != NULL) {
        uint32_t cur_pkru = PROTEUS_PKRU_LINUX_INIT;
        (void)proteus_ucontext_get_pkru(uctx, &cur_pkru);
        const uint32_t unlocked_pkru =
            (cur_pkru & ~PROTEUS_PKRU_PKEY1_MASK) | PROTEUS_PKRU_PKEY1_RW;
        const proteus_status_t p_rc = proteus_ucontext_set_pkru(uctx, unlocked_pkru);
        if (p_rc != PROTEUS_OK) {
            return p_rc;
        }
    }

    return PROTEUS_OK;
}
