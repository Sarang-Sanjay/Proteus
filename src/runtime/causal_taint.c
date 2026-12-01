/**
 * @file causal_taint.c
 * @brief Layer 0 Causalis Engine runtime: PKEY 1-sealed byte-level shadow
 *        taint table, PDG bulk propagation, implicit-flow suppression,
 *        CET-guarded declassification gates, and SipHash-2-4 kernel_nonce MACs.
 */

#include "proteus/causal_taint.h"
#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <errno.h>
#include <string.h>
#include <sys/random.h>

/* =========================================================================
 * Internal Helpers: Page Alignment, Hashing, & PKEY 1 Shadow Page Table
 * ========================================================================= */

__attribute__((unused))
static inline uintptr_t causal_align_page(uintptr_t addr) {
    return addr & ~((uintptr_t)PROTEUS_PAGE_SIZE - 1U);
}

static size_t causal_hash_page(uintptr_t page_va) {
    uint64_t x = (uint64_t)(page_va >> PROTEUS_PAGE_SHIFT);
    x ^= x >> 30U;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27U;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31U;
    return (size_t)(x % PROTEUS_TAINT_SHADOW_SLOTS);
}

__attribute__((unused))
static uint8_t *causal_find_page(const proteus_causal_ctx_t *ctx,
                                 uintptr_t page_va) {
    size_t idx = causal_hash_page(page_va);
    for (size_t probe = 0U; probe < PROTEUS_TAINT_SHADOW_SLOTS; ++probe) {
        const proteus_taint_page_t *slot = &ctx->pages[idx];
        if (!slot->valid) {
            return NULL;
        }
        if (slot->canonical_page == page_va) {
            return slot->shadow_bytes;
        }
        idx = (idx + 1U) % PROTEUS_TAINT_SHADOW_SLOTS;
    }
    return NULL;
}

__attribute__((unused))
static proteus_status_t causal_get_or_alloc_page(proteus_causal_ctx_t *ctx,
                                                 uintptr_t page_va,
                                                 uint8_t **out_shadow) {
    size_t idx = causal_hash_page(page_va);
    size_t empty_idx = PROTEUS_TAINT_SHADOW_SLOTS;

    for (size_t probe = 0U; probe < PROTEUS_TAINT_SHADOW_SLOTS; ++probe) {
        const proteus_taint_page_t *slot = &ctx->pages[idx];
        if (!slot->valid) {
            empty_idx = idx;
            break;
        }
        if (slot->canonical_page == page_va) {
            *out_shadow = slot->shadow_bytes;
            return PROTEUS_OK;
        }
        idx = (idx + 1U) % PROTEUS_TAINT_SHADOW_SLOTS;
    }

    if (empty_idx >= PROTEUS_TAINT_SHADOW_SLOTS) {
        return PROTEUS_ERR_NOMEM;
    }

    void *raw_page = NULL;
    proteus_status_t rc = proteus_slab_alloc_page(ctx->slab, &raw_page);
    if (rc != PROTEUS_OK) {
        return rc;
    }

    proteus_pkey1_unlock();
    explicit_bzero(raw_page, PROTEUS_PAGE_SIZE);
    proteus_pkey1_lock();

    ctx->pages[empty_idx].canonical_page = page_va;
    ctx->pages[empty_idx].shadow_bytes = (uint8_t *)raw_page;
    ctx->pages[empty_idx].valid = true;
    ctx->mapped_pages++;

    *out_shadow = (uint8_t *)raw_page;
    return PROTEUS_OK;
}

static proteus_status_t causal_seed_random(void *buf, size_t len) {
    uint8_t *dst = (uint8_t *)buf;
    size_t off = 0U;

    while (off < len) {
        ssize_t n = getrandom(dst + off, len - off, 0U);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return PROTEUS_ERR_SYSCALL;
        }
        if (n == 0) {
            return PROTEUS_ERR_SYSCALL;
        }
        off += (size_t)n;
    }
    return PROTEUS_OK;
}

/* =========================================================================
 * Context Lifecycle
 * ========================================================================= */

proteus_status_t proteus_causal_ctx_init(proteus_causal_ctx_t *ctx,
                                         proteus_slab_t *slab) {
    if (ctx == NULL || slab == NULL || slab->base == NULL ||
        slab->total_pages == 0U || slab->pkey != PROTEUS_PKEY_SHADOW) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    explicit_bzero(ctx, sizeof(*ctx));

    if (causal_seed_random(ctx->siphash_key, sizeof(ctx->siphash_key)) !=
        PROTEUS_OK) {
        explicit_bzero(ctx, sizeof(*ctx));
        proteus_pkey1_lock();
        return PROTEUS_ERR_SYSCALL;
    }

    if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
        explicit_bzero(ctx, sizeof(*ctx));
        proteus_pkey1_lock();
        return PROTEUS_ERR_SYSCALL;
    }

    ctx->slab = slab;
    ctx->initialized = true;
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Causalis context initialized (slab=%p pages=%zu)",
                  slab->base, slab->total_pages);
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_ctx_destroy(proteus_causal_ctx_t *ctx) {
    if (ctx == NULL) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    if (!ctx->initialized) {
        explicit_bzero(ctx, sizeof(*ctx));
        proteus_pkey1_lock();
        return PROTEUS_OK;
    }

    proteus_pkey1_unlock();
    for (size_t i = 0U; i < PROTEUS_TAINT_SHADOW_SLOTS; ++i) {
        if (ctx->pages[i].valid && ctx->pages[i].shadow_bytes != NULL) {
            explicit_bzero(ctx->pages[i].shadow_bytes, PROTEUS_PAGE_SIZE);
        }
    }
    proteus_pkey1_lock();

    (void)pthread_mutex_destroy(&ctx->lock);
    explicit_bzero(ctx, sizeof(*ctx));
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Causalis context destroyed and PKEY 1 shadow wiped");
    return PROTEUS_OK;
}

/* =========================================================================
 * Byte-Level Taint Mark, Clear, & Query (PKEY 1 Sealed)
 * ========================================================================= */

static bool causal_range_valid(const void *addr, size_t len) {
    if (addr == NULL || len == 0U) {
        return false;
    }
    uintptr_t start = (uintptr_t)addr;
    return start <= (UINTPTR_MAX - (len - 1U));
}

static proteus_status_t causal_ensure_range_pages(proteus_causal_ctx_t *ctx,
                                                  uintptr_t start,
                                                  size_t len) {
    uintptr_t cur = start;
    size_t rem = len;

    while (rem > 0U) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (chunk > rem) {
            chunk = rem;
        }

        uint8_t *shadow = NULL;
        proteus_status_t rc = causal_get_or_alloc_page(ctx, page_va, &shadow);
        if (rc != PROTEUS_OK) {
            return rc;
        }

        cur += chunk;
        rem -= chunk;
    }
    return PROTEUS_OK;
}

static proteus_status_t causal_apply_tag_range(proteus_causal_ctx_t *ctx,
                                               uintptr_t start,
                                               size_t len,
                                               uint8_t tag) {
    if (tag != PROTEUS_TAINT_NONE) {
        proteus_status_t rc = causal_ensure_range_pages(ctx, start, len);
        if (rc != PROTEUS_OK) {
            return rc;
        }
    }

    uintptr_t cur = start;
    size_t rem = len;
    proteus_pkey1_unlock();
    while (rem > 0U) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (chunk > rem) {
            chunk = rem;
        }

        uint8_t *shadow = causal_find_page(ctx, page_va);
        if (shadow != NULL) {
            memset(shadow + off, (int)tag, chunk);
        }

        cur += chunk;
        rem -= chunk;
    }
    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_mark_taint(proteus_causal_ctx_t *ctx,
                                           const void *addr,
                                           size_t len,
                                           uint8_t tag) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(addr, len)) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    pthread_mutex_lock(&ctx->lock);
    proteus_status_t rc =
        causal_apply_tag_range(ctx, (uintptr_t)addr, len, tag);
    if (rc == PROTEUS_OK) {
        ctx->stat_taint_marks++;
    }
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return rc;
}

proteus_status_t proteus_causal_get_taint(proteus_causal_ctx_t *ctx,
                                          const void *addr,
                                          uint8_t *out_tag) {
    if (ctx == NULL || !ctx->initialized || addr == NULL || out_tag == NULL) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    uintptr_t va = (uintptr_t)addr;
    uintptr_t page_va = causal_align_page(va);
    size_t off = (size_t)(va - page_va);

    pthread_mutex_lock(&ctx->lock);
    const uint8_t *shadow = causal_find_page(ctx, page_va);
    if (shadow == NULL) {
        *out_tag = PROTEUS_TAINT_NONE;
    } else {
        proteus_pkey1_unlock();
        *out_tag = shadow[off];
        proteus_pkey1_lock();
    }
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_clear_taint(proteus_causal_ctx_t *ctx,
                                            const void *addr,
                                            size_t len) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(addr, len)) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    pthread_mutex_lock(&ctx->lock);
    proteus_status_t rc = causal_apply_tag_range(
        ctx, (uintptr_t)addr, len, PROTEUS_TAINT_NONE);
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return rc;
}

proteus_status_t proteus_causal_range_has_taint(proteus_causal_ctx_t *ctx,
                                                const void *addr,
                                                size_t len,
                                                bool *out_tainted) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(addr, len) ||
        out_tainted == NULL) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    bool tainted = false;
    uintptr_t cur = (uintptr_t)addr;
    size_t rem = len;

    pthread_mutex_lock(&ctx->lock);
    proteus_pkey1_unlock();
    while (rem > 0U && !tainted) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (chunk > rem) {
            chunk = rem;
        }

        const uint8_t *shadow = causal_find_page(ctx, page_va);
        if (shadow != NULL) {
            for (size_t i = 0U; i < chunk; ++i) {
                uint8_t t = shadow[off + i];
                if ((t & (PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED |
                          PROTEUS_TAINT_SINK_BLOCKED)) != 0U) {
                    tainted = true;
                    break;
                }
            }
        }

        cur += chunk;
        rem -= chunk;
    }
    proteus_pkey1_lock();
    pthread_mutex_unlock(&ctx->lock);

    *out_tainted = tainted;
    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_snapshot_bitmap(proteus_causal_ctx_t *ctx,
                                                const void *addr,
                                                size_t len,
                                                uint64_t *out_bitmap) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(addr, len) ||
        out_bitmap == NULL) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    uint64_t bitmap = 0ULL;
    size_t chunk_size = ((len - 1U) / 64U) + 1U;

    uintptr_t cur = (uintptr_t)addr;
    size_t idx = 0U;
    size_t rem = len;

    pthread_mutex_lock(&ctx->lock);
    proteus_pkey1_unlock();
    while (rem > 0U) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t page_chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (page_chunk > rem) {
            page_chunk = rem;
        }

        const uint8_t *shadow = causal_find_page(ctx, page_va);
        if (shadow != NULL) {
            for (size_t i = 0U; i < page_chunk; ++i) {
                uint8_t t = shadow[off + i];
                if ((t & (PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED |
                          PROTEUS_TAINT_SINK_BLOCKED)) != 0U) {
                    size_t bit = (idx + i) / chunk_size;
                    if (bit < 64U) {
                        bitmap |= (1ULL << bit);
                    }
                }
            }
        }

        cur += page_chunk;
        idx += page_chunk;
        rem -= page_chunk;
    }
    proteus_pkey1_lock();
    pthread_mutex_unlock(&ctx->lock);

    *out_bitmap = bitmap;
    proteus_pkey1_lock();
    return PROTEUS_OK;
}

/* =========================================================================
 * PDG Bulk Propagation, Taint Lattice, & Sink Policy Enforcement
 * ========================================================================= */

static uint8_t causal_combine_tags(uint8_t a, uint8_t b) {
    if (a == PROTEUS_TAINT_NONE) {
        return b;
    }
    if (b == PROTEUS_TAINT_NONE) {
        return a;
    }
    if (((a | b) & PROTEUS_TAINT_SINK_BLOCKED) != 0U) {
        return (uint8_t)(PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED |
                         PROTEUS_TAINT_SINK_BLOCKED);
    }
    if (((a | b) & (PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED)) != 0U) {
        return (uint8_t)(PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED);
    }
    if ((a & PROTEUS_TAINT_SANITIZED) != 0U &&
        (b & PROTEUS_TAINT_SANITIZED) != 0U) {
        uint8_t id_a = (uint8_t)(a & PROTEUS_TAINT_SANITIZER_ID_MASK);
        uint8_t id_b = (uint8_t)(b & PROTEUS_TAINT_SANITIZER_ID_MASK);
        if (id_a != 0U && id_a == id_b) {
            return (uint8_t)(PROTEUS_TAINT_SANITIZED | id_a);
        }
    }
    return (uint8_t)(PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED);
}

static bool causal_range_has_any_mapped_page(const proteus_causal_ctx_t *ctx,
                                             uintptr_t start,
                                             size_t len) {
    uintptr_t cur = start;
    size_t rem = len;

    while (rem > 0U) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (chunk > rem) {
            chunk = rem;
        }
        if (causal_find_page(ctx, page_va) != NULL) {
            return true;
        }
        cur += chunk;
        rem -= chunk;
    }
    return false;
}

static uint8_t causal_read_byte_locked(const proteus_causal_ctx_t *ctx,
                                       uintptr_t va,
                                       uintptr_t *cached_page_va,
                                       const uint8_t **cached_shadow) {
    uintptr_t page_va = causal_align_page(va);
    if (page_va != *cached_page_va) {
        *cached_page_va = page_va;
        *cached_shadow = causal_find_page(ctx, page_va);
    }
    if (*cached_shadow == NULL) {
        return PROTEUS_TAINT_NONE;
    }
    return (*cached_shadow)[va - page_va];
}

static void causal_write_byte_locked(proteus_causal_ctx_t *ctx,
                                     uintptr_t va,
                                     uint8_t tag,
                                     uintptr_t *cached_page_va,
                                     uint8_t **cached_shadow) {
    uintptr_t page_va = causal_align_page(va);
    if (page_va != *cached_page_va) {
        *cached_page_va = page_va;
        *cached_shadow = causal_find_page(ctx, page_va);
    }
    if (*cached_shadow != NULL) {
        (*cached_shadow)[va - page_va] = tag;
    }
}

proteus_status_t proteus_causal_propagate_copy(proteus_causal_ctx_t *ctx,
                                               const void *dst,
                                               const void *src,
                                               size_t len) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(dst, len) ||
        !causal_range_valid(src, len)) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    if (dst == src) {
        proteus_pkey1_lock();
        return PROTEUS_OK;
    }

    uintptr_t dst_va = (uintptr_t)dst;
    uintptr_t src_va = (uintptr_t)src;

    pthread_mutex_lock(&ctx->lock);

    if (!causal_range_has_any_mapped_page(ctx, src_va, len)) {
        proteus_status_t rc =
            causal_apply_tag_range(ctx, dst_va, len, PROTEUS_TAINT_NONE);
        if (rc == PROTEUS_OK) {
            ctx->stat_propagations++;
        }
        pthread_mutex_unlock(&ctx->lock);
        proteus_pkey1_lock();
        return rc;
    }

    proteus_status_t rc = causal_ensure_range_pages(ctx, dst_va, len);
    if (rc != PROTEUS_OK) {
        pthread_mutex_unlock(&ctx->lock);
        proteus_pkey1_lock();
        return rc;
    }

    uintptr_t src_cached_page = UINTPTR_MAX;
    const uint8_t *src_cached_shadow = NULL;
    uintptr_t dst_cached_page = UINTPTR_MAX;
    uint8_t *dst_cached_shadow = NULL;

    proteus_pkey1_unlock();
    if (dst_va < src_va || dst_va >= (src_va + len)) {
        for (size_t i = 0U; i < len; ++i) {
            uint8_t tag = causal_read_byte_locked(
                ctx, src_va + i, &src_cached_page, &src_cached_shadow);
            causal_write_byte_locked(
                ctx, dst_va + i, tag, &dst_cached_page, &dst_cached_shadow);
        }
    } else {
        for (size_t i = len; i > 0U; --i) {
            size_t idx = i - 1U;
            uint8_t tag = causal_read_byte_locked(
                ctx, src_va + idx, &src_cached_page, &src_cached_shadow);
            causal_write_byte_locked(
                ctx, dst_va + idx, tag, &dst_cached_page, &dst_cached_shadow);
        }
    }
    proteus_pkey1_lock();

    ctx->stat_propagations++;
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_propagate_set(proteus_causal_ctx_t *ctx,
                                              const void *dst,
                                              size_t len,
                                              uint8_t tag) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(dst, len)) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    uint8_t norm_tag = tag;
    if ((norm_tag & PROTEUS_TAINT_UNTRUSTED) != 0U) {
        norm_tag = (uint8_t)(norm_tag & ~(PROTEUS_TAINT_SANITIZED |
                                          PROTEUS_TAINT_SANITIZER_ID_MASK));
    }

    pthread_mutex_lock(&ctx->lock);
    proteus_status_t rc =
        causal_apply_tag_range(ctx, (uintptr_t)dst, len, norm_tag);
    if (rc == PROTEUS_OK) {
        ctx->stat_propagations++;
    }
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return rc;
}

proteus_status_t proteus_causal_propagate_or(proteus_causal_ctx_t *ctx,
                                             const void *dst,
                                             const void *src_a,
                                             const void *src_b,
                                             size_t len) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(dst, len) ||
        !causal_range_valid(src_a, len) || !causal_range_valid(src_b, len)) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    uintptr_t dst_va = (uintptr_t)dst;
    uintptr_t a_va = (uintptr_t)src_a;
    uintptr_t b_va = (uintptr_t)src_b;

    pthread_mutex_lock(&ctx->lock);

    if (!causal_range_has_any_mapped_page(ctx, a_va, len) &&
        !causal_range_has_any_mapped_page(ctx, b_va, len)) {
        proteus_status_t rc =
            causal_apply_tag_range(ctx, dst_va, len, PROTEUS_TAINT_NONE);
        if (rc == PROTEUS_OK) {
            ctx->stat_propagations++;
        }
        pthread_mutex_unlock(&ctx->lock);
        proteus_pkey1_lock();
        return rc;
    }

    proteus_status_t rc = causal_ensure_range_pages(ctx, dst_va, len);
    if (rc != PROTEUS_OK) {
        pthread_mutex_unlock(&ctx->lock);
        proteus_pkey1_lock();
        return rc;
    }

    uintptr_t a_cached_page = UINTPTR_MAX;
    const uint8_t *a_cached_shadow = NULL;
    uintptr_t b_cached_page = UINTPTR_MAX;
    const uint8_t *b_cached_shadow = NULL;
    uintptr_t dst_cached_page = UINTPTR_MAX;
    uint8_t *dst_cached_shadow = NULL;

    uint8_t tmp[256];
    size_t offset = 0U;

    proteus_pkey1_unlock();
    while (offset < len) {
        size_t chunk = len - offset;
        if (chunk > sizeof(tmp)) {
            chunk = sizeof(tmp);
        }
        for (size_t i = 0U; i < chunk; ++i) {
            uint8_t ta = causal_read_byte_locked(
                ctx, a_va + offset + i, &a_cached_page, &a_cached_shadow);
            uint8_t tb = causal_read_byte_locked(
                ctx, b_va + offset + i, &b_cached_page, &b_cached_shadow);
            tmp[i] = causal_combine_tags(ta, tb);
        }
        for (size_t i = 0U; i < chunk; ++i) {
            causal_write_byte_locked(ctx,
                                     dst_va + offset + i,
                                     tmp[i],
                                     &dst_cached_page,
                                     &dst_cached_shadow);
        }
        offset += chunk;
    }
    proteus_pkey1_lock();

    ctx->stat_propagations++;
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_check_sink(proteus_causal_ctx_t *ctx,
                                           const void *addr,
                                           size_t len,
                                           proteus_sink_kind_t sink) {
    const uint32_t valid_sinks = (uint32_t)(PROTEUS_SINK_SQL |
                                            PROTEUS_SINK_CMD |
                                            PROTEUS_SINK_PATH |
                                            PROTEUS_SINK_NET |
                                            PROTEUS_SINK_EXEC);
    uint32_t sink_bit = (uint32_t)sink;

    if (ctx == NULL || !ctx->initialized || !causal_range_valid(addr, len) ||
        sink_bit == 0U || (sink_bit & ~valid_sinks) != 0U) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    proteus_status_t verdict = PROTEUS_OK;
    uintptr_t cur = (uintptr_t)addr;
    size_t rem = len;

    pthread_mutex_lock(&ctx->lock);
    proteus_pkey1_unlock();
    while (rem > 0U && verdict == PROTEUS_OK) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (chunk > rem) {
            chunk = rem;
        }

        const uint8_t *shadow = causal_find_page(ctx, page_va);
        if (shadow != NULL) {
            for (size_t i = 0U; i < chunk; ++i) {
                uint8_t tag = shadow[off + i];
                if (tag == PROTEUS_TAINT_NONE) {
                    continue;
                }
                if ((tag & (PROTEUS_TAINT_SINK_BLOCKED |
                            PROTEUS_TAINT_UNTRUSTED |
                            PROTEUS_TAINT_DERIVED)) != 0U) {
                    verdict = PROTEUS_ERR_TAINTED;
                    break;
                }
                if ((tag & PROTEUS_TAINT_SANITIZED) != 0U) {
                    uint8_t san_id = (uint8_t)(
                        (tag & PROTEUS_TAINT_SANITIZER_ID_MASK) >>
                        PROTEUS_TAINT_SANITIZER_ID_SHIFT);
                    if (san_id == 0U ||
                        san_id >= PROTEUS_TAINT_MAX_SANITIZERS ||
                        !ctx->sanitizers[san_id].active ||
                        (ctx->sanitizers[san_id].sink_mask & sink_bit) == 0U) {
                        verdict = PROTEUS_ERR_TAINTED;
                        break;
                    }
                } else {
                    verdict = PROTEUS_ERR_TAINTED;
                    break;
                }
            }
        }

        cur += chunk;
        rem -= chunk;
    }
    proteus_pkey1_lock();

    if (verdict == PROTEUS_ERR_TAINTED) {
        ctx->stat_sink_blocks++;
    }
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    return verdict;
}

/* =========================================================================
 * CET-Guarded Declassification Gate (__proteus_sanitize) & Provenance
 * ========================================================================= */

proteus_status_t proteus_causal_register_sanitizer(proteus_causal_ctx_t *ctx,
                                                   uint8_t sanitizer_id,
                                                   const char *name,
                                                   uint32_t sink_mask) {
    const uint32_t valid_sinks = (uint32_t)(PROTEUS_SINK_SQL |
                                            PROTEUS_SINK_CMD |
                                            PROTEUS_SINK_PATH |
                                            PROTEUS_SINK_NET |
                                            PROTEUS_SINK_EXEC);

    if (ctx == NULL || !ctx->initialized || sanitizer_id == 0U ||
        sanitizer_id >= PROTEUS_TAINT_MAX_SANITIZERS || name == NULL ||
        name[0] == '\0' || sink_mask == 0U ||
        (sink_mask & ~valid_sinks) != 0U) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->sanitizers[sanitizer_id].sanitizer_id = sanitizer_id;
    ctx->sanitizers[sanitizer_id].sink_mask = sink_mask;
    ctx->sanitizers[sanitizer_id].name = name;
    ctx->sanitizers[sanitizer_id].active = true;
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Registered sanitizer id=%u name=%s sink_mask=0x%x",
                  (unsigned int)sanitizer_id, name, sink_mask);
    return PROTEUS_OK;
}

__attribute__((visibility("default")))
proteus_status_t __proteus_sanitize(proteus_causal_ctx_t *ctx,
                                    const void *addr,
                                    size_t len,
                                    uint8_t sanitizer_id,
                                    uint64_t timeline_id,
                                    uint32_t variant_id) {
    if (ctx == NULL || !ctx->initialized || !causal_range_valid(addr, len) ||
        sanitizer_id == 0U || sanitizer_id >= PROTEUS_TAINT_MAX_SANITIZERS) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    pthread_mutex_lock(&ctx->lock);

    const proteus_sanitizer_desc_t *desc = &ctx->sanitizers[sanitizer_id];
    if (!desc->active || desc->sink_mask == 0U) {
        pthread_mutex_unlock(&ctx->lock);
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    uint8_t sanitized_tag = (uint8_t)(
        PROTEUS_TAINT_SANITIZED |
        (((uint32_t)sanitizer_id & 0x0FU) << PROTEUS_TAINT_SANITIZER_ID_SHIFT));

    proteus_status_t rc =
        causal_apply_tag_range(ctx, (uintptr_t)addr, len, sanitized_tag);
    if (rc != PROTEUS_OK) {
        pthread_mutex_unlock(&ctx->lock);
        proteus_pkey1_lock();
        return rc;
    }

    size_t head = ctx->provenance_head;
    uint64_t prov_seq = ++ctx->provenance_seq;
    ctx->provenance[head].timeline_id = timeline_id;
    ctx->provenance[head].addr = (uintptr_t)addr;
    ctx->provenance[head].len = len;
    ctx->provenance[head].sanitizer_id = sanitizer_id;
    ctx->provenance[head].variant_id = variant_id;
    ctx->provenance[head].seq = prov_seq;
    ctx->provenance_head = (head + 1U) % PROTEUS_TAINT_PROVENANCE_CAP;
    ctx->stat_sanitizations++;

    pthread_mutex_unlock(&ctx->lock);
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), variant_id, timeline_id, 0U,
                  "Sanitized %zuB at %p via id=%u seq=%llu",
                  len, addr, (unsigned int)sanitizer_id,
                  (unsigned long long)prov_seq);
    return PROTEUS_OK;
}

/* =========================================================================
 * Constant-Time SipHash-2-4 kernel_nonce MAC Engine
 * ========================================================================= */

static inline uint64_t causal_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64U - b));
}

static inline uint64_t causal_u8to64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8U) |
           ((uint64_t)p[2] << 16U) |
           ((uint64_t)p[3] << 24U) |
           ((uint64_t)p[4] << 32U) |
           ((uint64_t)p[5] << 40U) |
           ((uint64_t)p[6] << 48U) |
           ((uint64_t)p[7] << 56U);
}

static inline void causal_u64to8_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
    p[4] = (uint8_t)((v >> 32U) & 0xFFU);
    p[5] = (uint8_t)((v >> 40U) & 0xFFU);
    p[6] = (uint8_t)((v >> 48U) & 0xFFU);
    p[7] = (uint8_t)((v >> 56U) & 0xFFU);
}

static inline void causal_u32to8_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

#define CAUSAL_SIPROUND(v0, v1, v2, v3)             \
    do {                                            \
        (v0) += (v1);                               \
        (v1) = causal_rotl64((v1), 13U);            \
        (v1) ^= (v0);                               \
        (v0) = causal_rotl64((v0), 32U);            \
        (v2) += (v3);                               \
        (v3) = causal_rotl64((v3), 16U);            \
        (v3) ^= (v2);                               \
        (v0) += (v3);                               \
        (v3) = causal_rotl64((v3), 21U);            \
        (v3) ^= (v0);                               \
        (v2) += (v1);                               \
        (v1) = causal_rotl64((v1), 17U);            \
        (v1) ^= (v2);                               \
        (v2) = causal_rotl64((v2), 32U);            \
    } while (0)

static uint64_t causal_siphash24(const uint8_t key[PROTEUS_SIPHASH_KEY_BYTES],
                                 uint64_t kernel_nonce,
                                 const uint8_t *in,
                                 size_t inlen) {
    uint64_t k0 = causal_u8to64_le(key) ^ kernel_nonce;
    uint64_t k1 = causal_u8to64_le(key + 8U) ^
                  (kernel_nonce * 0x9e3779b97f4a7c15ULL);

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const size_t full_blocks = inlen / 8U;
    for (size_t i = 0U; i < full_blocks; ++i) {
        uint64_t m = causal_u8to64_le(in + (i * 8U));
        v3 ^= m;
        CAUSAL_SIPROUND(v0, v1, v2, v3);
        CAUSAL_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)inlen) << 56U;
    const uint8_t *tail = in + (full_blocks * 8U);
    const size_t rem = inlen & 7U;
    for (size_t i = 0U; i < rem; ++i) {
        b |= ((uint64_t)tail[i]) << (i * 8U);
    }

    v3 ^= b;
    CAUSAL_SIPROUND(v0, v1, v2, v3);
    CAUSAL_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    CAUSAL_SIPROUND(v0, v1, v2, v3);
    CAUSAL_SIPROUND(v0, v1, v2, v3);
    CAUSAL_SIPROUND(v0, v1, v2, v3);
    CAUSAL_SIPROUND(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

proteus_status_t proteus_causal_compute_mac(proteus_causal_ctx_t *ctx,
                                            const proteus_causal_mac_input_t *input,
                                            uint64_t *out_mac) {
    if (ctx == NULL || !ctx->initialized || input == NULL ||
        out_mac == NULL || input->arg_count > 6U) {
        proteus_pkey1_lock();
        return PROTEUS_ERR_INVALID;
    }

    uint8_t msg[84];
    causal_u64to8_le(msg + 0U, input->kernel_nonce);
    causal_u64to8_le(msg + 8U, input->seq);
    causal_u32to8_le(msg + 16U, input->syscall_id);
    causal_u32to8_le(msg + 20U, input->arg_count);
    for (uint32_t i = 0U; i < 6U; ++i) {
        uint64_t arg_val = (i < input->arg_count) ? input->args[i] : 0ULL;
        causal_u64to8_le(msg + 24U + ((size_t)i * 8U), arg_val);
    }
    causal_u64to8_le(msg + 72U, input->taint_bitmap);
    causal_u32to8_le(msg + 80U, input->active_variant_id);

    uint8_t key_copy[PROTEUS_SIPHASH_KEY_BYTES];
    pthread_mutex_lock(&ctx->lock);
    memcpy(key_copy, ctx->siphash_key, sizeof(key_copy));
    ctx->stat_mac_computes++;
    pthread_mutex_unlock(&ctx->lock);

    uint64_t mac = causal_siphash24(
        key_copy, input->kernel_nonce, msg, sizeof(msg));
    explicit_bzero(key_copy, sizeof(key_copy));

    *out_mac = mac;
    proteus_pkey1_lock();
    return PROTEUS_OK;
}

proteus_status_t proteus_causal_verify_mac(proteus_causal_ctx_t *ctx,
                                           const proteus_causal_mac_input_t *input,
                                           uint64_t expected_mac) {
    uint64_t computed_mac = 0ULL;
    proteus_status_t rc =
        proteus_causal_compute_mac(ctx, input, &computed_mac);
    if (rc != PROTEUS_OK) {
        proteus_pkey1_lock();
        return rc;
    }

    uint8_t acc = 0U;
    for (unsigned int i = 0U; i < 8U; ++i) {
        uint8_t c_byte = (uint8_t)((computed_mac >> (i * 8U)) & 0xFFU);
        uint8_t e_byte = (uint8_t)((expected_mac >> (i * 8U)) & 0xFFU);
        acc |= (uint8_t)(c_byte ^ e_byte);
    }

    proteus_pkey1_lock();
    return (acc == 0U) ? PROTEUS_OK : PROTEUS_ERR_TAINTED;
}

/* =========================================================================
 * Thread-Safe LLVM 18 TaintInstrumenter Runtime Hooks
 * ========================================================================= */

static _Thread_local proteus_causal_ctx_t *g_tls_causal_ctx = NULL;

void __proteus_taint_bind_ctx(proteus_causal_ctx_t *ctx) {
    if (ctx != NULL && !ctx->initialized) {
        g_tls_causal_ctx = NULL;
        return;
    }
    g_tls_causal_ctx = ctx;
}

uint8_t __proteus_taint_load(const void *addr, size_t width_bytes) {
    proteus_causal_ctx_t *ctx = g_tls_causal_ctx;
    if (ctx == NULL || !ctx->initialized ||
        !causal_range_valid(addr, width_bytes)) {
        return PROTEUS_TAINT_NONE;
    }

    uint8_t acc = PROTEUS_TAINT_NONE;
    uintptr_t cur = (uintptr_t)addr;
    size_t rem = width_bytes;

    pthread_mutex_lock(&ctx->lock);
    proteus_pkey1_unlock();
    while (rem > 0U) {
        uintptr_t page_va = causal_align_page(cur);
        size_t off = (size_t)(cur - page_va);
        size_t chunk = (size_t)PROTEUS_PAGE_SIZE - off;
        if (chunk > rem) {
            chunk = rem;
        }

        const uint8_t *shadow = causal_find_page(ctx, page_va);
        if (shadow != NULL) {
            for (size_t i = 0U; i < chunk; ++i) {
                acc = causal_combine_tags(acc, shadow[off + i]);
            }
        }

        cur += chunk;
        rem -= chunk;
    }
    proteus_pkey1_lock();
    pthread_mutex_unlock(&ctx->lock);

    return acc;
}

void __proteus_taint_store(const void *addr, size_t width_bytes, uint8_t tag) {
    proteus_causal_ctx_t *ctx = g_tls_causal_ctx;
    if (ctx == NULL || !ctx->initialized ||
        !causal_range_valid(addr, width_bytes)) {
        return;
    }

    uint8_t norm_tag = tag;
    if ((norm_tag & PROTEUS_TAINT_UNTRUSTED) != 0U) {
        norm_tag = (uint8_t)(norm_tag & ~(PROTEUS_TAINT_SANITIZED |
                                          PROTEUS_TAINT_SANITIZER_ID_MASK));
    }

    pthread_mutex_lock(&ctx->lock);
    if (causal_apply_tag_range(ctx, (uintptr_t)addr, width_bytes, norm_tag) ==
        PROTEUS_OK) {
        if (norm_tag != PROTEUS_TAINT_NONE) {
            ctx->stat_propagations++;
        }
    }
    pthread_mutex_unlock(&ctx->lock);

    proteus_pkey1_lock();
}

uint8_t __proteus_taint_alu(uint8_t lhs_tag, uint8_t rhs_tag) {
    if (lhs_tag == PROTEUS_TAINT_NONE && rhs_tag == PROTEUS_TAINT_NONE) {
        return PROTEUS_TAINT_NONE;
    }

    uint8_t out = causal_combine_tags(lhs_tag, rhs_tag);
    if ((out & PROTEUS_TAINT_UNTRUSTED) != 0U) {
        out = (uint8_t)(out | PROTEUS_TAINT_DERIVED);
    }
    return out;
}

void __proteus_taint_memcpy(void *dst, const void *src, size_t len) {
    proteus_causal_ctx_t *ctx = g_tls_causal_ctx;
    if (ctx == NULL || !ctx->initialized || len == 0U) {
        return;
    }
    (void)proteus_causal_propagate_copy(ctx, dst, src, len);
}

void __proteus_taint_memset(void *dst, uint8_t tag, size_t len) {
    proteus_causal_ctx_t *ctx = g_tls_causal_ctx;
    if (ctx == NULL || !ctx->initialized || len == 0U) {
        return;
    }
    (void)proteus_causal_propagate_set(ctx, dst, len, tag);
}
