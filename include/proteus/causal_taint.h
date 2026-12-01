#ifndef PROTEUS_CAUSAL_TAINT_H
#define PROTEUS_CAUSAL_TAINT_H

/**
 * @file causal_taint.h
 * @brief Layer 0 Causalis Engine ABI: byte-level taint lineage tags,
 *        PKEY 1-sealed shadow-taint map, CET-guarded declassification gates,
 *        and SipHash-2-4 kernel_nonce MACs.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proteus/proteus_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Causalis Sizing Constants
 * ========================================================================= */

/** Open-addressed hash table capacity mapping canonical 4 KiB pages to PKEY 1 shadow pages. */
#define PROTEUS_TAINT_SHADOW_SLOTS 1024U

/** Maximum sanitizer descriptor slots (4-bit sanitizer IDs 1..15; slot 0 reserved). */
#define PROTEUS_TAINT_MAX_SANITIZERS 16U

/** Ring buffer capacity for tamper-evident PKEY 1 declassification provenance records. */
#define PROTEUS_TAINT_PROVENANCE_CAP 256U

/** 128-bit CSPRNG secret key length (bytes) for SipHash-2-4 kernel_nonce MACs. */
#define PROTEUS_SIPHASH_KEY_BYTES 16U

/* =========================================================================
 * Byte-Level Taint Tag Bitfields (1 Shadow Byte per Canonical Byte)
 * ========================================================================= */

/** Clean / untainted canonical byte. */
#define PROTEUS_TAINT_NONE 0x00U

/** Byte originates from an untrusted input source. */
#define PROTEUS_TAINT_UNTRUSTED 0x01U

/** Byte was explicitly declassified through a registered __proteus_sanitize() gate. */
#define PROTEUS_TAINT_SANITIZED 0x02U

/** Byte was derived via explicit data-flow (ALU, load/store, PDG copy) from tainted data. */
#define PROTEUS_TAINT_DERIVED 0x04U

/** Byte violated a sink policy and is permanently blocked for external commit. */
#define PROTEUS_TAINT_SINK_BLOCKED 0x08U

/** Bit shift for the 4-bit SANITIZED_BY_ID field (IDs 1..15) in bits [7:4]. */
#define PROTEUS_TAINT_SANITIZER_ID_SHIFT 4U

/** Bitmask isolating the 4-bit SANITIZED_BY_ID field in a byte taint tag. */
#define PROTEUS_TAINT_SANITIZER_ID_MASK 0xF0U

/* =========================================================================
 * Sink Policy Bitmask & Identifiers
 * ========================================================================= */

/**
 * @brief External side-effect sink classes enforced by Causalis policy checks.
 *
 * Values are distinct single-bit flags so sanitizers may authorize a bitmask
 * of one or more target sink classes.
 */
typedef enum proteus_sink_kind {
    PROTEUS_SINK_SQL  = 0x01, /**< SQL query / database command sink. */
    PROTEUS_SINK_CMD  = 0x02, /**< Shell / subprocess command invocation sink. */
    PROTEUS_SINK_PATH = 0x04, /**< Filesystem path / open / traversal sink. */
    PROTEUS_SINK_NET  = 0x08, /**< Network egress / socket payload sink. */
    PROTEUS_SINK_EXEC = 0x10  /**< Dynamic code / execve / binary load sink. */
} proteus_sink_kind_t;

/* =========================================================================
 * PKEY 1 Shadow-Taint Page Map, Sanitizer Gate & Provenance Types
 * ========================================================================= */

/**
 * @brief Open-addressed hash entry mapping a canonical 4 KiB page VA to its
 *        PKEY 1-sealed 4 KiB byte-level shadow-taint page.
 */
typedef struct proteus_taint_page {
    uintptr_t canonical_page; /**< Page-aligned canonical VA (0 = empty slot). */
    uint8_t *shadow_bytes;    /**< PKEY 1 4 KiB page (1 tag byte per canonical byte). */
    bool valid;               /**< True when slot holds an active mapping. */
} proteus_taint_page_t;

/**
 * @brief Registered declassification sanitizer descriptor (IDs 1..15).
 */
typedef struct proteus_sanitizer_desc {
    uint8_t sanitizer_id; /**< Unique 4-bit sanitizer ID in [1..15]. */
    uint32_t sink_mask;   /**< Bitmask of proteus_sink_kind_t sinks authorized. */
    const char *name;     /**< Static human-readable sanitizer identifier. */
    bool active;          /**< True if registered and eligible for declassification. */
} proteus_sanitizer_desc_t;

/**
 * @brief Tamper-evident provenance record emitted by __proteus_sanitize().
 */
typedef struct proteus_provenance_entry {
    uint64_t timeline_id; /**< Timeline ID active during declassification. */
    uintptr_t addr;       /**< Base canonical address sanitized. */
    size_t len;           /**< Byte length sanitized. */
    uint8_t sanitizer_id; /**< Sanitizer ID stamped into SANITIZED_BY_ID. */
    uint32_t variant_id;  /**< Polymorphic variant active at declassification. */
    uint64_t seq;         /**< Monotonic provenance sequence number. */
} proteus_provenance_entry_t;

/**
 * @brief Canonicalized input tuple authenticated by SipHash-2-4 kernel_nonce MACs.
 */
typedef struct proteus_causal_mac_input {
    proteus_nonce_t kernel_nonce; /**< Per-timeline 64-bit cryptographic nonce. */
    uint64_t seq;                 /**< Monotonic anti-replay sequence counter. */
    uint32_t syscall_id;          /**< Linux x86_64 syscall number. */
    uint64_t args[6];             /**< Up to 6 syscall register arguments. */
    uint32_t arg_count;           /**< Valid argument count in [0..6]. */
    uint64_t taint_bitmap;        /**< Aggregated 64-bit taint summary bitmap. */
    uint32_t active_variant_id;   /**< Active polymorphic code variant (0..3). */
} proteus_causal_mac_input_t;

/**
 * @brief Layer 0 Causalis Engine context managing PKEY 1 shadow-taint pages,
 *        registered sanitizers, provenance ring, and SipHash-2-4 MAC key.
 */
typedef struct proteus_causal_ctx {
    proteus_slab_t *slab;                                              /**< Backing PKEY 1 4 KiB slab pool. */
    pthread_mutex_t lock;                                              /**< Protects shadow table & provenance. */
    proteus_taint_page_t pages[PROTEUS_TAINT_SHADOW_SLOTS];            /**< Canonical->PKEY 1 page hash table. */
    size_t mapped_pages;                                               /**< Active PKEY 1 shadow-taint page count. */
    proteus_sanitizer_desc_t sanitizers[PROTEUS_TAINT_MAX_SANITIZERS]; /**< Registered sanitizer allowlist [1..15]. */
    proteus_provenance_entry_t provenance[PROTEUS_TAINT_PROVENANCE_CAP]; /**< Declassification provenance ring. */
    size_t provenance_head;                                            /**< Next write index in provenance ring. */
    uint64_t provenance_seq;                                           /**< Monotonic provenance sequence counter. */
    uint8_t siphash_key[PROTEUS_SIPHASH_KEY_BYTES];                    /**< 128-bit CSPRNG SipHash-2-4 key. */
    uint64_t stat_taint_marks;                                         /**< Total byte-mark operations. */
    uint64_t stat_propagations;                                        /**< Total explicit data-flow propagations. */
    uint64_t stat_implicit_suppressed;                                 /**< Control-edge overtaint attempts suppressed. */
    uint64_t stat_sanitizations;                                       /**< Total CET-guarded declassifications. */
    uint64_t stat_sink_blocks;                                         /**< Total sink policy violations blocked. */
    uint64_t stat_mac_computes;                                        /**< Total SipHash-2-4 MACs computed. */
    bool initialized;                                                  /**< True after proteus_causal_ctx_init(). */
} proteus_causal_ctx_t;

/* =========================================================================
 * Compiler Annotation & Lifecycle / Sanitizer / Sink / MAC APIs
 * ========================================================================= */

/**
 * @brief Marks a function for Phase 5 Causalis LLVM 18 taint instrumentation.
 */
#if defined(__clang__) || defined(__GNUC__)
#define PROTEUS_TAINT_ATTR __attribute__((annotate("proteus_taint")))
#else
#define PROTEUS_TAINT_ATTR
#endif

/**
 * @brief Initializes a Causalis context bound to an initialized PKEY 1 slab,
 *        seeding the 128-bit SipHash-2-4 key via getrandom(). PKEY 1 remains
 *        sealed on return.
 *
 * @param[out] ctx  Causalis context to initialize.
 * @param[in]  slab Initialized PKEY 1 slab pool (must outlive @p ctx).
 * @return PROTEUS_OK on success, or negative proteus_status_t on failure.
 */
proteus_status_t proteus_causal_ctx_init(proteus_causal_ctx_t *ctx,
                                         proteus_slab_t *slab);

/**
 * @brief Scrubs all allocated PKEY 1 shadow-taint pages and the SipHash-2-4
 *        key with explicit_bzero(), destroys synchronization state, and
 *        re-seals PKEY 1. Safe/idempotent on NULL or uninitialized handles.
 *
 * @param[in,out] ctx Causalis context to destroy.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if @p ctx is NULL.
 */
proteus_status_t proteus_causal_ctx_destroy(proteus_causal_ctx_t *ctx);

/**
 * @brief Registers an authorized declassification sanitizer ID in [1..15].
 *
 * @param[in,out] ctx          Initialized Causalis context.
 * @param[in]     sanitizer_id 4-bit sanitizer ID in [1..15].
 * @param[in]     name         Static non-empty sanitizer name.
 * @param[in]     sink_mask    Bitmask of proteus_sink_kind_t sinks authorized.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on invalid args.
 */
proteus_status_t proteus_causal_register_sanitizer(proteus_causal_ctx_t *ctx,
                                                   uint8_t sanitizer_id,
                                                   const char *name,
                                                   uint32_t sink_mask);

/**
 * @brief Marks bytes in [addr, addr + len) with @p tag inside PKEY 1 shadow
 *        taint memory (allocating shadow-taint pages lazily on non-zero tags).
 *
 * @param[in,out] ctx  Initialized Causalis context.
 * @param[in]     addr Canonical base address.
 * @param[in]     len  Byte length (> 0).
 * @param[in]     tag  Byte-level taint tag bitmask.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_NOMEM / PROTEUS_ERR_INVALID.
 */
proteus_status_t proteus_causal_mark_taint(proteus_causal_ctx_t *ctx,
                                           const void *addr,
                                           size_t len,
                                           uint8_t tag);

/**
 * @brief Queries the byte-level taint tag for a single canonical byte at @p addr.
 *
 * Returns PROTEUS_TAINT_NONE without allocating if the page is untouched.
 *
 * @param[in,out] ctx     Initialized Causalis context.
 * @param[in]     addr    Canonical byte address.
 * @param[out]    out_tag Receives the 8-bit taint tag.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on bad arguments.
 */
proteus_status_t proteus_causal_get_taint(proteus_causal_ctx_t *ctx,
                                          const void *addr,
                                          uint8_t *out_tag);

/**
 * @brief Clears taint tags (sets PROTEUS_TAINT_NONE) across [addr, addr + len).
 *
 * @param[in,out] ctx  Initialized Causalis context.
 * @param[in]     addr Canonical base address.
 * @param[in]     len  Byte length (> 0).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on bad arguments.
 */
proteus_status_t proteus_causal_clear_taint(proteus_causal_ctx_t *ctx,
                                            const void *addr,
                                            size_t len);

/**
 * @brief Checks whether any byte in [addr, addr + len) carries untrusted or
 *        derived taint (PROTEUS_TAINT_UNTRUSTED | PROTEUS_TAINT_DERIVED).
 *
 * @param[in,out] ctx         Initialized Causalis context.
 * @param[in]     addr        Canonical base address.
 * @param[in]     len         Byte length (> 0).
 * @param[out]    out_tainted Receives true if any byte is tainted, else false.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on bad arguments.
 */
proteus_status_t proteus_causal_range_has_taint(proteus_causal_ctx_t *ctx,
                                                const void *addr,
                                                size_t len,
                                                bool *out_tainted);

/**
 * @brief Summarizes taint across [addr, addr + len) into a 64-bit bitmap
 *        (one bit per chunk, up to 64 chunks) for MAC binding.
 *
 * @param[in,out] ctx        Initialized Causalis context.
 * @param[in]     addr       Canonical base address.
 * @param[in]     len        Byte length (> 0).
 * @param[out]    out_bitmap Receives the aggregated 64-bit taint bitmap.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on bad arguments.
 */
proteus_status_t proteus_causal_snapshot_bitmap(proteus_causal_ctx_t *ctx,
                                                const void *addr,
                                                size_t len,
                                                uint64_t *out_bitmap);

/**
 * @brief Bulk-propagates byte taint tags from [src, src + len) to
 *        [dst, dst + len), safely handling overlapping memmove ranges.
 *
 * @param[in,out] ctx Initialized Causalis context.
 * @param[in]     dst Destination canonical address.
 * @param[in]     src Source canonical address.
 * @param[in]     len Byte length (> 0).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_NOMEM / PROTEUS_ERR_INVALID.
 */
proteus_status_t proteus_causal_propagate_copy(proteus_causal_ctx_t *ctx,
                                               const void *dst,
                                               const void *src,
                                               size_t len);

/**
 * @brief Bulk-sets byte taint tags across [dst, dst + len) (e.g., PDG memset).
 *
 * @param[in,out] ctx Initialized Causalis context.
 * @param[in]     dst Destination canonical address.
 * @param[in]     len Byte length (> 0).
 * @param[in]     tag Taint tag to apply across the destination range.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_NOMEM / PROTEUS_ERR_INVALID.
 */
proteus_status_t proteus_causal_propagate_set(proteus_causal_ctx_t *ctx,
                                              const void *dst,
                                              size_t len,
                                              uint8_t tag);

/**
 * @brief Combines byte taint tags from @p src_a and @p src_b into @p dst
 *        following the Causalis taint lattice (any UNTRUSTED/DERIVED or
 *        mismatched SANITIZED_BY_ID yields UNTRUSTED | DERIVED, clearing SANITIZED).
 *
 * @param[in,out] ctx   Initialized Causalis context.
 * @param[in]     dst   Destination canonical address.
 * @param[in]     src_a First source canonical address.
 * @param[in]     src_b Second source canonical address.
 * @param[in]     len   Byte length (> 0).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_NOMEM / PROTEUS_ERR_INVALID.
 */
proteus_status_t proteus_causal_propagate_or(proteus_causal_ctx_t *ctx,
                                             const void *dst,
                                             const void *src_a,
                                             const void *src_b,
                                             size_t len);

/**
 * @brief Validates [addr, addr + len) against a target external sink class.
 *
 * Rejects any byte that is SINK_BLOCKED, UNTRUSTED, or lacks a matching
 * active SANITIZED_BY_ID authorizing @p sink.
 *
 * @param[in,out] ctx  Initialized Causalis context.
 * @param[in]     addr Canonical buffer address.
 * @param[in]     len  Byte length (> 0).
 * @param[in]     sink Target sink class (proteus_sink_kind_t).
 * @return PROTEUS_OK if clean/sanitized for @p sink, PROTEUS_ERR_TAINTED if blocked.
 */
proteus_status_t proteus_causal_check_sink(proteus_causal_ctx_t *ctx,
                                           const void *addr,
                                           size_t len,
                                           proteus_sink_kind_t sink);

/**
 * @brief Intel CET (ENDBR64)-guarded declassification gate.
 *
 * Validates @p sanitizer_id against the registered allowlist, clears
 * UNTRUSTED/DERIVED flags, stamps PROTEUS_TAINT_SANITIZED | SANITIZED_BY_ID,
 * and appends a provenance record in PKEY 1-protected state.
 *
 * @param[in,out] ctx          Initialized Causalis context.
 * @param[in]     addr         Canonical buffer address to declassify.
 * @param[in]     len          Byte length (> 0).
 * @param[in]     sanitizer_id Registered sanitizer ID in [1..15].
 * @param[in]     timeline_id  Active timeline identifier.
 * @param[in]     variant_id   Active polymorphic variant index (0..3).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on bad/unregistered ID.
 */
proteus_status_t __proteus_sanitize(proteus_causal_ctx_t *ctx,
                                    const void *addr,
                                    size_t len,
                                    uint8_t sanitizer_id,
                                    uint64_t timeline_id,
                                    uint32_t variant_id);

/**
 * @brief Computes a 64-bit SipHash-2-4 MAC bound to the context's CSPRNG key
 *        and input tuple (kernel_nonce, seq, syscall_id, args, taint_bitmap,
 *        active_variant_id).
 *
 * @param[in,out] ctx     Initialized Causalis context.
 * @param[in]     input   Canonicalized MAC input tuple.
 * @param[out]    out_mac Receives the 64-bit SipHash-2-4 authentication tag.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID on bad arguments.
 */
proteus_status_t proteus_causal_compute_mac(proteus_causal_ctx_t *ctx,
                                            const proteus_causal_mac_input_t *input,
                                            uint64_t *out_mac);

/**
 * @brief Verifies a 64-bit SipHash-2-4 MAC in constant time (zero data-dependent
 *        early-exit branches).
 *
 * @param[in,out] ctx          Initialized Causalis context.
 * @param[in]     input        Canonicalized MAC input tuple.
 * @param[in]     expected_mac Expected 64-bit MAC tag.
 * @return PROTEUS_OK if valid, PROTEUS_ERR_TAINTED on MAC mismatch, or ERR_INVALID.
 */
proteus_status_t proteus_causal_verify_mac(proteus_causal_ctx_t *ctx,
                                           const proteus_causal_mac_input_t *input,
                                           uint64_t expected_mac);

/* =========================================================================
 * Thread-Safe LLVM 18 TaintInstrumenter Runtime Hooks
 * ========================================================================= */

/**
 * @brief Binds (or unbinds with NULL) the calling thread's active Causalis context.
 *        When unbound, all __proteus_taint_* hooks act as fast no-ops.
 */
void __proteus_taint_bind_ctx(proteus_causal_ctx_t *ctx);

/**
 * @brief Runtime hook lowered from LoadInst: returns aggregated 8-bit taint tag
 *        across [addr, addr + width_bytes).
 */
uint8_t __proteus_taint_load(const void *addr, size_t width_bytes);

/**
 * @brief Runtime hook lowered from StoreInst: stores @p tag across
 *        [addr, addr + width_bytes).
 */
void __proteus_taint_store(const void *addr, size_t width_bytes, uint8_t tag);

/**
 * @brief Runtime hook lowered from explicit data-flow ALU operations: combines
 *        @p lhs_tag and @p rhs_tag under the Causalis taint lattice.
 */
uint8_t __proteus_taint_alu(uint8_t lhs_tag, uint8_t rhs_tag);

/**
 * @brief Runtime hook lowered from PDG-summarized memcpy/memmove.
 */
void __proteus_taint_memcpy(void *dst, const void *src, size_t len);

/**
 * @brief Runtime hook lowered from PDG-summarized memset.
 */
void __proteus_taint_memset(void *dst, uint8_t tag, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_CAUSAL_TAINT_H */
