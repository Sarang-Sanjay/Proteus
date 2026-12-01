#ifndef PROTEUS_ABI_H
#define PROTEUS_ABI_H

/**
 * @file proteus_abi.h
 * @brief Core ABI constants, PKRU domain masks, status codes, and slab metadata
 *        for the Proteus hardware-enforced multiverse execution engine.
 */

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Hardware Protection Keys (MPK / PKU) & PKRU Bitmasks
 * ========================================================================= */

/** Canonical Reality protection key (always readable/writable). */
#define PROTEUS_PKEY_CANONICAL 0

/** Shadow Reality protection key (CoW state, taint shadow, Ghost Queue). */
#define PROTEUS_PKEY_SHADOW 1

/** Maximum hardware protection keys on x86_64 (PKEY 0..15). */
#define PROTEUS_PKEY_MAX_HW 16U

/** x86_64 PKRU 2-bit-per-key permission flags. */
#define PROTEUS_PKRU_AD 0x1U /**< Access Disable (blocks reads & writes). */
#define PROTEUS_PKRU_WD 0x2U /**< Write Disable (blocks writes only). */
#define PROTEUS_PKRU_MASK_BITS 0x3U

/** Bit shift for a given hardware protection key in the 32-bit PKRU register. */
#define PROTEUS_PKRU_SHIFT(pkey) ((unsigned int)(pkey) * 2U)

/** PKEY 0 (Canonical Reality) shift and mask (bits [1:0], always 0x0 = RW). */
#define PROTEUS_PKRU_PKEY0_SHIFT 0U
#define PROTEUS_PKRU_PKEY0_MASK  (PROTEUS_PKRU_MASK_BITS << PROTEUS_PKRU_PKEY0_SHIFT)
#define PROTEUS_PKRU_PKEY0_RW    0x0U

/** PKEY 1 (Shadow Reality) shift and permission states (bits [3:2]). */
#define PROTEUS_PKRU_PKEY1_SHIFT 2U
#define PROTEUS_PKRU_PKEY1_AD    (PROTEUS_PKRU_AD << PROTEUS_PKRU_PKEY1_SHIFT)       /* 0x04 */
#define PROTEUS_PKRU_PKEY1_WD    (PROTEUS_PKRU_WD << PROTEUS_PKRU_PKEY1_SHIFT)       /* 0x08 */
#define PROTEUS_PKRU_PKEY1_MASK  (PROTEUS_PKRU_MASK_BITS << PROTEUS_PKRU_PKEY1_SHIFT) /* 0x0C */
#define PROTEUS_PKRU_PKEY1_LOCK  (PROTEUS_PKRU_PKEY1_AD | PROTEUS_PKRU_PKEY1_WD)     /* 0x0C */
#define PROTEUS_PKRU_PKEY1_RO    PROTEUS_PKRU_PKEY1_WD                               /* 0x08 */
#define PROTEUS_PKRU_PKEY1_RW    0x0U                                                /* 0x00 */

/** Default Linux x86_64 init_pkru value (PKEY 0 RW, PKEYs 1..15 AD). */
#define PROTEUS_PKRU_LINUX_INIT 0x55555554U

/* =========================================================================
 * Page Geometry, Cache Line & Slab Pool Sizing
 * ========================================================================= */

/** Standard x86_64 base page size (4 KiB). */
#define PROTEUS_PAGE_SIZE 4096UL
#define PROTEUS_PAGE_SHIFT 12U

/** Verified L1/L2/L3 cache line size on Intel Core Ultra 7 (64 bytes). */
#define PROTEUS_CACHE_LINE_SIZE 64U

/** Default pre-allocated PKEY 1 slab capacity (256 pages = 1 MiB). */
#define PROTEUS_SLAB_DEFAULT_PAGES 256U

/** Maximum pages supported by a single slab pool bitmap (4096 pages = 16 MiB). */
#define PROTEUS_SLAB_MAX_PAGES 4096U

/** Polymorphic code variant count per proteus_morph function (v0..v3). */
#define PROTEUS_MAX_VARIANTS 4U

/* =========================================================================
 * Status Codes, Timeline State, Nonce & Slab Metadata
 * ========================================================================= */

/**
 * @brief Standard return status codes across all Proteus subsystems.
 */
typedef enum proteus_status {
    PROTEUS_OK = 0,               /**< Operation succeeded. */
    PROTEUS_ERR_INVALID = -1,     /**< Invalid argument or null pointer. */
    PROTEUS_ERR_NOMEM = -2,       /**< Slab pool or system memory exhausted. */
    PROTEUS_ERR_UNSUPPORTED = -3, /**< Hardware or kernel feature absent. */
    PROTEUS_ERR_PKEY = -4,        /**< MPK/PKU allocation or sealing failed. */
    PROTEUS_ERR_SYSCALL = -5,     /**< Underlying OS syscall failed. */
    PROTEUS_ERR_CONFLICT = -6,    /**< Transactional version conflict. */
    PROTEUS_ERR_TAINTED = -7      /**< Unsanitized taint violated policy. */
} proteus_status_t;

/**
 * @brief Execution lifecycle state for a Proteus timeline.
 */
typedef enum proteus_timeline_state {
    PROTEUS_TL_IDLE = 0,       /**< Uninitialized or reset timeline. */
    PROTEUS_TL_CANONICAL = 1,  /**< Executing in Canonical Reality (PKEY 0). */
    PROTEUS_TL_SHADOW = 2,     /**< Executing in Shadow Reality (PKEY 1). */
    PROTEUS_TL_CONVERGING = 3, /**< Validating CoW versions & Ghost Queue. */
    PROTEUS_TL_EVAPORATED = 4  /**< Quarantined and wiped after fault/attack. */
} proteus_timeline_state_t;

/** Per-timeline 64-bit cryptographic nonce bound to Ghost Queue MACs. */
typedef uint64_t proteus_nonce_t;

/** Number of 64-bit words in the slab allocation bitmap. */
#define PROTEUS_SLAB_BITMAP_WORDS (PROTEUS_SLAB_MAX_PAGES / 64U)

/**
 * @brief Pre-allocated PKEY 1 Copy-on-Write slab pool descriptor.
 */
typedef struct proteus_slab {
    void *base;                                      /**< Page-aligned mmap base. */
    size_t total_pages;                              /**< Total 4KB pages in pool. */
    size_t used_pages;                               /**< Currently allocated pages. */
    int pkey;                                        /**< Bound MPK key (PKEY 1). */
    uint64_t alloc_bitmap[PROTEUS_SLAB_BITMAP_WORDS];/**< Page occupancy bitmap. */
    pthread_mutex_t lock;                            /**< Pool synchronization lock. */
} proteus_slab_t;

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_ABI_H */
