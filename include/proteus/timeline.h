#ifndef PROTEUS_TIMELINE_H
#define PROTEUS_TIMELINE_H

/**
 * @file timeline.h
 * @brief Layer 1 hardware timeline forking, lazy CoW page promotion,
 *        optimistic version validation, and virtualized PKEY multiplexing.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <ucontext.h>

#include "proteus/proteus_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Timeline CoW & Virtualized PKEY Sizing Constants
 * ========================================================================= */

/** Maximum CoW-tracked 4KB pages per timeline (supports 256+ page working sets). */
#define PROTEUS_TIMELINE_MAX_COW_PAGES 512U

/** Maximum concurrent timeline slots tracked by a timeline manager. */
#define PROTEUS_TIMELINE_MAX_SLOTS 64U

/** Maximum logical virtualized PKEY slots (> 15 hardware PKEYs). */
#define PROTEUS_VPKEY_MAX_LOGICAL 64U

/** Capacity of the global canonical page-version table. */
#define PROTEUS_TIMELINE_VERSION_SLOTS 1024U

/* =========================================================================
 * CoW Page Descriptor & Virtualized PKEY Entry
 * ========================================================================= */

/**
 * @brief Per-page Copy-on-Write promotion and optimistic version record.
 */
typedef struct proteus_cow_page {
    uintptr_t canonical_page; /**< Page-aligned canonical PKEY 0 base address. */
    void *shadow_page;        /**< PKEY 1 shadow 4KB page (slab or MAP_FIXED). */
    void *alias_page;         /**< Optional V_shadow dual-view alias page VA. */
    uint64_t base_version;    /**< Optimistic canonical version at promotion. */
    bool promoted;            /**< True once copied into PKEY 1 shadow memory. */
    bool dirty;               /**< True if mutated inside Shadow Reality. */
    bool alias_mapped;        /**< True if promoted via memfd MAP_FIXED trap. */
    bool prot_none_sealed;    /**< True while LRU-evicted with PROT_NONE. */
} proteus_cow_page_t;

/**
 * @brief Virtualized PKEY multiplexer entry mapping logical timelines onto
 *        hardware protection keys with deterministic LRU eviction.
 */
typedef struct proteus_vpkey_entry {
    uint32_t vpkey_id;  /**< Logical virtual PKEY identifier [0..MAX-1]. */
    int hw_pkey;        /**< Bound hardware PKEY (e.g., PROTEUS_PKEY_SHADOW). */
    uint64_t lru_epoch; /**< Monotonic access epoch for LRU eviction. */
    bool in_use;        /**< True if allocated to an active timeline. */
    bool active;        /**< True if currently unsealed/active in hardware. */
    bool sealed;        /**< True if Shadow pages are sealed (PKEY/PROT_NONE). */
} proteus_vpkey_entry_t;

/* =========================================================================
 * Timeline & Manager Contexts
 * ========================================================================= */

struct proteus_timeline_mgr;

/**
 * @brief Global optimistic page-version entry for a canonical 4KB page.
 */
typedef struct proteus_page_version_entry {
    uintptr_t canonical_page; /**< Page-aligned canonical PKEY 0 address. */
    uint64_t version;         /**< Monotonic write/commit version counter. */
    bool valid;               /**< True if slot is occupied. */
} proteus_page_version_entry_t;

/**
 * @brief Per-timeline Shadow Reality execution and CoW tracking state.
 */
typedef struct proteus_timeline {
    uint64_t timeline_id;                                      /**< Unique monotonic timeline ID. */
    proteus_nonce_t nonce;                                     /**< Per-timeline 64-bit MAC nonce. */
    proteus_timeline_state_t state;                            /**< Current lifecycle state. */
    uint32_t vpkey_id;                                         /**< Bound virtualized PKEY ID. */
    int hw_pkey;                                               /**< Hardware PKEY slot (PKEY 1). */
    int pinned_cpu;                                            /**< Observed Shadow CPU (-1 if unset). */
    uint32_t active_variant;                                   /**< Active polymorphic variant (0..3). */
    uint32_t cow_count;                                        /**< Number of tracked CoW pages. */
    uint32_t dirty_count;                                      /**< Number of dirtied CoW pages. */
    uint64_t exec_cycles;                                      /**< Optional cycle/step counter. */
    int memfd;                                                 /**< Dual-view memfd (-1 if unused). */
    void *canonical_view;                                      /**< PKEY 0 RW canonical dual-view. */
    void *shadow_view;                                         /**< PROT_READ Shadow dual-view. */
    size_t dual_view_size;                                     /**< Dual-view mapping size (bytes). */
    proteus_cow_page_t cow_pages[PROTEUS_TIMELINE_MAX_COW_PAGES]; /**< CoW page records. */
    struct proteus_timeline_mgr *mgr;                          /**< Owning timeline manager. */
} proteus_timeline_t;

/**
 * @brief Central Layer 1 timeline manager owning CoW slab, optimistic version
 *        table, virtualized PKEY multiplexer, and lifecycle telemetry.
 */
typedef struct proteus_timeline_mgr {
    proteus_slab_t *slab;                                              /**< Backing PKEY 1 slab pool. */
    pthread_mutex_t lock;                                              /**< Protects version & vpkey tables. */
    uint64_t next_timeline_id;                                         /**< Next monotonic timeline ID. */
    uint64_t lru_clock;                                                /**< Monotonic LRU epoch counter. */
    uint32_t active_vpkey_id;                                          /**< Currently active vpkey (or UINT32_MAX). */
    proteus_vpkey_entry_t vpkey_table[PROTEUS_VPKEY_MAX_LOGICAL];      /**< Virtual PKEY multiplexer slots. */
    proteus_timeline_t *timelines[PROTEUS_VPKEY_MAX_LOGICAL];          /**< Timeline back-pointers for sealing. */
    proteus_page_version_entry_t version_table[PROTEUS_TIMELINE_VERSION_SLOTS]; /**< Canonical page versions. */
    uint64_t stat_forks;                                               /**< Total timeline forks. */
    uint64_t stat_promotions;                                          /**< Total lazy CoW page promotions. */
    uint64_t stat_commits;                                             /**< Total canonical commits. */
    uint64_t stat_evaporations;                                        /**< Total timeline evaporations. */
    uint64_t stat_conflicts;                                           /**< Total optimistic version conflicts. */
    uint64_t stat_vpkey_evictions;                                     /**< Total LRU vpkey evictions. */
    bool initialized;                                                  /**< True after init succeeds. */
} proteus_timeline_mgr_t;

/* =========================================================================
 * Timeline Manager, Lazy CoW, Convergence & Virtual PKEY APIs
 * ========================================================================= */

/**
 * @brief Initializes a timeline manager bound to an initialized PKEY 1 slab.
 *
 * @param mgr  Timeline manager handle to initialize.
 * @param slab Initialized PKEY 1 slab pool (must outlive @p mgr).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on invalid args / syscall.
 */
proteus_status_t proteus_timeline_mgr_init(proteus_timeline_mgr_t *mgr,
                                           proteus_slab_t *slab);

/**
 * @brief Destroys the timeline manager, releasing synchronization primitives
 *        and zeroing state. Safe on NULL or uninitialized handles.
 *
 * @param mgr Timeline manager handle.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if @p mgr is NULL.
 */
proteus_status_t proteus_timeline_mgr_destroy(proteus_timeline_mgr_t *mgr);

/**
 * @brief Zero-copy forks a new Shadow Reality timeline with a fresh 64-bit
 *        nonce and virtualized PKEY binding. Leaves PKEY 1 sealed on return.
 *
 * @param mgr Timeline manager handle.
 * @param tl  Timeline descriptor to initialize.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on exhaustion/failure.
 */
proteus_status_t proteus_timeline_fork(proteus_timeline_mgr_t *mgr,
                                       proteus_timeline_t *tl);

/**
 * @brief Reads @p len bytes from @p canonical_addr in the context of @p tl.
 *        Reads directly from canonical memory if the page has not been promoted,
 *        or from the PKEY 1 shadow page if promoted (re-sealing PKEY 1 on exit).
 *
 * @param tl             Active Shadow timeline.
 * @param canonical_addr Canonical PKEY 0 address to read.
 * @param out_buf        Caller buffer receiving @p len bytes.
 * @param len            Byte count to read (must not cross page boundary if >0,
 *                       or handled across pages).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on invalid arguments.
 */
proteus_status_t proteus_timeline_read(proteus_timeline_t *tl,
                                       const void *canonical_addr,
                                       void *out_buf,
                                       size_t len);

/**
 * @brief Lazily promotes the 4KB canonical page containing @p canonical_addr
 *        into a PKEY 1 shadow page (snapshotting its optimistic version) and
 *        writes @p data of length @p len into the shadow page. PKEY 1 is always
 *        re-sealed before returning.
 *
 * @param tl             Active Shadow timeline.
 * @param canonical_addr Canonical PKEY 0 target address.
 * @param data           Source bytes to write into Shadow Reality.
 * @param len            Byte count to write.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_NOMEM / PROTEUS_ERR_* on error.
 */
proteus_status_t proteus_timeline_cow_write(proteus_timeline_t *tl,
                                            void *canonical_addr,
                                            const void *data,
                                            size_t len);

/**
 * @brief Explicitly promotes the 4KB page containing @p canonical_addr into
 *        a PKEY 1 shadow page without mutating it.
 *
 * @param tl             Active Shadow timeline.
 * @param canonical_addr Canonical PKEY 0 address inside target 4KB page.
 * @param out_entry      Optional pointer receiving the promoted CoW record.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on failure.
 */
proteus_status_t proteus_timeline_promote_page(proteus_timeline_t *tl,
                                               void *canonical_addr,
                                               proteus_cow_page_t **out_entry);

/**
 * @brief Validates that every promoted CoW page in @p tl still matches the
 *        current global canonical page version (optimistic concurrency check).
 *
 * @param tl Timeline to validate.
 * @return PROTEUS_OK if clean, PROTEUS_ERR_CONFLICT if stale, or ERR_INVALID.
 */
proteus_status_t proteus_timeline_validate(proteus_timeline_t *tl);

/**
 * @brief Atomically validates all dirty CoW pages, merges them back into
 *        Canonical Reality (PKEY 0), bumps canonical page versions, wipes
 *        shadow pages with explicit_bzero(), and transitions to CANONICAL.
 *
 * @param tl Timeline to commit.
 * @return PROTEUS_OK on commit, PROTEUS_ERR_CONFLICT on version mismatch
 *         (canonical memory left untouched), or PROTEUS_ERR_*.
 */
proteus_status_t proteus_timeline_commit_canonical(proteus_timeline_t *tl);

/**
 * @brief Instantly scrubs all promoted PKEY 1 shadow pages with explicit_bzero(),
 *        releases the virtualized PKEY slot, runs VERW buffer scrubbing, and
 *        transitions @p tl to PROTEUS_TL_EVAPORATED with 0ms downtime.
 *
 * @param tl Timeline to evaporate.
 * @return PROTEUS_OK on success (idempotent on already-evaporated timelines).
 */
proteus_status_t proteus_timeline_evaporate(proteus_timeline_t *tl);

/**
 * @brief Bumps the global optimistic version counter for the 4KB canonical
 *        page containing @p canonical_addr (simulating/recording canonical writes).
 *
 * @param mgr            Timeline manager handle.
 * @param canonical_addr Address within target canonical 4KB page.
 * @param out_version    Optional output receiving the updated version.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on failure.
 */
proteus_status_t proteus_timeline_bump_canonical_version(proteus_timeline_mgr_t *mgr,
                                                         const void *canonical_addr,
                                                         uint64_t *out_version);

/**
 * @brief Acquires a logical virtualized PKEY slot (up to 64 concurrent
 *        timelines multiplexed onto hardware PKEYs with LRU eviction).
 *
 * @param mgr          Timeline manager handle.
 * @param tl           Timeline owning the logical slot (may be NULL for raw).
 * @param out_vpkey_id Receives allocated virtual PKEY ID.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_NOMEM if all 64 slots are busy.
 */
proteus_status_t proteus_vpkey_acquire(proteus_timeline_mgr_t *mgr,
                                       proteus_timeline_t *tl,
                                       uint32_t *out_vpkey_id);

/**
 * @brief Activates a logical virtualized PKEY slot for execution, performing
 *        LRU eviction + PROT_NONE sealing on any displaced timeline if needed.
 *
 * @param mgr      Timeline manager handle.
 * @param vpkey_id Logical virtual PKEY ID to activate.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if not in use.
 */
proteus_status_t proteus_vpkey_activate(proteus_timeline_mgr_t *mgr,
                                        uint32_t vpkey_id);

/**
 * @brief Releases a virtualized PKEY slot back to the multiplexer pool.
 *
 * @param mgr      Timeline manager handle.
 * @param vpkey_id Logical virtual PKEY ID to release.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if invalid.
 */
proteus_status_t proteus_vpkey_release(proteus_timeline_mgr_t *mgr,
                                       uint32_t vpkey_id);

/**
 * @brief Allocates a memfd-backed dual-view CoW region for transparent
 *        SIGSEGV (SEGV_ACCERR) trapping: canonical_view is PKEY 0 RW and
 *        shadow_view is initially PROT_READ.
 *
 * @param tl                 Active Shadow timeline.
 * @param size_bytes         Region size in bytes (rounded up to 4KB pages).
 * @param out_canonical_view Optional output for PKEY 0 RW canonical view.
 * @param out_shadow_view    Optional output for PROT_READ Shadow view.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on failure.
 */
proteus_status_t proteus_timeline_protect_range(proteus_timeline_t *tl,
                                                size_t size_bytes,
                                                void **out_canonical_view,
                                                void **out_shadow_view);

/**
 * @brief Signal-handler helper for transparent memfd dual-view CoW faults.
 *        Replaces the faulting PROT_READ Shadow page in-place via MAP_FIXED
 *        + pkey_mprotect(PKEY 1), copies canonical bytes, and sets ucontext
 *        PKRU unlocked so rt_sigreturn resumes the write into PKEY 1.
 *
 * @param tl         Active Shadow timeline.
 * @param fault_addr Faulting virtual address (si_addr from siginfo_t).
 * @param uctx       Signal ucontext_t (may be NULL if caller manages PKRU).
 * @return PROTEUS_OK on promotion, or PROTEUS_ERR_* if outside Shadow view.
 */
proteus_status_t proteus_timeline_handle_cow_fault(proteus_timeline_t *tl,
                                                   void *fault_addr,
                                                   ucontext_t *uctx);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_TIMELINE_H */
