#ifndef PROTEUS_MORPH_H
#define PROTEUS_MORPH_H

/**
 * @file morph.h
 * @brief Layer 2 runtime polymorphic rotation engine, 64B cache-line aligned
 *        ENDBR64+INT3 BTR-isolated dispatch trampolines, and cadence control.
 */

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proteus/compiler_rt.h"
#include "proteus/proteus_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * BTR Trampoline Geometry & Cadence Defaults
 * ========================================================================= */

/** Cache-line size (64B) for each BTR-isolated RX indirect dispatch slot. */
#define PROTEUS_BTR_TRAMPOLINE_SIZE PROTEUS_CACHE_LINE_SIZE

/** Default background variant rotation cadence (5 ms = 5000 us). */
#define PROTEUS_MORPH_DEFAULT_CADENCE_US 5000U

/** Minimum supported background rotation cadence (50 us). */
#define PROTEUS_MORPH_MIN_CADENCE_US 50U

/* =========================================================================
 * Cache-Line Aligned Dispatch Slot & Engine State
 * ========================================================================= */

/**
 * @brief 64-byte cache-line aligned RW dispatch slot separated from the RX
 *        trampoline code pool to prevent cache-line false sharing.
 *
 * The RX trampoline dereferences @c active_fn_ptr atomically on each call.
 */
typedef struct __attribute__((aligned(PROTEUS_CACHE_LINE_SIZE))) proteus_morph_trampoline {
    void *active_fn_ptr;                                   /**< Atomic active variant entry point. */
    void *rx_entry;                                        /**< 64B-aligned ENDBR64+INT3 RX slot. */
    uint32_t active_variant;                               /**< Active variant index (0..3). */
    uint32_t reserved;                                     /**< Explicit alignment padding. */
    uint64_t rotations_per_variant[PROTEUS_MAX_VARIANTS];  /**< Activation count per variant. */
    const proteus_morph_desc_t *desc;                      /**< Backing compiler morph descriptor. */
} proteus_morph_trampoline_t;

/**
 * @brief Runtime polymorphic rotation engine handle and configuration state.
 */
typedef struct proteus_morph_engine {
    uint32_t cadence_us;                /**< Rotation interval in microseconds (0 = manual only). */
    uint32_t slot_count;                /**< Number of active trampoline slots. */
    bool btr_hardening_enabled;         /**< True if 64B ENDBR64+INT3 isolation is active. */
    bool ibpb_thread_enabled;           /**< True if prctl indirect-branch hardening succeeded. */
    bool initialized;                   /**< True after successful engine initialization. */
    bool stop_requested;                /**< Worker thread shutdown signal. */
    bool worker_running;                /**< True while cadence worker thread is active. */
    void *trampoline_pool;              /**< Page-backed W^X (r-xp) RX trampoline pool base. */
    size_t trampoline_pool_size;        /**< Total byte length of RX trampoline pool. */
    proteus_morph_trampoline_t *slots;  /**< 64B-aligned RW dispatch slot array. */
    uint64_t rotation_count;            /**< Monotonic count of completed global rotations. */
    pthread_t worker_thread;            /**< Background cadence rotation thread. */
    pthread_mutex_t lock;               /**< Protects cadence/lifecycle state. */
    pthread_cond_t cond;                /**< Wakes cadence worker on reconfigure or stop. */
} proteus_morph_engine_t;

/* =========================================================================
 * Layer 2 Live Rotation, Cadence, Dispatch & BTR Barrier APIs
 * ========================================================================= */

/**
 * @brief Initializes the polymorphic rotation engine, builds the 64B-aligned
 *        ENDBR64+INT3 W^X trampoline pool for all registered morph descriptors,
 *        and optionally starts the background cadence rotation worker.
 *
 * @param engine             Engine handle to initialize.
 * @param cadence_us         Rotation interval in microseconds (0 = manual only,
 *                           otherwise >= PROTEUS_MORPH_MIN_CADENCE_US).
 * @param enable_thread_ibpb If true, applies prctl indirect-branch hardening.
 * @return PROTEUS_OK on success, or a negative PROTEUS_ERR_* code.
 */
proteus_status_t proteus_morph_engine_init(proteus_morph_engine_t *engine,
                                           uint32_t cadence_us,
                                           bool enable_thread_ibpb);

/**
 * @brief Stops the background rotation worker, unmaps the RX trampoline pool,
 *        frees RW slots, and zeroes the engine handle. Safe on NULL/uninitialized.
 *
 * @param engine Engine handle to destroy.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if @p engine is NULL.
 */
proteus_status_t proteus_morph_engine_destroy(proteus_morph_engine_t *engine);

/**
 * @brief Atomically advances all registered morph slots to the next variant
 *        ((cur + 1) % PROTEUS_MAX_VARIANTS) and executes an LFENCE barrier.
 *
 * @param engine Initialized engine handle.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if not initialized.
 */
proteus_status_t proteus_morph_rotate_now(proteus_morph_engine_t *engine);

/**
 * @brief Dynamically updates the background rotation cadence (or pauses/starts
 *        the worker when transitioning between 0 and non-zero intervals).
 *
 * @param engine     Initialized engine handle.
 * @param cadence_us New interval in microseconds (0 = manual, or >= MIN_CADENCE_US).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on invalid state/argument.
 */
proteus_status_t proteus_morph_set_cadence_us(proteus_morph_engine_t *engine,
                                              uint32_t cadence_us);

/**
 * @brief Reads the currently active variant index (0..3) for a given function ID.
 *
 * @param engine      Initialized engine handle.
 * @param fn_id       Compiler-assigned polymorphic function ID.
 * @param out_variant Receives active variant index (0..3).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if not found.
 */
proteus_status_t proteus_morph_get_active_variant(const proteus_morph_engine_t *engine,
                                                  uint32_t fn_id,
                                                  uint32_t *out_variant);

/**
 * @brief Returns the monotonic global rotation count completed by the engine.
 *
 * @param engine Engine handle (returns 0 if NULL or uninitialized).
 */
uint64_t proteus_morph_rotation_count(const proteus_morph_engine_t *engine);

/**
 * @brief Returns the 64B-aligned ENDBR64+INT3 RX trampoline entry point for
 *        @p fn_id so callers traverse the BTR-isolated cache line.
 *
 * @param engine Initialized engine handle.
 * @param fn_id  Compiler-assigned polymorphic function ID.
 * @return Trampoline RX address on success, or NULL if not found.
 */
void *proteus_morph_dispatch(const proteus_morph_engine_t *engine, uint32_t fn_id);

/**
 * @brief Applies a Branch Target Reuse (BTR) speculation barrier: optional
 *        one-time per-thread prctl(PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE)
 *        kernel-managed IBPB hardening plus an immediate LFENCE.
 *
 * @param enable_thread_ibpb If true, requests kernel indirect-branch mitigation.
 * @return PROTEUS_OK on success (or PROTEUS_ERR_UNSUPPORTED if prctl is denied).
 */
proteus_status_t proteus_morph_btr_barrier(bool enable_thread_ibpb);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_MORPH_H */
