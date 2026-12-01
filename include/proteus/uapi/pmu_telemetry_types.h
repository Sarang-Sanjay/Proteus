#ifndef PROTEUS_UAPI_PMU_TELEMETRY_TYPES_H
#define PROTEUS_UAPI_PMU_TELEMETRY_TYPES_H

/**
 * @file pmu_telemetry_types.h
 * @brief Layer 3 Adversarial PMU Immune Trigger & Mirage Daemon ABI.
 */

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#include "proteus/causal_taint.h"
#include "proteus/morph.h"
#include "proteus/proteus_abi.h"
#include "proteus/uapi/bpf_mirage_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Default Shadow Reality polymorphic rotation cadence (microseconds). */
#define PROTEUS_PMU_DEFAULT_CADENCE_US 5000U

/** Collapsed polymorphic rotation cadence under active PMU probing (us). */
#define PROTEUS_PMU_COLLAPSE_CADENCE_US 100U

/** Default PMU polling window in milliseconds. */
#define PROTEUS_PMU_DEFAULT_WINDOW_MS 20U

/** Default EWMA warmup sample count before anomaly triggers arm. */
#define PROTEUS_PMU_DEFAULT_WARMUP 5U

/**
 * @brief Operating state of the Layer 3 PMU Immune Trigger.
 */
typedef enum proteus_pmu_state {
    PROTEUS_PMU_STATE_BASELINE        = 0, /**< Normal cadence (5000 us) */
    PROTEUS_PMU_STATE_ALERT_COLLAPSED = 1, /**< Probe detected: cadence collapsed (100 us) */
    PROTEUS_PMU_STATE_DEGRADED_SW     = 2  /**< Hardware PMU unavailable: SW fallback active */
} proteus_pmu_state_t;

/**
 * @brief Configuration parameters for EWMA-based PMU anomaly detection.
 */
typedef struct proteus_pmu_config {
    uint32_t window_ms;           /**< Sampling window duration (ms) */
    uint32_t warmup_samples;      /**< Warmup windows before alerting */
    uint32_t cooldown_windows;    /**< Quiet windows required to restore 5000 us */
    uint32_t default_cadence_us;  /**< Baseline rotation cadence (default 5000 us) */
    uint32_t collapse_cadence_us; /**< Collapsed rotation cadence (default 100 us) */
    double   llc_spike_mult;      /**< LLC miss delta / EWMA trigger ratio */
    double   branch_spike_mult;   /**< Branch mispredict delta / EWMA trigger ratio */
    double   fault_spike_mult;    /**< Minor page-fault delta / EWMA trigger ratio */
    uint64_t min_delta_floor;     /**< Minimum event delta floor to suppress noise */
} proteus_pmu_config_t;

/**
 * @brief Single PMU sampling window observation and EWMA telemetry.
 */
typedef struct proteus_pmu_sample {
    uint64_t llc_misses;        /**< Delta LLC / cache misses in window */
    uint64_t branch_misses;     /**< Delta branch mispredictions in window */
    uint64_t minor_faults;      /**< Delta minor page faults in window */
    uint64_t timestamp_ns;      /**< Monotonic sample timestamp (ns) */
    double   ewma_score;        /**< Combined normalized anomaly score */
    bool     anomaly_triggered; /**< True if sample tripped spike threshold */
} proteus_pmu_sample_t;

/**
 * @brief Layer 3 PMU Immune Trigger detector state.
 */
typedef struct proteus_pmu_detector {
    proteus_pmu_config_t cfg;
    proteus_pmu_state_t  state;
    int                  fd_llc;
    int                  fd_branch;
    int                  fd_faults;
    bool                 hw_pmu_available;
    bool                 sw_fallback;
    bool                 initialized;
    uint64_t             prev_llc;
    uint64_t             prev_branch;
    uint64_t             prev_faults;
    double               ewma_llc;
    double               ewma_branch;
    double               ewma_faults;
    uint64_t             sample_count;
    uint32_t             quiet_streak;
    uint32_t             current_cadence_us;
    uint64_t             collapse_count;
    uint64_t             restore_count;
    pthread_mutex_t      lock;
} proteus_pmu_detector_t;

/** Maximum entries in the user-space fallback shadow PID table. */
#define PROTEUS_DAEMON_FALLBACK_PIDS_MAX 64U

/** Capacity of the user-space fallback Ghost Commit Queue ring buffer. */
#define PROTEUS_DAEMON_GHOST_RING_CAP 256U

/* Forward declarations for libbpf / generated BPF skeleton types. */
struct proteus_mirage_bpf;
struct ring_buffer;

/**
 * @brief Callback invoked for each consumed Ghost Commit Queue event.
 */
typedef void (*proteus_ghost_event_cb_t)(const proteus_ghost_event_t *event,
                                         void                        *user_data);

/**
 * @brief Combined Layer 4 BPF Mirage + Layer 3 PMU Daemon statistics.
 */
typedef struct proteus_daemon_stats {
    proteus_mirage_stats_t mirage;
    uint64_t               ghost_events_consumed;
    uint64_t               mac_verified;
    uint64_t               mac_rejected;
    uint64_t               pmu_collapses;
    uint64_t               pmu_restores;
    bool                   bpf_attached;
    bool                   fallback_active;
} proteus_daemon_stats_t;

/**
 * @brief Layer 4 Syscall Mirage & Layer 3 PMU Immune Daemon handle.
 */
typedef struct proteus_daemon {
    struct proteus_mirage_bpf *skel;
    struct ring_buffer        *rb;
    proteus_pmu_detector_t     pmu;
    proteus_morph_engine_t    *morph_engine;
    proteus_causal_ctx_t      *causal_ctx;
    proteus_ghost_event_cb_t   event_cb;
    void                      *event_cb_ctx;
    bool                       bpf_attached;
    bool                       fallback_mode;
    bool                       initialized;
    bool                       worker_running;
    bool                       stop_requested;
    pthread_t                  worker_thread;
    pthread_mutex_t            lock;
    proteus_daemon_stats_t     stats;
    uint32_t                   fallback_tgids[PROTEUS_DAEMON_FALLBACK_PIDS_MAX];
    proteus_shadow_pid_cfg_t   fallback_cfgs[PROTEUS_DAEMON_FALLBACK_PIDS_MAX];
    bool                       fallback_used[PROTEUS_DAEMON_FALLBACK_PIDS_MAX];
    proteus_ghost_event_t      fallback_ring[PROTEUS_DAEMON_GHOST_RING_CAP];
    uint32_t                   fallback_ring_head;
    uint32_t                   fallback_ring_tail;
    uint32_t                   fallback_ring_count;
    uint64_t                   next_seq;
} proteus_daemon_t;

/**
 * @brief Populate `cfg` with default Layer 3 PMU Immune Trigger thresholds.
 */
proteus_status_t proteus_pmu_default_config(proteus_pmu_config_t *cfg);

/**
 * @brief Initialize PMU Immune Trigger counters (`perf_event_open` with SW fallback).
 */
proteus_status_t proteus_pmu_init(proteus_pmu_detector_t     *det,
                                  const proteus_pmu_config_t *cfg);

/**
 * @brief Destroy PMU Immune Trigger and close all `perf_event` file descriptors.
 */
proteus_status_t proteus_pmu_destroy(proteus_pmu_detector_t *det);

/**
 * @brief Poll PMU counters, update EWMA, and drive `engine` cadence collapse/restore.
 */
proteus_status_t proteus_pmu_poll(proteus_pmu_detector_t *det,
                                  proteus_morph_engine_t *engine,
                                  proteus_pmu_sample_t   *out_sample);

/**
 * @brief Inject a synthetic PMU delta sample for deterministic anomaly testing.
 */
proteus_status_t proteus_pmu_inject_synthetic_spike(
    proteus_pmu_detector_t *det,
    proteus_morph_engine_t *engine,
    uint64_t                llc_misses,
    uint64_t                branch_misses,
    uint64_t                minor_faults,
    proteus_pmu_sample_t   *out_sample);

/**
 * @brief Initialize `proteus_daemon_t`, attaching BPF LSM when privileged or
 *        entering deterministic User-Space Mirage Fallback Mode on `-EPERM`.
 */
proteus_status_t proteus_daemon_init(proteus_daemon_t           *daemon,
                                     proteus_morph_engine_t     *morph_engine,
                                     proteus_causal_ctx_t       *causal_ctx,
                                     const proteus_pmu_config_t *pmu_cfg);

/**
 * @brief Stop daemon worker (if running), detach BPF skeleton, and release resources.
 */
proteus_status_t proteus_daemon_destroy(proteus_daemon_t *daemon);

/**
 * @brief Register a consumer callback for Ghost Commit Queue events.
 */
proteus_status_t proteus_daemon_set_event_callback(proteus_daemon_t         *daemon,
                                                   proteus_ghost_event_cb_t  cb,
                                                   void                     *user_data);

/**
 * @brief Register or update a TGID in the Shadow/Quarantine containment table.
 */
proteus_status_t proteus_daemon_register_shadow_pid(
    proteus_daemon_t               *daemon,
    uint32_t                        tgid,
    const proteus_shadow_pid_cfg_t *cfg);

/**
 * @brief Remove a TGID from the Shadow/Quarantine containment table.
 */
proteus_status_t proteus_daemon_unregister_shadow_pid(proteus_daemon_t *daemon,
                                                      uint32_t          tgid);

/**
 * @brief Look up a TGID's containment configuration.
 */
proteus_status_t proteus_daemon_lookup_shadow_pid(
    proteus_daemon_t         *daemon,
    uint32_t                  tgid,
    proteus_shadow_pid_cfg_t *out_cfg);

/**
 * @brief Enqueue a Ghost Commit Queue event in User-Space Fallback Mode.
 */
proteus_status_t proteus_daemon_emit_fallback_event(
    proteus_daemon_t            *daemon,
    const proteus_ghost_event_t *event);

/**
 * @brief Poll BPF `ring_buffer` (or fallback queue) and dispatch Ghost events.
 */
proteus_status_t proteus_daemon_poll_ghost_ring(proteus_daemon_t *daemon,
                                                int               timeout_ms,
                                                uint32_t         *out_consumed);

/**
 * @brief Snapshot aggregated BPF per-CPU stats and daemon counters.
 */
proteus_status_t proteus_daemon_get_stats(proteus_daemon_t       *daemon,
                                          proteus_daemon_stats_t *out_stats);

/**
 * @brief Start background worker polling Ghost ring and PMU Immune Trigger.
 */
proteus_status_t proteus_daemon_start_worker(proteus_daemon_t *daemon);

/**
 * @brief Stop background worker thread cleanly.
 */
proteus_status_t proteus_daemon_stop_worker(proteus_daemon_t *daemon);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_UAPI_PMU_TELEMETRY_TYPES_H */
