/**
 * @file pmu_immune.c
 * @brief Layer 3 Adversarial PMU Immune Trigger (EWMA Anomaly Detector).
 */

#include "proteus/uapi/pmu_telemetry_types.h"

#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <errno.h>
#include <linux/perf_event.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int proteus_pmu_open_counter(uint32_t type, uint64_t config)
{
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type           = type;
    attr.size           = (uint32_t)sizeof(attr);
    attr.config         = config;
    attr.exclude_kernel = 1U;
    attr.exclude_hv     = 1U;
    attr.inherit        = 1U;

    long fd = syscall(__NR_perf_event_open,
                      &attr,
                      (pid_t)0,
                      -1,
                      -1,
                      (unsigned long)PERF_FLAG_FD_CLOEXEC);
    if (fd < 0L) {
        return -1;
    }
    return (int)fd;
}

static uint64_t proteus_pmu_read_rusage_minflt(void)
{
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0ULL;
    }
    return (ru.ru_minflt > 0L) ? (uint64_t)ru.ru_minflt : 0ULL;
}

proteus_status_t proteus_pmu_default_config(proteus_pmu_config_t *cfg)
{
    if (cfg == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    memset(cfg, 0, sizeof(*cfg));
    cfg->window_ms           = PROTEUS_PMU_DEFAULT_WINDOW_MS;
    cfg->warmup_samples      = PROTEUS_PMU_DEFAULT_WARMUP;
    cfg->cooldown_windows    = 5U;
    cfg->default_cadence_us  = PROTEUS_PMU_DEFAULT_CADENCE_US;
    cfg->collapse_cadence_us = PROTEUS_PMU_COLLAPSE_CADENCE_US;
    cfg->llc_spike_mult      = 3.0;
    cfg->branch_spike_mult   = 3.0;
    cfg->fault_spike_mult    = 4.0;
    cfg->min_delta_floor     = 64ULL;
    return PROTEUS_OK;
}

proteus_status_t proteus_pmu_init(proteus_pmu_detector_t     *det,
                                  const proteus_pmu_config_t *cfg)
{
    if (det == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    memset(det, 0, sizeof(*det));
    det->fd_llc    = -1;
    det->fd_branch = -1;
    det->fd_faults = -1;

    if (cfg != NULL) {
        det->cfg = *cfg;
    } else {
        (void)proteus_pmu_default_config(&det->cfg);
    }

    if (det->cfg.default_cadence_us < PROTEUS_MORPH_MIN_CADENCE_US ||
        det->cfg.collapse_cadence_us < PROTEUS_MORPH_MIN_CADENCE_US ||
        det->cfg.llc_spike_mult <= 1.0 ||
        det->cfg.branch_spike_mult <= 1.0 ||
        det->cfg.fault_spike_mult <= 1.0) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_init(&det->lock, NULL) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    det->fd_llc = proteus_pmu_open_counter((uint32_t)PERF_TYPE_HARDWARE,
                                           (uint64_t)PERF_COUNT_HW_CACHE_MISSES);
    det->fd_branch = proteus_pmu_open_counter((uint32_t)PERF_TYPE_HARDWARE,
                                              (uint64_t)PERF_COUNT_HW_BRANCH_MISSES);
    det->fd_faults = proteus_pmu_open_counter((uint32_t)PERF_TYPE_SOFTWARE,
                                              (uint64_t)PERF_COUNT_SW_PAGE_FAULTS_MIN);

    if (det->fd_llc >= 0 && det->fd_branch >= 0) {
        det->hw_pmu_available = true;
        det->sw_fallback      = false;
        det->state            = PROTEUS_PMU_STATE_BASELINE;
    } else {
        det->hw_pmu_available = false;
        det->sw_fallback      = true;
        det->state            = PROTEUS_PMU_STATE_DEGRADED_SW;
        det->prev_faults      = proteus_pmu_read_rusage_minflt();
    }

    det->current_cadence_us = det->cfg.default_cadence_us;
    det->initialized        = true;

    PROTEUS_TRACE(proteus_rdpkru(),
                  0U,
                  0ULL,
                  0U,
                  "pmu_init hw=%d sw_fallback=%d cadence_us=%u",
                  det->hw_pmu_available ? 1 : 0,
                  det->sw_fallback ? 1 : 0,
                  det->current_cadence_us);
    return PROTEUS_OK;
}

proteus_status_t proteus_pmu_destroy(proteus_pmu_detector_t *det)
{
    if (det == NULL || !det->initialized) {
        return PROTEUS_OK;
    }

    if (pthread_mutex_lock(&det->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    if (det->fd_llc >= 0) {
        close(det->fd_llc);
        det->fd_llc = -1;
    }
    if (det->fd_branch >= 0) {
        close(det->fd_branch);
        det->fd_branch = -1;
    }
    if (det->fd_faults >= 0) {
        close(det->fd_faults);
        det->fd_faults = -1;
    }

    det->initialized = false;
    (void)pthread_mutex_unlock(&det->lock);
    (void)pthread_mutex_destroy(&det->lock);
    explicit_bzero(det, sizeof(*det));
    return PROTEUS_OK;
}

static uint64_t proteus_pmu_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        return 0ULL;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static uint64_t proteus_pmu_read_fd(int fd, uint64_t fallback_val)
{
    if (fd < 0) {
        return fallback_val;
    }
    uint64_t val = 0ULL;
    ssize_t n    = read(fd, &val, sizeof(val));
    if (n != (ssize_t)sizeof(val)) {
        return fallback_val;
    }
    return val;
}

static double proteus_pmu_max3(double a, double b, double c)
{
    double m = (a > b) ? a : b;
    return (m > c) ? m : c;
}

static void proteus_pmu_process_deltas_locked(proteus_pmu_detector_t *det,
                                              proteus_morph_engine_t *engine,
                                              uint64_t                d_llc,
                                              uint64_t                d_branch,
                                              uint64_t                d_faults,
                                              proteus_pmu_sample_t   *out_sample)
{
    const uint64_t floor_v = det->cfg.min_delta_floor;
    bool anomaly           = false;
    double score           = 0.0;

    if (det->sample_count == 0ULL) {
        det->ewma_llc    = (double)d_llc;
        det->ewma_branch = (double)d_branch;
        det->ewma_faults = (double)d_faults;
    } else {
        const double base_llc    = (det->ewma_llc > 1.0) ? det->ewma_llc : 1.0;
        const double base_branch = (det->ewma_branch > 1.0) ? det->ewma_branch : 1.0;
        const double base_faults = (det->ewma_faults > 1.0) ? det->ewma_faults : 1.0;

        const double r_llc    = (double)d_llc / base_llc;
        const double r_branch = (double)d_branch / base_branch;
        const double r_faults = (double)d_faults / base_faults;
        score                 = proteus_pmu_max3(r_llc, r_branch, r_faults);

        if (det->sample_count >= (uint64_t)det->cfg.warmup_samples) {
            bool hit_llc    = (d_llc >= floor_v) && (r_llc > det->cfg.llc_spike_mult);
            bool hit_branch = (d_branch >= floor_v) && (r_branch > det->cfg.branch_spike_mult);
            bool hit_faults = (d_faults >= floor_v) && (r_faults > det->cfg.fault_spike_mult);
            anomaly         = hit_llc || hit_branch || hit_faults;
        }

        if (!anomaly) {
            det->ewma_llc    = (0.875 * det->ewma_llc) + (0.125 * (double)d_llc);
            det->ewma_branch = (0.875 * det->ewma_branch) + (0.125 * (double)d_branch);
            det->ewma_faults = (0.875 * det->ewma_faults) + (0.125 * (double)d_faults);
        }
    }

    det->sample_count++;

    if (anomaly) {
        det->quiet_streak = 0U;
        if (det->current_cadence_us != det->cfg.collapse_cadence_us) {
            det->current_cadence_us = det->cfg.collapse_cadence_us;
            det->state              = PROTEUS_PMU_STATE_ALERT_COLLAPSED;
            det->collapse_count++;
            if (engine != NULL) {
                (void)proteus_morph_set_cadence_us(engine, det->current_cadence_us);
            }
            PROTEUS_TRACE(proteus_rdpkru(),
                          0U,
                          0ULL,
                          0U,
                          "pmu_collapse cadence_us=%u score=%.2f collapses=%" PRIu64,
                          det->current_cadence_us,
                          score,
                          det->collapse_count);
        }
    } else if (det->state == PROTEUS_PMU_STATE_ALERT_COLLAPSED) {
        det->quiet_streak++;
        if (det->quiet_streak >= det->cfg.cooldown_windows) {
            det->current_cadence_us = det->cfg.default_cadence_us;
            det->state = det->hw_pmu_available ? PROTEUS_PMU_STATE_BASELINE
                                               : PROTEUS_PMU_STATE_DEGRADED_SW;
            det->quiet_streak = 0U;
            det->restore_count++;
            if (engine != NULL) {
                (void)proteus_morph_set_cadence_us(engine, det->current_cadence_us);
            }
            PROTEUS_TRACE(proteus_rdpkru(),
                          0U,
                          0ULL,
                          0U,
                          "pmu_restore cadence_us=%u restores=%" PRIu64,
                          det->current_cadence_us,
                          det->restore_count);
        }
    }

    if (out_sample != NULL) {
        out_sample->llc_misses        = d_llc;
        out_sample->branch_misses     = d_branch;
        out_sample->minor_faults      = d_faults;
        out_sample->timestamp_ns      = proteus_pmu_monotonic_ns();
        out_sample->ewma_score        = score;
        out_sample->anomaly_triggered = anomaly;
    }
}

proteus_status_t proteus_pmu_poll(proteus_pmu_detector_t *det,
                                  proteus_morph_engine_t *engine,
                                  proteus_pmu_sample_t   *out_sample)
{
    if (det == NULL || !det->initialized) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&det->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    uint64_t cur_llc    = proteus_pmu_read_fd(det->fd_llc, det->prev_llc);
    uint64_t cur_branch = proteus_pmu_read_fd(det->fd_branch, det->prev_branch);
    uint64_t cur_faults = (det->fd_faults >= 0)
                              ? proteus_pmu_read_fd(det->fd_faults, det->prev_faults)
                              : proteus_pmu_read_rusage_minflt();

    uint64_t d_llc    = (cur_llc >= det->prev_llc) ? (cur_llc - det->prev_llc) : 0ULL;
    uint64_t d_branch = (cur_branch >= det->prev_branch) ? (cur_branch - det->prev_branch) : 0ULL;
    uint64_t d_faults = (cur_faults >= det->prev_faults) ? (cur_faults - det->prev_faults) : 0ULL;

    det->prev_llc    = cur_llc;
    det->prev_branch = cur_branch;
    det->prev_faults = cur_faults;

    proteus_pmu_process_deltas_locked(det, engine, d_llc, d_branch, d_faults, out_sample);

    (void)pthread_mutex_unlock(&det->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_pmu_inject_synthetic_spike(
    proteus_pmu_detector_t *det,
    proteus_morph_engine_t *engine,
    uint64_t                llc_misses,
    uint64_t                branch_misses,
    uint64_t                minor_faults,
    proteus_pmu_sample_t   *out_sample)
{
    if (det == NULL || !det->initialized) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&det->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    proteus_pmu_process_deltas_locked(
        det, engine, llc_misses, branch_misses, minor_faults, out_sample);

    (void)pthread_mutex_unlock(&det->lock);
    return PROTEUS_OK;
}
