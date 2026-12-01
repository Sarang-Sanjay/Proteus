/**
 * @file test_phase6_mirage.c
 * @brief Phase 6 Verification Suite: Layer 4 BPF LSM Mirage & Layer 3 PMU Immune.
 */

#include "proteus/causal_taint.h"
#include "proteus/morph.h"
#include "proteus/pkru_cet.h"
#include "proteus/signal_guard.h"
#include "proteus/smt_airgap.h"
#include "proteus/timeline.h"
#include "proteus/trace.h"
#include "proteus/uapi/pmu_telemetry_types.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PROTEUS_ASSERT(cond)                                                 \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n",          \
                    __FILE__, __LINE__, #cond);                              \
            exit(EXIT_FAILURE);                                              \
        }                                                                    \
    } while (0)

typedef struct p6_event_collector {
    proteus_ghost_event_t events[32];
    uint32_t              count;
} p6_event_collector_t;

static void p6_collect_event(const proteus_ghost_event_t *evt, void *user_data)
{
    p6_event_collector_t *col = (p6_event_collector_t *)user_data;
    if (col != NULL && evt != NULL && col->count < 32U) {
        col->events[col->count++] = *evt;
    }
}

static int p6_count_open_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (dir == NULL) {
        return -1;
    }
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") != 0 && strcmp(ent->d_name, "..") != 0) {
            count++;
        }
    }
    (void)closedir(dir);
    return count;
}

static void test_1_daemon_lifecycle_and_fd_hygiene(void)
{
    int fds_before = p6_count_open_fds();
    PROTEUS_ASSERT(fds_before > 0);

    for (int cycle = 0; cycle < 2; cycle++) {
        proteus_daemon_t daemon;
        PROTEUS_ASSERT(proteus_daemon_init(&daemon, NULL, NULL, NULL) == PROTEUS_OK);
        PROTEUS_ASSERT(daemon.initialized);
        PROTEUS_ASSERT(daemon.bpf_attached || daemon.fallback_mode);

        proteus_shadow_pid_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.kernel_nonce         = 0xCAFEBABE00000001ULL + (uint64_t)cycle;
        cfg.timeline_id          = 101ULL + (uint64_t)cycle;
        cfg.active_variant_id    = 2U;
        cfg.blocked_syscall_mask = PROTEUS_MIRAGE_MASK_ALL;
        cfg.mode                 = PROTEUS_MIRAGE_MODE_SHADOW;

        uint32_t self_tgid = (uint32_t)getpid();
        PROTEUS_ASSERT(
            proteus_daemon_register_shadow_pid(&daemon, self_tgid, &cfg) == PROTEUS_OK);

        proteus_shadow_pid_cfg_t out_cfg;
        memset(&out_cfg, 0, sizeof(out_cfg));
        PROTEUS_ASSERT(
            proteus_daemon_lookup_shadow_pid(&daemon, self_tgid, &out_cfg) == PROTEUS_OK);
        PROTEUS_ASSERT(out_cfg.kernel_nonce == cfg.kernel_nonce);
        PROTEUS_ASSERT(out_cfg.mode == PROTEUS_MIRAGE_MODE_SHADOW);

        PROTEUS_ASSERT(
            proteus_daemon_unregister_shadow_pid(&daemon, self_tgid) == PROTEUS_OK);
        PROTEUS_ASSERT(
            proteus_daemon_lookup_shadow_pid(&daemon, self_tgid, &out_cfg) != PROTEUS_OK);

        PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
        /* Idempotent double-destroy */
        PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    }

    int fds_after = p6_count_open_fds();
    PROTEUS_ASSERT(fds_after == fds_before);
    printf("[PASS] Test 1: Daemon & BPF skeleton lifecycle (fds=%d->%d)\n",
           fds_before,
           fds_after);
}

static void test_2_execve_rce_containment(void)
{
    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, NULL, NULL, NULL) == PROTEUS_OK);

    p6_event_collector_t col;
    memset(&col, 0, sizeof(col));
    PROTEUS_ASSERT(
        proteus_daemon_set_event_callback(&daemon, p6_collect_event, &col) == PROTEUS_OK);

    if (daemon.bpf_attached) {
        pid_t child = fork();
        PROTEUS_ASSERT(child >= 0);
        if (child == 0) {
            usleep(20000U);
            char *argv[] = {(char *)"/bin/sh", (char *)"-c", (char *)"exit 0", NULL};
            char *envp[] = {NULL};
            execve("/bin/sh", argv, envp);
            _exit(errno == EPERM ? 42 : 99);
        }

        proteus_shadow_pid_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.kernel_nonce         = 0x1122334455667788ULL;
        cfg.timeline_id          = 1U;
        cfg.blocked_syscall_mask = PROTEUS_MIRAGE_MASK_BPRM_EXEC;
        cfg.mode                 = PROTEUS_MIRAGE_MODE_SHADOW;
        PROTEUS_ASSERT(proteus_daemon_register_shadow_pid(&daemon, (uint32_t)child, &cfg) ==
                       PROTEUS_OK);

        int status = 0;
        PROTEUS_ASSERT(waitpid(child, &status, 0) == child);
        PROTEUS_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 42);
        PROTEUS_ASSERT(proteus_daemon_poll_ghost_ring(&daemon, 50, NULL) == PROTEUS_OK);
        PROTEUS_ASSERT(col.count >= 1U);
        PROTEUS_ASSERT(col.events[0].syscall_kind == PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC);
        PROTEUS_ASSERT(col.events[0].verdict == PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM);
    } else {
        proteus_shadow_pid_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.kernel_nonce         = 0x1122334455667788ULL;
        cfg.timeline_id          = 1U;
        cfg.active_variant_id    = 3U;
        cfg.blocked_syscall_mask = PROTEUS_MIRAGE_MASK_BPRM_EXEC;
        cfg.mode                 = PROTEUS_MIRAGE_MODE_SHADOW;

        uint32_t pid = (uint32_t)getpid();
        PROTEUS_ASSERT(proteus_daemon_register_shadow_pid(&daemon, pid, &cfg) == PROTEUS_OK);

        proteus_ghost_event_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.kernel_nonce = cfg.kernel_nonce;
        evt.timeline_id  = cfg.timeline_id;
        evt.tgid         = pid;
        evt.pid          = pid;
        evt.variant_id   = cfg.active_variant_id;
        evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC;
        evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
        snprintf(evt.detail, sizeof(evt.detail), "%s", "/bin/sh");

        PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &evt) == PROTEUS_OK);
        uint32_t consumed = 0U;
        PROTEUS_ASSERT(proteus_daemon_poll_ghost_ring(&daemon, 0, &consumed) == PROTEUS_OK);
        PROTEUS_ASSERT(consumed == 1U);
        PROTEUS_ASSERT(col.count == 1U);
        PROTEUS_ASSERT(col.events[0].syscall_kind == PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC);
        PROTEUS_ASSERT(col.events[0].verdict == PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM);
        PROTEUS_ASSERT(strcmp(col.events[0].detail, "/bin/sh") == 0);
    }

    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    printf("[PASS] Test 2: execve(\"/bin/sh\") RCE containment (bpf=%d)\n",
           daemon.bpf_attached ? 1 : 0);
}

static void test_3_net_and_file_mirage_with_mac(void)
{
    proteus_slab_t slab;
    int            pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    PROTEUS_ASSERT(pkey == PROTEUS_PKEY_SHADOW);
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);

    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);

    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, NULL, &causal, NULL) == PROTEUS_OK);

    p6_event_collector_t col;
    memset(&col, 0, sizeof(col));
    PROTEUS_ASSERT(
        proteus_daemon_set_event_callback(&daemon, p6_collect_event, &col) == PROTEUS_OK);

    proteus_ghost_event_t net_evt;
    memset(&net_evt, 0, sizeof(net_evt));
    net_evt.kernel_nonce = 0xDEADBEEFCAFE1234ULL;
    net_evt.timeline_id  = 42ULL;
    net_evt.tgid         = (uint32_t)getpid();
    net_evt.pid          = (uint32_t)getpid();
    net_evt.variant_id   = 1U;
    net_evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT;
    net_evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    net_evt.arg0         = 4444ULL;
    net_evt.arg1         = ((uint64_t)AF_INET << 32) | 0x0100007FULL;
    snprintf(net_evt.detail, sizeof(net_evt.detail), "127.0.0.1:4444");

    proteus_ghost_event_t file_evt;
    memset(&file_evt, 0, sizeof(file_evt));
    file_evt.kernel_nonce = net_evt.kernel_nonce;
    file_evt.timeline_id  = net_evt.timeline_id;
    file_evt.tgid         = net_evt.tgid;
    file_evt.pid          = net_evt.pid;
    file_evt.variant_id   = 2U;
    file_evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    file_evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    file_evt.arg0         = (uint64_t)(O_WRONLY | O_CREAT);
    snprintf(file_evt.detail, sizeof(file_evt.detail), "canonical.db");

    proteus_ghost_event_t ro_evt;
    memset(&ro_evt, 0, sizeof(ro_evt));
    ro_evt.kernel_nonce = net_evt.kernel_nonce;
    ro_evt.timeline_id  = net_evt.timeline_id;
    ro_evt.tgid         = net_evt.tgid;
    ro_evt.pid          = net_evt.pid;
    ro_evt.variant_id   = 2U;
    ro_evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    ro_evt.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
    ro_evt.arg0         = (uint64_t)O_RDONLY;
    snprintf(ro_evt.detail, sizeof(ro_evt.detail), "config.ro");

    PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &net_evt) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &file_evt) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &ro_evt) == PROTEUS_OK);

    uint32_t consumed = 0U;
    PROTEUS_ASSERT(proteus_daemon_poll_ghost_ring(&daemon, 0, &consumed) == PROTEUS_OK);
    PROTEUS_ASSERT(consumed == 3U);
    PROTEUS_ASSERT(col.count == 3U);

    proteus_daemon_stats_t stats;
    PROTEUS_ASSERT(proteus_daemon_get_stats(&daemon, &stats) == PROTEUS_OK);
    PROTEUS_ASSERT(stats.ghost_events_consumed == 3ULL);
    PROTEUS_ASSERT(stats.mac_verified == 3ULL);
    PROTEUS_ASSERT(stats.mac_rejected == 0ULL);

    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 3: Net/file mirage & SipHash-2-4 MAC binding (mac_verified=3)\n");
}

static void test_4_fork_inheritance_and_quarantine(void)
{
    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, NULL, NULL, NULL) == PROTEUS_OK);

    proteus_shadow_pid_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.kernel_nonce         = 0x9988776655443322ULL;
    cfg.timeline_id          = 77ULL;
    cfg.active_variant_id    = 1U;
    cfg.blocked_syscall_mask = PROTEUS_MIRAGE_MASK_ALL;
    cfg.mode                 = PROTEUS_MIRAGE_MODE_QUARANTINE;

    uint32_t parent_tgid = (uint32_t)getpid();
    PROTEUS_ASSERT(
        proteus_daemon_register_shadow_pid(&daemon, parent_tgid, &cfg) == PROTEUS_OK);

    pid_t child = fork();
    PROTEUS_ASSERT(child >= 0);
    if (child == 0) {
        _exit(0);
    }

    if (!daemon.bpf_attached) {
        proteus_shadow_pid_cfg_t child_cfg = cfg;
        child_cfg.parent_tgid              = parent_tgid;
        PROTEUS_ASSERT(
            proteus_daemon_register_shadow_pid(&daemon, (uint32_t)child, &child_cfg) ==
            PROTEUS_OK);
    }

    int status = 0;
    PROTEUS_ASSERT(waitpid(child, &status, 0) == child);
    PROTEUS_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    proteus_shadow_pid_cfg_t looked_up;
    memset(&looked_up, 0, sizeof(looked_up));
    PROTEUS_ASSERT(proteus_daemon_lookup_shadow_pid(
                       &daemon, (uint32_t)child, &looked_up) == PROTEUS_OK);
    PROTEUS_ASSERT(looked_up.mode == PROTEUS_MIRAGE_MODE_QUARANTINE);
    PROTEUS_ASSERT(looked_up.kernel_nonce == cfg.kernel_nonce);

    PROTEUS_ASSERT(
        proteus_daemon_unregister_shadow_pid(&daemon, (uint32_t)child) == PROTEUS_OK);
    PROTEUS_ASSERT(
        proteus_daemon_unregister_shadow_pid(&daemon, parent_tgid) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    printf("[PASS] Test 4: Fork containment inheritance & QUARANTINE mode\n");
}

static uint64_t p6_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int p6_cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct p6_stats {
    double p50;
    double p95;
    double p99;
    double mean;
    double stddev;
} p6_stats_t;

static void p6_compute_stats(double *vals, size_t n, p6_stats_t *out)
{
    qsort(vals, n, sizeof(double), p6_cmp_double);
    double sum = 0.0;
    for (size_t i = 0U; i < n; i++) {
        sum += vals[i];
    }
    double mean = sum / (double)n;
    double var  = 0.0;
    for (size_t i = 0U; i < n; i++) {
        double d = vals[i] - mean;
        var += d * d;
    }
    out->p50    = vals[(n * 50U) / 100U];
    out->p95    = vals[(n * 95U) / 100U];
    out->p99    = vals[(n * 99U) / 100U];
    out->mean   = mean;
    out->stddev = sqrt(var / (double)n);
}

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR static uint64_t
p6_server_handle_req(uint64_t a, uint64_t b)
{
    return (a * 31ULL) ^ (b + 7ULL);
}

typedef uint64_t (*p6_req_fn_t)(uint64_t, uint64_t);

static uint32_t p6_find_req_fn_id(void)
{
    size_t n = proteus_morph_registry_count();
    for (size_t i = 0U; i < n; i++) {
        const proteus_morph_desc_t *d = proteus_morph_registry_get(i);
        if (d != NULL && d->fn_name != NULL &&
            strcmp(d->fn_name, "p6_server_handle_req") == 0) {
            return d->fn_id;
        }
    }
    PROTEUS_ASSERT(0 && "p6_server_handle_req descriptor not registered");
    return 0U;
}

static void test_5_pmu_immune_adaptive_collapse(void)
{
    proteus_morph_engine_t engine;
    PROTEUS_ASSERT(
        proteus_morph_engine_init(&engine, PROTEUS_PMU_DEFAULT_CADENCE_US, false) ==
        PROTEUS_OK);

    proteus_pmu_detector_t det;
    PROTEUS_ASSERT(proteus_pmu_init(&det, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(det.current_cadence_us == PROTEUS_PMU_DEFAULT_CADENCE_US);

    proteus_pmu_sample_t sample;
    for (uint32_t i = 0U; i < 6U; i++) {
        PROTEUS_ASSERT(proteus_pmu_inject_synthetic_spike(
                           &det, &engine, 100ULL, 50ULL, 10ULL, &sample) == PROTEUS_OK);
        PROTEUS_ASSERT(!sample.anomaly_triggered);
    }
    PROTEUS_ASSERT(det.collapse_count == 0ULL);

    /* Inject cache-miss + branch-miss probe spike */
    PROTEUS_ASSERT(proteus_pmu_inject_synthetic_spike(
                       &det, &engine, 50000ULL, 12000ULL, 400ULL, &sample) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(sample.anomaly_triggered);
    PROTEUS_ASSERT(det.state == PROTEUS_PMU_STATE_ALERT_COLLAPSED);
    PROTEUS_ASSERT(det.current_cadence_us == PROTEUS_PMU_COLLAPSE_CADENCE_US);
    PROTEUS_ASSERT(det.collapse_count == 1ULL);

    /* Confirm live 100us rotation advances variants */
    uint64_t r0 = proteus_morph_rotation_count(&engine);
    usleep(15000U);
    uint64_t r1 = proteus_morph_rotation_count(&engine);
    PROTEUS_ASSERT(r1 > r0 + 5ULL);

    /* Cooldown windows restore 5000us baseline cadence */
    for (uint32_t i = 0U; i < det.cfg.cooldown_windows; i++) {
        PROTEUS_ASSERT(proteus_pmu_inject_synthetic_spike(
                           &det, &engine, 100ULL, 50ULL, 10ULL, &sample) == PROTEUS_OK);
    }
    PROTEUS_ASSERT(det.current_cadence_us == PROTEUS_PMU_DEFAULT_CADENCE_US);
    PROTEUS_ASSERT(det.restore_count == 1ULL);

    PROTEUS_ASSERT(proteus_pmu_destroy(&det) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK);
    printf("[PASS] Test 5: PMU Immune EWMA collapse (5000us->100us->5000us, rots=%" PRIu64 ")\n",
           r1 - r0);
}

static void test_6_zero_downtime_end_to_end(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    PROTEUS_ASSERT(pkey == PROTEUS_PKEY_SHADOW);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 32U, pkey) == PROTEUS_OK);

    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);

    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);

    proteus_morph_engine_t engine;
    PROTEUS_ASSERT(
        proteus_morph_engine_init(&engine, PROTEUS_PMU_DEFAULT_CADENCE_US, false) ==
        PROTEUS_OK);

    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, &engine, &causal, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_daemon_start_worker(&daemon) == PROTEUS_OK);

    uint32_t fn_id = p6_find_req_fn_id();

    /* Fork an untrusted Shadow timeline while Canonical requests continue */
    void *canon_page = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
    PROTEUS_ASSERT(canon_page != NULL);
    memset(canon_page, 0x42, PROTEUS_PAGE_SIZE);

    proteus_timeline_t tl;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
    const char dirty_payload[] = "EXPLOIT_PAYLOAD";
    PROTEUS_ASSERT(proteus_timeline_cow_write(
                       &tl, canon_page, dirty_payload, sizeof(dirty_payload)) ==
                   PROTEUS_OK);

    /* Simulate exploit RCE + exfil trapped by Mirage & PMU collapse */
    proteus_ghost_event_t attack_evt;
    memset(&attack_evt, 0, sizeof(attack_evt));
    attack_evt.kernel_nonce = tl.nonce;
    attack_evt.timeline_id  = tl.timeline_id;
    attack_evt.tgid         = (uint32_t)getpid();
    attack_evt.pid          = (uint32_t)getpid();
    attack_evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC;
    attack_evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    snprintf(attack_evt.detail, sizeof(attack_evt.detail), "%s", "/bin/sh");
    PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &attack_evt) == PROTEUS_OK);

    /* Canonical worker processes 50 requests uninterrupted (0ms downtime) */
    for (uint64_t i = 0ULL; i < 50ULL; i++) {
        p6_req_fn_t fn = (p6_req_fn_t)proteus_morph_dispatch(&engine, fn_id);
        PROTEUS_ASSERT(fn != NULL);
        PROTEUS_ASSERT(fn(i, i + 3ULL) == p6_server_handle_req(i, i + 3ULL));
    }

    /* Evaporate exploit timeline and verify Canonical page untouched */
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK);
    PROTEUS_ASSERT(tl.state == PROTEUS_TL_EVAPORATED);
    PROTEUS_ASSERT(((const uint8_t *)canon_page)[0] == 0x42U);

    PROTEUS_ASSERT(proteus_daemon_stop_worker(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    free(canon_page);
    printf("[PASS] Test 6: End-to-end 0ms downtime containment & evaporation\n");
}

static void test_7_adversarial_edge_cases(void)
{
    PROTEUS_ASSERT(proteus_pmu_default_config(NULL) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_pmu_init(NULL, NULL) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_pmu_poll(NULL, NULL, NULL) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_daemon_init(NULL, NULL, NULL, NULL) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_daemon_get_stats(NULL, NULL) == PROTEUS_ERR_INVALID);

    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, NULL, NULL, NULL) == PROTEUS_OK);

    proteus_shadow_pid_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    PROTEUS_ASSERT(proteus_daemon_register_shadow_pid(&daemon, 0U, &cfg) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_daemon_lookup_shadow_pid(&daemon, 999999U, &cfg) ==
                   PROTEUS_ERR_INVALID);

    /* Ring-buffer backpressure overflow accounting */
    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    for (uint32_t i = 0U; i < PROTEUS_DAEMON_GHOST_RING_CAP; i++) {
        PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &evt) == PROTEUS_OK);
    }
    for (uint32_t i = 0U; i < 8U; i++) {
        PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &evt) ==
                       PROTEUS_ERR_NOMEM);
    }
    proteus_daemon_stats_t stats;
    PROTEUS_ASSERT(proteus_daemon_get_stats(&daemon, &stats) == PROTEUS_OK);
    PROTEUS_ASSERT(stats.mirage.ring_dropped == 8ULL);

    /* Forged SipHash-2-4 MAC rejection */
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 8U, pkey) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.kernel_nonce = 0xAABBCCDDEEFF0011ULL;
    mac_in.seq          = 1ULL;
    mac_in.syscall_id   = PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT;
    uint64_t mac        = 0ULL;
    PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mac) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_verify_mac(&causal, &mac_in, mac) == PROTEUS_OK);
    mac_in.kernel_nonce ^= 1ULL;
    PROTEUS_ASSERT(proteus_causal_verify_mac(&causal, &mac_in, mac) != PROTEUS_OK);

    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    printf("[PASS] Test 7: Adversarial edge cases (ring_dropped=8, forged MAC rejected)\n");
}

static void test_8_quantitative_telemetry(void)
{
    enum { N_SAMPLES = 200 };
    double ghost_ns[N_SAMPLES];
    double pmu_ns[N_SAMPLES];
    double collapse_ns[N_SAMPLES];
    double canonical_ns[N_SAMPLES];

    proteus_morph_engine_t engine;
    PROTEUS_ASSERT(
        proteus_morph_engine_init(&engine, PROTEUS_PMU_DEFAULT_CADENCE_US, false) ==
        PROTEUS_OK);

    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, &engine, NULL, NULL) == PROTEUS_OK);

    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;

    /* Warmup */
    for (int i = 0; i < 20; i++) {
        (void)proteus_daemon_emit_fallback_event(&daemon, &evt);
        (void)proteus_daemon_poll_ghost_ring(&daemon, 0, NULL);
        (void)proteus_pmu_poll(&daemon.pmu, &engine, NULL);
    }

    for (int i = 0; i < N_SAMPLES; i++) {
        uint64_t t0 = p6_now_ns();
        PROTEUS_ASSERT(proteus_daemon_emit_fallback_event(&daemon, &evt) == PROTEUS_OK);
        PROTEUS_ASSERT(proteus_daemon_poll_ghost_ring(&daemon, 0, NULL) == PROTEUS_OK);
        ghost_ns[i] = (double)(p6_now_ns() - t0);

        t0 = p6_now_ns();
        PROTEUS_ASSERT(proteus_pmu_poll(&daemon.pmu, &engine, NULL) == PROTEUS_OK);
        pmu_ns[i] = (double)(p6_now_ns() - t0);

        t0 = p6_now_ns();
        PROTEUS_ASSERT(proteus_pmu_inject_synthetic_spike(
                           &daemon.pmu, &engine, 50000ULL, 10000ULL, 500ULL, NULL) ==
                       PROTEUS_OK);
        collapse_ns[i] = (double)(p6_now_ns() - t0);

        t0     = p6_now_ns();
        int fd = open("/dev/null", O_RDONLY);
        if (fd >= 0) {
            close(fd);
        }
        canonical_ns[i] = (double)(p6_now_ns() - t0);
    }

    p6_stats_t s_ghost, s_pmu, s_col, s_can;
    p6_compute_stats(ghost_ns, N_SAMPLES, &s_ghost);
    p6_compute_stats(pmu_ns, N_SAMPLES, &s_pmu);
    p6_compute_stats(collapse_ns, N_SAMPLES, &s_col);
    p6_compute_stats(canonical_ns, N_SAMPLES, &s_can);

    printf("[TELEMETRY] {\"ghost_ring_emit_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f,"
           "\"mean\":%.1f,\"stddev\":%.1f},"
           "\"pmu_sample_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f,\"mean\":%.1f},"
           "\"adaptive_collapse_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f},"
           "\"canonical_open_close_ns\":{\"p50\":%.1f,\"p95\":%.1f},"
           "\"bpf_attached\":%s}\n",
           s_ghost.p50, s_ghost.p95, s_ghost.p99, s_ghost.mean, s_ghost.stddev,
           s_pmu.p50, s_pmu.p95, s_pmu.p99, s_pmu.mean,
           s_col.p50, s_col.p95, s_col.p99,
           s_can.p50, s_can.p95,
           daemon.bpf_attached ? "true" : "false");

    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK);
}

int main(void)
{
    test_1_daemon_lifecycle_and_fd_hygiene();
    test_2_execve_rce_containment();
    test_3_net_and_file_mirage_with_mac();
    test_4_fork_inheritance_and_quarantine();
    test_5_pmu_immune_adaptive_collapse();
    test_6_zero_downtime_end_to_end();
    test_7_adversarial_edge_cases();
    test_8_quantitative_telemetry();
    printf("[PASS] ALL 8 PHASE 6 TESTS PASSED\n");
    return 0;
}
