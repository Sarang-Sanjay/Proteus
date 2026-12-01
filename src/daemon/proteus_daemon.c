/**
 * @file proteus_daemon.c
 * @brief Layer 4 BPF LSM Syscall Mirage & Layer 3 PMU Immune Daemon.
 */

#include "proteus/uapi/pmu_telemetry_types.h"

#include "proteus/pkru_cet.h"
#include "proteus/trace.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Woverlength-strings"
#include "proteus_mirage.skel.h"
#pragma GCC diagnostic pop

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static int proteus_daemon_handle_bpf_event(void *ctx, void *data, size_t size)
{
    proteus_daemon_t *daemon = (proteus_daemon_t *)ctx;
    if (daemon == NULL || data == NULL || size < sizeof(proteus_ghost_event_t)) {
        return 0;
    }

    const proteus_ghost_event_t *evt = (const proteus_ghost_event_t *)data;
    proteus_ghost_event_cb_t cb      = NULL;
    void                    *cb_ctx  = NULL;

    if (pthread_mutex_lock(&daemon->lock) == 0) {
        daemon->stats.ghost_events_consumed++;
        cb     = daemon->event_cb;
        cb_ctx = daemon->event_cb_ctx;
        (void)pthread_mutex_unlock(&daemon->lock);
    }

    if (cb != NULL) {
        cb(evt, cb_ctx);
    }
    return 0;
}

proteus_status_t proteus_daemon_init(proteus_daemon_t           *daemon,
                                     proteus_morph_engine_t     *morph_engine,
                                     proteus_causal_ctx_t       *causal_ctx,
                                     const proteus_pmu_config_t *pmu_cfg)
{
    if (daemon == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    memset(daemon, 0, sizeof(*daemon));
    daemon->morph_engine = morph_engine;
    daemon->causal_ctx   = causal_ctx;
    daemon->next_seq     = 1ULL;

    if (pthread_mutex_init(&daemon->lock, NULL) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    proteus_status_t pmu_rc = proteus_pmu_init(&daemon->pmu, pmu_cfg);
    if (pmu_rc != PROTEUS_OK) {
        (void)pthread_mutex_destroy(&daemon->lock);
        explicit_bzero(daemon, sizeof(*daemon));
        return pmu_rc;
    }

    daemon->skel = proteus_mirage_bpf__open();
    if (daemon->skel != NULL) {
        int load_rc = proteus_mirage_bpf__load(daemon->skel);
        if (load_rc == 0) {
            int attach_rc = proteus_mirage_bpf__attach(daemon->skel);
            if (attach_rc == 0) {
                int ring_fd = bpf_map__fd(daemon->skel->maps.proteus_ghost_ring);
                daemon->rb  = ring_buffer__new(
                    ring_fd, proteus_daemon_handle_bpf_event, daemon, NULL);
                if (daemon->rb != NULL) {
                    daemon->bpf_attached  = true;
                    daemon->fallback_mode = false;
                }
            }
        }
    }

    if (!daemon->bpf_attached) {
        if (daemon->rb != NULL) {
            ring_buffer__free(daemon->rb);
            daemon->rb = NULL;
        }
        if (daemon->skel != NULL) {
            proteus_mirage_bpf__destroy(daemon->skel);
            daemon->skel = NULL;
        }
        daemon->fallback_mode = true;
    }

    daemon->stats.bpf_attached    = daemon->bpf_attached;
    daemon->stats.fallback_active = daemon->fallback_mode;
    daemon->initialized           = true;

    PROTEUS_TRACE(proteus_rdpkru(),
                  0U,
                  0ULL,
                  0U,
                  "daemon_init bpf_attached=%d fallback=%d pmu_hw=%d",
                  daemon->bpf_attached ? 1 : 0,
                  daemon->fallback_mode ? 1 : 0,
                  daemon->pmu.hw_pmu_available ? 1 : 0);
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_stop_worker(proteus_daemon_t *daemon)
{
    if (daemon == NULL || !daemon->initialized) {
        return PROTEUS_OK;
    }

    bool need_join = false;
    pthread_t tid  = (pthread_t)0;

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    if (daemon->worker_running) {
        daemon->stop_requested = true;
        tid                    = daemon->worker_thread;
        daemon->worker_running = false;
        need_join              = true;
    }
    (void)pthread_mutex_unlock(&daemon->lock);

    if (need_join) {
        (void)pthread_join(tid, NULL);
    }
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_destroy(proteus_daemon_t *daemon)
{
    if (daemon == NULL || !daemon->initialized) {
        return PROTEUS_OK;
    }

    (void)proteus_daemon_stop_worker(daemon);

    if (daemon->rb != NULL) {
        ring_buffer__free(daemon->rb);
        daemon->rb = NULL;
    }
    if (daemon->skel != NULL) {
        proteus_mirage_bpf__destroy(daemon->skel);
        daemon->skel = NULL;
    }

    (void)proteus_pmu_destroy(&daemon->pmu);

    daemon->initialized = false;
    (void)pthread_mutex_destroy(&daemon->lock);
    explicit_bzero(daemon, sizeof(*daemon));
    return PROTEUS_OK;
}

static void proteus_daemon_record_event_mac(proteus_daemon_t            *daemon,
                                            const proteus_ghost_event_t *evt)
{
    if (daemon->causal_ctx == NULL || !daemon->causal_ctx->initialized || evt == NULL) {
        return;
    }

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.kernel_nonce      = evt->kernel_nonce;
    mac_in.seq               = evt->seq;
    mac_in.syscall_id        = (uint32_t)evt->syscall_kind;
    mac_in.arg_count         = 2U;
    mac_in.args[0]           = evt->arg0;
    mac_in.args[1]           = evt->arg1;
    mac_in.taint_bitmap      = (uint64_t)evt->verdict;
    mac_in.active_variant_id = evt->variant_id;

    uint64_t mac = 0ULL;
    if (proteus_causal_compute_mac(daemon->causal_ctx, &mac_in, &mac) == PROTEUS_OK &&
        proteus_causal_verify_mac(daemon->causal_ctx, &mac_in, mac) == PROTEUS_OK) {
        daemon->stats.mac_verified++;
    } else {
        daemon->stats.mac_rejected++;
    }
}

proteus_status_t proteus_daemon_set_event_callback(proteus_daemon_t         *daemon,
                                                   proteus_ghost_event_cb_t  cb,
                                                   void                     *user_data)
{
    if (daemon == NULL || !daemon->initialized) {
        return PROTEUS_ERR_INVALID;
    }
    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    daemon->event_cb     = cb;
    daemon->event_cb_ctx = user_data;
    (void)pthread_mutex_unlock(&daemon->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_register_shadow_pid(
    proteus_daemon_t               *daemon,
    uint32_t                        tgid,
    const proteus_shadow_pid_cfg_t *cfg)
{
    if (daemon == NULL || !daemon->initialized || cfg == NULL || tgid == 0U) {
        return PROTEUS_ERR_INVALID;
    }

    if (daemon->bpf_attached && daemon->skel != NULL) {
        int map_fd = bpf_map__fd(daemon->skel->maps.proteus_shadow_pids);
        if (bpf_map_update_elem(map_fd, &tgid, cfg, BPF_ANY) != 0) {
            return PROTEUS_ERR_SYSCALL;
        }
        return PROTEUS_OK;
    }

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    int free_idx = -1;
    for (int i = 0; i < (int)PROTEUS_DAEMON_FALLBACK_PIDS_MAX; i++) {
        if (daemon->fallback_used[i]) {
            if (daemon->fallback_tgids[i] == tgid) {
                daemon->fallback_cfgs[i] = *cfg;
                (void)pthread_mutex_unlock(&daemon->lock);
                return PROTEUS_OK;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    if (free_idx < 0) {
        (void)pthread_mutex_unlock(&daemon->lock);
        return PROTEUS_ERR_NOMEM;
    }

    daemon->fallback_used[free_idx]  = true;
    daemon->fallback_tgids[free_idx] = tgid;
    daemon->fallback_cfgs[free_idx]  = *cfg;
    (void)pthread_mutex_unlock(&daemon->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_unregister_shadow_pid(proteus_daemon_t *daemon,
                                                      uint32_t          tgid)
{
    if (daemon == NULL || !daemon->initialized || tgid == 0U) {
        return PROTEUS_ERR_INVALID;
    }

    if (daemon->bpf_attached && daemon->skel != NULL) {
        int map_fd = bpf_map__fd(daemon->skel->maps.proteus_shadow_pids);
        (void)bpf_map_delete_elem(map_fd, &tgid);
        return PROTEUS_OK;
    }

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    for (size_t i = 0U; i < PROTEUS_DAEMON_FALLBACK_PIDS_MAX; i++) {
        if (daemon->fallback_used[i] && daemon->fallback_tgids[i] == tgid) {
            daemon->fallback_used[i]  = false;
            daemon->fallback_tgids[i] = 0U;
            explicit_bzero(&daemon->fallback_cfgs[i], sizeof(daemon->fallback_cfgs[i]));
            break;
        }
    }
    (void)pthread_mutex_unlock(&daemon->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_lookup_shadow_pid(
    proteus_daemon_t         *daemon,
    uint32_t                  tgid,
    proteus_shadow_pid_cfg_t *out_cfg)
{
    if (daemon == NULL || !daemon->initialized || out_cfg == NULL || tgid == 0U) {
        return PROTEUS_ERR_INVALID;
    }

    if (daemon->bpf_attached && daemon->skel != NULL) {
        int map_fd = bpf_map__fd(daemon->skel->maps.proteus_shadow_pids);
        if (bpf_map_lookup_elem(map_fd, &tgid, out_cfg) != 0) {
            return PROTEUS_ERR_INVALID;
        }
        return PROTEUS_OK;
    }

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    for (size_t i = 0U; i < PROTEUS_DAEMON_FALLBACK_PIDS_MAX; i++) {
        if (daemon->fallback_used[i] && daemon->fallback_tgids[i] == tgid) {
            *out_cfg = daemon->fallback_cfgs[i];
            (void)pthread_mutex_unlock(&daemon->lock);
            return PROTEUS_OK;
        }
    }
    (void)pthread_mutex_unlock(&daemon->lock);
    return PROTEUS_ERR_INVALID;
}

proteus_status_t proteus_daemon_emit_fallback_event(
    proteus_daemon_t            *daemon,
    const proteus_ghost_event_t *event)
{
    if (daemon == NULL || !daemon->initialized || event == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    daemon->stats.mirage.inspected++;
    if (event->verdict == PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM) {
        daemon->stats.mirage.blocked++;
    } else if (event->verdict == PROTEUS_MIRAGE_VERDICT_ALLOW) {
        daemon->stats.mirage.allowed++;
    }

    if (daemon->fallback_ring_count >= PROTEUS_DAEMON_GHOST_RING_CAP) {
        daemon->stats.mirage.ring_dropped++;
        (void)pthread_mutex_unlock(&daemon->lock);
        return PROTEUS_ERR_NOMEM;
    }

    proteus_ghost_event_t copy = *event;
    if (copy.seq == 0ULL) {
        copy.seq = daemon->next_seq++;
    }
    daemon->fallback_ring[daemon->fallback_ring_tail] = copy;
    daemon->fallback_ring_tail =
        (daemon->fallback_ring_tail + 1U) % PROTEUS_DAEMON_GHOST_RING_CAP;
    daemon->fallback_ring_count++;
    daemon->stats.mirage.diverted++;

    (void)pthread_mutex_unlock(&daemon->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_poll_ghost_ring(proteus_daemon_t *daemon,
                                                int               timeout_ms,
                                                uint32_t         *out_consumed)
{
    if (daemon == NULL || !daemon->initialized) {
        return PROTEUS_ERR_INVALID;
    }
    if (out_consumed != NULL) {
        *out_consumed = 0U;
    }

    if (daemon->bpf_attached && daemon->rb != NULL) {
        int n = ring_buffer__poll(daemon->rb, timeout_ms);
        if (n < 0 && n != -EINTR) {
            return PROTEUS_ERR_SYSCALL;
        }
        if (out_consumed != NULL && n > 0) {
            *out_consumed = (uint32_t)n;
        }
        return PROTEUS_OK;
    }

    (void)timeout_ms;
    uint32_t consumed = 0U;

    for (;;) {
        proteus_ghost_event_t    evt;
        proteus_ghost_event_cb_t cb     = NULL;
        void                    *cb_ctx = NULL;

        if (pthread_mutex_lock(&daemon->lock) != 0) {
            return PROTEUS_ERR_SYSCALL;
        }
        if (daemon->fallback_ring_count == 0U) {
            (void)pthread_mutex_unlock(&daemon->lock);
            break;
        }

        evt = daemon->fallback_ring[daemon->fallback_ring_head];
        daemon->fallback_ring_head =
            (daemon->fallback_ring_head + 1U) % PROTEUS_DAEMON_GHOST_RING_CAP;
        daemon->fallback_ring_count--;
        daemon->stats.ghost_events_consumed++;
        proteus_daemon_record_event_mac(daemon, &evt);
        cb     = daemon->event_cb;
        cb_ctx = daemon->event_cb_ctx;
        (void)pthread_mutex_unlock(&daemon->lock);

        if (cb != NULL) {
            cb(&evt, cb_ctx);
        }
        consumed++;
    }

    if (out_consumed != NULL) {
        *out_consumed = consumed;
    }
    return PROTEUS_OK;
}

proteus_status_t proteus_daemon_get_stats(proteus_daemon_t       *daemon,
                                          proteus_daemon_stats_t *out_stats)
{
    if (daemon == NULL || !daemon->initialized || out_stats == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    *out_stats = daemon->stats;
    (void)pthread_mutex_unlock(&daemon->lock);

    if (daemon->bpf_attached && daemon->skel != NULL) {
        int ncpus = libbpf_num_possible_cpus();
        if (ncpus > 0 && ncpus <= 512) {
            proteus_mirage_stats_t percpu[512];
            memset(percpu, 0, sizeof(percpu));
            uint32_t key = 0U;
            int map_fd   = bpf_map__fd(daemon->skel->maps.proteus_mirage_stats);
            if (bpf_map_lookup_elem(map_fd, &key, percpu) == 0) {
                memset(&out_stats->mirage, 0, sizeof(out_stats->mirage));
                for (int i = 0; i < ncpus; i++) {
                    out_stats->mirage.inspected += percpu[i].inspected;
                    out_stats->mirage.blocked += percpu[i].blocked;
                    out_stats->mirage.diverted += percpu[i].diverted;
                    out_stats->mirage.allowed += percpu[i].allowed;
                    out_stats->mirage.ring_dropped += percpu[i].ring_dropped;
                    out_stats->mirage.fork_inherited += percpu[i].fork_inherited;
                }
            }
        }
    }

    if (pthread_mutex_lock(&daemon->pmu.lock) == 0) {
        out_stats->pmu_collapses = daemon->pmu.collapse_count;
        out_stats->pmu_restores  = daemon->pmu.restore_count;
        (void)pthread_mutex_unlock(&daemon->pmu.lock);
    }

    return PROTEUS_OK;
}

static void *proteus_daemon_worker_fn(void *arg)
{
    proteus_daemon_t *daemon = (proteus_daemon_t *)arg;
    proteus_thread_seal_pkru();

    for (;;) {
        bool stop = false;
        if (pthread_mutex_lock(&daemon->lock) == 0) {
            stop = daemon->stop_requested;
            (void)pthread_mutex_unlock(&daemon->lock);
        }
        if (stop) {
            break;
        }

        (void)proteus_daemon_poll_ghost_ring(daemon, 20, NULL);
        (void)proteus_pmu_poll(&daemon->pmu, daemon->morph_engine, NULL);
        if (!daemon->bpf_attached) {
            usleep(20000U);
        }
    }
    return NULL;
}

proteus_status_t proteus_daemon_start_worker(proteus_daemon_t *daemon)
{
    if (daemon == NULL || !daemon->initialized) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&daemon->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    if (daemon->worker_running) {
        (void)pthread_mutex_unlock(&daemon->lock);
        return PROTEUS_OK;
    }

    daemon->stop_requested = false;
    if (pthread_create(&daemon->worker_thread,
                       NULL,
                       proteus_daemon_worker_fn,
                       daemon) != 0) {
        (void)pthread_mutex_unlock(&daemon->lock);
        return PROTEUS_ERR_SYSCALL;
    }
    daemon->worker_running = true;
    (void)pthread_mutex_unlock(&daemon->lock);
    return PROTEUS_OK;
}

#ifdef PROTEUS_DAEMON_MAIN
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static volatile sig_atomic_t g_daemon_stop = 0;

static void proteus_daemon_sig_handler(int sig)
{
    (void)sig;
    g_daemon_stop = 1;
}

static void proteus_daemon_cli_event(const proteus_ghost_event_t *evt,
                                     void                        *user_data)
{
    (void)user_data;
    if (evt == NULL) {
        return;
    }
    fprintf(stderr,
            "[GHOST][seq=%" PRIu64 "][tgid=%u][kind=%u][verdict=%u] %s\n",
            evt->seq,
            evt->tgid,
            (unsigned)evt->syscall_kind,
            (unsigned)evt->verdict,
            evt->detail);
}

int main(int argc, char **argv)
{
    uint32_t target_pid = 0U;
    uint32_t cadence_us = PROTEUS_PMU_DEFAULT_CADENCE_US;
    bool     status_only = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0 && (i + 1) < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            target_pid      = (uint32_t)v;
        } else if (strcmp(argv[i], "--cadence-us") == 0 && (i + 1) < argc) {
            unsigned long v = strtoul(argv[++i], NULL, 10);
            cadence_us      = (uint32_t)v;
        } else if (strcmp(argv[i], "--status") == 0) {
            status_only = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--pid <tgid>] [--cadence-us <us>] [--status]\n",
                   argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = proteus_daemon_sig_handler;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    proteus_pmu_config_t pmu_cfg;
    (void)proteus_pmu_default_config(&pmu_cfg);
    if (cadence_us >= PROTEUS_MORPH_MIN_CADENCE_US) {
        pmu_cfg.default_cadence_us = cadence_us;
    }

    proteus_daemon_t daemon;
    if (proteus_daemon_init(&daemon, NULL, NULL, &pmu_cfg) != PROTEUS_OK) {
        fprintf(stderr, "proteus_daemon_init failed\n");
        return 1;
    }

    (void)proteus_daemon_set_event_callback(&daemon, proteus_daemon_cli_event, NULL);

    if (target_pid > 0U) {
        proteus_shadow_pid_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode                 = PROTEUS_MIRAGE_MODE_SHADOW;
        cfg.blocked_syscall_mask = PROTEUS_MIRAGE_MASK_ALL;
        (void)proteus_daemon_register_shadow_pid(&daemon, target_pid, &cfg);
    }

    proteus_daemon_stats_t st;
    memset(&st, 0, sizeof(st));
    (void)proteus_daemon_get_stats(&daemon, &st);

    if (status_only) {
        printf("{\"bpf_attached\":%s,\"fallback_active\":%s,\"pmu_hw\":%s,"
               "\"cadence_us\":%u,\"inspected\":%" PRIu64 ",\"blocked\":%" PRIu64 "}\n",
               st.bpf_attached ? "true" : "false",
               st.fallback_active ? "true" : "false",
               daemon.pmu.hw_pmu_available ? "true" : "false",
               daemon.pmu.current_cadence_us,
               st.mirage.inspected,
               st.mirage.blocked);
        (void)proteus_daemon_destroy(&daemon);
        return 0;
    }

    if (proteus_daemon_start_worker(&daemon) != PROTEUS_OK) {
        (void)proteus_daemon_destroy(&daemon);
        return 1;
    }

    while (!g_daemon_stop) {
        usleep(50000U);
    }

    (void)proteus_daemon_destroy(&daemon);
    return 0;
}
#endif /* PROTEUS_DAEMON_MAIN */
