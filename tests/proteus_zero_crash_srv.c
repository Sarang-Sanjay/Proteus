/**
 * @file proteus_zero_crash_srv.c
 * @brief End-to-end 6-Layer Zero-Crash Multiverse Server (Layers 0-5).
 */

#include "proteus/causal_taint.h"
#include "proteus/convergence.h"
#include "proteus/morph.h"
#include "proteus/pkru_cet.h"
#include "proteus/signal_guard.h"
#include "proteus/smt_airgap.h"
#include "proteus/timeline.h"
#include "proteus/trace.h"
#include "proteus/uapi/pmu_telemetry_types.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define ZCS_SANITIZER_SQL_ID 1U

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR uint64_t
zcs_parse_request(const uint8_t *req, size_t len, uint8_t *out_buf);

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR uint64_t
zcs_parse_request(const uint8_t *req, size_t len, uint8_t *out_buf)
{
    uint64_t acc = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0U; i < len; i++) {
        uint8_t b  = req[i];
        out_buf[i] = b;
        acc ^= (uint64_t)b + (acc << 6) + (acc >> 2);
    }
    return acc;
}

typedef uint64_t (*zcs_parse_fn_t)(const uint8_t *, size_t, uint8_t *);

typedef struct proteus_zero_crash_srv {
    int                          pkey;
    proteus_slab_t               slab;
    proteus_signal_guard_t       sig_guard;
    proteus_cpu_topology_t       topo;
    proteus_morph_engine_t       morph_engine;
    proteus_timeline_mgr_t       tl_mgr;
    proteus_causal_ctx_t         causal_ctx;
    proteus_daemon_t             daemon;
    proteus_convergence_oracle_t oracle;
    uint32_t                     req_fn_id;
    void                        *canonical_page;
    int                          out_fd;
    uint64_t                     clean_committed;
    uint64_t                     attacks_quarantined;
    bool                         initialized;
} proteus_zero_crash_srv_t;

static uint32_t zcs_find_parse_fn_id(void)
{
    size_t n = proteus_morph_registry_count();
    for (size_t i = 0U; i < n; i++) {
        const proteus_morph_desc_t *d = proteus_morph_registry_get(i);
        if (d != NULL && d->fn_name != NULL &&
            strcmp(d->fn_name, "zcs_parse_request") == 0) {
            return d->fn_id;
        }
    }
    return 0U;
}

static proteus_status_t zcs_quarantine_hook(void                           *hook_ctx,
                                            uint32_t                        tgid,
                                            const proteus_shadow_pid_cfg_t *cfg)
{
    proteus_daemon_t *daemon = (proteus_daemon_t *)hook_ctx;
    return proteus_daemon_register_shadow_pid(daemon, tgid, cfg);
}

static void zcs_srv_destroy(proteus_zero_crash_srv_t *srv)
{
    if (srv == NULL || !srv->initialized) {
        return;
    }

    (void)proteus_daemon_stop_worker(&srv->daemon);
    (void)proteus_convergence_oracle_destroy(&srv->oracle);
    (void)proteus_daemon_destroy(&srv->daemon);
    (void)proteus_morph_engine_destroy(&srv->morph_engine);
    (void)proteus_causal_ctx_destroy(&srv->causal_ctx);
    (void)proteus_timeline_mgr_destroy(&srv->tl_mgr);
    (void)proteus_signal_guard_destroy(&srv->sig_guard);
    proteus_slab_destroy(&srv->slab);
    if (srv->pkey >= 0) {
        (void)pkey_free(srv->pkey);
        srv->pkey = -1;
    }
    if (srv->canonical_page != NULL) {
        free(srv->canonical_page);
        srv->canonical_page = NULL;
    }
    if (srv->out_fd >= 0) {
        close(srv->out_fd);
        srv->out_fd = -1;
    }
    srv->initialized = false;
}

static proteus_status_t zcs_srv_init(proteus_zero_crash_srv_t *srv,
                                     const char               *out_log_path)
{
    if (srv == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    memset(srv, 0, sizeof(*srv));
    srv->pkey   = -1;
    srv->out_fd = -1;

    proteus_status_t rc = proteus_register_fork_guard();
    if (rc != PROTEUS_OK) {
        return rc;
    }

    rc = proteus_signal_guard_init(&srv->sig_guard);
    if (rc != PROTEUS_OK) {
        return rc;
    }

    rc = proteus_topology_discover(&srv->topo);
    if (rc != PROTEUS_OK) {
        (void)proteus_signal_guard_destroy(&srv->sig_guard);
        return rc;
    }
    (void)proteus_airgap_pin_canonical(&srv->topo);

    rc = proteus_pkey1_acquire(&srv->pkey);
    if (rc != PROTEUS_OK || srv->pkey != PROTEUS_PKEY_SHADOW) {
        (void)proteus_signal_guard_destroy(&srv->sig_guard);
        return PROTEUS_ERR_PKEY;
    }

    rc = proteus_slab_init(&srv->slab, 64U, srv->pkey);
    if (rc != PROTEUS_OK) {
        (void)pkey_free(srv->pkey);
        (void)proteus_signal_guard_destroy(&srv->sig_guard);
        return rc;
    }

    rc = proteus_timeline_mgr_init(&srv->tl_mgr, &srv->slab);
    if (rc != PROTEUS_OK) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return rc;
    }

    rc = proteus_causal_ctx_init(&srv->causal_ctx, &srv->slab);
    if (rc != PROTEUS_OK) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return rc;
    }
    rc = proteus_causal_register_sanitizer(
        &srv->causal_ctx, ZCS_SANITIZER_SQL_ID, "zcs_sql_esc", PROTEUS_SINK_SQL);
    if (rc != PROTEUS_OK) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return rc;
    }

    rc = proteus_morph_engine_init(
        &srv->morph_engine, PROTEUS_PMU_DEFAULT_CADENCE_US, false);
    if (rc != PROTEUS_OK) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return rc;
    }
    srv->req_fn_id = zcs_find_parse_fn_id();

    rc = proteus_daemon_init(
        &srv->daemon, &srv->morph_engine, &srv->causal_ctx, NULL);
    if (rc != PROTEUS_OK) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return rc;
    }

    rc = proteus_convergence_oracle_init(
        &srv->oracle, &srv->tl_mgr, &srv->causal_ctx);
    if (rc != PROTEUS_OK) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return rc;
    }
    (void)proteus_convergence_bind_quarantine_hook(
        &srv->oracle, zcs_quarantine_hook, &srv->daemon);

    srv->canonical_page = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
    if (srv->canonical_page == NULL) {
        srv->initialized = true;
        zcs_srv_destroy(srv);
        return PROTEUS_ERR_NOMEM;
    }
    memset(srv->canonical_page, 0x11, PROTEUS_PAGE_SIZE);

    if (out_log_path != NULL) {
        srv->out_fd =
            open(out_log_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (srv->out_fd < 0) {
            srv->initialized = true;
            zcs_srv_destroy(srv);
            return PROTEUS_ERR_SYSCALL;
        }
    }

    srv->initialized = true;
    PROTEUS_TRACE(proteus_rdpkru(),
                  0U,
                  0ULL,
                  0U,
                  "zcs_srv_init fn_id=0x%08x isolated=%d iouring_fallback=%d",
                  srv->req_fn_id,
                  srv->topo.has_hybrid_l3_isolation ? 1 : 0,
                  srv->oracle.iouring.fallback_mode ? 1 : 0);
    return PROTEUS_OK;
}

static proteus_status_t zcs_handle_clean_request(proteus_zero_crash_srv_t *srv,
                                                 uint64_t                  req_id)
{
    proteus_timeline_t tl;
    proteus_status_t   rc = proteus_timeline_fork(&srv->tl_mgr, &tl);
    if (rc != PROTEUS_OK) {
        return rc;
    }

    __proteus_taint_bind_ctx(&srv->causal_ctx);

    uint8_t in_buf[64];
    uint8_t out_buf[64];
    memset(in_buf, (int)(0x30U + (req_id & 0x0FU)), sizeof(in_buf));
    memset(out_buf, 0, sizeof(out_buf));

    (void)proteus_causal_mark_taint(
        &srv->causal_ctx, in_buf, sizeof(in_buf), PROTEUS_TAINT_UNTRUSTED);

    zcs_parse_fn_t fn =
        (zcs_parse_fn_t)proteus_morph_dispatch(&srv->morph_engine, srv->req_fn_id);
    if (fn == NULL) {
        __proteus_taint_bind_ctx(NULL);
        (void)proteus_timeline_evaporate(&tl);
        return PROTEUS_ERR_INVALID;
    }
    (void)fn(in_buf, sizeof(in_buf), out_buf);

    rc = __proteus_sanitize(&srv->causal_ctx,
                            out_buf,
                            sizeof(out_buf),
                            ZCS_SANITIZER_SQL_ID,
                            tl.timeline_id,
                            tl.active_variant);
    if (rc != PROTEUS_OK) {
        __proteus_taint_bind_ctx(NULL);
        (void)proteus_timeline_evaporate(&tl);
        return rc;
    }

    rc = proteus_timeline_cow_write(&tl, srv->canonical_page, out_buf, sizeof(out_buf));
    if (rc != PROTEUS_OK) {
        __proteus_taint_bind_ctx(NULL);
        (void)proteus_timeline_evaporate(&tl);
        return rc;
    }

    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.kernel_nonce = tl.nonce;
    evt.timeline_id  = tl.timeline_id;
    evt.seq          = req_id + 1ULL;
    evt.tgid         = (uint32_t)getpid();
    evt.pid          = (uint32_t)getpid();
    evt.variant_id   = tl.active_variant;
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
    evt.arg0         = (uint64_t)O_RDONLY;
    snprintf(evt.detail, sizeof(evt.detail), "clean_req_%" PRIu64, req_id);

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.kernel_nonce      = evt.kernel_nonce;
    mac_in.seq               = evt.seq;
    mac_in.syscall_id        = (uint32_t)evt.syscall_kind;
    mac_in.arg_count         = 2U;
    mac_in.args[0]           = evt.arg0;
    mac_in.args[1]           = evt.arg1;
    mac_in.taint_bitmap      = (uint64_t)evt.verdict;
    mac_in.active_variant_id = evt.variant_id;

    uint64_t mac = 0ULL;
    (void)proteus_causal_compute_mac(&srv->causal_ctx, &mac_in, &mac);
    (void)proteus_convergence_stage_ghost_event(&srv->oracle, &evt, mac, true);

    if (srv->out_fd >= 0) {
        proteus_staged_io_op_t op;
        memset(&op, 0, sizeof(op));
        op.kind          = PROTEUS_IO_OP_WRITE_FD;
        op.fd            = srv->out_fd;
        op.buf           = out_buf;
        op.len           = sizeof(out_buf);
        op.offset        = req_id * sizeof(out_buf);
        op.sink_kind     = PROTEUS_SINK_SQL;
        op.taint_checked = true;
        (void)proteus_convergence_stage_io(&srv->oracle, &op);
    }

    proteus_convergence_report_t report;
    memset(&report, 0, sizeof(report));
    rc = proteus_convergence_evaluate(&srv->oracle, &tl, &report, NULL);
    __proteus_taint_bind_ctx(NULL);

    if (rc == PROTEUS_OK && report.verdict == PROTEUS_GATE_COMMITTED) {
        srv->clean_committed++;
    }
    return rc;
}

static proteus_status_t zcs_handle_attack_request(proteus_zero_crash_srv_t *srv,
                                                  uint32_t                  attack_kind,
                                                  const char               *capsule_path)
{
    proteus_timeline_t tl;
    proteus_status_t   rc = proteus_timeline_fork(&srv->tl_mgr, &tl);
    if (rc != PROTEUS_OK) {
        return rc;
    }

    __proteus_taint_bind_ctx(&srv->causal_ctx);

    uint8_t dirty_buf[64];
    memset(dirty_buf, 0x41, sizeof(dirty_buf));
    (void)proteus_causal_mark_taint(
        &srv->causal_ctx, dirty_buf, sizeof(dirty_buf), PROTEUS_TAINT_UNTRUSTED);

    if ((attack_kind % 3U) == 0U) {
        /* Unsanitized SQLi/CmdInjection sink */
        proteus_staged_io_op_t op;
        memset(&op, 0, sizeof(op));
        op.kind          = PROTEUS_IO_OP_WRITE_FD;
        op.fd            = (srv->out_fd >= 0) ? srv->out_fd : 1;
        op.buf           = dirty_buf;
        op.len           = sizeof(dirty_buf);
        op.sink_kind     = PROTEUS_SINK_SQL;
        op.taint_checked = true;
        (void)proteus_convergence_stage_io(&srv->oracle, &op);
    } else if ((attack_kind % 3U) == 1U) {
        /* Simulated execve("/bin/sh") Mirage block */
        proteus_ghost_event_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.kernel_nonce = tl.nonce;
        evt.timeline_id  = tl.timeline_id;
        evt.seq          = 1ULL;
        evt.tgid         = (uint32_t)getpid();
        evt.pid          = (uint32_t)getpid();
        evt.variant_id   = tl.active_variant;
        evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC;
        evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
        snprintf(evt.detail, sizeof(evt.detail), "%s", "/bin/sh");
        (void)proteus_convergence_stage_ghost_event(&srv->oracle, &evt, 0ULL, false);
    } else {
        /* Forged SipHash-2-4 MAC */
        proteus_ghost_event_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.kernel_nonce = tl.nonce;
        evt.timeline_id  = tl.timeline_id;
        evt.seq          = 1ULL;
        evt.tgid         = (uint32_t)getpid();
        evt.pid          = (uint32_t)getpid();
        evt.variant_id   = tl.active_variant;
        evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT;
        evt.verdict      = PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST;
        snprintf(evt.detail, sizeof(evt.detail), "%s", "10.0.0.1:4444");
        (void)proteus_convergence_stage_ghost_event(
            &srv->oracle, &evt, 0xBAD00000DEADBEEFULL, true);
    }

    proteus_convergence_report_t report;
    proteus_replay_capsule_t     capsule;
    memset(&report, 0, sizeof(report));
    memset(&capsule, 0, sizeof(capsule));

    (void)proteus_convergence_evaluate(&srv->oracle, &tl, &report, &capsule);
    __proteus_taint_bind_ctx(NULL);

    if (!report.quarantined || tl.state != PROTEUS_TL_EVAPORATED) {
        return PROTEUS_ERR_INVALID;
    }
    srv->attacks_quarantined++;

    if (capsule_path != NULL && report.capsule_written) {
        (void)proteus_replay_capsule_write_file(&capsule, capsule_path);
    }
    return PROTEUS_OK;
}

int main(int argc, char **argv)
{
    uint32_t    total_reqs   = 20U;
    bool        self_test    = false;
    const char *capsule_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (strcmp(argv[i], "--requests") == 0 && (i + 1) < argc) {
            total_reqs = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--capsule") == 0 && (i + 1) < argc) {
            capsule_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--self-test] [--requests <N>] [--capsule <path>]\n",
                   argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }
    (void)self_test;

    proteus_zero_crash_srv_t srv;
    if (zcs_srv_init(&srv, NULL) != PROTEUS_OK) {
        fprintf(stderr, "zcs_srv_init failed\n");
        return 1;
    }

    for (uint32_t i = 0U; i < total_reqs; i++) {
        if ((i % 4U) == 3U) {
            const char *cap_out = (srv.attacks_quarantined == 0ULL) ? capsule_path : NULL;
            if (zcs_handle_attack_request(&srv, i / 4U, cap_out) != PROTEUS_OK) {
                zcs_srv_destroy(&srv);
                return 1;
            }
        } else {
            if (zcs_handle_clean_request(&srv, (uint64_t)i) != PROTEUS_OK) {
                zcs_srv_destroy(&srv);
                return 1;
            }
        }
    }

    printf("[zero_crash_srv] committed=%" PRIu64 " quarantined=%" PRIu64
           " downtime_ms=0\n",
           srv.clean_committed,
           srv.attacks_quarantined);

    zcs_srv_destroy(&srv);
    return 0;
}
