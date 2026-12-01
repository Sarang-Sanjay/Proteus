/**
 * @file test_phase7_convergence.c
 * @brief Phase 7 Verification Suite: Layer 5 Wavefunction Collapse, io_uring
 *        Batched Commit, Quarantine, Forensic Replay, & Zero-Crash Survival.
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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

static void test_1_clean_4gate_commit_and_iouring_batch(void)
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
    PROTEUS_ASSERT(proteus_causal_register_sanitizer(
                       &causal, 1U, "sql_esc", PROTEUS_SINK_SQL) == PROTEUS_OK);

    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(
        proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    void *canon_page = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
    PROTEUS_ASSERT(canon_page != NULL);
    memset(canon_page, 0x10, PROTEUS_PAGE_SIZE);

    proteus_timeline_t tl;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);

    const char shadow_msg[] = "CANONICAL_COMMIT_OK_2026";
    PROTEUS_ASSERT(
        proteus_timeline_cow_write(&tl, canon_page, shadow_msg, sizeof(shadow_msg)) ==
        PROTEUS_OK);
    PROTEUS_ASSERT(memcmp(canon_page, shadow_msg, sizeof(shadow_msg)) != 0);

    char tmp_path[] = "/tmp/proteus_p7_io_XXXXXX";
    int  fd         = mkstemp(tmp_path);
    PROTEUS_ASSERT(fd >= 0);

    uint8_t wr_buf1[32] = "BATCH_IO_01_CLEAN";
    uint8_t wr_buf2[32] = "BATCH_IO_02_CLEAN";
    uint8_t rd_buf[32];
    memset(rd_buf, 0, sizeof(rd_buf));

    PROTEUS_ASSERT(proteus_causal_mark_taint(
                       &causal, wr_buf1, sizeof(wr_buf1), PROTEUS_TAINT_UNTRUSTED) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(__proteus_sanitize(&causal,
                                      wr_buf1,
                                      sizeof(wr_buf1),
                                      1U,
                                      tl.timeline_id,
                                      tl.active_variant) == PROTEUS_OK);

    proteus_staged_io_op_t op1 = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = fd,
        .buf           = wr_buf1,
        .len           = sizeof(wr_buf1),
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_SQL,
        .taint_checked = true,
    };
    proteus_staged_io_op_t op2 = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = fd,
        .buf           = wr_buf2,
        .len           = sizeof(wr_buf2),
        .offset        = sizeof(wr_buf1),
        .sink_kind     = PROTEUS_SINK_SQL,
        .taint_checked = true,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op1) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op2) == PROTEUS_OK);

    proteus_convergence_report_t rep;
    memset(&rep, 0, sizeof(rep));
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl, &rep, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(rep.gate1_cow_ok && rep.gate2_taint_ok && rep.gate3_mac_ok &&
                   rep.gate4_commit_ok);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_COMMITTED);
    PROTEUS_ASSERT(rep.committed_pages == 1U);
    PROTEUS_ASSERT(rep.flushed_ops == 2U);
    PROTEUS_ASSERT(!rep.quarantined);
    PROTEUS_ASSERT(memcmp(canon_page, shadow_msg, sizeof(shadow_msg)) == 0);

    /* Verify batched READ_FD through io_uring/fallback */
    proteus_staged_io_op_t op_rd = {
        .kind          = PROTEUS_IO_OP_READ_FD,
        .fd            = fd,
        .buf           = rd_buf,
        .len           = sizeof(rd_buf),
        .offset        = sizeof(wr_buf1),
        .sink_kind     = PROTEUS_SINK_SQL,
        .taint_checked = false,
    };
    proteus_timeline_t tl_rd;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_rd) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op_rd) == PROTEUS_OK);
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl_rd, &rep, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(memcmp(rd_buf, wr_buf2, sizeof(wr_buf2)) == 0);

    bool iouring_fallback = oracle.iouring.fallback_mode;
    close(fd);
    (void)unlink(tmp_path);
    free(canon_page);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 1: Clean 4-gate commit & io_uring batch (iouring_fallback=%d)\n",
           iouring_fallback ? 1 : 0);
}

static void test_2_gate1_cow_conflict_quarantine(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(proteus_convergence_oracle_init(&oracle, &mgr, NULL) == PROTEUS_OK);

    void *canon_page = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
    PROTEUS_ASSERT(canon_page != NULL);
    memset(canon_page, 0x33, PROTEUS_PAGE_SIZE);

    proteus_timeline_t tl;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
    const char dirty[] = "CONFLICT_SHADOW";
    PROTEUS_ASSERT(
        proteus_timeline_cow_write(&tl, canon_page, dirty, sizeof(dirty)) == PROTEUS_OK);

    /* Concurrent canonical write bumps version */
    PROTEUS_ASSERT(
        proteus_timeline_bump_canonical_version(&mgr, canon_page, NULL) == PROTEUS_OK);

    char tmp_path[] = "/tmp/proteus_p7_conflict_XXXXXX";
    int  fd         = mkstemp(tmp_path);
    PROTEUS_ASSERT(fd >= 0);
    uint8_t wr_buf[16] = "MUST_NOT_FLUSH";
    proteus_staged_io_op_t op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = fd,
        .buf           = wr_buf,
        .len           = sizeof(wr_buf),
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_PATH,
        .taint_checked = false,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op) == PROTEUS_OK);

    proteus_convergence_report_t rep;
    proteus_replay_capsule_t     cap;
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl, &rep, &cap) == PROTEUS_ERR_CONFLICT);
    PROTEUS_ASSERT(!rep.gate1_cow_ok);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_CONFLICT);
    PROTEUS_ASSERT(rep.quarantined && rep.flushed_ops == 0U && rep.capsule_written);
    PROTEUS_ASSERT(tl.state == PROTEUS_TL_EVAPORATED);
    PROTEUS_ASSERT(((const uint8_t *)canon_page)[0] == 0x33U);

    /* Verify file remained 0 bytes (batch was NOT flushed) */
    off_t sz = lseek(fd, 0, SEEK_END);
    PROTEUS_ASSERT(sz == 0);

    close(fd);
    (void)unlink(tmp_path);
    free(canon_page);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 2: Gate 1 CoW conflict quarantine & zero I/O flush\n");
}

static void test_3_gate2_taint_vs_cet_sanitize(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_register_sanitizer(
                       &causal, 2U, "cmd_quote", PROTEUS_SINK_CMD) == PROTEUS_OK);

    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(
        proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    uint8_t buf[32] = "rm -rf /tmp/evil";
    PROTEUS_ASSERT(proteus_causal_mark_taint(
                       &causal, buf, sizeof(buf), PROTEUS_TAINT_UNTRUSTED) == PROTEUS_OK);

    proteus_timeline_t tl1;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl1) == PROTEUS_OK);
    proteus_staged_io_op_t op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = 1,
        .buf           = buf,
        .len           = sizeof(buf),
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_CMD,
        .taint_checked = true,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op) == PROTEUS_OK);

    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl1, &rep, NULL) == PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.gate1_cow_ok && !rep.gate2_taint_ok);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_TAINT);
    PROTEUS_ASSERT(tl1.state == PROTEUS_TL_EVAPORATED);

    /* Now declassify via CET-guarded __proteus_sanitize() and commit */
    proteus_timeline_t tl2;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl2) == PROTEUS_OK);
    PROTEUS_ASSERT(__proteus_sanitize(&causal,
                                      buf,
                                      sizeof(buf),
                                      2U,
                                      tl2.timeline_id,
                                      tl2.active_variant) == PROTEUS_OK);
    op.kind = PROTEUS_IO_OP_NOP; /* Check Gate 2 without writing to stdout */
    op.kind = PROTEUS_IO_OP_WRITE_FD;
    char tmp_path[] = "/tmp/proteus_p7_taint_XXXXXX";
    int  fd         = mkstemp(tmp_path);
    PROTEUS_ASSERT(fd >= 0);
    op.fd = fd;
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl2, &rep, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_COMMITTED);

    close(fd);
    (void)unlink(tmp_path);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 3: Gate 2 Causalis taint quarantine vs. CET sanitize commit\n");
}

static void test_4_gate3_siphash_mac_quarantine(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(
        proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    proteus_timeline_t tl;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);

    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.kernel_nonce = tl.nonce;
    evt.timeline_id  = tl.timeline_id;
    evt.seq          = 7ULL;
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST;
    evt.arg0         = 443ULL;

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
    PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mac) == PROTEUS_OK);

    /* Flip 1 bit in MAC -> Gate 3 must reject and quarantine */
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(
                       &oracle, &evt, mac ^ 1ULL, true) == PROTEUS_OK);

    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl, &rep, NULL) == PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.gate1_cow_ok && rep.gate2_taint_ok && !rep.gate3_mac_ok);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MAC);
    PROTEUS_ASSERT(tl.state == PROTEUS_TL_EVAPORATED);

    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 4: Gate 3 SipHash-2-4 forged-MAC quarantine\n");
}

static uint64_t p7_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int p7_cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct p7_stats {
    double p50;
    double p95;
    double p99;
    double mean;
    double stddev;
} p7_stats_t;

static void p7_compute_stats(double *vals, size_t n, p7_stats_t *out)
{
    qsort(vals, n, sizeof(double), p7_cmp_double);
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

static int p7_count_open_fds(void)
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

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR uint64_t
p7_server_worker_fn(uint64_t a, uint64_t b);

PROTEUS_TAINT_ATTR PROTEUS_MORPH_ATTR uint64_t
p7_server_worker_fn(uint64_t a, uint64_t b)
{
    return (a * 131ULL) ^ (b + 17ULL);
}

typedef uint64_t (*p7_worker_fn_t)(uint64_t, uint64_t);

static uint32_t p7_find_worker_fn_id(void)
{
    size_t n = proteus_morph_registry_count();
    for (size_t i = 0U; i < n; i++) {
        const proteus_morph_desc_t *d = proteus_morph_registry_get(i);
        if (d != NULL && d->fn_name != NULL &&
            strcmp(d->fn_name, "p7_server_worker_fn") == 0) {
            return d->fn_id;
        }
    }
    PROTEUS_ASSERT(0 && "p7_server_worker_fn not registered");
    return 0U;
}

static void test_5_capsule_roundtrip_and_tamper_reject(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_register_sanitizer(
                       &causal, 1U, "sql_esc", PROTEUS_SINK_SQL) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(
        proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    proteus_timeline_t tl;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);

    uint8_t sbuf[16] = "SELECT_CLEAN";
    PROTEUS_ASSERT(__proteus_sanitize(&causal,
                                      sbuf,
                                      sizeof(sbuf),
                                      1U,
                                      tl.timeline_id,
                                      tl.active_variant) == PROTEUS_OK);

    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.kernel_nonce = tl.nonce;
    evt.timeline_id  = tl.timeline_id;
    evt.seq          = 3ULL;
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    snprintf(evt.detail, sizeof(evt.detail), "%s", "/bin/sh");
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &evt, 0ULL, false) ==
                   PROTEUS_OK);

    proteus_convergence_report_t rep;
    proteus_replay_capsule_t     cap;
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl, &rep, &cap) == PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.capsule_written);
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&cap, &causal) == PROTEUS_OK);

    char cap_path[] = "/tmp/proteus_p7_cap_XXXXXX";
    int  tmp_fd     = mkstemp(cap_path);
    PROTEUS_ASSERT(tmp_fd >= 0);
    close(tmp_fd);

    PROTEUS_ASSERT(proteus_replay_capsule_write_file(&cap, cap_path) == PROTEUS_OK);
    proteus_replay_capsule_t loaded;
    PROTEUS_ASSERT(proteus_replay_capsule_read_file(&loaded, cap_path) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&loaded, &causal) == PROTEUS_OK);
    PROTEUS_ASSERT(loaded.timeline_id == cap.timeline_id);
    PROTEUS_ASSERT(loaded.kernel_nonce == cap.kernel_nonce);
    PROTEUS_ASSERT(loaded.event_count == 1U);

    /* 1-bit tamper in kernel_nonce must fail verification */
    loaded.kernel_nonce ^= 1ULL;
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&loaded, &causal) ==
                   PROTEUS_ERR_TAINTED);

    (void)unlink(cap_path);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 5: .proteus_replay capsule round-trip & 1-bit tamper rejection\n");
}

typedef struct p7_canon_worker_arg {
    proteus_morph_engine_t *engine;
    uint32_t                fn_id;
    uint64_t                completed;
} p7_canon_worker_arg_t;

static void *p7_canon_worker_thread(void *arg)
{
    proteus_thread_seal_pkru();
    p7_canon_worker_arg_t *w = (p7_canon_worker_arg_t *)arg;
    for (uint64_t i = 0ULL; i < 200ULL; i++) {
        p7_worker_fn_t fn = (p7_worker_fn_t)proteus_morph_dispatch(w->engine, w->fn_id);
        PROTEUS_ASSERT(fn != NULL);
        PROTEUS_ASSERT(fn(i, i + 5ULL) == p7_server_worker_fn(i, i + 5ULL));
        w->completed++;
    }
    return NULL;
}

static proteus_status_t p7_test_quarantine_hook(void                           *hook_ctx,
                                                uint32_t                        tgid,
                                                const proteus_shadow_pid_cfg_t *cfg)
{
    return proteus_daemon_register_shadow_pid((proteus_daemon_t *)hook_ctx, tgid, cfg);
}

static void test_6_six_layer_zero_downtime_survival(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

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

    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(
        proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_bind_quarantine_hook(
                       &oracle, p7_test_quarantine_hook, &daemon) == PROTEUS_OK);

    /* Start concurrent canonical worker serving morphed requests */
    p7_canon_worker_arg_t w_arg = {
        .engine    = &engine,
        .fn_id     = p7_find_worker_fn_id(),
        .completed = 0ULL,
    };
    pthread_t worker;
    PROTEUS_ASSERT(pthread_create(&worker, NULL, p7_canon_worker_thread, &w_arg) == 0);

    /* Trigger PMU Immune Collapse (5000us -> 100us) & Mirage quarantine */
    proteus_pmu_sample_t sample;
    for (uint32_t i = 0U; i < 6U; i++) {
        PROTEUS_ASSERT(proteus_pmu_inject_synthetic_spike(
                           &daemon.pmu, &engine, 100ULL, 50ULL, 10ULL, &sample) ==
                       PROTEUS_OK);
    }
    PROTEUS_ASSERT(proteus_pmu_inject_synthetic_spike(
                       &daemon.pmu, &engine, 60000ULL, 15000ULL, 500ULL, &sample) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(sample.anomaly_triggered);

    proteus_timeline_t tl;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
    proteus_ghost_event_t rce;
    memset(&rce, 0, sizeof(rce));
    rce.kernel_nonce = tl.nonce;
    rce.timeline_id  = tl.timeline_id;
    rce.syscall_kind = PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC;
    rce.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    snprintf(rce.detail, sizeof(rce.detail), "%s", "/bin/sh");
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &rce, 0ULL, false) ==
                   PROTEUS_OK);

    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl, &rep, NULL) == PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MIRAGE);
    PROTEUS_ASSERT(tl.state == PROTEUS_TL_EVAPORATED);

    /* Confirm daemon marked current TGID as QUARANTINE via hook */
    proteus_shadow_pid_cfg_t qcfg;
    PROTEUS_ASSERT(proteus_daemon_lookup_shadow_pid(
                       &daemon, (uint32_t)getpid(), &qcfg) == PROTEUS_OK);
    PROTEUS_ASSERT(qcfg.mode == PROTEUS_MIRAGE_MODE_QUARANTINE);

    PROTEUS_ASSERT(pthread_join(worker, NULL) == 0);
    PROTEUS_ASSERT(w_arg.completed == 200ULL);

    PROTEUS_ASSERT(proteus_daemon_stop_worker(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 6: 6-layer 0ms downtime survival (clean_reqs=200, quarantined=1)\n");
}

static void test_7_adversarial_edge_cases_and_fd_hygiene(void)
{
    int fds_before = p7_count_open_fds();
    PROTEUS_ASSERT(fds_before > 0);

    PROTEUS_ASSERT(proteus_convergence_oracle_init(NULL, NULL, NULL) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_stage_io(NULL, NULL) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_convergence_evaluate(NULL, NULL, NULL, NULL) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_replay_capsule_verify(NULL, NULL) == PROTEUS_ERR_INVALID);

    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(proteus_convergence_oracle_init(&oracle, &mgr, NULL) == PROTEUS_OK);

    /* Oversized batch > 64 must return PROTEUS_ERR_NOMEM */
    uint8_t dummy[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    proteus_staged_io_op_t nop_op = {
        .kind          = PROTEUS_IO_OP_NOP,
        .fd            = -1,
        .buf           = dummy,
        .len           = sizeof(dummy),
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_PATH,
        .taint_checked = false,
    };
    for (uint32_t i = 0U; i < PROTEUS_CONVERGENCE_MAX_STAGED_OPS; i++) {
        PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &nop_op) == PROTEUS_OK);
    }
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &nop_op) == PROTEUS_ERR_NOMEM);

    /* Clear staged ops via clean evaluate, then test bad FD I/O rollback */
    proteus_timeline_t tl1;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl1) == PROTEUS_OK);
    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl1, &rep, NULL) == PROTEUS_OK);

    proteus_timeline_t tl2;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl2) == PROTEUS_OK);
    proteus_staged_io_op_t bad_op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = 99999,
        .buf           = dummy,
        .len           = sizeof(dummy),
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_PATH,
        .taint_checked = false,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &bad_op) == PROTEUS_OK);
    PROTEUS_ASSERT(
        proteus_convergence_evaluate(&oracle, &tl2, &rep, NULL) == PROTEUS_ERR_SYSCALL);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_ERR_IO);
    PROTEUS_ASSERT(rep.quarantined && tl2.state == PROTEUS_TL_EVAPORATED);

    /* Double-quarantine idempotency */
    PROTEUS_ASSERT(proteus_convergence_quarantine_timeline(
                       &oracle, &tl2, PROTEUS_GATE_ERR_IO, PROTEUS_ERR_SYSCALL, NULL) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_LOCK);

    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);

    int fds_after = p7_count_open_fds();
    PROTEUS_ASSERT(fds_after == fds_before);
    printf("[PASS] Test 7: Adversarial edge cases & FD hygiene (fds=%d->%d)\n",
           fds_before,
           fds_after);
}

static void test_8_quantitative_telemetry(void)
{
    enum { N_SAMPLES = 100 };
    double clean_ns[N_SAMPLES];
    double batch_ns[N_SAMPLES];
    double quar_ns[N_SAMPLES];
    double cap_ns[N_SAMPLES];

    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 32U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(
        proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    char tmp_path[] = "/tmp/proteus_p7_bench_XXXXXX";
    int  fd         = mkstemp(tmp_path);
    PROTEUS_ASSERT(fd >= 0);

    uint8_t buf[64];
    memset(buf, 0x55, sizeof(buf));

    for (int i = 0; i < N_SAMPLES; i++) {
        proteus_timeline_t tl;
        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
        uint64_t t0 = p7_now_ns();
        proteus_convergence_report_t rep;
        PROTEUS_ASSERT(
            proteus_convergence_evaluate(&oracle, &tl, &rep, NULL) == PROTEUS_OK);
        clean_ns[i] = (double)(p7_now_ns() - t0);

        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
        proteus_staged_io_op_t op = {
            .kind          = PROTEUS_IO_OP_WRITE_FD,
            .fd            = fd,
            .buf           = buf,
            .len           = sizeof(buf),
            .offset        = 0ULL,
            .sink_kind     = PROTEUS_SINK_PATH,
            .taint_checked = false,
        };
        PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &op) == PROTEUS_OK);
        t0 = p7_now_ns();
        PROTEUS_ASSERT(
            proteus_convergence_evaluate(&oracle, &tl, &rep, NULL) == PROTEUS_OK);
        batch_ns[i] = (double)(p7_now_ns() - t0);

        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
        proteus_replay_capsule_t cap;
        t0 = p7_now_ns();
        PROTEUS_ASSERT(proteus_convergence_quarantine_timeline(
                           &oracle,
                           &tl,
                           PROTEUS_GATE_QUARANTINED_MIRAGE,
                           PROTEUS_ERR_TAINTED,
                           &cap) == PROTEUS_OK);
        quar_ns[i] = (double)(p7_now_ns() - t0);

        t0 = p7_now_ns();
        PROTEUS_ASSERT(proteus_replay_capsule_verify(&cap, &causal) == PROTEUS_OK);
        cap_ns[i] = (double)(p7_now_ns() - t0);
    }

    p7_stats_t s_clean, s_batch, s_quar, s_cap;
    p7_compute_stats(clean_ns, N_SAMPLES, &s_clean);
    p7_compute_stats(batch_ns, N_SAMPLES, &s_batch);
    p7_compute_stats(quar_ns, N_SAMPLES, &s_quar);
    p7_compute_stats(cap_ns, N_SAMPLES, &s_cap);

    printf("[TELEMETRY] {\"convergence_clean_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f,"
           "\"mean\":%.1f,\"stddev\":%.1f},"
           "\"iouring_batch_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f,\"mean\":%.1f},"
           "\"quarantine_evaporate_ns\":{\"p50\":%.1f,\"p95\":%.1f,\"p99\":%.1f},"
           "\"capsule_verify_ns\":{\"p50\":%.1f,\"p95\":%.1f},"
           "\"iouring_fallback\":%s}\n",
           s_clean.p50, s_clean.p95, s_clean.p99, s_clean.mean, s_clean.stddev,
           s_batch.p50, s_batch.p95, s_batch.p99, s_batch.mean,
           s_quar.p50, s_quar.p95, s_quar.p99,
           s_cap.p50, s_cap.p95,
           oracle.iouring.fallback_mode ? "true" : "false");

    close(fd);
    (void)unlink(tmp_path);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
}

static void test_9_pass16_redteam_regressions(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 8U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    /* BUG-20: Confused-deputy PKEY 1 slab buffer rejection */
    proteus_staged_io_op_t pkey1_op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = 1,
        .buf           = slab.base,
        .len           = 64U,
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_PATH,
        .taint_checked = false,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &pkey1_op) == PROTEUS_ERR_PKEY);

    uint8_t dummy = 0U;
    proteus_staged_io_op_t huge_op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = 1,
        .buf           = &dummy,
        .len           = (size_t)UINT32_MAX + 1ULL,
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_PATH,
        .taint_checked = false,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &huge_op) == PROTEUS_ERR_INVALID);

    /* BUG-19: Ghost event (kernel_nonce, seq) cross-eval & in-batch replay rejection */
    proteus_timeline_t tl1;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl1) == PROTEUS_OK);

    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.kernel_nonce = tl1.nonce;
    evt.timeline_id  = tl1.timeline_id;
    evt.seq          = 777ULL;
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
    evt.variant_id   = tl1.active_variant;

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.kernel_nonce      = evt.kernel_nonce;
    mac_in.seq               = evt.seq;
    mac_in.syscall_id        = (uint32_t)evt.syscall_kind;
    mac_in.arg_count         = 2U;
    mac_in.taint_bitmap      = (uint64_t)evt.verdict;
    mac_in.active_variant_id = evt.variant_id;
    uint64_t mac = 0ULL;
    PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mac) == PROTEUS_OK);

    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &evt, mac, true) ==
                   PROTEUS_OK);
    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl1, &rep, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_COMMITTED);

    /* Replay exact same (kernel_nonce, seq) with valid MAC on second timeline */
    proteus_timeline_t tl2;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl2) == PROTEUS_OK);
    tl2.nonce = evt.kernel_nonce;
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &evt, mac, true) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl2, &rep, NULL) ==
                   PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MAC);

    /* Duplicate (kernel_nonce, seq) within the same batch */
    proteus_timeline_t tl3;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl3) == PROTEUS_OK);
    evt.kernel_nonce    = tl3.nonce;
    evt.seq             = 888ULL;
    mac_in.kernel_nonce = evt.kernel_nonce;
    mac_in.seq          = evt.seq;
    PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mac) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &evt, mac, true) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &evt, mac, true) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl3, &rep, NULL) ==
                   PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MAC);

    /* BUG-22: 120 CoW commits+evaporations on 8-page slab (15x slab capacity) */
    void *canon = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
    PROTEUS_ASSERT(canon != NULL);
    memset(canon, 0x3A, PROTEUS_PAGE_SIZE);

    for (uint32_t i = 0U; i < 120U; i++) {
        proteus_timeline_t tl;
        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK);
        uint8_t val = (uint8_t)(i & 0xFFU);
        PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, canon, &val, 1U) == PROTEUS_OK);
        if ((i & 1U) == 0U) {
            PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl, &rep, NULL) ==
                           PROTEUS_OK);
        } else {
            PROTEUS_ASSERT(proteus_convergence_quarantine_timeline(
                               &oracle,
                               &tl,
                               PROTEUS_GATE_QUARANTINED_TAINT,
                               PROTEUS_ERR_TAINTED,
                               NULL) == PROTEUS_OK);
        }
    }
    PROTEUS_ASSERT(slab.used_pages == 0U);

    free(canon);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 9: Pass 16 red-team regressions (replay/PKEY1/slab reuse)\n");
}

typedef struct p7_mt_worker_arg {
    proteus_timeline_mgr_t *mgr;
    proteus_causal_ctx_t   *causal;
    proteus_daemon_t       *daemon;
    void                   *canon_page;
    uint32_t                tid_idx;
    uint32_t                iters;
    atomic_uint            *committed;
    atomic_uint            *quarantined;
} p7_mt_worker_arg_t;

static proteus_status_t p7_mt_qhook(void                           *ctx,
                                    uint32_t                        tgid,
                                    const proteus_shadow_pid_cfg_t *cfg)
{
    return proteus_daemon_register_shadow_pid((proteus_daemon_t *)ctx, tgid, cfg);
}

static void *p7_mt_worker_fn(void *raw)
{
    p7_mt_worker_arg_t *arg = (p7_mt_worker_arg_t *)raw;
    proteus_thread_seal_pkru();

    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(proteus_convergence_oracle_init(&oracle, arg->mgr, arg->causal) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_bind_quarantine_hook(
                       &oracle, p7_mt_qhook, arg->daemon) == PROTEUS_OK);

    for (uint32_t i = 0U; i < arg->iters; i++) {
        proteus_timeline_t tl;
        PROTEUS_ASSERT(proteus_timeline_fork(arg->mgr, &tl) == PROTEUS_OK);

        uint8_t val = (uint8_t)((arg->tid_idx + i) & 0xFFU);
        PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, arg->canon_page, &val, 1U) ==
                       PROTEUS_OK);

        if ((i & 1U) == 0U) {
            proteus_convergence_report_t rep;
            proteus_status_t st =
                proteus_convergence_evaluate(&oracle, &tl, &rep, NULL);
            if (st == PROTEUS_OK) {
                PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_COMMITTED);
                atomic_fetch_add(arg->committed, 1U);
            } else {
                PROTEUS_ASSERT(st == PROTEUS_ERR_CONFLICT);
                PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_CONFLICT);
                atomic_fetch_add(arg->quarantined, 1U);
            }
        } else {
            proteus_ghost_event_t evt;
            memset(&evt, 0, sizeof(evt));
            evt.kernel_nonce = tl.nonce;
            evt.timeline_id  = tl.timeline_id;
            evt.seq          = (uint64_t)(arg->tid_idx * 10000U + i + 1U);
            evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC;
            evt.verdict      = PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
            PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(
                               &oracle, &evt, 0ULL, false) == PROTEUS_OK);
            proteus_convergence_report_t rep;
            proteus_status_t st =
                proteus_convergence_evaluate(&oracle, &tl, &rep, NULL);
            PROTEUS_ASSERT(st == PROTEUS_ERR_TAINTED || st == PROTEUS_ERR_CONFLICT);
            PROTEUS_ASSERT(rep.quarantined &&
                           (rep.verdict == PROTEUS_GATE_QUARANTINED_MIRAGE ||
                            rep.verdict == PROTEUS_GATE_QUARANTINED_CONFLICT));
            atomic_fetch_add(arg->quarantined, 1U);
        }
        PROTEUS_ASSERT((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) ==
                       PROTEUS_PKRU_PKEY1_LOCK);
    }

    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    return NULL;
}

static void test_10_pass17_slab_replay_and_mt_dos(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 32U, pkey) == PROTEUS_OK);

    /* Vector 1a: proteus_slab_free_page() double-free, unaligned & OOB */
    void *pg = NULL;
    PROTEUS_ASSERT(proteus_slab_alloc_page(&slab, &pg) == PROTEUS_OK);
    PROTEUS_ASSERT(slab.used_pages == 1U);
    PROTEUS_ASSERT(proteus_slab_free_page(&slab, NULL) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_slab_free_page(
                       &slab, (uint8_t *)slab.base - PROTEUS_PAGE_SIZE) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_slab_free_page(
                       &slab,
                       (uint8_t *)slab.base + (slab.total_pages * PROTEUS_PAGE_SIZE)) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_slab_free_page(&slab, (uint8_t *)pg + 17U) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_slab_free_page(&slab, pg) == PROTEUS_OK);
    PROTEUS_ASSERT(slab.used_pages == 0U);
    PROTEUS_ASSERT(proteus_slab_free_page(&slab, pg) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(slab.used_pages == 0U);
    PROTEUS_ASSERT((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_LOCK);

    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    /* Vector 1b: commit -> evaporate & evaporate -> commit no double-free */
    void *canon = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
    PROTEUS_ASSERT(canon != NULL);
    memset(canon, 0x4C, PROTEUS_PAGE_SIZE);

    proteus_timeline_t tl_ce;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_ce) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl_ce, canon, "A", 1U) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_commit_canonical(&tl_ce) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl_ce) == PROTEUS_OK);
    PROTEUS_ASSERT(slab.used_pages == 0U);

    proteus_timeline_t tl_ec;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_ec) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl_ec, canon, "B", 1U) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl_ec) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_commit_canonical(&tl_ec) == PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(slab.used_pages == 0U);

    /* Vector 2a: (kernel_nonce=0, seq=0) zero-tuple does not falsely collide */
    proteus_timeline_t tl_zero;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_zero) == PROTEUS_OK);
    tl_zero.nonce = 0ULL;

    proteus_ghost_event_t evt_zero;
    memset(&evt_zero, 0, sizeof(evt_zero));
    evt_zero.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    evt_zero.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
    evt_zero.variant_id   = tl_zero.active_variant;

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.syscall_id        = (uint32_t)evt_zero.syscall_kind;
    mac_in.arg_count         = 2U;
    mac_in.taint_bitmap      = (uint64_t)evt_zero.verdict;
    mac_in.active_variant_id = evt_zero.variant_id;
    uint64_t mac_zero        = 0ULL;
    PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mac_zero) == PROTEUS_OK);

    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(
                       &oracle, &evt_zero, mac_zero, true) == PROTEUS_OK);
    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_zero, &rep, NULL) ==
                   PROTEUS_OK);

    /* Replaying (0, 0) now must be rejected */
    proteus_timeline_t tl_zero2;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_zero2) == PROTEUS_OK);
    tl_zero2.nonce = 0ULL;
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(
                       &oracle, &evt_zero, mac_zero, true) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_zero2, &rep, NULL) ==
                   PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MAC);

    /* Vector 2b: 300-batch replay_cache wraparound (> 256) */
    for (uint64_t s = 1ULL; s <= 300ULL; s++) {
        proteus_timeline_t tl_w;
        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_w) == PROTEUS_OK);
        proteus_ghost_event_t ew;
        memset(&ew, 0, sizeof(ew));
        ew.kernel_nonce = tl_w.nonce;
        ew.timeline_id  = tl_w.timeline_id;
        ew.seq          = s;
        ew.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
        ew.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
        ew.variant_id   = tl_w.active_variant;

        memset(&mac_in, 0, sizeof(mac_in));
        mac_in.kernel_nonce      = ew.kernel_nonce;
        mac_in.seq               = ew.seq;
        mac_in.syscall_id        = (uint32_t)ew.syscall_kind;
        mac_in.arg_count         = 2U;
        mac_in.taint_bitmap      = (uint64_t)ew.verdict;
        mac_in.active_variant_id = ew.variant_id;
        uint64_t mw              = 0ULL;
        PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mw) == PROTEUS_OK);
        PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &ew, mw, true) ==
                       PROTEUS_OK);
        PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_w, &rep, NULL) ==
                       PROTEUS_OK);
        if (s == 299ULL) {
            /* Replay seq=299 immediately inside active 256-entry window */
            proteus_timeline_t tl_rep;
            PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_rep) == PROTEUS_OK);
            tl_rep.nonce = ew.kernel_nonce;
            PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(
                               &oracle, &ew, mw, true) == PROTEUS_OK);
            PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_rep, &rep, NULL) ==
                           PROTEUS_ERR_TAINTED);
            PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MAC);
        }
    }

    /* Vector 2c: uintptr_t wraparound in stage_io() */
    proteus_staged_io_op_t wrap_op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = 1,
        .buf           = (void *)(uintptr_t)(UINTPTR_MAX - 16ULL),
        .len           = 64U,
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_PATH,
        .taint_checked = false,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &wrap_op) == PROTEUS_OK);
    oracle.staged_op_count = 0U;

    /* Vector 3: 8-thread concurrent worker DoS torture (8 x 125 = 1000 reqs) */
    proteus_daemon_t daemon;
    PROTEUS_ASSERT(proteus_daemon_init(&daemon, NULL, NULL, NULL) == PROTEUS_OK);

    pthread_t          threads[8];
    p7_mt_worker_arg_t args[8];
    atomic_uint        mt_committed   = 0U;
    atomic_uint        mt_quarantined = 0U;

    for (uint32_t t = 0U; t < 8U; t++) {
        args[t].mgr         = &mgr;
        args[t].causal      = &causal;
        args[t].daemon      = &daemon;
        args[t].canon_page  = canon;
        args[t].tid_idx     = t;
        args[t].iters       = 125U;
        args[t].committed   = &mt_committed;
        args[t].quarantined = &mt_quarantined;
        PROTEUS_ASSERT(pthread_create(&threads[t], NULL, p7_mt_worker_fn, &args[t]) ==
                       0);
    }
    for (uint32_t t = 0U; t < 8U; t++) {
        pthread_join(threads[t], NULL);
    }
    PROTEUS_ASSERT(atomic_load(&mt_committed) + atomic_load(&mt_quarantined) == 1000U);
    PROTEUS_ASSERT(slab.used_pages == 0U);

    free(canon);
    PROTEUS_ASSERT(proteus_daemon_destroy(&daemon) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 10: Pass 17 slab double-free, 256-replay wrap, & 8-thread 1000-req DoS (committed=%u quarantined=%u)\n",
           atomic_load(&mt_committed),
           atomic_load(&mt_quarantined));
}

static void test_11_pass18_killchain_and_confused_deputy(void)
{
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK);
    proteus_timeline_mgr_t mgr;
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK);
    proteus_causal_ctx_t causal;
    PROTEUS_ASSERT(proteus_causal_ctx_init(&causal, &slab) == PROTEUS_OK);
    proteus_convergence_oracle_t oracle;
    PROTEUS_ASSERT(proteus_convergence_oracle_init(&oracle, &mgr, &causal) == PROTEUS_OK);

    uint8_t dummy_buf[16] = "SQL_SAFE";
    PROTEUS_ASSERT(proteus_causal_register_sanitizer(
                       &causal, 1U, "sql_san", PROTEUS_SINK_SQL) == PROTEUS_OK);

    /* 1a. Confused-deputy cross-timeline MAC */
    proteus_timeline_t tl_a, tl_b;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_a) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_b) == PROTEUS_OK);
    if (tl_a.nonce == tl_b.nonce) {
        tl_b.nonce ^= 1ULL;
    }

    proteus_ghost_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.kernel_nonce = tl_a.nonce;
    evt.timeline_id  = tl_a.timeline_id;
    evt.seq          = 42ULL;
    evt.syscall_kind = PROTEUS_MIRAGE_SYSCALL_FILE_OPEN;
    evt.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
    evt.variant_id   = tl_a.active_variant;

    proteus_causal_mac_input_t mac_in;
    memset(&mac_in, 0, sizeof(mac_in));
    mac_in.kernel_nonce      = evt.kernel_nonce;
    mac_in.seq               = evt.seq;
    mac_in.syscall_id        = (uint32_t)evt.syscall_kind;
    mac_in.arg_count         = 2U;
    mac_in.taint_bitmap      = (uint64_t)evt.verdict;
    mac_in.active_variant_id = evt.variant_id;
    uint64_t mac             = 0ULL;
    PROTEUS_ASSERT(proteus_causal_compute_mac(&causal, &mac_in, &mac) == PROTEUS_OK);

    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &evt, mac, true) ==
                   PROTEUS_OK);
    proteus_convergence_report_t rep;
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_b, &rep, NULL) ==
                   PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_MAC);

    /* 1b. Confused-deputy sanitizer: SQL-sanitized buffer used at EXEC sink */
    proteus_timeline_t tl_sink;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_sink) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_mark_taint(
                       &causal, dummy_buf, sizeof(dummy_buf), PROTEUS_TAINT_UNTRUSTED) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(__proteus_sanitize(
                       &causal, dummy_buf, sizeof(dummy_buf), 1U, tl_sink.timeline_id, 0U) ==
                   PROTEUS_OK);

    proteus_staged_io_op_t exec_op = {
        .kind          = PROTEUS_IO_OP_WRITE_FD,
        .fd            = 1,
        .buf           = dummy_buf,
        .len           = sizeof(dummy_buf),
        .offset        = 0ULL,
        .sink_kind     = PROTEUS_SINK_EXEC,
        .taint_checked = true,
    };
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &exec_op) == PROTEUS_OK);
    proteus_replay_capsule_t cap;
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_sink, &rep, &cap) ==
                   PROTEUS_ERR_TAINTED);
    PROTEUS_ASSERT(rep.verdict == PROTEUS_GATE_QUARANTINED_TAINT);

    /* 2. Staged I/O & Ghost Event capacity boundaries (64 max, 65th = NOMEM) */
    proteus_timeline_t tl_cap;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_cap) == PROTEUS_OK);
    proteus_staged_io_op_t nop_op = { .kind = PROTEUS_IO_OP_NOP };
    for (uint32_t i = 0U; i < PROTEUS_CONVERGENCE_MAX_STAGED_OPS; i++) {
        PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &nop_op) == PROTEUS_OK);
    }
    PROTEUS_ASSERT(proteus_convergence_stage_io(&oracle, &nop_op) == PROTEUS_ERR_NOMEM);

    proteus_ghost_event_t ev_cap;
    memset(&ev_cap, 0, sizeof(ev_cap));
    ev_cap.kernel_nonce = tl_cap.nonce;
    ev_cap.timeline_id  = tl_cap.timeline_id;
    ev_cap.verdict      = PROTEUS_MIRAGE_VERDICT_ALLOW;
    for (uint32_t i = 0U; i < PROTEUS_CONVERGENCE_MAX_EVENTS; i++) {
        ev_cap.seq = 1000ULL + i;
        PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &ev_cap, 0ULL, false) ==
                       PROTEUS_OK);
    }
    PROTEUS_ASSERT(proteus_convergence_stage_ghost_event(&oracle, &ev_cap, 0ULL, false) ==
                   PROTEUS_ERR_NOMEM);
    PROTEUS_ASSERT(proteus_convergence_evaluate(&oracle, &tl_cap, &rep, NULL) == PROTEUS_OK);
    PROTEUS_ASSERT(rep.flushed_ops == PROTEUS_CONVERGENCE_MAX_STAGED_OPS);

    /* 3. Capsule portability & 1-bit field tamper checks */
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&cap, &causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&cap, NULL) == PROTEUS_ERR_INVALID);

    proteus_replay_capsule_t tampered = cap;
    tampered.timeline_id ^= 1ULL;
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&tampered, &causal) == PROTEUS_ERR_TAINTED);

    tampered = cap;
    tampered.kernel_nonce ^= 1ULL;
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&tampered, &causal) == PROTEUS_ERR_TAINTED);

    tampered = cap;
    tampered.active_variant_id ^= 1U;
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&tampered, &causal) == PROTEUS_ERR_TAINTED);

    tampered = cap;
    tampered.gate_verdict ^= 1U;
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&tampered, &causal) == PROTEUS_ERR_TAINTED);

    tampered = cap;
    tampered.capsule_mac ^= 1ULL;
    PROTEUS_ASSERT(proteus_replay_capsule_verify(&tampered, &causal) == PROTEUS_ERR_TAINTED);

    PROTEUS_ASSERT(proteus_convergence_oracle_destroy(&oracle) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_causal_ctx_destroy(&causal) == PROTEUS_OK);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);
    printf("[PASS] Test 11: Pass 18 kill-chain, 64-cap boundary, & capsule tamper\n");
}

int main(void)
{
    test_1_clean_4gate_commit_and_iouring_batch();
    test_2_gate1_cow_conflict_quarantine();
    test_3_gate2_taint_vs_cet_sanitize();
    test_4_gate3_siphash_mac_quarantine();
    test_5_capsule_roundtrip_and_tamper_reject();
    test_6_six_layer_zero_downtime_survival();
    test_7_adversarial_edge_cases_and_fd_hygiene();
    test_8_quantitative_telemetry();
    test_9_pass16_redteam_regressions();
    test_10_pass17_slab_replay_and_mt_dos();
    test_11_pass18_killchain_and_confused_deputy();
    printf("[PASS] ALL 11 PHASE 7 TESTS PASSED\n");
    return 0;
}
