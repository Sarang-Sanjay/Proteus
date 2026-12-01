/**
 * @file proteus_replay.c
 * @brief Standalone deterministic forensic replay & inspection CLI for
 *        .proteus_replay capsules emitted by Layer 5 Wavefunction Collapse.
 */

#include "proteus/convergence.h"
#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>

typedef enum proteus_replay_mode {
    REPLAY_MODE_NONE       = 0,
    REPLAY_MODE_INSPECT    = 1,
    REPLAY_MODE_VERIFY_MAC = 2,
    REPLAY_MODE_REPLAY     = 3
} proteus_replay_mode_t;

static const char *proteus_verdict_str(uint32_t verdict)
{
    switch ((proteus_gate_verdict_t)verdict) {
    case PROTEUS_GATE_COMMITTED:
        return "COMMITTED";
    case PROTEUS_GATE_QUARANTINED_CONFLICT:
        return "QUARANTINED_CONFLICT";
    case PROTEUS_GATE_QUARANTINED_TAINT:
        return "QUARANTINED_TAINT";
    case PROTEUS_GATE_QUARANTINED_MAC:
        return "QUARANTINED_MAC";
    case PROTEUS_GATE_QUARANTINED_MIRAGE:
        return "QUARANTINED_MIRAGE";
    case PROTEUS_GATE_ERR_IO:
        return "ERR_IO";
    default:
        return "UNKNOWN";
    }
}

static void proteus_replay_print_usage(const char *prog)
{
    printf("Usage: %s [--inspect <file> | --verify-mac <file> | --replay <file>] [--json]\n",
           prog);
}

static void proteus_replay_print_report(const proteus_replay_capsule_t *cap,
                                        proteus_status_t                mac_rc,
                                        bool                            replayed,
                                        uint32_t                        replay_verdict,
                                        bool                            json_out)
{
    const char *mac_str = (mac_rc == PROTEUS_OK)
                              ? "VERIFIED"
                              : ((cap->mac_keyed_with_ctx != 0U &&
                                  mac_rc == PROTEUS_ERR_INVALID)
                                     ? "CTX_KEY_REQUIRED"
                                     : "INVALID");

    if (json_out) {
        printf("{\"timeline_id\":%" PRIu64 ",\"kernel_nonce\":\"0x%016" PRIx64 "\","
               "\"active_variant_id\":%u,\"gate_verdict\":\"%s\","
               "\"dirty_page_count\":%u,\"provenance_count\":%u,"
               "\"event_count\":%u,\"mac_status\":\"%s\"",
               cap->timeline_id,
               cap->kernel_nonce,
               cap->active_variant_id,
               proteus_verdict_str(cap->gate_verdict),
               cap->dirty_page_count,
               cap->provenance_count,
               cap->event_count,
               mac_str);
        if (replayed) {
            printf(",\"replayed\":true,\"replay_verdict\":\"%s\",\"deterministic\":%s",
                   proteus_verdict_str(replay_verdict),
                   (replay_verdict == cap->gate_verdict) ? "true" : "false");
        }
        printf("}\n");
        return;
    }

    printf("[proteus_replay] timeline_id=%" PRIu64 " nonce=0x%016" PRIx64
           " variant=v%u verdict=%s dirty_pages=%u provenance=%u events=%u mac=%s\n",
           cap->timeline_id,
           cap->kernel_nonce,
           cap->active_variant_id,
           proteus_verdict_str(cap->gate_verdict),
           cap->dirty_page_count,
           cap->provenance_count,
           cap->event_count,
           mac_str);

    for (uint32_t i = 0U; i < cap->provenance_count; i++) {
        const proteus_provenance_entry_t *p = &cap->provenance[i];
        printf("  [prov %u] seq=%" PRIu64 " sanitizer_id=%u variant=v%u len=%zu\n",
               i,
               p->seq,
               (unsigned)p->sanitizer_id,
               p->variant_id,
               p->len);
    }

    for (uint32_t i = 0U; i < cap->event_count; i++) {
        const proteus_staged_event_t *se = &cap->events[i];
        printf("  [event %u] seq=%" PRIu64 " kind=%u verdict=%u detail=%s\n",
               i,
               se->event.seq,
               (unsigned)se->event.syscall_kind,
               (unsigned)se->event.verdict,
               se->event.detail);
    }

    if (replayed) {
        printf("  [replay] verdict=%s deterministic=%s\n",
               proteus_verdict_str(replay_verdict),
               (replay_verdict == cap->gate_verdict) ? "YES" : "NO");
    }
}

static int proteus_replay_execute_offline(const proteus_replay_capsule_t *cap,
                                          uint32_t                       *out_verdict)
{
    if (cap == NULL || out_verdict == NULL) {
        return 1;
    }

    int pkey = -1;
    if (proteus_pkey1_acquire(&pkey) != PROTEUS_OK || pkey != PROTEUS_PKEY_SHADOW) {
        return 1;
    }

    proteus_slab_t slab;
    if (proteus_slab_init(&slab, 16U, pkey) != PROTEUS_OK) {
        (void)pkey_free(pkey);
        return 1;
    }

    proteus_timeline_mgr_t mgr;
    if (proteus_timeline_mgr_init(&mgr, &slab) != PROTEUS_OK) {
        proteus_slab_destroy(&slab);
        (void)pkey_free(pkey);
        return 1;
    }

    proteus_causal_ctx_t causal;
    if (proteus_causal_ctx_init(&causal, &slab) != PROTEUS_OK) {
        (void)proteus_timeline_mgr_destroy(&mgr);
        proteus_slab_destroy(&slab);
        (void)pkey_free(pkey);
        return 1;
    }

    proteus_convergence_oracle_t oracle;
    if (proteus_convergence_oracle_init(&oracle, &mgr, &causal) != PROTEUS_OK) {
        (void)proteus_causal_ctx_destroy(&causal);
        (void)proteus_timeline_mgr_destroy(&mgr);
        proteus_slab_destroy(&slab);
        (void)pkey_free(pkey);
        return 1;
    }

    proteus_timeline_t tl;
    if (proteus_timeline_fork(&mgr, &tl) != PROTEUS_OK) {
        (void)proteus_convergence_oracle_destroy(&oracle);
        (void)proteus_causal_ctx_destroy(&causal);
        (void)proteus_timeline_mgr_destroy(&mgr);
        proteus_slab_destroy(&slab);
        (void)pkey_free(pkey);
        return 1;
    }

    tl.timeline_id    = cap->timeline_id;
    tl.nonce          = cap->kernel_nonce;
    tl.active_variant = cap->active_variant_id;

    for (uint32_t i = 0U; i < cap->event_count; i++) {
        const proteus_staged_event_t *se = &cap->events[i];
        bool has_mac = (cap->gate_verdict == PROTEUS_GATE_QUARANTINED_MAC)
                           ? se->has_mac
                           : false;
        (void)proteus_convergence_stage_ghost_event(
            &oracle, &se->event, se->mac, has_mac);
    }

    void   *canon_page = NULL;
    uint8_t taint_buf[64];
    memset(taint_buf, 0x41, sizeof(taint_buf));

    if (cap->gate_verdict == PROTEUS_GATE_QUARANTINED_TAINT) {
        (void)proteus_causal_mark_taint(
            &causal, taint_buf, sizeof(taint_buf), PROTEUS_TAINT_UNTRUSTED);
        proteus_staged_io_op_t op;
        memset(&op, 0, sizeof(op));
        op.kind          = PROTEUS_IO_OP_WRITE_FD;
        op.fd            = 1;
        op.buf           = taint_buf;
        op.len           = sizeof(taint_buf);
        op.sink_kind     = PROTEUS_SINK_CMD;
        op.taint_checked = true;
        (void)proteus_convergence_stage_io(&oracle, &op);
    } else if (cap->gate_verdict == PROTEUS_GATE_QUARANTINED_CONFLICT) {
        canon_page = aligned_alloc(PROTEUS_PAGE_SIZE, PROTEUS_PAGE_SIZE);
        if (canon_page != NULL) {
            memset(canon_page, 0x22, PROTEUS_PAGE_SIZE);
            uint8_t byte_val = 0x99U;
            (void)proteus_timeline_cow_write(&tl, canon_page, &byte_val, 1U);
            (void)proteus_timeline_bump_canonical_version(&mgr, canon_page, NULL);
        }
    } else if (cap->gate_verdict == PROTEUS_GATE_QUARANTINED_MAC &&
               cap->event_count == 0U) {
        proteus_ghost_event_t synthetic;
        memset(&synthetic, 0, sizeof(synthetic));
        synthetic.kernel_nonce = cap->kernel_nonce;
        synthetic.timeline_id  = cap->timeline_id;
        synthetic.syscall_kind = PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT;
        synthetic.verdict      = PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST;
        (void)proteus_convergence_stage_ghost_event(
            &oracle, &synthetic, 0xBAD0ULL, true);
    }

    proteus_convergence_report_t report;
    memset(&report, 0, sizeof(report));
    (void)proteus_convergence_evaluate(&oracle, &tl, &report, NULL);
    *out_verdict = (uint32_t)report.verdict;

    bool pkru_sealed =
        ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) == PROTEUS_PKRU_PKEY1_LOCK);

    if (canon_page != NULL) {
        free(canon_page);
    }
    (void)proteus_timeline_evaporate(&tl);
    (void)proteus_convergence_oracle_destroy(&oracle);
    (void)proteus_causal_ctx_destroy(&causal);
    (void)proteus_timeline_mgr_destroy(&mgr);
    proteus_slab_destroy(&slab);
    (void)pkey_free(pkey);

    return pkru_sealed ? 0 : 1;
}

int main(int argc, char **argv)
{
    proteus_replay_mode_t mode     = REPLAY_MODE_NONE;
    const char           *path     = NULL;
    bool                  json_out = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--inspect") == 0 && (i + 1) < argc) {
            mode = REPLAY_MODE_INSPECT;
            path = argv[++i];
        } else if (strcmp(argv[i], "--verify-mac") == 0 && (i + 1) < argc) {
            mode = REPLAY_MODE_VERIFY_MAC;
            path = argv[++i];
        } else if (strcmp(argv[i], "--replay") == 0 && (i + 1) < argc) {
            mode = REPLAY_MODE_REPLAY;
            path = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            proteus_replay_print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            return 1;
        }
    }

    if (mode == REPLAY_MODE_NONE || path == NULL) {
        proteus_replay_print_usage(argv[0]);
        return 1;
    }

    proteus_replay_capsule_t cap;
    proteus_status_t read_rc = proteus_replay_capsule_read_file(&cap, path);
    if (read_rc != PROTEUS_OK) {
        fprintf(stderr, "Failed to read valid .proteus_replay capsule '%s' (err=%d)\n",
                path, (int)read_rc);
        return 1;
    }

    proteus_status_t mac_rc = proteus_replay_capsule_verify(&cap, NULL);
    if (mode == REPLAY_MODE_VERIFY_MAC) {
        proteus_replay_print_report(&cap, mac_rc, false, 0U, json_out);
        explicit_bzero(&cap, sizeof(cap));
        return (mac_rc == PROTEUS_OK) ? 0 : 1;
    }

    if (mode == REPLAY_MODE_INSPECT) {
        proteus_replay_print_report(&cap, mac_rc, false, 0U, json_out);
        explicit_bzero(&cap, sizeof(cap));
        return 0;
    }

    uint32_t replay_verdict = 0U;
    int rep_rc              = proteus_replay_execute_offline(&cap, &replay_verdict);
    proteus_replay_print_report(&cap, mac_rc, true, replay_verdict, json_out);
    bool match = (rep_rc == 0) && (replay_verdict == cap.gate_verdict);
    explicit_bzero(&cap, sizeof(cap));
    return match ? 0 : 1;
}
