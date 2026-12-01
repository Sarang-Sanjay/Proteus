#ifndef PROTEUS_CONVERGENCE_H
#define PROTEUS_CONVERGENCE_H

/**
 * @file convergence.h
 * @brief Layer 5 Wavefunction Collapse Convergence Oracle, batched Linux
 *        io_uring commit engine, Quarantine & Evaporation, and .proteus_replay
 *        forensic capsule ABI.
 */

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proteus/causal_taint.h"
#include "proteus/proteus_abi.h"
#include "proteus/timeline.h"
#include "proteus/uapi/bpf_mirage_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Layer 5 Convergence Sizing Constants
 * ========================================================================= */

/** Maximum staged I/O operations flushed in a single batched io_uring commit. */
#define PROTEUS_CONVERGENCE_MAX_STAGED_OPS 64U

/** Maximum staged Ghost Commit Queue events evaluated per timeline. */
#define PROTEUS_CONVERGENCE_MAX_EVENTS 64U

/** Replay-protection ring capacity for verified (kernel_nonce, seq) pairs. */
#define PROTEUS_CONVERGENCE_REPLAY_CACHE 256U

/** Default io_uring submission/completion queue depth. */
#define PROTEUS_IOURING_QUEUE_DEPTH 64U

/* =========================================================================
 * Staged I/O Operations, Staged Events, 4-Gate Verdicts & io_uring Handle
 * ========================================================================= */

/**
 * @brief Kind of staged side-effect I/O operation.
 */
typedef enum proteus_io_op_kind {
    PROTEUS_IO_OP_NOP      = 0, /**< No-op / barrier placeholder */
    PROTEUS_IO_OP_WRITE_FD = 1, /**< Batched pwrite/IORING_OP_WRITE to canonical FD */
    PROTEUS_IO_OP_READ_FD  = 2  /**< Batched pread/IORING_OP_READ from canonical FD */
} proteus_io_op_kind_t;

/**
 * @brief Side-effect I/O operation staged inside Shadow Reality until Gate 4.
 */
typedef struct proteus_staged_io_op {
    proteus_io_op_kind_t kind;          /**< Operation kind (WRITE_FD, READ_FD, NOP) */
    int                  fd;            /**< Target file descriptor */
    void                *buf;           /**< Canonical PKEY 0 buffer pointer */
    size_t               len;           /**< Byte length (> 0 for READ/WRITE) */
    uint64_t             offset;        /**< File offset (bytes) */
    proteus_sink_kind_t  sink_kind;     /**< Causalis sink class enforced at Gate 2 */
    bool                 taint_checked; /**< True to enforce Gate 2 Causalis check */
} proteus_staged_io_op_t;

/**
 * @brief Staged Ghost Commit Queue event paired with optional trap-time MAC.
 */
typedef struct proteus_staged_event {
    proteus_ghost_event_t event;   /**< 128-byte Ghost Commit Queue record */
    uint64_t              mac;     /**< SipHash-2-4 tag computed at trap/emission */
    bool                  has_mac; /**< True if Gate 3 must verify @c mac */
} proteus_staged_event_t;

/**
 * @brief Outcome verdict produced by 4-gate Wavefunction Collapse evaluation.
 */
typedef enum proteus_gate_verdict {
    PROTEUS_GATE_COMMITTED            = 0, /**< Clean: merged to PKEY 0 + io_uring flushed */
    PROTEUS_GATE_QUARANTINED_CONFLICT = 1, /**< Gate 1 failed: optimistic CoW conflict */
    PROTEUS_GATE_QUARANTINED_TAINT    = 2, /**< Gate 2 failed: unsanitized taint at sink */
    PROTEUS_GATE_QUARANTINED_MAC      = 3, /**< Gate 3 failed: SipHash-2-4 MAC mismatch */
    PROTEUS_GATE_QUARANTINED_MIRAGE   = 4, /**< Gate 2 failed: blocked Mirage syscall */
    PROTEUS_GATE_ERR_IO               = 5  /**< Gate 4 failed: io_uring / I/O error */
} proteus_gate_verdict_t;

/**
 * @brief Direct Linux io_uring ring descriptor (zero external liburing dep).
 */
typedef struct proteus_iouring_ctx {
    int      ring_fd;       /**< io_uring_setup() file descriptor (-1 if fallback) */
    void    *sq_ring;       /**< mmap'd submission queue ring */
    void    *cq_ring;       /**< mmap'd completion queue ring */
    void    *sqes;          /**< mmap'd submission queue entry array */
    size_t   sq_ring_sz;    /**< Size of sq_ring mapping (bytes) */
    size_t   cq_ring_sz;    /**< Size of cq_ring mapping (bytes) */
    size_t   sqes_sz;       /**< Size of sqes mapping (bytes) */
    uint32_t sq_entries;    /**< Ring capacity (entries) */
    uint32_t sq_head_off;   /**< sq_off.head byte offset */
    uint32_t sq_tail_off;   /**< sq_off.tail byte offset */
    uint32_t sq_mask_off;   /**< sq_off.ring_mask byte offset */
    uint32_t sq_array_off;  /**< sq_off.array byte offset */
    uint32_t cq_head_off;   /**< cq_off.head byte offset */
    uint32_t cq_tail_off;   /**< cq_off.tail byte offset */
    uint32_t cq_mask_off;   /**< cq_off.ring_mask byte offset */
    uint32_t cq_cqes_off;   /**< cq_off.cqes byte offset */
    bool     fallback_mode; /**< True if pread/pwrite fallback is active */
    bool     initialized;   /**< True after proteus_iouring_init() succeeds */
} proteus_iouring_ctx_t;

/* =========================================================================
 * Forensic Replay Capsule Format (.proteus_replay) & Oracle Context
 * ========================================================================= */

/** Magic header for .proteus_replay binary forensic capsules ("PROTRPLY"). */
#define PROTEUS_REPLAY_MAGIC 0x50524F5452504C59ULL

/** Current .proteus_replay capsule schema version. */
#define PROTEUS_REPLAY_VERSION 1U

/** Maximum Causalis provenance entries stored inside a replay capsule. */
#define PROTEUS_REPLAY_MAX_PROVENANCE 64U

/** Maximum Ghost Commit Queue events stored inside a replay capsule. */
#define PROTEUS_REPLAY_MAX_EVENTS 64U

/**
 * @brief Deterministic forensic capsule serialized on timeline quarantine.
 */
typedef struct proteus_replay_capsule {
    uint64_t                   magic;
    uint32_t                   version;
    uint32_t                   active_variant_id;
    uint64_t                   timeline_id;
    proteus_nonce_t            kernel_nonce;
    uint32_t                   gate_verdict;
    int32_t                    trigger_status;
    uint32_t                   dirty_page_count;
    uint32_t                   provenance_count;
    uint32_t                   event_count;
    uint32_t                   mac_keyed_with_ctx;
    proteus_provenance_entry_t provenance[PROTEUS_REPLAY_MAX_PROVENANCE];
    proteus_staged_event_t     events[PROTEUS_REPLAY_MAX_EVENTS];
    uint64_t                   capsule_mac;
} proteus_replay_capsule_t;

/**
 * @brief Detailed per-gate outcome report from Wavefunction Collapse.
 */
typedef struct proteus_convergence_report {
    bool                   gate1_cow_ok;
    bool                   gate2_taint_ok;
    bool                   gate3_mac_ok;
    bool                   gate4_commit_ok;
    proteus_gate_verdict_t verdict;
    uint32_t               committed_pages;
    uint32_t               flushed_ops;
    bool                   quarantined;
    bool                   capsule_written;
} proteus_convergence_report_t;

/**
 * @brief Optional hook invoked on Gate 4 quarantine to mark the TGID in
 *        proteus_daemon without coupling libproteus_runtime.a to libbpf.
 */
typedef proteus_status_t (*proteus_quarantine_hook_t)(
    void                           *hook_ctx,
    uint32_t                        tgid,
    const proteus_shadow_pid_cfg_t *cfg);

typedef struct proteus_seen_event_seq {
    uint64_t kernel_nonce;
    uint64_t seq;
} proteus_seen_event_seq_t;

/**
 * @brief Layer 5 Wavefunction Collapse Convergence Oracle context.
 */
typedef struct proteus_convergence_oracle {
    proteus_timeline_mgr_t   *timeline_mgr;
    proteus_causal_ctx_t     *causal_ctx;
    proteus_quarantine_hook_t quarantine_hook;
    void                     *quarantine_ctx;
    proteus_iouring_ctx_t     iouring;
    proteus_staged_io_op_t    staged_ops[PROTEUS_CONVERGENCE_MAX_STAGED_OPS];
    uint32_t                  staged_op_count;
    proteus_staged_event_t    staged_events[PROTEUS_CONVERGENCE_MAX_EVENTS];
    uint32_t                  staged_event_count;
    proteus_seen_event_seq_t  replay_cache[PROTEUS_CONVERGENCE_REPLAY_CACHE];
    uint32_t                  replay_cache_head;
    uint32_t                  replay_cache_count;
    pthread_mutex_t           lock;
    uint64_t                  stat_commits;
    uint64_t                  stat_quarantines;
    uint64_t                  stat_conflicts;
    uint64_t                  stat_taint_blocks;
    uint64_t                  stat_mac_blocks;
    uint64_t                  stat_mirage_blocks;
    uint64_t                  stat_io_flushed;
    bool                      initialized;
} proteus_convergence_oracle_t;

/* =========================================================================
 * Convergence Oracle, Quarantine & Forensic Replay Capsule APIs
 * ========================================================================= */

/**
 * @brief Initialize a Layer 5 Wavefunction Collapse Convergence Oracle and its
 *        direct Linux io_uring batch commit ring (with pread/pwrite fallback).
 */
proteus_status_t proteus_convergence_oracle_init(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_mgr_t       *timeline_mgr,
    proteus_causal_ctx_t         *causal_ctx);

/**
 * @brief Tear down the Convergence Oracle, close io_uring mappings/FD, and
 *        zero state with explicit_bzero(). Idempotent on NULL/uninitialized.
 */
proteus_status_t proteus_convergence_oracle_destroy(
    proteus_convergence_oracle_t *oracle);

/**
 * @brief Bind an optional quarantine callback (e.g. proteus_daemon_register_shadow_pid)
 *        invoked whenever Gate 4 quarantines a timeline.
 */
proteus_status_t proteus_convergence_bind_quarantine_hook(
    proteus_convergence_oracle_t *oracle,
    proteus_quarantine_hook_t     hook,
    void                         *hook_ctx);

/**
 * @brief Stage a canonical-buffer I/O operation for atomic Gate 4 flush.
 */
proteus_status_t proteus_convergence_stage_io(
    proteus_convergence_oracle_t *oracle,
    const proteus_staged_io_op_t *op);

/**
 * @brief Stage a Ghost Commit Queue event (and optional trap-time SipHash-2-4
 *        MAC) for Gate 2/3 validation.
 */
proteus_status_t proteus_convergence_stage_ghost_event(
    proteus_convergence_oracle_t *oracle,
    const proteus_ghost_event_t  *event,
    uint64_t                      mac,
    bool                          has_mac);

/**
 * @brief Execute Gates 1-4 atomically on @p tl:
 *        (1) CoW version validation, (2) Causalis taint & Mirage check,
 *        (3) constant-time SipHash-2-4 MAC check, and (4) canonical PKEY 0
 *        commit + batched io_uring flush (or instant Quarantine & Evaporation).
 */
proteus_status_t proteus_convergence_evaluate(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_t           *tl,
    proteus_convergence_report_t *out_report,
    proteus_replay_capsule_t     *out_capsule);

/**
 * @brief Immediately evaporate @p tl (explicit_bzero + VERW scrub), invoke
 *        quarantine hook if bound, and optionally build a forensic capsule.
 */
proteus_status_t proteus_convergence_quarantine_timeline(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_t           *tl,
    proteus_gate_verdict_t        verdict,
    proteus_status_t              trigger_status,
    proteus_replay_capsule_t     *out_capsule);

/**
 * @brief Build and SipHash-2-4 authenticate a .proteus_replay forensic capsule.
 */
proteus_status_t proteus_replay_capsule_build(
    proteus_replay_capsule_t           *cap,
    const proteus_timeline_t           *tl,
    const proteus_convergence_oracle_t *oracle,
    const proteus_convergence_report_t *report);

/**
 * @brief Verify .proteus_replay capsule magic, version, bounds, and SipHash-2-4
 *        integrity tag in constant time.
 */
proteus_status_t proteus_replay_capsule_verify(
    const proteus_replay_capsule_t *cap,
    proteus_causal_ctx_t           *causal_ctx);

/**
 * @brief Atomically serialize a verified .proteus_replay capsule to disk.
 */
proteus_status_t proteus_replay_capsule_write_file(
    const proteus_replay_capsule_t *cap,
    const char                     *path);

/**
 * @brief Read and structurally validate a .proteus_replay capsule from disk.
 */
proteus_status_t proteus_replay_capsule_read_file(
    proteus_replay_capsule_t *cap,
    const char               *path);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_CONVERGENCE_H */
