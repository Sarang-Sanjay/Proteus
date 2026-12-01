/**
 * @file convergence_oracle.c
 * @brief Layer 5 Wavefunction Collapse Convergence Oracle, direct Linux
 *        io_uring batched commit engine, Quarantine & Evaporation, and
 *        .proteus_replay forensic capsule serialization.
 */

#include "proteus/convergence.h"

#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* =========================================================================
 * Part 1: Direct Linux io_uring Syscall Wrapper & Fallback
 * ========================================================================= */

static void proteus_iouring_destroy(proteus_iouring_ctx_t *ctx)
{
    if (ctx == NULL || !ctx->initialized) {
        return;
    }

    if (ctx->sqes != NULL && ctx->sqes != MAP_FAILED && ctx->sqes_sz > 0U) {
        (void)munmap(ctx->sqes, ctx->sqes_sz);
    }
    if (ctx->cq_ring != NULL && ctx->cq_ring != MAP_FAILED &&
        ctx->cq_ring != ctx->sq_ring && ctx->cq_ring_sz > 0U) {
        (void)munmap(ctx->cq_ring, ctx->cq_ring_sz);
    }
    if (ctx->sq_ring != NULL && ctx->sq_ring != MAP_FAILED && ctx->sq_ring_sz > 0U) {
        (void)munmap(ctx->sq_ring, ctx->sq_ring_sz);
    }
    if (ctx->ring_fd >= 0) {
        close(ctx->ring_fd);
    }
    explicit_bzero(ctx, sizeof(*ctx));
    ctx->ring_fd = -1;
}

static proteus_status_t proteus_iouring_init(proteus_iouring_ctx_t *ctx,
                                             uint32_t               entries)
{
    if (ctx == NULL || entries == 0U) {
        return PROTEUS_ERR_INVALID;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->ring_fd = -1;

    struct io_uring_params p;
    memset(&p, 0, sizeof(p));

    long fd = syscall(__NR_io_uring_setup, (unsigned long)entries, &p);
    if (fd < 0L) {
        ctx->fallback_mode = true;
        ctx->initialized   = true;
        return PROTEUS_OK;
    }

    ctx->ring_fd    = (int)fd;
    ctx->sq_entries = p.sq_entries;
    ctx->sq_ring_sz = (size_t)p.sq_off.array + ((size_t)p.sq_entries * sizeof(uint32_t));
    ctx->cq_ring_sz =
        (size_t)p.cq_off.cqes + ((size_t)p.cq_entries * sizeof(struct io_uring_cqe));
    ctx->sqes_sz = (size_t)p.sq_entries * sizeof(struct io_uring_sqe);

    if ((p.features & IORING_FEAT_SINGLE_MMAP) != 0U) {
        if (ctx->cq_ring_sz > ctx->sq_ring_sz) {
            ctx->sq_ring_sz = ctx->cq_ring_sz;
        }
        ctx->cq_ring_sz = ctx->sq_ring_sz;
    }

    ctx->sq_ring = mmap(NULL,
                        ctx->sq_ring_sz,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE,
                        ctx->ring_fd,
                        (off_t)IORING_OFF_SQ_RING);
    if (ctx->sq_ring == MAP_FAILED) {
        ctx->sq_ring     = NULL;
        ctx->initialized = true;
        proteus_iouring_destroy(ctx);
        ctx->fallback_mode = true;
        ctx->initialized   = true;
        return PROTEUS_OK;
    }

    if ((p.features & IORING_FEAT_SINGLE_MMAP) != 0U) {
        ctx->cq_ring = ctx->sq_ring;
    } else {
        ctx->cq_ring = mmap(NULL,
                            ctx->cq_ring_sz,
                            PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_POPULATE,
                            ctx->ring_fd,
                            (off_t)IORING_OFF_CQ_RING);
        if (ctx->cq_ring == MAP_FAILED) {
            ctx->cq_ring     = NULL;
            ctx->initialized = true;
            proteus_iouring_destroy(ctx);
            ctx->fallback_mode = true;
            ctx->initialized   = true;
            return PROTEUS_OK;
        }
    }

    ctx->sqes = mmap(NULL,
                     ctx->sqes_sz,
                     PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE,
                     ctx->ring_fd,
                     (off_t)IORING_OFF_SQES);
    if (ctx->sqes == MAP_FAILED) {
        ctx->sqes        = NULL;
        ctx->initialized = true;
        proteus_iouring_destroy(ctx);
        ctx->fallback_mode = true;
        ctx->initialized   = true;
        return PROTEUS_OK;
    }

    ctx->sq_head_off  = p.sq_off.head;
    ctx->sq_tail_off  = p.sq_off.tail;
    ctx->sq_mask_off  = p.sq_off.ring_mask;
    ctx->sq_array_off = p.sq_off.array;
    ctx->cq_head_off  = p.cq_off.head;
    ctx->cq_tail_off  = p.cq_off.tail;
    ctx->cq_mask_off  = p.cq_off.ring_mask;
    ctx->cq_cqes_off  = p.cq_off.cqes;
    ctx->fallback_mode = false;
    ctx->initialized   = true;
    return PROTEUS_OK;
}

static proteus_status_t proteus_iouring_fallback_batch(
    const proteus_staged_io_op_t *ops,
    uint32_t                      op_count,
    uint32_t                     *out_flushed)
{
    uint32_t done = 0U;
    for (uint32_t i = 0U; i < op_count; i++) {
        const proteus_staged_io_op_t *op = &ops[i];
        if (op->kind == PROTEUS_IO_OP_NOP) {
            done++;
            continue;
        }
        if (op->fd < 0 || op->buf == NULL || op->len == 0U) {
            if (out_flushed != NULL) {
                *out_flushed = done;
            }
            return PROTEUS_ERR_SYSCALL;
        }
        ssize_t rc = -1;
        if (op->kind == PROTEUS_IO_OP_WRITE_FD) {
            rc = pwrite(op->fd, op->buf, op->len, (off_t)op->offset);
        } else if (op->kind == PROTEUS_IO_OP_READ_FD) {
            rc = pread(op->fd, op->buf, op->len, (off_t)op->offset);
        }
        if (rc < 0 || (size_t)rc != op->len) {
            if (out_flushed != NULL) {
                *out_flushed = done;
            }
            return PROTEUS_ERR_SYSCALL;
        }
        done++;
    }
    if (out_flushed != NULL) {
        *out_flushed = done;
    }
    return PROTEUS_OK;
}

static proteus_status_t proteus_iouring_submit_batch(
    proteus_iouring_ctx_t        *ctx,
    const proteus_staged_io_op_t *ops,
    uint32_t                      op_count,
    uint32_t                     *out_flushed)
{
    if (out_flushed != NULL) {
        *out_flushed = 0U;
    }
    if (ctx == NULL || !ctx->initialized || (op_count > 0U && ops == NULL)) {
        return PROTEUS_ERR_INVALID;
    }
    if (op_count == 0U) {
        return PROTEUS_OK;
    }
    if (ctx->fallback_mode || op_count > ctx->sq_entries) {
        return proteus_iouring_fallback_batch(ops, op_count, out_flushed);
    }

    uint8_t              *sq_base = (uint8_t *)ctx->sq_ring;
    uint8_t              *cq_base = (uint8_t *)ctx->cq_ring;
    struct io_uring_sqe  *sqes    = (struct io_uring_sqe *)ctx->sqes;
    uint32_t             *sq_tail = (uint32_t *)(void *)(sq_base + ctx->sq_tail_off);
    uint32_t              sq_mask = *(const uint32_t *)(const void *)(sq_base + ctx->sq_mask_off);
    uint32_t             *sq_arr  = (uint32_t *)(void *)(sq_base + ctx->sq_array_off);
    uint32_t             *cq_head = (uint32_t *)(void *)(cq_base + ctx->cq_head_off);
    uint32_t             *cq_tail = (uint32_t *)(void *)(cq_base + ctx->cq_tail_off);
    uint32_t              cq_mask = *(const uint32_t *)(const void *)(cq_base + ctx->cq_mask_off);
    struct io_uring_cqe  *cqes    = (struct io_uring_cqe *)(void *)(cq_base + ctx->cq_cqes_off);

    uint32_t tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
    for (uint32_t i = 0U; i < op_count; i++) {
        const proteus_staged_io_op_t *op  = &ops[i];
        uint32_t                      idx = (tail + i) & sq_mask;
        struct io_uring_sqe          *sqe = &sqes[idx];
        memset(sqe, 0, sizeof(*sqe));

        if (op->kind == PROTEUS_IO_OP_WRITE_FD) {
            sqe->opcode = (uint8_t)IORING_OP_WRITE;
            sqe->fd     = op->fd;
            sqe->off    = op->offset;
            sqe->addr   = (uint64_t)(uintptr_t)op->buf;
            sqe->len    = (uint32_t)op->len;
        } else if (op->kind == PROTEUS_IO_OP_READ_FD) {
            sqe->opcode = (uint8_t)IORING_OP_READ;
            sqe->fd     = op->fd;
            sqe->off    = op->offset;
            sqe->addr   = (uint64_t)(uintptr_t)op->buf;
            sqe->len    = (uint32_t)op->len;
        } else {
            sqe->opcode = (uint8_t)IORING_OP_NOP;
        }
        sqe->user_data = (uint64_t)i;
        sq_arr[idx]    = idx;
    }
    __atomic_store_n(sq_tail, tail + op_count, __ATOMIC_RELEASE);

    long enter_rc = syscall(__NR_io_uring_enter,
                            (long)ctx->ring_fd,
                            (unsigned long)op_count,
                            (unsigned long)op_count,
                            (unsigned long)IORING_ENTER_GETEVENTS,
                            NULL,
                            0UL);
    if (enter_rc < 0L) {
        return PROTEUS_ERR_SYSCALL;
    }

    uint32_t head     = __atomic_load_n(cq_head, __ATOMIC_RELAXED);
    uint32_t avail    = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    uint32_t reaped   = 0U;
    bool     io_error = false;

    while (head != avail && reaped < op_count) {
        const struct io_uring_cqe *cqe = &cqes[head & cq_mask];
        if (cqe->res < 0 || cqe->user_data >= (uint64_t)op_count) {
            io_error = true;
        } else {
            const proteus_staged_io_op_t *op = &ops[(uint32_t)cqe->user_data];
            if (op->kind != PROTEUS_IO_OP_NOP && (size_t)cqe->res != op->len) {
                io_error = true;
            }
        }
        head++;
        reaped++;
    }
    __atomic_store_n(cq_head, head, __ATOMIC_RELEASE);

    if (out_flushed != NULL) {
        *out_flushed = io_error ? 0U : reaped;
    }
    return (io_error || reaped != op_count) ? PROTEUS_ERR_SYSCALL : PROTEUS_OK;
}

/* =========================================================================
 * Part 2: Convergence Oracle Lifecycle & Staging APIs
 * ========================================================================= */

proteus_status_t proteus_convergence_oracle_init(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_mgr_t       *timeline_mgr,
    proteus_causal_ctx_t         *causal_ctx)
{
    if (oracle == NULL || timeline_mgr == NULL || !timeline_mgr->initialized) {
        return PROTEUS_ERR_INVALID;
    }

    memset(oracle, 0, sizeof(*oracle));
    oracle->timeline_mgr = timeline_mgr;
    oracle->causal_ctx   = causal_ctx;

    if (pthread_mutex_init(&oracle->lock, NULL) != 0) {
        explicit_bzero(oracle, sizeof(*oracle));
        return PROTEUS_ERR_SYSCALL;
    }

    proteus_status_t io_rc =
        proteus_iouring_init(&oracle->iouring, PROTEUS_IOURING_QUEUE_DEPTH);
    if (io_rc != PROTEUS_OK) {
        (void)pthread_mutex_destroy(&oracle->lock);
        explicit_bzero(oracle, sizeof(*oracle));
        return io_rc;
    }

    oracle->initialized = true;

    PROTEUS_TRACE(proteus_rdpkru(),
                  0U,
                  0ULL,
                  0U,
                  "convergence_oracle_init iouring_fallback=%d",
                  oracle->iouring.fallback_mode ? 1 : 0);
    return PROTEUS_OK;
}

proteus_status_t proteus_convergence_oracle_destroy(
    proteus_convergence_oracle_t *oracle)
{
    if (oracle == NULL || !oracle->initialized) {
        return PROTEUS_OK;
    }

    if (pthread_mutex_lock(&oracle->lock) == 0) {
        proteus_iouring_destroy(&oracle->iouring);
        oracle->initialized = false;
        (void)pthread_mutex_unlock(&oracle->lock);
    } else {
        proteus_iouring_destroy(&oracle->iouring);
        oracle->initialized = false;
    }

    (void)pthread_mutex_destroy(&oracle->lock);
    explicit_bzero(oracle, sizeof(*oracle));
    return PROTEUS_OK;
}

proteus_status_t proteus_convergence_bind_quarantine_hook(
    proteus_convergence_oracle_t *oracle,
    proteus_quarantine_hook_t     hook,
    void                         *hook_ctx)
{
    if (oracle == NULL || !oracle->initialized) {
        return PROTEUS_ERR_INVALID;
    }
    if (pthread_mutex_lock(&oracle->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    oracle->quarantine_hook = hook;
    oracle->quarantine_ctx  = hook_ctx;
    (void)pthread_mutex_unlock(&oracle->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_convergence_stage_io(
    proteus_convergence_oracle_t *oracle,
    const proteus_staged_io_op_t *op)
{
    if (oracle == NULL || !oracle->initialized || op == NULL) {
        return PROTEUS_ERR_INVALID;
    }
    if (op->kind != PROTEUS_IO_OP_NOP &&
        (op->fd < 0 || op->buf == NULL || op->len == 0U || op->len > (size_t)UINT32_MAX)) {
        return PROTEUS_ERR_INVALID;
    }

    /* Confused-deputy defense: reject PKEY 1 Shadow slab buffers staged for I/O */
    if (op->kind != PROTEUS_IO_OP_NOP && oracle->timeline_mgr != NULL &&
        oracle->timeline_mgr->slab != NULL &&
        oracle->timeline_mgr->slab->base != NULL &&
        oracle->timeline_mgr->slab->total_pages > 0U) {
        uintptr_t slab_start = (uintptr_t)oracle->timeline_mgr->slab->base;
        uintptr_t slab_end   = slab_start +
            (oracle->timeline_mgr->slab->total_pages * PROTEUS_PAGE_SIZE);
        uintptr_t buf_start  = (uintptr_t)op->buf;
        uintptr_t buf_end    = (buf_start <= UINTPTR_MAX - op->len)
                                   ? (buf_start + op->len)
                                   : UINTPTR_MAX;
        if (buf_start < slab_end && buf_end > slab_start) {
            return PROTEUS_ERR_PKEY;
        }
    }

    if (pthread_mutex_lock(&oracle->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    if (oracle->staged_op_count >= PROTEUS_CONVERGENCE_MAX_STAGED_OPS) {
        (void)pthread_mutex_unlock(&oracle->lock);
        return PROTEUS_ERR_NOMEM;
    }

    oracle->staged_ops[oracle->staged_op_count++] = *op;
    (void)pthread_mutex_unlock(&oracle->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_convergence_stage_ghost_event(
    proteus_convergence_oracle_t *oracle,
    const proteus_ghost_event_t  *event,
    uint64_t                      mac,
    bool                          has_mac)
{
    if (oracle == NULL || !oracle->initialized || event == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&oracle->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    if (oracle->staged_event_count >= PROTEUS_CONVERGENCE_MAX_EVENTS) {
        (void)pthread_mutex_unlock(&oracle->lock);
        return PROTEUS_ERR_NOMEM;
    }

    proteus_staged_event_t *dst =
        &oracle->staged_events[oracle->staged_event_count++];
    dst->event   = *event;
    dst->mac     = mac;
    dst->has_mac = has_mac;

    (void)pthread_mutex_unlock(&oracle->lock);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 3: Gates 1-3 (CoW Version, Causalis Taint/Mirage, & SipHash MAC)
 * ========================================================================= */

static proteus_status_t proteus_gate1_check_cow_locked(proteus_timeline_t *tl)
{
    return proteus_timeline_validate(tl);
}

static proteus_status_t proteus_gate2_check_taint_and_mirage_locked(
    proteus_convergence_oracle_t *oracle,
    proteus_gate_verdict_t       *out_verdict)
{
    for (uint32_t i = 0U; i < oracle->staged_event_count; i++) {
        const proteus_staged_event_t *se = &oracle->staged_events[i];
        if (se->event.verdict == PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM) {
            if (out_verdict != NULL) {
                *out_verdict = PROTEUS_GATE_QUARANTINED_MIRAGE;
            }
            return PROTEUS_ERR_TAINTED;
        }
    }

    if (oracle->causal_ctx != NULL && oracle->causal_ctx->initialized) {
        for (uint32_t i = 0U; i < oracle->staged_op_count; i++) {
            const proteus_staged_io_op_t *op = &oracle->staged_ops[i];
            if (op->kind == PROTEUS_IO_OP_WRITE_FD &&
                op->taint_checked &&
                op->buf != NULL &&
                op->len > 0U) {
                proteus_status_t rc = proteus_causal_check_sink(
                    oracle->causal_ctx, op->buf, op->len, op->sink_kind);
                if (rc != PROTEUS_OK) {
                    if (out_verdict != NULL) {
                        *out_verdict = PROTEUS_GATE_QUARANTINED_TAINT;
                    }
                    return rc;
                }
            }
        }
    }

    return PROTEUS_OK;
}

static bool proteus_replay_cache_contains_locked(
    const proteus_convergence_oracle_t *oracle,
    uint64_t                            kernel_nonce,
    uint64_t                            seq)
{
    for (uint32_t i = 0U; i < oracle->replay_cache_count; i++) {
        if (oracle->replay_cache[i].kernel_nonce == kernel_nonce &&
            oracle->replay_cache[i].seq == seq) {
            return true;
        }
    }
    return false;
}

static void proteus_replay_cache_record_locked(
    proteus_convergence_oracle_t *oracle,
    uint64_t                      kernel_nonce,
    uint64_t                      seq)
{
    uint32_t idx = oracle->replay_cache_head;
    oracle->replay_cache[idx].kernel_nonce = kernel_nonce;
    oracle->replay_cache[idx].seq          = seq;
    oracle->replay_cache_head =
        (oracle->replay_cache_head + 1U) % PROTEUS_CONVERGENCE_REPLAY_CACHE;
    if (oracle->replay_cache_count < PROTEUS_CONVERGENCE_REPLAY_CACHE) {
        oracle->replay_cache_count++;
    }
}

static proteus_status_t proteus_gate3_check_macs_locked(
    proteus_convergence_oracle_t *oracle,
    const proteus_timeline_t     *tl)
{
    for (uint32_t i = 0U; i < oracle->staged_event_count; i++) {
        const proteus_staged_event_t *se = &oracle->staged_events[i];
        if (!se->has_mac) {
            continue;
        }
        if (oracle->causal_ctx == NULL || !oracle->causal_ctx->initialized) {
            return PROTEUS_ERR_INVALID;
        }
        if (tl != NULL && tl->nonce != 0ULL && se->event.kernel_nonce != 0ULL &&
            se->event.kernel_nonce != tl->nonce) {
            return PROTEUS_ERR_TAINTED;
        }
        if (proteus_replay_cache_contains_locked(
                oracle, se->event.kernel_nonce, se->event.seq)) {
            return PROTEUS_ERR_TAINTED;
        }
        for (uint32_t j = 0U; j < i; j++) {
            const proteus_staged_event_t *prev = &oracle->staged_events[j];
            if (prev->has_mac &&
                prev->event.kernel_nonce == se->event.kernel_nonce &&
                prev->event.seq == se->event.seq) {
                return PROTEUS_ERR_TAINTED;
            }
        }

        proteus_causal_mac_input_t mac_in;
        memset(&mac_in, 0, sizeof(mac_in));
        mac_in.kernel_nonce      = se->event.kernel_nonce;
        mac_in.seq               = se->event.seq;
        mac_in.syscall_id        = (uint32_t)se->event.syscall_kind;
        mac_in.arg_count         = 2U;
        mac_in.args[0]           = se->event.arg0;
        mac_in.args[1]           = se->event.arg1;
        mac_in.taint_bitmap      = (uint64_t)se->event.verdict;
        mac_in.active_variant_id = se->event.variant_id;

        proteus_status_t rc =
            proteus_causal_verify_mac(oracle->causal_ctx, &mac_in, se->mac);
        if (rc != PROTEUS_OK) {
            return rc;
        }
    }

    for (uint32_t i = 0U; i < oracle->staged_event_count; i++) {
        const proteus_staged_event_t *se = &oracle->staged_events[i];
        if (se->has_mac) {
            proteus_replay_cache_record_locked(
                oracle, se->event.kernel_nonce, se->event.seq);
        }
    }
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 4: Gate 4 (Atomic Canonical Commit vs. Quarantine & Evaporation)
 * ========================================================================= */

static uint64_t proteus_cap_compute_mac_internal(const proteus_replay_capsule_t *cap,
                                                 const proteus_causal_ctx_t     *causal_ctx);

static void proteus_oracle_quarantine_locked(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_t           *tl,
    proteus_gate_verdict_t        verdict,
    proteus_status_t              trigger_status,
    proteus_convergence_report_t *report,
    proteus_replay_capsule_t     *out_capsule)
{
    if (out_capsule != NULL) {
        if (proteus_replay_capsule_build(out_capsule, tl, oracle, report) ==
            PROTEUS_OK) {
            out_capsule->gate_verdict   = (uint32_t)verdict;
            out_capsule->trigger_status = (int32_t)trigger_status;
            out_capsule->capsule_mac    = proteus_cap_compute_mac_internal(
                out_capsule, oracle->causal_ctx);
            if (report != NULL) {
                report->capsule_written = true;
            }
        }
    }

    (void)proteus_timeline_evaporate(tl);

    if (oracle->quarantine_hook != NULL) {
        proteus_shadow_pid_cfg_t qcfg;
        memset(&qcfg, 0, sizeof(qcfg));
        qcfg.kernel_nonce         = tl->nonce;
        qcfg.timeline_id          = tl->timeline_id;
        qcfg.active_variant_id    = tl->active_variant;
        qcfg.blocked_syscall_mask = PROTEUS_MIRAGE_MASK_ALL;
        qcfg.mode                 = PROTEUS_MIRAGE_MODE_QUARANTINE;
        (void)oracle->quarantine_hook(
            oracle->quarantine_ctx, (uint32_t)getpid(), &qcfg);
    }

    oracle->stat_quarantines++;
    if (verdict == PROTEUS_GATE_QUARANTINED_CONFLICT) {
        oracle->stat_conflicts++;
    } else if (verdict == PROTEUS_GATE_QUARANTINED_TAINT) {
        oracle->stat_taint_blocks++;
    } else if (verdict == PROTEUS_GATE_QUARANTINED_MAC) {
        oracle->stat_mac_blocks++;
    } else if (verdict == PROTEUS_GATE_QUARANTINED_MIRAGE) {
        oracle->stat_mirage_blocks++;
    }

    oracle->staged_op_count    = 0U;
    oracle->staged_event_count = 0U;
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(),
                  tl->active_variant,
                  tl->nonce,
                  0U,
                  "convergence_quarantine tl=%" PRIu64 " verdict=%u status=%d",
                  tl->timeline_id,
                  (unsigned)verdict,
                  (int)trigger_status);
}

proteus_status_t proteus_convergence_quarantine_timeline(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_t           *tl,
    proteus_gate_verdict_t        verdict,
    proteus_status_t              trigger_status,
    proteus_replay_capsule_t     *out_capsule)
{
    if (oracle == NULL || !oracle->initialized || tl == NULL) {
        return PROTEUS_ERR_INVALID;
    }
    if (pthread_mutex_lock(&oracle->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    proteus_convergence_report_t report;
    memset(&report, 0, sizeof(report));
    report.verdict     = verdict;
    report.quarantined = true;

    proteus_oracle_quarantine_locked(
        oracle, tl, verdict, trigger_status, &report, out_capsule);

    (void)pthread_mutex_unlock(&oracle->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_convergence_evaluate(
    proteus_convergence_oracle_t *oracle,
    proteus_timeline_t           *tl,
    proteus_convergence_report_t *out_report,
    proteus_replay_capsule_t     *out_capsule)
{
    if (oracle == NULL || !oracle->initialized || tl == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&oracle->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    proteus_convergence_report_t rep;
    memset(&rep, 0, sizeof(rep));

    /* Gate 1: Optimistic CoW version validation */
    proteus_status_t rc = proteus_gate1_check_cow_locked(tl);
    if (rc != PROTEUS_OK) {
        rep.verdict     = PROTEUS_GATE_QUARANTINED_CONFLICT;
        rep.quarantined = true;
        proteus_oracle_quarantine_locked(
            oracle, tl, rep.verdict, rc, &rep, out_capsule);
        if (out_report != NULL) {
            *out_report = rep;
        }
        (void)pthread_mutex_unlock(&oracle->lock);
        return rc;
    }
    rep.gate1_cow_ok = true;

    /* Gate 2: Causalis taint & Syscall Mirage verification */
    proteus_gate_verdict_t g2_verdict = PROTEUS_GATE_QUARANTINED_TAINT;
    rc = proteus_gate2_check_taint_and_mirage_locked(oracle, &g2_verdict);
    if (rc != PROTEUS_OK) {
        rep.verdict     = g2_verdict;
        rep.quarantined = true;
        proteus_oracle_quarantine_locked(
            oracle, tl, rep.verdict, rc, &rep, out_capsule);
        if (out_report != NULL) {
            *out_report = rep;
        }
        (void)pthread_mutex_unlock(&oracle->lock);
        return rc;
    }
    rep.gate2_taint_ok = true;

    /* Gate 3: Constant-time SipHash-2-4 kernel_nonce MAC verification */
    rc = proteus_gate3_check_macs_locked(oracle, tl);
    if (rc != PROTEUS_OK) {
        rep.verdict     = PROTEUS_GATE_QUARANTINED_MAC;
        rep.quarantined = true;
        proteus_oracle_quarantine_locked(
            oracle, tl, rep.verdict, rc, &rep, out_capsule);
        if (out_report != NULL) {
            *out_report = rep;
        }
        (void)pthread_mutex_unlock(&oracle->lock);
        return rc;
    }
    rep.gate3_mac_ok = true;

    /* Gate 4a: Flush staged I/O ops in a single batched io_uring submission */
    uint32_t flushed = 0U;
    rc               = proteus_iouring_submit_batch(
        &oracle->iouring, oracle->staged_ops, oracle->staged_op_count, &flushed);
    if (rc != PROTEUS_OK) {
        rep.verdict     = PROTEUS_GATE_ERR_IO;
        rep.quarantined = true;
        proteus_oracle_quarantine_locked(
            oracle, tl, rep.verdict, rc, &rep, out_capsule);
        if (out_report != NULL) {
            *out_report = rep;
        }
        (void)pthread_mutex_unlock(&oracle->lock);
        return rc;
    }

    /* Gate 4b: Commit CoW pages to Canonical Reality (PKEY 0) after I/O succeeds */
    uint32_t dirty_pages = tl->dirty_count;
    rc                   = proteus_timeline_commit_canonical(tl);
    if (rc != PROTEUS_OK) {
        rep.verdict     = (rc == PROTEUS_ERR_CONFLICT) ? PROTEUS_GATE_QUARANTINED_CONFLICT
                                                       : PROTEUS_GATE_ERR_IO;
        rep.quarantined = true;
        proteus_oracle_quarantine_locked(
            oracle, tl, rep.verdict, rc, &rep, out_capsule);
        if (out_report != NULL) {
            *out_report = rep;
        }
        (void)pthread_mutex_unlock(&oracle->lock);
        return rc;
    }

    rep.gate4_commit_ok = true;
    rep.verdict         = PROTEUS_GATE_COMMITTED;
    rep.committed_pages = dirty_pages;
    rep.flushed_ops     = flushed;

    oracle->stat_commits++;
    oracle->stat_io_flushed += (uint64_t)flushed;
    oracle->staged_op_count    = 0U;
    oracle->staged_event_count = 0U;
    proteus_pkey1_lock();

    if (out_report != NULL) {
        *out_report = rep;
    }
    (void)pthread_mutex_unlock(&oracle->lock);

    PROTEUS_TRACE(proteus_rdpkru(),
                  tl->active_variant,
                  tl->nonce,
                  flushed,
                  "convergence_commit tl=%" PRIu64 " pages=%u io_ops=%u",
                  tl->timeline_id,
                  dirty_pages,
                  flushed);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 5: .proteus_replay Forensic Capsule Serialization & SipHash-2-4
 * ========================================================================= */

static uint64_t proteus_cap_rotl64(uint64_t x, int b)
{
    return (x << b) | (x >> (64 - b));
}

static uint64_t proteus_cap_load64_le(const uint8_t *p)
{
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

#define PROTEUS_CAP_SIPROUND()       \
    do {                             \
        v0 += v1;                    \
        v1 = proteus_cap_rotl64(v1, 13); \
        v1 ^= v0;                    \
        v0 = proteus_cap_rotl64(v0, 32); \
        v2 += v3;                    \
        v3 = proteus_cap_rotl64(v3, 16); \
        v3 ^= v2;                    \
        v0 += v3;                    \
        v3 = proteus_cap_rotl64(v3, 21); \
        v3 ^= v0;                    \
        v2 += v1;                    \
        v1 = proteus_cap_rotl64(v1, 17); \
        v1 ^= v2;                    \
        v2 = proteus_cap_rotl64(v2, 32); \
    } while (0)

static uint64_t proteus_cap_siphash24(const uint8_t  key[16],
                                      const uint8_t *in,
                                      size_t         inlen)
{
    uint64_t k0 = proteus_cap_load64_le(key);
    uint64_t k1 = proteus_cap_load64_le(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b  = ((uint64_t)inlen) << 56;
    const uint8_t *end  = in + (inlen - (inlen % 8U));
    size_t         left = inlen & 7U;

    for (; in != end; in += 8) {
        uint64_t m = proteus_cap_load64_le(in);
        v3 ^= m;
        PROTEUS_CAP_SIPROUND();
        PROTEUS_CAP_SIPROUND();
        v0 ^= m;
    }

    switch (left) {
    case 7:
        b |= ((uint64_t)in[6]) << 48;
        /* fall through */
    case 6:
        b |= ((uint64_t)in[5]) << 40;
        /* fall through */
    case 5:
        b |= ((uint64_t)in[4]) << 32;
        /* fall through */
    case 4:
        b |= ((uint64_t)in[3]) << 24;
        /* fall through */
    case 3:
        b |= ((uint64_t)in[2]) << 16;
        /* fall through */
    case 2:
        b |= ((uint64_t)in[1]) << 8;
        /* fall through */
    case 1:
        b |= ((uint64_t)in[0]);
        /* fall through */
    default:
        break;
    }

    v3 ^= b;
    PROTEUS_CAP_SIPROUND();
    PROTEUS_CAP_SIPROUND();
    v0 ^= b;
    v2 ^= 0xffULL;
    PROTEUS_CAP_SIPROUND();
    PROTEUS_CAP_SIPROUND();
    PROTEUS_CAP_SIPROUND();
    PROTEUS_CAP_SIPROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

static uint64_t proteus_cap_compute_mac_internal(const proteus_replay_capsule_t *cap,
                                                 const proteus_causal_ctx_t     *causal_ctx)
{
    uint8_t key[PROTEUS_SIPHASH_KEY_BYTES];
    if (cap->mac_keyed_with_ctx != 0U &&
        causal_ctx != NULL &&
        causal_ctx->initialized) {
        memcpy(key, causal_ctx->siphash_key, sizeof(key));
    } else {
        uint64_t k0 = cap->kernel_nonce ^ 0x50524F5445555337ULL;
        uint64_t k1 = cap->timeline_id ^ 0x5245504C41594B37ULL;
        memcpy(key, &k0, sizeof(k0));
        memcpy(key + 8, &k1, sizeof(k1));
    }

    size_t body_len = offsetof(proteus_replay_capsule_t, capsule_mac);
    uint64_t tag    = proteus_cap_siphash24(key, (const uint8_t *)cap, body_len);
    explicit_bzero(key, sizeof(key));
    return tag;
}

proteus_status_t proteus_replay_capsule_build(
    proteus_replay_capsule_t           *cap,
    const proteus_timeline_t           *tl,
    const proteus_convergence_oracle_t *oracle,
    const proteus_convergence_report_t *report)
{
    if (cap == NULL || tl == NULL || oracle == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    memset(cap, 0, sizeof(*cap));
    cap->magic             = PROTEUS_REPLAY_MAGIC;
    cap->version           = PROTEUS_REPLAY_VERSION;
    cap->active_variant_id = tl->active_variant;
    cap->timeline_id       = tl->timeline_id;
    cap->kernel_nonce      = tl->nonce;
    cap->gate_verdict      = (report != NULL) ? (uint32_t)report->verdict
                                              : (uint32_t)PROTEUS_GATE_QUARANTINED_MIRAGE;
    cap->trigger_status    = 0;
    cap->dirty_page_count  = tl->dirty_count;

    uint32_t ev_n = oracle->staged_event_count;
    if (ev_n > PROTEUS_REPLAY_MAX_EVENTS) {
        ev_n = PROTEUS_REPLAY_MAX_EVENTS;
    }
    cap->event_count = ev_n;
    for (uint32_t i = 0U; i < ev_n; i++) {
        cap->events[i] = oracle->staged_events[i];
    }

    if (oracle->causal_ctx != NULL && oracle->causal_ctx->initialized) {
        cap->mac_keyed_with_ctx = 1U;
        uint64_t total_seq      = oracle->causal_ctx->provenance_seq;
        uint32_t prov_n =
            (total_seq > PROTEUS_REPLAY_MAX_PROVENANCE)
                ? PROTEUS_REPLAY_MAX_PROVENANCE
                : (uint32_t)total_seq;
        cap->provenance_count = prov_n;
        for (uint32_t i = 0U; i < prov_n; i++) {
            size_t idx =
                (oracle->causal_ctx->provenance_head + PROTEUS_TAINT_PROVENANCE_CAP -
                 (size_t)prov_n + (size_t)i) %
                PROTEUS_TAINT_PROVENANCE_CAP;
            cap->provenance[i] = oracle->causal_ctx->provenance[idx];
        }
    }

    cap->capsule_mac = proteus_cap_compute_mac_internal(cap, oracle->causal_ctx);
    return PROTEUS_OK;
}

proteus_status_t proteus_replay_capsule_verify(
    const proteus_replay_capsule_t *cap,
    proteus_causal_ctx_t           *causal_ctx)
{
    if (cap == NULL) {
        return PROTEUS_ERR_INVALID;
    }
    if (cap->magic != PROTEUS_REPLAY_MAGIC ||
        cap->version != PROTEUS_REPLAY_VERSION ||
        cap->provenance_count > PROTEUS_REPLAY_MAX_PROVENANCE ||
        cap->event_count > PROTEUS_REPLAY_MAX_EVENTS) {
        return PROTEUS_ERR_INVALID;
    }

    if (cap->mac_keyed_with_ctx != 0U &&
        (causal_ctx == NULL || !causal_ctx->initialized)) {
        return PROTEUS_ERR_INVALID;
    }

    uint64_t expected = proteus_cap_compute_mac_internal(cap, causal_ctx);
    uint64_t diff     = expected ^ cap->capsule_mac;
    return (diff == 0ULL) ? PROTEUS_OK : PROTEUS_ERR_TAINTED;
}

proteus_status_t proteus_replay_capsule_write_file(
    const proteus_replay_capsule_t *cap,
    const char                     *path)
{
    if (cap == NULL || path == NULL || path[0] == '\0') {
        return PROTEUS_ERR_INVALID;
    }
    if (cap->magic != PROTEUS_REPLAY_MAGIC ||
        cap->version != PROTEUS_REPLAY_VERSION ||
        cap->provenance_count > PROTEUS_REPLAY_MAX_PROVENANCE ||
        cap->event_count > PROTEUS_REPLAY_MAX_EVENTS) {
        return PROTEUS_ERR_INVALID;
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    const uint8_t *ptr = (const uint8_t *)cap;
    size_t         rem = sizeof(*cap);
    while (rem > 0U) {
        ssize_t n = write(fd, ptr, rem);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return PROTEUS_ERR_SYSCALL;
        }
        if (n == 0) {
            close(fd);
            return PROTEUS_ERR_SYSCALL;
        }
        ptr += (size_t)n;
        rem -= (size_t)n;
    }

    if (close(fd) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    return PROTEUS_OK;
}

proteus_status_t proteus_replay_capsule_read_file(
    proteus_replay_capsule_t *cap,
    const char               *path)
{
    if (cap == NULL || path == NULL || path[0] == '\0') {
        return PROTEUS_ERR_INVALID;
    }

    memset(cap, 0, sizeof(*cap));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    uint8_t *ptr = (uint8_t *)cap;
    size_t   rem = sizeof(*cap);
    while (rem > 0U) {
        ssize_t n = read(fd, ptr, rem);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            explicit_bzero(cap, sizeof(*cap));
            return PROTEUS_ERR_SYSCALL;
        }
        if (n == 0) {
            close(fd);
            explicit_bzero(cap, sizeof(*cap));
            return PROTEUS_ERR_INVALID;
        }
        ptr += (size_t)n;
        rem -= (size_t)n;
    }
    close(fd);

    if (cap->magic != PROTEUS_REPLAY_MAGIC ||
        cap->version != PROTEUS_REPLAY_VERSION ||
        cap->provenance_count > PROTEUS_REPLAY_MAX_PROVENANCE ||
        cap->event_count > PROTEUS_REPLAY_MAX_EVENTS) {
        explicit_bzero(cap, sizeof(*cap));
        return PROTEUS_ERR_INVALID;
    }

    return PROTEUS_OK;
}
