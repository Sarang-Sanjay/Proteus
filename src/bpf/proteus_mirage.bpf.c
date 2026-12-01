// SPDX-License-Identifier: GPL-2.0
/**
 * @file proteus_mirage.bpf.c
 * @brief Layer 4 Linux CO-RE BPF LSM Syscall Mirage & Ghost Commit Queue.
 */

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "proteus/uapi/bpf_mirage_types.h"

char LICENSE[] SEC("license") = "GPL";

#ifndef EPERM
#define EPERM 1
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef O_WRONLY
#define O_WRONLY 00000001U
#endif
#ifndef O_RDWR
#define O_RDWR 00000002U
#endif
#ifndef O_CREAT
#define O_CREAT 00000100U
#endif
#ifndef O_TRUNC
#define O_TRUNC 00001000U
#endif
#ifndef O_APPEND
#define O_APPEND 00002000U
#endif
#ifndef S_IFMT
#define S_IFMT 00170000U
#endif
#ifndef S_IFREG
#define S_IFREG 0100000U
#endif
#ifndef S_ISREG
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#endif

/** Tracked Shadow / Quarantine TGIDs -> containment configuration. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, PROTEUS_MIRAGE_MAX_PIDS);
    __type(key, __u32);
    __type(value, proteus_shadow_pid_cfg_t);
} proteus_shadow_pids SEC(".maps");

/** Ghost Commit Queue ring buffer delivering 128B events to user space. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, PROTEUS_GHOST_RING_BYTES);
} proteus_ghost_ring SEC(".maps");

/** Zero-contention per-CPU mirage counters (single slot key 0). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, proteus_mirage_stats_t);
} proteus_mirage_stats SEC(".maps");

static __u64 g_event_seq = 1ULL;

static __always_inline __attribute__((unused)) proteus_mirage_stats_t *
proteus_get_stats(void)
{
    __u32 key = 0U;
    return bpf_map_lookup_elem(&proteus_mirage_stats, &key);
}

static __always_inline __attribute__((unused)) __u64
proteus_next_seq(void)
{
    return __sync_fetch_and_add(&g_event_seq, 1ULL);
}

static __always_inline __attribute__((unused)) void
proteus_emit_ghost_event(const proteus_shadow_pid_cfg_t *cfg,
                         __u32                           tgid,
                         __u32                           pid,
                         __u8                            syscall_kind,
                         __u8                            verdict,
                         __u8                            flags,
                         __u64                           arg0,
                         __u64                           arg1,
                         const char                     *detail_kernel_str)
{
    proteus_mirage_stats_t *stats = proteus_get_stats();
    proteus_ghost_event_t *evt =
        bpf_ringbuf_reserve(&proteus_ghost_ring, sizeof(*evt), 0);
    if (!evt) {
        if (stats) {
            stats->ring_dropped++;
        }
        return;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->kernel_nonce = cfg ? cfg->kernel_nonce : 0ULL;
    evt->timeline_id  = cfg ? cfg->timeline_id : 0ULL;
    evt->seq          = proteus_next_seq();
    evt->arg0         = arg0;
    evt->arg1         = arg1;
    evt->tgid         = tgid;
    evt->pid          = pid;
    evt->variant_id   = cfg ? cfg->active_variant_id : 0U;
    evt->syscall_kind = syscall_kind;
    evt->verdict      = verdict;
    evt->flags        = flags;
    evt->reserved     = 0U;

    if (detail_kernel_str) {
        bpf_probe_read_kernel_str(evt->detail, sizeof(evt->detail), detail_kernel_str);
    }

    bpf_ringbuf_submit(evt, 0);
    if (stats) {
        stats->diverted++;
    }
}

static __always_inline const proteus_shadow_pid_cfg_t *
proteus_lookup_current_cfg(__u32 *out_tgid, __u32 *out_pid)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(id >> 32);
    *out_tgid = tgid;
    *out_pid  = (__u32)id;
    return bpf_map_lookup_elem(&proteus_shadow_pids, &tgid);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(proteus_lsm_bprm_check, struct linux_binprm *bprm)
{
    (void)ctx;
    __u32 tgid = 0U;
    __u32 pid  = 0U;
    const proteus_shadow_pid_cfg_t *cfg = proteus_lookup_current_cfg(&tgid, &pid);
    if (!cfg || cfg->mode == PROTEUS_MIRAGE_MODE_CANONICAL) {
        return 0;
    }

    proteus_mirage_stats_t *stats = proteus_get_stats();
    if (stats) {
        stats->inspected++;
    }

    if (cfg->mode != PROTEUS_MIRAGE_MODE_QUARANTINE &&
        (cfg->blocked_syscall_mask & PROTEUS_MIRAGE_MASK_BPRM_EXEC) == 0U) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    const char *filename = BPF_CORE_READ(bprm, filename);
    __u8 verdict = cfg->audit_only ? PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST
                                   : PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    proteus_emit_ghost_event(cfg,
                             tgid,
                             pid,
                             PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC,
                             verdict,
                             0U,
                             0ULL,
                             0ULL,
                             filename);

    if (cfg->audit_only) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    if (stats) {
        stats->blocked++;
    }
    return -EPERM;
}


SEC("lsm/socket_connect")
int BPF_PROG(proteus_lsm_socket_connect,
             struct socket   *sock,
             struct sockaddr *address,
             int              addrlen)
{
    (void)ctx;
    (void)sock;

    __u32 tgid = 0U;
    __u32 pid  = 0U;
    const proteus_shadow_pid_cfg_t *cfg = proteus_lookup_current_cfg(&tgid, &pid);
    if (!cfg || cfg->mode == PROTEUS_MIRAGE_MODE_CANONICAL) {
        return 0;
    }

    proteus_mirage_stats_t *stats = proteus_get_stats();
    if (stats) {
        stats->inspected++;
    }

    if (cfg->mode != PROTEUS_MIRAGE_MODE_QUARANTINE &&
        (cfg->blocked_syscall_mask & PROTEUS_MIRAGE_MASK_SOCK_CONNECT) == 0U) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    __u16 family = 0U;
    __u64 port   = 0ULL;
    __u64 addr_info = 0ULL;
    if (address && addrlen >= (int)sizeof(__u16)) {
        bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);
        if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
            struct sockaddr_in sin4 = {};
            bpf_probe_read_kernel(&sin4, sizeof(sin4), address);
            __u16 raw_port = sin4.sin_port;
            port = (__u64)(((__u16)(raw_port >> 8)) | ((__u16)((raw_port & 0xFFU) << 8)));
            addr_info = ((__u64)AF_INET << 32) | (__u64)sin4.sin_addr.s_addr;
        } else if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
            struct sockaddr_in6 sin6 = {};
            bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
            __u16 raw_port = sin6.sin6_port;
            port = (__u64)(((__u16)(raw_port >> 8)) | ((__u16)((raw_port & 0xFFU) << 8)));
            addr_info = ((__u64)AF_INET6 << 32);
        } else {
            addr_info = ((__u64)family << 32);
        }
    }

    __u8 verdict = cfg->audit_only ? PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST
                                   : PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    proteus_emit_ghost_event(cfg,
                             tgid,
                             pid,
                             PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT,
                             verdict,
                             (__u8)family,
                             port,
                             addr_info,
                             NULL);

    if (cfg->audit_only) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    if (stats) {
        stats->blocked++;
    }
    return -EPERM;
}


SEC("lsm/socket_sendmsg")
int BPF_PROG(proteus_lsm_socket_sendmsg,
             struct socket *sock,
             struct msghdr *msg,
             int            size)
{
    (void)ctx;
    (void)sock;

    __u32 tgid = 0U;
    __u32 pid  = 0U;
    const proteus_shadow_pid_cfg_t *cfg = proteus_lookup_current_cfg(&tgid, &pid);
    if (!cfg || cfg->mode == PROTEUS_MIRAGE_MODE_CANONICAL) {
        return 0;
    }

    proteus_mirage_stats_t *stats = proteus_get_stats();
    if (stats) {
        stats->inspected++;
    }

    if (cfg->mode != PROTEUS_MIRAGE_MODE_QUARANTINE &&
        (cfg->blocked_syscall_mask & PROTEUS_MIRAGE_MASK_SOCK_SENDMSG) == 0U) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    __u64 iter_count = 0ULL;
    if (msg) {
        iter_count = (__u64)BPF_CORE_READ(msg, msg_iter.count);
    }
    __u64 msg_len = (size > 0) ? (__u64)size : iter_count;

    __u8 verdict = cfg->audit_only ? PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST
                                   : PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    proteus_emit_ghost_event(cfg,
                             tgid,
                             pid,
                             PROTEUS_MIRAGE_SYSCALL_SOCK_SENDMSG,
                             verdict,
                             0U,
                             msg_len,
                             iter_count,
                             NULL);

    if (cfg->audit_only) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    if (stats) {
        stats->blocked++;
    }
    return -EPERM;
}


SEC("lsm/file_open")
int BPF_PROG(proteus_lsm_file_open, struct file *file)
{
    (void)ctx;

    __u32 tgid = 0U;
    __u32 pid  = 0U;
    const proteus_shadow_pid_cfg_t *cfg = proteus_lookup_current_cfg(&tgid, &pid);
    if (!cfg || cfg->mode == PROTEUS_MIRAGE_MODE_CANONICAL) {
        return 0;
    }

    proteus_mirage_stats_t *stats = proteus_get_stats();
    if (stats) {
        stats->inspected++;
    }

    if (!file) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    unsigned int f_flags = BPF_CORE_READ(file, f_flags);
    umode_t      i_mode  = BPF_CORE_READ(file, f_inode, i_mode);
    const char  *dname   = (const char *)BPF_CORE_READ(file, f_path.dentry, d_name.name);

    bool is_quarantine = (cfg->mode == PROTEUS_MIRAGE_MODE_QUARANTINE);
    bool is_write_open = ((f_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0U);
    bool is_reg_file   = S_ISREG(i_mode);

    if (!is_quarantine) {
        if ((cfg->blocked_syscall_mask & PROTEUS_MIRAGE_MASK_FILE_OPEN) == 0U ||
            !is_reg_file ||
            !is_write_open) {
            if (stats) {
                stats->allowed++;
            }
            return 0;
        }
    }

    __u8 verdict = cfg->audit_only ? PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST
                                   : PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM;
    proteus_emit_ghost_event(cfg,
                             tgid,
                             pid,
                             PROTEUS_MIRAGE_SYSCALL_FILE_OPEN,
                             verdict,
                             (__u8)(is_quarantine ? 1U : 0U),
                             (__u64)f_flags,
                             (__u64)i_mode,
                             dname);

    if (cfg->audit_only) {
        if (stats) {
            stats->allowed++;
        }
        return 0;
    }

    if (stats) {
        stats->blocked++;
    }
    return -EPERM;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(proteus_tp_sched_fork,
             struct task_struct *parent,
             struct task_struct *child)
{
    (void)ctx;

    if (!parent || !child) {
        return 0;
    }

    __u32 parent_tgid = (__u32)BPF_CORE_READ(parent, tgid);
    __u32 child_tgid  = (__u32)BPF_CORE_READ(child, tgid);
    __u32 child_pid   = (__u32)BPF_CORE_READ(child, pid);

    /* Threads within the same TGID already share the parent's TGID entry. */
    if (child_tgid == parent_tgid) {
        return 0;
    }

    const proteus_shadow_pid_cfg_t *parent_cfg =
        bpf_map_lookup_elem(&proteus_shadow_pids, &parent_tgid);
    if (!parent_cfg || parent_cfg->mode == PROTEUS_MIRAGE_MODE_CANONICAL) {
        return 0;
    }

    proteus_shadow_pid_cfg_t child_cfg = *parent_cfg;
    child_cfg.parent_tgid = parent_tgid;
    bpf_map_update_elem(&proteus_shadow_pids, &child_tgid, &child_cfg, BPF_ANY);

    proteus_mirage_stats_t *stats = proteus_get_stats();
    if (stats) {
        stats->fork_inherited++;
    }

    proteus_emit_ghost_event(&child_cfg,
                             child_tgid,
                             child_pid,
                             PROTEUS_MIRAGE_SYSCALL_FORK_INHERIT,
                             PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST,
                             child_cfg.mode,
                             (__u64)parent_tgid,
                             (__u64)child_tgid,
                             NULL);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(proteus_tp_sched_exit, struct task_struct *p)
{
    (void)ctx;

    if (!p) {
        return 0;
    }

    __u32 pid  = (__u32)BPF_CORE_READ(p, pid);
    __u32 tgid = (__u32)BPF_CORE_READ(p, tgid);
    if (pid == tgid) {
        bpf_map_delete_elem(&proteus_shadow_pids, &tgid);
    }
    return 0;
}




