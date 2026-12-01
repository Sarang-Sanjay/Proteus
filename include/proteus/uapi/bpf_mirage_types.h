#ifndef PROTEUS_UAPI_BPF_MIRAGE_TYPES_H
#define PROTEUS_UAPI_BPF_MIRAGE_TYPES_H

/**
 * @file bpf_mirage_types.h
 * @brief Shared kernel/user-space ABI for Layer 4 BPF LSM Syscall Mirage.
 *
 * Dual-clean under Linux CO-RE eBPF (`__BPF__` with `vmlinux.h`) and
 * user-space C11 / C++20 (`-Wall -Wextra -Werror -Wpedantic`).
 */

#ifndef __BPF__
#include <stdint.h>
typedef uint8_t  proteus_u8_t;
typedef uint32_t proteus_u32_t;
typedef uint64_t proteus_u64_t;
#else
typedef __u8  proteus_u8_t;
typedef __u32 proteus_u32_t;
typedef __u64 proteus_u64_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum detail/path/address buffer length in a ghost ring-buffer event. */
#define PROTEUS_MIRAGE_PATH_MAX 64U

/** Maximum tracked TGIDs in the BPF LSM shadow PID hash map. */
#define PROTEUS_MIRAGE_MAX_PIDS 4096U

/** Ghost Commit Queue BPF ring-buffer capacity in bytes (256 KiB). */
#define PROTEUS_GHOST_RING_BYTES (256U * 1024U)

/**
 * @brief Execution containment mode for a tracked process (TGID).
 */
typedef enum proteus_mirage_mode {
    PROTEUS_MIRAGE_MODE_CANONICAL  = 0, /**< Unmonitored / clean Canonical Reality */
    PROTEUS_MIRAGE_MODE_SHADOW     = 1, /**< Tainted Shadow Reality: divert/block side effects */
    PROTEUS_MIRAGE_MODE_QUARANTINE = 2  /**< Post-exploit quarantine: block all tracked syscalls */
} proteus_mirage_mode_t;

/**
 * @brief Syscall/LSM hook kind recorded in the Ghost Commit Queue.
 */
typedef enum proteus_mirage_syscall {
    PROTEUS_MIRAGE_SYSCALL_NONE         = 0,
    PROTEUS_MIRAGE_SYSCALL_FILE_OPEN    = 1,
    PROTEUS_MIRAGE_SYSCALL_SOCK_CONNECT = 2,
    PROTEUS_MIRAGE_SYSCALL_SOCK_SENDMSG = 3,
    PROTEUS_MIRAGE_SYSCALL_BPRM_EXEC    = 4,
    PROTEUS_MIRAGE_SYSCALL_FORK_INHERIT = 5
} proteus_mirage_syscall_t;

/** Bitmask helpers for `proteus_shadow_pid_cfg_t.blocked_syscall_mask`. */
#define PROTEUS_MIRAGE_MASK_FILE_OPEN    (1U << 0)
#define PROTEUS_MIRAGE_MASK_SOCK_CONNECT (1U << 1)
#define PROTEUS_MIRAGE_MASK_SOCK_SENDMSG (1U << 2)
#define PROTEUS_MIRAGE_MASK_BPRM_EXEC    (1U << 3)
#define PROTEUS_MIRAGE_MASK_ALL          0x0FU

/**
 * @brief Enforcement verdict returned by BPF LSM mirage hooks.
 */
typedef enum proteus_mirage_verdict {
    PROTEUS_MIRAGE_VERDICT_ALLOW        = 0, /**< Permitted (Canonical or read-only/audit) */
    PROTEUS_MIRAGE_VERDICT_DIVERT_GHOST = 1, /**< Recorded in Ghost Queue (audit/divert) */
    PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM  = 2  /**< Blocked in kernel with -EPERM */
} proteus_mirage_verdict_t;

/**
 * @brief Per-TGID containment configuration stored in `proteus_shadow_pids`.
 *
 * Naturally aligned to 32 bytes with zero implicit padding.
 */
typedef struct proteus_shadow_pid_cfg {
    proteus_u64_t kernel_nonce;         /**< Per-timeline 64-bit cryptographic nonce */
    proteus_u64_t timeline_id;          /**< Active timeline identifier */
    proteus_u32_t active_variant_id;    /**< Active polymorphic code variant (0..3) */
    proteus_u32_t blocked_syscall_mask; /**< Bitmask of PROTEUS_MIRAGE_MASK_* hooks */
    proteus_u32_t parent_tgid;          /**< Inheriting parent TGID (0 if root) */
    proteus_u8_t  mode;                 /**< proteus_mirage_mode_t */
    proteus_u8_t  audit_only;           /**< Non-zero: divert/log only, do not -EPERM */
    proteus_u8_t  reserved[2];          /**< Zero-initialized alignment padding */
} proteus_shadow_pid_cfg_t;

/**
 * @brief Fixed-size 128-byte Ghost Commit Queue ring-buffer event record.
 *
 * Naturally aligned with zero implicit padding across BPF and user space.
 */
typedef struct proteus_ghost_event {
    proteus_u64_t timestamp_ns;                    /**< Kernel monotonic timestamp (ns) */
    proteus_u64_t kernel_nonce;                    /**< Timeline kernel_nonce at trap time */
    proteus_u64_t timeline_id;                     /**< Logical timeline ID */
    proteus_u64_t seq;                             /**< Monotonic per-event sequence */
    proteus_u64_t arg0;                            /**< Primary syscall arg (e.g. flags/port) */
    proteus_u64_t arg1;                            /**< Secondary arg (e.g. len/family) */
    proteus_u32_t tgid;                            /**< Process TGID */
    proteus_u32_t pid;                             /**< Thread PID */
    proteus_u32_t variant_id;                      /**< Active variant ID at trap time */
    proteus_u8_t  syscall_kind;                    /**< proteus_mirage_syscall_t */
    proteus_u8_t  verdict;                         /**< proteus_mirage_verdict_t */
    proteus_u8_t  flags;                           /**< Hook-specific flags */
    proteus_u8_t  reserved;                        /**< Zero-initialized alignment byte */
    char          detail[PROTEUS_MIRAGE_PATH_MAX]; /**< Path, binary, or peer address */
} proteus_ghost_event_t;

/**
 * @brief Per-CPU counters aggregated by `proteus_daemon_get_stats()`.
 */
typedef struct proteus_mirage_stats {
    proteus_u64_t inspected;      /**< Total LSM hook invocations inspected */
    proteus_u64_t blocked;        /**< Total syscalls blocked with -EPERM */
    proteus_u64_t diverted;       /**< Total events emitted to Ghost Commit Queue */
    proteus_u64_t allowed;        /**< Total syscalls permitted */
    proteus_u64_t ring_dropped;   /**< Ring-buffer reservation drops */
    proteus_u64_t fork_inherited; /**< Child TGIDs inherited via sched_process_fork */
} proteus_mirage_stats_t;

#ifdef __cplusplus
static_assert(sizeof(proteus_shadow_pid_cfg_t) == 32U,
              "proteus_shadow_pid_cfg_t must be 32 bytes");
static_assert(sizeof(proteus_ghost_event_t) == 128U,
              "proteus_ghost_event_t must be 128 bytes");
#else
_Static_assert(sizeof(proteus_shadow_pid_cfg_t) == 32U,
               "proteus_shadow_pid_cfg_t must be 32 bytes");
_Static_assert(sizeof(proteus_ghost_event_t) == 128U,
               "proteus_ghost_event_t must be 128 bytes");
#endif

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_UAPI_BPF_MIRAGE_TYPES_H */
