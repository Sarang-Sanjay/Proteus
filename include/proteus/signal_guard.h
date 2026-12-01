#ifndef PROTEUS_SIGNAL_GUARD_H
#define PROTEUS_SIGNAL_GUARD_H

/**
 * @file signal_guard.h
 * @brief Canonical PKEY 0 sigaltstack guard, asynchronous signal deferral,
 *        and ucontext_t XSAVE PKRU inspection/preservation APIs.
 */

#include "proteus/proteus_abi.h"

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <ucontext.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Per-thread canonical PKEY 0 alternate signal stack descriptor.
 */
typedef struct proteus_signal_guard {
    void *altstack_mem;   /**< PKEY 0 mmap-backed alternate signal stack. */
    size_t altstack_size; /**< Allocated stack size (>= MINSIGSTKSZ + 4096). */
    stack_t prev_stack;   /**< Previous sigaltstack saved for restoration. */
    long owner_tid;       /**< Thread ID that registered this sigaltstack. */
    int initialized;      /**< Non-zero when active on the current thread. */
} proteus_signal_guard_t;

/**
 * @brief Allocate a canonical PKEY 0 alternate signal stack sized via
 *        sysconf(_SC_MINSIGSTKSZ) and register it with sigaltstack().
 *
 * Prevents Linux kernel init_pkru (0x55555554) reset during signal delivery
 * from triggering SEGV_PKUERR in setup_rt_frame or handler entry.
 *
 * @param[out] guard Signal guard state for the calling thread.
 * @return PROTEUS_OK on success, or negative proteus_status_t on failure.
 */
proteus_status_t proteus_signal_guard_init(proteus_signal_guard_t *guard);

/**
 * @brief Restore the previous sigaltstack (if any) and unmap the guard stack.
 *
 * @param[in,out] guard Signal guard state to tear down.
 */
void proteus_signal_guard_destroy(proteus_signal_guard_t *guard);

/**
 * @brief Defer asynchronous POSIX signals during PKEY 1 Shadow Reality windows.
 *
 * Masks asynchronous signals while leaving synchronous fault signals
 * (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP) unmasked.
 *
 * @param[out] out_saved_mask Optional buffer receiving previous thread sigmask.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_SYSCALL on failure.
 */
proteus_status_t proteus_signals_defer(sigset_t *out_saved_mask);

/**
 * @brief Restore the thread signal mask saved by proteus_signals_defer().
 *
 * @param[in] saved_mask Signal mask to restore.
 * @return PROTEUS_OK on success, or negative proteus_status_t on failure.
 */
proteus_status_t proteus_signals_restore(const sigset_t *saved_mask);

/**
 * @brief Read the saved PKRU value from a signal handler's ucontext_t XSAVE state.
 *
 * @param[in]  uctx     Signal handler ucontext_t pointer.
 * @param[out] out_pkru Receives the pre-signal PKRU register value.
 * @return PROTEUS_OK on success, or negative proteus_status_t if XSAVE/PKRU absent.
 */
proteus_status_t proteus_ucontext_get_pkru(const ucontext_t *uctx,
                                           uint32_t *out_pkru);

/**
 * @brief Update the saved PKRU value in a signal handler's ucontext_t XSAVE
 *        state so rt_sigreturn restores the desired PKRU value.
 *
 * @param[in,out] uctx Signal handler ucontext_t pointer.
 * @param[in]     pkru New 32-bit PKRU value to restore on rt_sigreturn.
 * @return PROTEUS_OK on success, or negative proteus_status_t if XSAVE/PKRU absent.
 */
proteus_status_t proteus_ucontext_set_pkru(ucontext_t *uctx, uint32_t pkru);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_SIGNAL_GUARD_H */
