/**
 * @file signal_guard.c
 * @brief Canonical PKEY 0 sigaltstack guard, asynchronous signal deferral,
 *        and ucontext_t XSAVE PKRU inspection/preservation.
 */

#include "proteus/signal_guard.h"
#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <cpuid.h>
#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PROTEUS_ALTSTACK_MIN_BYTES 16384U

static size_t proteus_compute_altstack_size(void) {
    long sys_min = sysconf(_SC_MINSIGSTKSZ);
    size_t base = (sys_min > 0) ? (size_t)sys_min : (size_t)MINSIGSTKSZ;
    size_t desired = base + PROTEUS_PAGE_SIZE;

    if (desired < PROTEUS_ALTSTACK_MIN_BYTES) {
        desired = PROTEUS_ALTSTACK_MIN_BYTES;
    }

    /* Round up to a multiple of PROTEUS_PAGE_SIZE. */
    size_t rem = desired % PROTEUS_PAGE_SIZE;
    if (rem != 0U) {
        desired += (PROTEUS_PAGE_SIZE - rem);
    }
    return desired;
}

proteus_status_t proteus_signal_guard_init(proteus_signal_guard_t *guard) {
    if (guard == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    memset(guard, 0, sizeof(*guard));
    size_t stack_size = proteus_compute_altstack_size();

    void *mem = mmap(NULL,
                     stack_size,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
                     -1,
                     0);
    if (mem == MAP_FAILED) {
        int saved_errno = errno;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "sigaltstack mmap(%zu bytes) failed: errno=%d (%s)",
                      stack_size, saved_errno, strerror(saved_errno));
        return PROTEUS_ERR_NOMEM;
    }

    /* Guarantee canonical PKEY 0 ownership so Linux init_pkru never faults. */
    if (pkey_mprotect(mem, stack_size, PROT_READ | PROT_WRITE,
                      PROTEUS_PKEY_CANONICAL) != 0) {
        int saved_errno = errno;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "pkey_mprotect(PKEY 0) on sigaltstack failed: errno=%d (%s)",
                      saved_errno, strerror(saved_errno));
        (void)munmap(mem, stack_size);
        return PROTEUS_ERR_PKEY;
    }

    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = mem;
    ss.ss_size = stack_size;
    ss.ss_flags = 0;

    if (sigaltstack(&ss, &guard->prev_stack) != 0) {
        int saved_errno = errno;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "sigaltstack() failed: errno=%d (%s)",
                      saved_errno, strerror(saved_errno));
        (void)munmap(mem, stack_size);
        return PROTEUS_ERR_SYSCALL;
    }

    guard->altstack_mem = mem;
    guard->altstack_size = stack_size;
    guard->owner_tid = proteus_trace_tid();
    guard->initialized = 1;

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Initialized PKEY 0 sigaltstack guard at %p (%zu bytes)",
                  mem, stack_size);
    return PROTEUS_OK;
}

void proteus_signal_guard_destroy(proteus_signal_guard_t *guard) {
    if (guard == NULL || guard->initialized == 0) {
        return;
    }

    if (guard->owner_tid != proteus_trace_tid()) {
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "Rejected cross-thread sigaltstack destroy (owner=%ld caller=%ld)",
                      guard->owner_tid, proteus_trace_tid());
        return;
    }

    if ((guard->prev_stack.ss_flags & SS_DISABLE) != 0) {
        stack_t disable_ss;
        memset(&disable_ss, 0, sizeof(disable_ss));
        disable_ss.ss_flags = SS_DISABLE;
        (void)sigaltstack(&disable_ss, NULL);
    } else {
        (void)sigaltstack(&guard->prev_stack, NULL);
    }

    if (guard->altstack_mem != NULL && guard->altstack_size > 0U) {
        (void)munmap(guard->altstack_mem, guard->altstack_size);
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "Destroyed PKEY 0 sigaltstack guard at %p",
                      guard->altstack_mem);
    }

    explicit_bzero(guard, sizeof(*guard));
}

proteus_status_t proteus_signals_defer(sigset_t *out_saved_mask) {
    sigset_t defer_set;
    if (sigfillset(&defer_set) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    /* Keep synchronous hardware fault signals unmasked at all times. */
    static const int sync_signals[] = {
        SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS, SIGABRT
    };
    for (size_t i = 0U; i < sizeof(sync_signals) / sizeof(sync_signals[0]); ++i) {
        (void)sigdelset(&defer_set, sync_signals[i]);
    }

    int rc = pthread_sigmask(SIG_BLOCK, &defer_set, out_saved_mask);
    if (rc != 0) {
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "pthread_sigmask(SIG_BLOCK) failed: rc=%d (%s)",
                      rc, strerror(rc));
        return PROTEUS_ERR_SYSCALL;
    }

    return PROTEUS_OK;
}

proteus_status_t proteus_signals_restore(const sigset_t *saved_mask) {
    if (saved_mask == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    int rc = pthread_sigmask(SIG_SETMASK, saved_mask, NULL);
    if (rc != 0) {
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "pthread_sigmask(SIG_SETMASK) failed: rc=%d (%s)",
                      rc, strerror(rc));
        return PROTEUS_ERR_SYSCALL;
    }

    return PROTEUS_OK;
}

#define PROTEUS_FP_XSTATE_MAGIC1 0x46505853U
#define PROTEUS_FP_SW_RESERVED_OFFSET 464U
#define PROTEUS_XSAVE_HEADER_OFFSET 512U
#define PROTEUS_XSAVE_HEADER_SIZE 64U
#define PROTEUS_XFEATURE_PKRU_BIT 9U
#define PROTEUS_XFEATURE_PKRU_MASK (1ULL << PROTEUS_XFEATURE_PKRU_BIT)

typedef struct proteus_fpx_sw_bytes {
    uint32_t magic1;
    uint32_t extended_size;
    uint64_t xfeatures;
    uint32_t xstate_size;
    uint32_t padding[7];
} proteus_fpx_sw_bytes_t;

static proteus_status_t proteus_query_pkru_xsave_offset(uint32_t *out_offset) {
    if (__get_cpuid_max(0, NULL) < 0x0DU) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    unsigned int eax = 0;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    __cpuid_count(0x0DU, PROTEUS_XFEATURE_PKRU_BIT, eax, ebx, ecx, edx);

    if (eax < sizeof(uint32_t) ||
        ebx < (PROTEUS_XSAVE_HEADER_OFFSET + PROTEUS_XSAVE_HEADER_SIZE)) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    *out_offset = (uint32_t)ebx;
    return PROTEUS_OK;
}

static proteus_status_t proteus_locate_pkru_slot(const ucontext_t *uctx,
                                                 uint8_t **out_base,
                                                 uint32_t *out_offset) {
    if (uctx == NULL || uctx->uc_mcontext.fpregs == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    uint8_t *fp = (uint8_t *)uctx->uc_mcontext.fpregs;
    const proteus_fpx_sw_bytes_t *sw =
        (const proteus_fpx_sw_bytes_t *)(const void *)(fp + PROTEUS_FP_SW_RESERVED_OFFSET);

    if (sw->magic1 != PROTEUS_FP_XSTATE_MAGIC1) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    if ((sw->xfeatures & PROTEUS_XFEATURE_PKRU_MASK) == 0ULL) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    uint32_t pkru_offset = 0U;
    proteus_status_t st = proteus_query_pkru_xsave_offset(&pkru_offset);
    if (st != PROTEUS_OK) {
        return st;
    }

    if ((uint64_t)pkru_offset + sizeof(uint32_t) > (uint64_t)sw->extended_size) {
        return PROTEUS_ERR_INVALID;
    }

    *out_base = fp;
    *out_offset = pkru_offset;
    return PROTEUS_OK;
}

proteus_status_t proteus_ucontext_get_pkru(const ucontext_t *uctx,
                                           uint32_t *out_pkru) {
    if (out_pkru == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    uint8_t *fp = NULL;
    uint32_t pkru_offset = 0U;
    proteus_status_t st = proteus_locate_pkru_slot(uctx, &fp, &pkru_offset);
    if (st != PROTEUS_OK) {
        return st;
    }

    uint64_t xstate_bv = 0ULL;
    memcpy(&xstate_bv, fp + PROTEUS_XSAVE_HEADER_OFFSET, sizeof(xstate_bv));
    if ((xstate_bv & PROTEUS_XFEATURE_PKRU_MASK) == 0ULL) {
        *out_pkru = 0U;
        return PROTEUS_OK;
    }

    uint32_t pkru = 0U;
    memcpy(&pkru, fp + pkru_offset, sizeof(pkru));
    *out_pkru = pkru;
    return PROTEUS_OK;
}

proteus_status_t proteus_ucontext_set_pkru(ucontext_t *uctx, uint32_t pkru) {
    /* Canonical Reality (PKEY 0) must never be locked via rt_sigreturn. */
    if ((pkru & PROTEUS_PKRU_PKEY0_MASK) != PROTEUS_PKRU_PKEY0_RW) {
        return PROTEUS_ERR_INVALID;
    }

    uint8_t *fp = NULL;
    uint32_t pkru_offset = 0U;
    proteus_status_t st = proteus_locate_pkru_slot(uctx, &fp, &pkru_offset);
    if (st != PROTEUS_OK) {
        return st;
    }

    uint64_t xstate_bv = 0ULL;
    memcpy(&xstate_bv, fp + PROTEUS_XSAVE_HEADER_OFFSET, sizeof(xstate_bv));
    xstate_bv |= PROTEUS_XFEATURE_PKRU_MASK;
    memcpy(fp + PROTEUS_XSAVE_HEADER_OFFSET, &xstate_bv, sizeof(xstate_bv));

    memcpy(fp + pkru_offset, &pkru, sizeof(pkru));
    return PROTEUS_OK;
}
