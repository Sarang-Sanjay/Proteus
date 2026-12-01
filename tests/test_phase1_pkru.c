/**
 * @file test_phase1_pkru.c
 * @brief Phase 1 standalone verification binary for WRPKRU+LFENCE, PKEY 1
 *        hardware sealing (SEGV_PKUERR), slab zero-wipe, signal guard, and CET.
 */

#include "proteus/pkru_cet.h"
#include "proteus/proteus_abi.h"
#include "proteus/signal_guard.h"
#include "proteus/trace.h"

#include <asm/prctl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define PROTEUS_ASSERT(cond)                                                 \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n",          \
                    __FILE__, __LINE__, #cond);                              \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int test_1_wrpkru_clean_rw(proteus_slab_t *slab) {
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 1: WRPKRU + LFENCE & Clean R/W ===");

    proteus_pkey1_unlock();
    uint32_t unlocked_pkru = proteus_rdpkru();
    PROTEUS_TRACE(unlocked_pkru, 0U, 0ULL, 0U, "After proteus_pkey1_unlock()");
    PROTEUS_ASSERT((unlocked_pkru & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_RW);

    proteus_pkey1_lock();
    uint32_t locked_pkru = proteus_rdpkru();
    PROTEUS_TRACE(locked_pkru, 0U, 0ULL, 0U, "After proteus_pkey1_lock()");
    PROTEUS_ASSERT((locked_pkru & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_LOCK);

    void *page = NULL;
    PROTEUS_ASSERT(proteus_slab_alloc_page(slab, &page) == PROTEUS_OK);
    PROTEUS_ASSERT(page != NULL);

    proteus_pkey1_unlock();
    volatile uint64_t *slot = (volatile uint64_t *)page;
    const uint64_t sentinel = 0xCAFEBABEDEADBEEFULL;
    *slot = sentinel;
    uint64_t readback = *slot;
    proteus_pkey1_lock();

    PROTEUS_ASSERT(readback == sentinel);
    PROTEUS_ASSERT((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_LOCK);

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 1 PASSED (readback=0x%016llx)",
                  (unsigned long long)readback);
    return 0;
}

static sigjmp_buf g_pku_jmp_env;
static volatile sig_atomic_t g_pku_fault_caught = 0;
static volatile int g_pku_si_code = 0;
static volatile int g_pku_si_pkey = -1;

static void pku_segv_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    (void)ucontext;
    g_pku_fault_caught = 1;
    if (info != NULL) {
        g_pku_si_code = info->si_code;
        g_pku_si_pkey = (int)info->si_pkey;
    }
    siglongjmp(g_pku_jmp_env, 1);
}

static int test_2_hardware_sealing(proteus_slab_t *slab) {
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 2: Hardware Sealing SIGSEGV / SEGV_PKUERR Proof ===");

    void *page = NULL;
    PROTEUS_ASSERT(proteus_slab_alloc_page(slab, &page) == PROTEUS_OK);
    PROTEUS_ASSERT(page != NULL);

    struct sigaction sa;
    struct sigaction old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = pku_segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    PROTEUS_ASSERT(sigaction(SIGSEGV, &sa, &old_sa) == 0);

    volatile uint64_t *slot = (volatile uint64_t *)page;

    /* 2a. Unauthorized READ while PKEY 1 is locked */
    proteus_pkey1_lock();
    g_pku_fault_caught = 0;
    g_pku_si_code = 0;
    g_pku_si_pkey = -1;
    if (sigsetjmp(g_pku_jmp_env, 1) == 0) {
        volatile uint64_t forbidden = *slot;
        (void)forbidden;
    }

    PROTEUS_ASSERT(g_pku_fault_caught == 1);
    PROTEUS_ASSERT(g_pku_si_code == SEGV_PKUERR);
    PROTEUS_ASSERT(g_pku_si_pkey == PROTEUS_PKEY_SHADOW);
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Unauthorized PKEY 1 READ trapped: si_code=%d (SEGV_PKUERR) si_pkey=%d",
                  (int)g_pku_si_code, (int)g_pku_si_pkey);

    /* 2b. Unauthorized WRITE while PKEY 1 is locked */
    proteus_pkey1_lock();
    g_pku_fault_caught = 0;
    g_pku_si_code = 0;
    g_pku_si_pkey = -1;
    if (sigsetjmp(g_pku_jmp_env, 1) == 0) {
        *slot = 0xBAD0BAD0BAD0BAD0ULL;
    }

    PROTEUS_ASSERT(g_pku_fault_caught == 1);
    PROTEUS_ASSERT(g_pku_si_code == SEGV_PKUERR);
    PROTEUS_ASSERT(g_pku_si_pkey == PROTEUS_PKEY_SHADOW);
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Unauthorized PKEY 1 WRITE trapped: si_code=%d (SEGV_PKUERR) si_pkey=%d",
                  (int)g_pku_si_code, (int)g_pku_si_pkey);

    PROTEUS_ASSERT(sigaction(SIGSEGV, &old_sa, NULL) == 0);
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U, "Test 2 PASSED");
    return 0;
}

static int test_3_slab_wipe_and_exhaustion(proteus_slab_t *slab) {
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 3: Slab Pool Allocation & Instant Zero-Wipe ===");

    void *pages[16];
    size_t count = 0U;
    proteus_status_t st;

    while (count < 16U) {
        st = proteus_slab_alloc_page(slab, &pages[count]);
        if (st == PROTEUS_ERR_NOMEM) {
            break;
        }
        PROTEUS_ASSERT(st == PROTEUS_OK);
        PROTEUS_ASSERT(pages[count] != NULL);
        count++;
    }

    PROTEUS_ASSERT(count > 0U);
    PROTEUS_ASSERT(st == PROTEUS_ERR_NOMEM);
    PROTEUS_ASSERT(slab->used_pages == slab->total_pages);

    /* Write sentinel patterns into all newly allocated PKEY 1 pages. */
    proteus_pkey1_unlock();
    for (size_t i = 0U; i < count; ++i) {
        memset(pages[i], 0xA5, PROTEUS_PAGE_SIZE);
    }
    proteus_pkey1_lock();

    /* Wipe all slab pages and verify PKEY 1 returns to locked state. */
    PROTEUS_ASSERT(proteus_slab_wipe_all(slab) == PROTEUS_OK);
    PROTEUS_ASSERT((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_LOCK);
    PROTEUS_ASSERT(slab->used_pages == 0U);

    /* Verify every byte across the entire slab is 0x00. */
    proteus_pkey1_unlock();
    const uint8_t *raw = (const uint8_t *)slab->base;
    size_t total_bytes = slab->total_pages * PROTEUS_PAGE_SIZE;
    for (size_t b = 0U; b < total_bytes; ++b) {
        PROTEUS_ASSERT(raw[b] == 0x00U);
    }
    proteus_pkey1_lock();

    /* Confirm pages can be re-allocated after wipe. */
    void *reused_page = NULL;
    PROTEUS_ASSERT(proteus_slab_alloc_page(slab, &reused_page) == PROTEUS_OK);
    PROTEUS_ASSERT(reused_page != NULL);

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 3 PASSED (%zu pages wiped, exhaustion -> PROTEUS_ERR_NOMEM)",
                  count);
    return 0;
}

static volatile sig_atomic_t g_usr1_fired = 0;
static volatile uint32_t g_usr1_ucontext_pkru = 0xFFFFFFFFU;
static volatile int g_usr1_ucontext_rc = -1;
static volatile int g_usr1_on_altstack = 0;
static uintptr_t g_altstack_lo = 0U;
static uintptr_t g_altstack_hi = 0U;

static void usr1_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    (void)info;
    uintptr_t sp_addr = 0U;
    __asm__ __volatile__("mov %%rsp, %0" : "=r"(sp_addr));
    if (sp_addr >= g_altstack_lo && sp_addr < g_altstack_hi) {
        g_usr1_on_altstack = 1;
    }

    uint32_t saved_pkru = 0xFFFFFFFFU;
    proteus_status_t st = proteus_ucontext_get_pkru((const ucontext_t *)ucontext,
                                                    &saved_pkru);
    g_usr1_ucontext_rc = (int)st;
    g_usr1_ucontext_pkru = saved_pkru;
    g_usr1_fired = 1;
}

static int test_4_signal_guard_and_pkru_preserve(void) {
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 4: Signal Deferral & SA_ONSTACK PKRU Preservation ===");

    proteus_signal_guard_t guard;
    PROTEUS_ASSERT(proteus_signal_guard_init(&guard) == PROTEUS_OK);
    g_altstack_lo = (uintptr_t)guard.altstack_mem;
    g_altstack_hi = g_altstack_lo + guard.altstack_size;

    struct sigaction sa;
    struct sigaction old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = usr1_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    PROTEUS_ASSERT(sigaction(SIGUSR1, &sa, &old_sa) == 0);

    /* 4a. Deferral Mode: SIGUSR1 must remain pending until restore. */
    g_usr1_fired = 0;
    sigset_t saved_mask;
    PROTEUS_ASSERT(proteus_signals_defer(&saved_mask) == PROTEUS_OK);

    proteus_pkey1_unlock();
    PROTEUS_ASSERT(raise(SIGUSR1) == 0);
    PROTEUS_ASSERT(g_usr1_fired == 0);
    proteus_pkey1_lock();

    PROTEUS_ASSERT(proteus_signals_restore(&saved_mask) == PROTEUS_OK);
    PROTEUS_ASSERT(g_usr1_fired == 1);
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "4a Deferral Mode verified: SIGUSR1 deferred then delivered on restore");

    /* 4b. Delivery / SA_ONSTACK Mode: ucontext_t PKRU & post-sigreturn PKRU. */
    g_usr1_fired = 0;
    g_usr1_on_altstack = 0;
    g_usr1_ucontext_rc = -1;
    g_usr1_ucontext_pkru = 0xFFFFFFFFU;

    proteus_pkey1_unlock();
    uint32_t pre_pkru = proteus_rdpkru();
    PROTEUS_ASSERT((pre_pkru & PROTEUS_PKRU_PKEY1_MASK) == PROTEUS_PKRU_PKEY1_RW);

    PROTEUS_ASSERT(raise(SIGUSR1) == 0);

    uint32_t post_pkru = proteus_rdpkru();
    proteus_pkey1_lock();

    PROTEUS_ASSERT(g_usr1_fired == 1);
    PROTEUS_ASSERT(g_usr1_on_altstack == 1);
    PROTEUS_ASSERT(g_usr1_ucontext_rc == (int)PROTEUS_OK);
    PROTEUS_ASSERT(g_usr1_ucontext_pkru == pre_pkru);
    PROTEUS_ASSERT(post_pkru == pre_pkru);

    PROTEUS_ASSERT(sigaction(SIGUSR1, &old_sa, NULL) == 0);
    proteus_signal_guard_destroy(&guard);

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 4 PASSED (pre=0x%08x uctx=0x%08x post=0x%08x on_altstack=%d)",
                  pre_pkru, (uint32_t)g_usr1_ucontext_pkru, post_pkru,
                  (int)g_usr1_on_altstack);
    return 0;
}

static int test_5_cet_status_probe(void) {
    PROTEUS_ENDBR64();
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 5: CET Status Probe & WRUSSQ Guard ===");

    uint64_t cet_flags = 0ULL;
    proteus_status_t st = proteus_cet_get_status(&cet_flags);
    PROTEUS_ASSERT(st == PROTEUS_OK || st == PROTEUS_ERR_UNSUPPORTED);

    unsigned int shstk_on = ((cet_flags & ARCH_SHSTK_SHSTK) != 0ULL) ? 1U : 0U;
    unsigned int wrss_on = ((cet_flags & ARCH_SHSTK_WRSS) != 0ULL) ? 1U : 0U;

    if (wrss_on == 0U) {
        uint64_t dummy_slot = 0ULL;
        PROTEUS_ASSERT(proteus_cet_wrussq(&dummy_slot, 0x1234ULL) ==
                       PROTEUS_ERR_UNSUPPORTED);
    }

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 5 PASSED (status=%d flags=0x%llx SHSTK=%u WRSS=%u)",
                  (int)st, (unsigned long long)cet_flags, shstk_on, wrss_on);
    return 0;
}

/* =========================================================================
 * Test 6: Adversarial Red-Team & Concurrency Torture (Vectors 1–4)
 * ========================================================================= */

typedef struct torture_worker_arg {
    proteus_slab_t *slab;
    unsigned int tid_idx;
    unsigned int cpu_count;
    int error;
} torture_worker_arg_t;

static void *vec1_worker(void *arg) {
    torture_worker_arg_t *w = (torture_worker_arg_t *)arg;

    if (w->cpu_count > 0U) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET((int)(w->tid_idx % w->cpu_count), &cpuset);
        (void)pthread_setaffinity_np(pthread_self(), sizeof(cpuset), &cpuset);
    }

    /* Confirm PKEY 1 starts sealed on fresh pthread. */
    if ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) == PROTEUS_PKRU_PKEY1_RW) {
        w->error = 1;
        return NULL;
    }

    for (unsigned int iter = 0U; iter < 150U; ++iter) {
        void *page = NULL;
        proteus_status_t st = proteus_slab_alloc_page(w->slab, &page);
        if (st == PROTEUS_OK && page != NULL) {
            proteus_pkey1_unlock();
            if ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) !=
                PROTEUS_PKRU_PKEY1_RW) {
                proteus_pkey1_lock();
                w->error = 2;
                return NULL;
            }
            volatile uint64_t *slot = (volatile uint64_t *)page;
            uint64_t magic = 0xA500000000000000ULL |
                             ((uint64_t)w->tid_idx << 32) | (uint64_t)iter;
            *slot = magic;
            proteus_pkey1_lock();
        } else if (st != PROTEUS_ERR_NOMEM) {
            w->error = 3;
            return NULL;
        }

        if ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) !=
            PROTEUS_PKRU_PKEY1_LOCK) {
            w->error = 4;
            return NULL;
        }

        if (w->tid_idx == 0U && (iter % 25U) == 24U) {
            if (proteus_slab_wipe_all(w->slab) != PROTEUS_OK) {
                w->error = 5;
                return NULL;
            }
            if ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_MASK) !=
                PROTEUS_PKRU_PKEY1_LOCK) {
                w->error = 6;
                return NULL;
            }
        }
    }

    return NULL;
}

static volatile sig_atomic_t g_vec4_usr1_count = 0;
static volatile sig_atomic_t g_vec4_usr2_count = 0;
static volatile int g_vec4_handler_pkru_locked = 1;

static void vec4_usr2_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    (void)info;
    (void)ucontext;
    if ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_AD) == 0U) {
        g_vec4_handler_pkru_locked = 0;
    }
    g_vec4_usr2_count++;
}

static void vec4_usr1_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    (void)info;
    (void)ucontext;
    if ((proteus_rdpkru() & PROTEUS_PKRU_PKEY1_AD) == 0U) {
        g_vec4_handler_pkru_locked = 0;
    }
    g_vec4_usr1_count++;
    (void)raise(SIGUSR2);
}

static int test_6_adversarial_torture(void) {
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 6: Adversarial Red-Team & Concurrency Torture ===");

    /* Vector 1: 8-thread PKRU & slab contention across P/E cores */
    proteus_slab_t mt_slab;
    PROTEUS_ASSERT(proteus_slab_init(&mt_slab, 16U, PROTEUS_PKEY_SHADOW) ==
                   PROTEUS_OK);

    long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned int cpu_cnt = (nprocs > 0) ? (unsigned int)nprocs : 1U;
    pthread_t threads[8];
    torture_worker_arg_t args[8];

    for (unsigned int i = 0U; i < 8U; ++i) {
        args[i].slab = &mt_slab;
        args[i].tid_idx = i;
        args[i].cpu_count = cpu_cnt;
        args[i].error = 0;
        PROTEUS_ASSERT(pthread_create(&threads[i], NULL, vec1_worker, &args[i]) == 0);
    }
    for (unsigned int i = 0U; i < 8U; ++i) {
        PROTEUS_ASSERT(pthread_join(threads[i], NULL) == 0);
        PROTEUS_ASSERT(args[i].error == 0);
    }
    PROTEUS_ASSERT(proteus_slab_wipe_all(&mt_slab) == PROTEUS_OK);
    proteus_slab_destroy(&mt_slab);

    /* Vector 2: Malformed & adversarial ucontext_t XSAVE frame fuzzing */
    ucontext_t bad_uctx;
    uint32_t out_pkru = 0U;
    memset(&bad_uctx, 0, sizeof(bad_uctx));
    PROTEUS_ASSERT(proteus_ucontext_get_pkru(&bad_uctx, &out_pkru) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_ucontext_set_pkru(&bad_uctx, 0x55555550U) ==
                   PROTEUS_ERR_INVALID);

    uint8_t fake_xstate[4096];
    memset(fake_xstate, 0, sizeof(fake_xstate));
    bad_uctx.uc_mcontext.fpregs = (fpregset_t)(void *)fake_xstate;

    /* 2a: Corrupted magic1 */
    PROTEUS_ASSERT(proteus_ucontext_get_pkru(&bad_uctx, &out_pkru) ==
                   PROTEUS_ERR_UNSUPPORTED);

    /* 2b: Valid magic1, cleared xfeatures bit 9 */
    uint32_t magic1 = 0x46505853U;
    uint32_t ext_size = 576U;
    uint64_t xfeat = 0x3ULL;
    memcpy(fake_xstate + 464U, &magic1, sizeof(magic1));
    memcpy(fake_xstate + 468U, &ext_size, sizeof(ext_size));
    memcpy(fake_xstate + 472U, &xfeat, sizeof(xfeat));
    PROTEUS_ASSERT(proteus_ucontext_get_pkru(&bad_uctx, &out_pkru) ==
                   PROTEUS_ERR_UNSUPPORTED);

    /* 2c: Valid xfeatures bit 9, truncated extended_size (576 < offset + 4) */
    xfeat = (1ULL << 9);
    memcpy(fake_xstate + 472U, &xfeat, sizeof(xfeat));
    PROTEUS_ASSERT(proteus_ucontext_get_pkru(&bad_uctx, &out_pkru) ==
                   PROTEUS_ERR_INVALID);

    /* 2d: Valid extended_size, illegal PKEY 0 lock attempt (BUG-04 regression) */
    ext_size = (uint32_t)sizeof(fake_xstate);
    memcpy(fake_xstate + 468U, &ext_size, sizeof(ext_size));
    PROTEUS_ASSERT(proteus_ucontext_set_pkru(&bad_uctx, 0x55555555U) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_ucontext_set_pkru(&bad_uctx, 0x55555553U) ==
                   PROTEUS_ERR_INVALID);
    PROTEUS_ASSERT(proteus_ucontext_set_pkru(&bad_uctx, 0x55555550U) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(proteus_ucontext_get_pkru(&bad_uctx, &out_pkru) ==
                   PROTEUS_OK);
    PROTEUS_ASSERT(out_pkru == 0x55555550U);

    /* Vector 3: pkey_alloc slot-collision & exhaustion attack */
    int collided = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&collided) == PROTEUS_ERR_PKEY);

    int held_keys[16];
    size_t held_cnt = 0U;
    while (held_cnt < 16U) {
        int k = pkey_alloc(0U, 0U);
        if (k < 0) {
            break;
        }
        held_keys[held_cnt++] = k;
    }
    PROTEUS_ASSERT(held_cnt > 0U);
    PROTEUS_ASSERT(proteus_pkey1_acquire(&collided) == PROTEUS_ERR_PKEY);
    for (size_t i = 0U; i < held_cnt; ++i) {
        PROTEUS_ASSERT(pkey_free(held_keys[i]) == 0);
    }
    int probe_key = pkey_alloc(0U, 0U);
    PROTEUS_ASSERT(probe_key >= 2);
    PROTEUS_ASSERT(pkey_free(probe_key) == 0);

    /* Vector 4: Nested SIGUSR1 -> SIGUSR2 & PKRU reset-window torture */
    proteus_signal_guard_t guard;
    PROTEUS_ASSERT(proteus_signal_guard_init(&guard) == PROTEUS_OK);

    struct sigaction sa1, sa2, old1, old2;
    memset(&sa1, 0, sizeof(sa1));
    memset(&sa2, 0, sizeof(sa2));
    sa1.sa_sigaction = vec4_usr1_handler;
    sa1.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa1.sa_mask);
    sa2.sa_sigaction = vec4_usr2_handler;
    sa2.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa2.sa_mask);

    PROTEUS_ASSERT(sigaction(SIGUSR1, &sa1, &old1) == 0);
    PROTEUS_ASSERT(sigaction(SIGUSR2, &sa2, &old2) == 0);

    g_vec4_usr1_count = 0;
    g_vec4_usr2_count = 0;
    g_vec4_handler_pkru_locked = 1;

    proteus_pkey1_unlock();
    uint32_t pre_pkru = proteus_rdpkru();
    for (int burst = 0; burst < 10; ++burst) {
        PROTEUS_ASSERT(raise(SIGUSR1) == 0);
    }
    uint32_t post_pkru = proteus_rdpkru();
    proteus_pkey1_lock();

    PROTEUS_ASSERT(g_vec4_usr1_count == 10);
    PROTEUS_ASSERT(g_vec4_usr2_count == 10);
    PROTEUS_ASSERT(g_vec4_handler_pkru_locked == 1);
    PROTEUS_ASSERT(post_pkru == pre_pkru);

    PROTEUS_ASSERT(sigaction(SIGUSR1, &old1, NULL) == 0);
    PROTEUS_ASSERT(sigaction(SIGUSR2, &old2, NULL) == 0);
    proteus_signal_guard_destroy(&guard);
    proteus_signal_guard_destroy(&guard);

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 6 PASSED (Vectors 1-4 verified)");
    return 0;
}

typedef struct vec7_thread_ctx {
    proteus_signal_guard_t *guard;
    uint32_t initial_pkru;
    uint32_t sealed_pkru;
} vec7_thread_ctx_t;

static void *vec7_child_thread(void *arg) {
    vec7_thread_ctx_t *ctx = (vec7_thread_ctx_t *)arg;
    ctx->initial_pkru = proteus_rdpkru();
    proteus_thread_seal_pkru();
    ctx->sealed_pkru = proteus_rdpkru();

    /* BUG-06 regression: non-owner thread must NOT destroy owner's sigaltstack. */
    proteus_signal_guard_destroy(ctx->guard);
    return NULL;
}

static int test_7_kernel_abi_and_gadget_regression(void) {
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "=== Test 7: Thread/Fork PKRU Inheritance & Owner-TID Guard ===");

    PROTEUS_ASSERT(proteus_register_fork_guard() == PROTEUS_OK);
    /* Idempotent second call must succeed. */
    PROTEUS_ASSERT(proteus_register_fork_guard() == PROTEUS_OK);

    proteus_signal_guard_t guard;
    PROTEUS_ASSERT(proteus_signal_guard_init(&guard) == PROTEUS_OK);

    /* 7a. Spawn pthread while PKEY 1 is unlocked: verify child seals + cannot destroy guard. */
    vec7_thread_ctx_t tctx;
    memset(&tctx, 0, sizeof(tctx));
    tctx.guard = &guard;

    proteus_pkey1_unlock();
    pthread_t th;
    PROTEUS_ASSERT(pthread_create(&th, NULL, vec7_child_thread, &tctx) == 0);
    PROTEUS_ASSERT(pthread_join(th, NULL) == 0);
    proteus_pkey1_lock();

    /* Child inherited unlocked PKRU, then proteus_thread_seal_pkru() sealed it. */
    PROTEUS_ASSERT((tctx.initial_pkru & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_RW);
    PROTEUS_ASSERT((tctx.sealed_pkru & PROTEUS_PKRU_PKEY1_MASK) ==
                   PROTEUS_PKRU_PKEY1_LOCK);
    /* Owner's guard must still be initialized after cross-thread destroy attempt. */
    PROTEUS_ASSERT(guard.initialized == 1);
    PROTEUS_ASSERT(guard.altstack_mem != NULL);

    /* Owner thread destroys cleanly. */
    proteus_signal_guard_destroy(&guard);
    PROTEUS_ASSERT(guard.initialized == 0);

    /* 7b. fork() while PKEY 1 is unlocked: pthread_atfork seals PKEY 1 in child. */
    proteus_pkey1_unlock();
    pid_t pid = fork();
    PROTEUS_ASSERT(pid >= 0);
    if (pid == 0) {
        uint32_t child_pkru = proteus_rdpkru();
        _exit(((child_pkru & PROTEUS_PKRU_PKEY1_MASK) ==
               PROTEUS_PKRU_PKEY1_LOCK)
                  ? 0
                  : 1);
    }
    proteus_pkey1_lock();

    int wstatus = 0;
    PROTEUS_ASSERT(waitpid(pid, &wstatus, 0) == pid);
    PROTEUS_ASSERT(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 7 PASSED (thread seal, fork guard, owner_tid guard)");
    return 0;
}

int main(void) {
    int pkey = -1;
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK);
    PROTEUS_ASSERT(pkey == PROTEUS_PKEY_SHADOW);

    proteus_slab_t slab;
    PROTEUS_ASSERT(proteus_slab_init(&slab, 8U, pkey) == PROTEUS_OK);

    int rc = test_1_wrpkru_clean_rw(&slab);
    if (rc == 0) {
        rc = test_2_hardware_sealing(&slab);
    }
    if (rc == 0) {
        rc = test_3_slab_wipe_and_exhaustion(&slab);
    }
    if (rc == 0) {
        rc = test_4_signal_guard_and_pkru_preserve();
    }
    if (rc == 0) {
        rc = test_5_cet_status_probe();
    }
    if (rc == 0) {
        rc = test_6_adversarial_torture();
    }
    if (rc == 0) {
        rc = test_7_kernel_abi_and_gadget_regression();
    }

    proteus_slab_destroy(&slab);
    /* Regression check (BUG-03): double-destroy and zeroed-slab destroy must be safe. */
    proteus_slab_destroy(&slab);
    proteus_slab_t empty_slab;
    memset(&empty_slab, 0, sizeof(empty_slab));
    proteus_slab_destroy(&empty_slab);

    (void)pkey_free(pkey);

    if (rc == 0) {
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "ALL 7 PHASE 1 TESTS PASSED");
    }
    return rc;
}
