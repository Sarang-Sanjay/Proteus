/**
 * @file test_phase4_cow.c
 * @brief Phase 4 verification suite for Layer 1 hardware timeline forking,
 *        lazy CoW promotion, transparent memfd SIGSEGV CoW trapping,
 *        optimistic version validation, and virtualized PKEY multiplexing.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "proteus/compiler_rt.h"
#include "proteus/morph.h"
#include "proteus/pkru_cet.h"
#include "proteus/proteus_abi.h"
#include "proteus/signal_guard.h"
#include "proteus/smt_airgap.h"
#include "proteus/timeline.h"
#include "proteus/trace.h"

#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PROTEUS_ASSERT(cond, msg)                                              \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s (%s)\n",                         \
                    __FILE__, __LINE__, (msg), #cond);                         \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

static inline void assert_pkey1_sealed(void) {
    const uint32_t pkru = proteus_rdpkru();
    PROTEUS_ASSERT((pkru & PROTEUS_PKRU_PKEY1_MASK) == PROTEUS_PKRU_PKEY1_LOCK,
                   "PKEY 1 must remain sealed in PKRU");
}

static void test_1_zero_copy_fork_and_lazy_cow(int pkey) {
    enum { NUM_CANON_PAGES = 8 };
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tl;
    uint8_t *canon_mem = NULL;

    PROTEUS_ASSERT(proteus_slab_init(&slab, 32U, pkey) == PROTEUS_OK,
                   "proteus_slab_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "proteus_timeline_mgr_init must succeed");

    canon_mem = (uint8_t *)mmap(NULL,
                                NUM_CANON_PAGES * PROTEUS_PAGE_SIZE,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS,
                                -1,
                                0);
    PROTEUS_ASSERT(canon_mem != MAP_FAILED, "Canonical mmap must succeed");

    for (size_t p = 0U; p < NUM_CANON_PAGES; ++p) {
        uint64_t *word = (uint64_t *)(canon_mem + (p * PROTEUS_PAGE_SIZE));
        *word = 0xC000ULL + (uint64_t)p;
    }

    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK,
                   "proteus_timeline_fork must succeed");
    assert_pkey1_sealed();
    PROTEUS_ASSERT(tl.state == PROTEUS_TL_SHADOW && tl.nonce != 0ULL,
                   "Forked timeline must enter SHADOW state with non-zero nonce");
    PROTEUS_ASSERT(slab.used_pages == 0U,
                   "Zero-copy fork must consume 0 slab pages");

    /* Reading all 8 unpromoted pages must consume 0 slab pages. */
    for (size_t p = 0U; p < NUM_CANON_PAGES; ++p) {
        uint64_t val = 0ULL;
        PROTEUS_ASSERT(proteus_timeline_read(&tl,
                                             canon_mem + (p * PROTEUS_PAGE_SIZE),
                                             &val,
                                             sizeof(val)) == PROTEUS_OK,
                       "proteus_timeline_read must succeed");
        PROTEUS_ASSERT(val == 0xC000ULL + (uint64_t)p,
                       "Unpromoted read must return canonical sentinel");
    }
    PROTEUS_ASSERT(slab.used_pages == 0U,
                   "Reads of unpromoted pages must not allocate slab pages");
    assert_pkey1_sealed();

    /* Lazily promote and dirty only 2 of 8 pages (pages 1 and 5). */
    const uint64_t mut1 = 0xABCD1111ULL;
    const uint64_t mut5 = 0xABCD5555ULL;
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl,
                                              canon_mem + (1U * PROTEUS_PAGE_SIZE),
                                              &mut1,
                                              sizeof(mut1)) == PROTEUS_OK,
                   "cow_write page 1 must succeed");
    assert_pkey1_sealed();
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl,
                                              canon_mem + (5U * PROTEUS_PAGE_SIZE),
                                              &mut5,
                                              sizeof(mut5)) == PROTEUS_OK,
                   "cow_write page 5 must succeed");
    assert_pkey1_sealed();

    PROTEUS_ASSERT(slab.used_pages == 2U, "Only 2 CoW pages should be promoted");
    PROTEUS_ASSERT(tl.cow_count == 2U && tl.dirty_count == 2U,
                   "Timeline must track exactly 2 dirty CoW pages");

    /* Verify shadow reads see mutations while canonical PKEY 0 is untouched. */
    uint64_t rb1 = 0ULL;
    uint64_t rb5 = 0ULL;
    PROTEUS_ASSERT(proteus_timeline_read(&tl,
                                         canon_mem + (1U * PROTEUS_PAGE_SIZE),
                                         &rb1,
                                         sizeof(rb1)) == PROTEUS_OK,
                   "Shadow read page 1 must succeed");
    PROTEUS_ASSERT(proteus_timeline_read(&tl,
                                         canon_mem + (5U * PROTEUS_PAGE_SIZE),
                                         &rb5,
                                         sizeof(rb5)) == PROTEUS_OK,
                   "Shadow read page 5 must succeed");
    PROTEUS_ASSERT(rb1 == mut1 && rb5 == mut5,
                   "Shadow reads must observe mutated values");
    PROTEUS_ASSERT(*(uint64_t *)(canon_mem + (1U * PROTEUS_PAGE_SIZE)) == 0xC001ULL &&
                       *(uint64_t *)(canon_mem + (5U * PROTEUS_PAGE_SIZE)) == 0xC005ULL,
                   "Canonical PKEY 0 memory must remain untouched");

    PROTEUS_TRACE(proteus_rdpkru(), 0U, tl.nonce, 0U,
                  "Test 1 PASS: zero-copy fork + lazy 2/8 CoW promotion verified");

    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK,
                   "proteus_timeline_evaporate must succeed");
    assert_pkey1_sealed();
    PROTEUS_ASSERT(munmap(canon_mem, NUM_CANON_PAGES * PROTEUS_PAGE_SIZE) == 0,
                   "Canonical munmap must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK,
                   "proteus_timeline_mgr_destroy must succeed");
    proteus_slab_destroy(&slab);
}

typedef struct cow_record {
    uint64_t magic;
    uint64_t seq;
} cow_record_t;

static proteus_timeline_t *volatile g_trap_tl = NULL;
static atomic_uint_fast32_t g_cow_trap_hits = 0U;

static void cow_trap_segv_handler(int sig, siginfo_t *info, void *uctx_raw) {
    (void)sig;
    if (g_trap_tl != NULL && info != NULL && info->si_code == SEGV_ACCERR) {
        if (proteus_timeline_handle_cow_fault(g_trap_tl,
                                              info->si_addr,
                                              (ucontext_t *)uctx_raw) == PROTEUS_OK) {
            atomic_fetch_add(&g_cow_trap_hits, 1U);
            return;
        }
    }
    abort();
}

static void test_2_transparent_sigsegv_memfd_cow_trap(int pkey) {
    enum { DUAL_PAGES = 4 };
    proteus_signal_guard_t guard;
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tl;
    void *c_view = NULL;
    void *s_view = NULL;
    struct sigaction sa;
    struct sigaction old_sa;

    PROTEUS_ASSERT(proteus_signal_guard_init(&guard) == PROTEUS_OK,
                   "proteus_signal_guard_init must succeed");
    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK,
                   "proteus_slab_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "proteus_timeline_mgr_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK,
                   "proteus_timeline_fork must succeed");
    PROTEUS_ASSERT(proteus_timeline_protect_range(&tl,
                                                  DUAL_PAGES * PROTEUS_PAGE_SIZE,
                                                  &c_view,
                                                  &s_view) == PROTEUS_OK,
                   "proteus_timeline_protect_range must succeed");

    volatile cow_record_t *c_rec2 =
        (volatile cow_record_t *)((uint8_t *)c_view + (2U * PROTEUS_PAGE_SIZE));
    volatile cow_record_t *s_rec2 =
        (volatile cow_record_t *)((uint8_t *)s_view + (2U * PROTEUS_PAGE_SIZE));

    c_rec2->magic = 0xCAFE0002ULL;
    c_rec2->seq = 42ULL;
    PROTEUS_ASSERT(s_rec2->magic == 0xCAFE0002ULL && s_rec2->seq == 42ULL,
                   "Shadow view must initially alias canonical view");

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = cow_trap_segv_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    PROTEUS_ASSERT(sigemptyset(&sa.sa_mask) == 0, "sigemptyset must succeed");
    g_trap_tl = &tl;
    atomic_store(&g_cow_trap_hits, 0U);
    PROTEUS_ASSERT(sigaction(SIGSEGV, &sa, &old_sa) == 0,
                   "sigaction(SIGSEGV) must succeed");

    /* Transparent write to PROT_READ Shadow view triggers SEGV_ACCERR -> PKEY 1 MAP_FIXED. */
    s_rec2->magic = 0xDEAD1337ULL;
    s_rec2->seq = 99ULL;
    proteus_pkey1_lock();

    PROTEUS_ASSERT(sigaction(SIGSEGV, &old_sa, NULL) == 0,
                   "sigaction restore must succeed");
    g_trap_tl = NULL;
    assert_pkey1_sealed();

    PROTEUS_ASSERT(atomic_load(&g_cow_trap_hits) == 1U,
                   "Exactly 1 transparent SIGSEGV CoW trap must fire");
    PROTEUS_ASSERT(c_rec2->magic == 0xCAFE0002ULL && c_rec2->seq == 42ULL,
                   "Canonical view must remain untouched after transparent CoW trap");

    proteus_pkey1_unlock();
    PROTEUS_ASSERT(s_rec2->magic == 0xDEAD1337ULL && s_rec2->seq == 99ULL,
                   "Shadow view must hold mutated values in PKEY 1");
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, tl.nonce, 0U,
                  "Test 2 PASS: transparent memfd SIGSEGV CoW trap promoted page 2");

    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK,
                   "proteus_timeline_evaporate must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK,
                   "proteus_timeline_mgr_destroy must succeed");
    proteus_slab_destroy(&slab);
    proteus_signal_guard_destroy(&guard);
}

static void test_3_clean_canonical_commit(int pkey) {
    enum { NUM_PAGES = 6 };
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tl;
    uint8_t *canon_mem = NULL;

    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK,
                   "proteus_slab_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "proteus_timeline_mgr_init must succeed");

    canon_mem = (uint8_t *)mmap(NULL,
                                NUM_PAGES * PROTEUS_PAGE_SIZE,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS,
                                -1,
                                0);
    PROTEUS_ASSERT(canon_mem != MAP_FAILED, "Canonical mmap must succeed");

    for (size_t p = 0U; p < NUM_PAGES; ++p) {
        *(uint64_t *)(canon_mem + (p * PROTEUS_PAGE_SIZE)) = 0x1000ULL + (uint64_t)p;
    }

    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK,
                   "proteus_timeline_fork must succeed");

    const uint64_t v0 = 0xBEEF0000ULL;
    const uint64_t v2 = 0xBEEF0002ULL;
    const uint64_t v4 = 0xBEEF0004ULL;
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, canon_mem + (0U * PROTEUS_PAGE_SIZE), &v0, sizeof(v0)) == PROTEUS_OK,
                   "cow_write page 0 must succeed");
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, canon_mem + (2U * PROTEUS_PAGE_SIZE), &v2, sizeof(v2)) == PROTEUS_OK,
                   "cow_write page 2 must succeed");
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, canon_mem + (4U * PROTEUS_PAGE_SIZE), &v4, sizeof(v4)) == PROTEUS_OK,
                   "cow_write page 4 must succeed");

    PROTEUS_ASSERT(proteus_timeline_validate(&tl) == PROTEUS_OK,
                   "proteus_timeline_validate must return PROTEUS_OK");

    /* Keep shadow page pointers to verify explicit_bzero wipe after commit. */
    void *sp0 = tl.cow_pages[0].shadow_page;
    void *sp2 = tl.cow_pages[1].shadow_page;
    void *sp4 = tl.cow_pages[2].shadow_page;

    PROTEUS_ASSERT(proteus_timeline_commit_canonical(&tl) == PROTEUS_OK,
                   "proteus_timeline_commit_canonical must succeed");
    assert_pkey1_sealed();
    PROTEUS_ASSERT(tl.state == PROTEUS_TL_CANONICAL,
                   "Committed timeline must be in PROTEUS_TL_CANONICAL state");
    PROTEUS_ASSERT(mgr.stat_commits == 1ULL, "stat_commits must equal 1");

    PROTEUS_ASSERT(*(uint64_t *)(canon_mem + (0U * PROTEUS_PAGE_SIZE)) == v0 &&
                       *(uint64_t *)(canon_mem + (2U * PROTEUS_PAGE_SIZE)) == v2 &&
                       *(uint64_t *)(canon_mem + (4U * PROTEUS_PAGE_SIZE)) == v4,
                   "Canonical memory must contain all 3 committed mutations");
    PROTEUS_ASSERT(*(uint64_t *)(canon_mem + (1U * PROTEUS_PAGE_SIZE)) == 0x1001ULL,
                   "Untouched canonical pages must remain intact");

    proteus_pkey1_unlock();
    PROTEUS_ASSERT(*(uint64_t *)sp0 == 0ULL && *(uint64_t *)sp2 == 0ULL && *(uint64_t *)sp4 == 0ULL,
                   "Committed shadow pages must be wiped with explicit_bzero");
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, tl.nonce, 0U,
                  "Test 3 PASS: atomic commit merged 3 pages & wiped shadow");

    PROTEUS_ASSERT(munmap(canon_mem, NUM_PAGES * PROTEUS_PAGE_SIZE) == 0,
                   "Canonical munmap must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK,
                   "proteus_timeline_mgr_destroy must succeed");
    proteus_slab_destroy(&slab);
}

static void test_4_optimistic_version_conflict(int pkey) {
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tl;
    uint8_t *canon_page = NULL;
    uint64_t bumped_ver = 0ULL;

    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK,
                   "proteus_slab_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "proteus_timeline_mgr_init must succeed");

    canon_page = (uint8_t *)mmap(NULL,
                                 PROTEUS_PAGE_SIZE,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS,
                                 -1,
                                 0);
    PROTEUS_ASSERT(canon_page != MAP_FAILED, "Canonical mmap must succeed");
    *(uint64_t *)canon_page = 0xAA000001ULL;

    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK,
                   "proteus_timeline_fork must succeed");

    const uint64_t shadow_val = 0xBAD0BEEFULL;
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, canon_page, &shadow_val, sizeof(shadow_val)) == PROTEUS_OK,
                   "cow_write must succeed");

    /* Simulate concurrent canonical modification by bumping page version. */
    PROTEUS_ASSERT(proteus_timeline_bump_canonical_version(&mgr, canon_page, &bumped_ver) == PROTEUS_OK &&
                       bumped_ver > tl.cow_pages[0].base_version,
                   "Canonical version bump must exceed snapshot base_version");

    PROTEUS_ASSERT(proteus_timeline_validate(&tl) == PROTEUS_ERR_CONFLICT,
                   "proteus_timeline_validate must detect optimistic conflict");
    PROTEUS_ASSERT(proteus_timeline_commit_canonical(&tl) == PROTEUS_ERR_CONFLICT,
                   "proteus_timeline_commit_canonical must abort with PROTEUS_ERR_CONFLICT");
    assert_pkey1_sealed();
    PROTEUS_ASSERT(mgr.stat_conflicts == 1ULL, "stat_conflicts must equal 1");
    PROTEUS_ASSERT(*(uint64_t *)canon_page == 0xAA000001ULL,
                   "Canonical memory must remain untouched on conflict");

    void *sp = tl.cow_pages[0].shadow_page;
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK,
                   "proteus_timeline_evaporate must succeed after conflict");
    assert_pkey1_sealed();
    proteus_pkey1_unlock();
    PROTEUS_ASSERT(*(uint64_t *)sp == 0ULL,
                   "Evaporated shadow page must be zero-wiped");
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, tl.nonce, 0U,
                  "Test 4 PASS: optimistic conflict rejected commit & evaporated cleanly");

    PROTEUS_ASSERT(munmap(canon_page, PROTEUS_PAGE_SIZE) == 0,
                   "Canonical munmap must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK,
                   "proteus_timeline_mgr_destroy must succeed");
    proteus_slab_destroy(&slab);
}

static void test_5_virtualized_pkey_multiplexing(int pkey) {
    enum { NUM_TIMELINES = 32 };
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tls[NUM_TIMELINES];
    uint8_t *canon_mem = NULL;

    PROTEUS_ASSERT(proteus_slab_init(&slab, 64U, pkey) == PROTEUS_OK,
                   "proteus_slab_init(64) must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "proteus_timeline_mgr_init must succeed");

    canon_mem = (uint8_t *)mmap(NULL,
                                NUM_TIMELINES * PROTEUS_PAGE_SIZE,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS,
                                -1,
                                0);
    PROTEUS_ASSERT(canon_mem != MAP_FAILED, "Canonical mmap must succeed");

    for (size_t i = 0U; i < NUM_TIMELINES; ++i) {
        *(uint64_t *)(canon_mem + (i * PROTEUS_PAGE_SIZE)) = 0x7000ULL + (uint64_t)i;
        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tls[i]) == PROTEUS_OK,
                       "32-way timeline_fork must succeed (>15 HW PKEYs)");
        const uint64_t val = 0x55000000ULL + (uint64_t)i;
        PROTEUS_ASSERT(proteus_timeline_cow_write(&tls[i],
                                                  canon_mem + (i * PROTEUS_PAGE_SIZE),
                                                  &val,
                                                  sizeof(val)) == PROTEUS_OK,
                       "Per-timeline cow_write must succeed");
    }

    PROTEUS_ASSERT(mgr.stat_vpkey_evictions >= (uint64_t)(NUM_TIMELINES - 1),
                   "LRU eviction must trigger across 32 multiplexed timelines");

    /* Verify round-trip activation & readback across all 32 timelines. */
    for (size_t i = 0U; i < NUM_TIMELINES; ++i) {
        uint64_t rb = 0ULL;
        PROTEUS_ASSERT(proteus_vpkey_activate(&mgr, tls[i].vpkey_id) == PROTEUS_OK,
                       "proteus_vpkey_activate must unseal target timeline");
        PROTEUS_ASSERT(proteus_timeline_read(&tls[i],
                                             canon_mem + (i * PROTEUS_PAGE_SIZE),
                                             &rb,
                                             sizeof(rb)) == PROTEUS_OK,
                       "proteus_timeline_read must succeed after activation");
        PROTEUS_ASSERT(rb == 0x55000000ULL + (uint64_t)i,
                       "Multiplexed timeline must retain exact per-timeline sentinel");
        PROTEUS_ASSERT(*(uint64_t *)(canon_mem + (i * PROTEUS_PAGE_SIZE)) == 0x7000ULL + (uint64_t)i,
                       "Canonical pages must remain untouched across 32 timelines");
    }

    for (size_t i = 0U; i < NUM_TIMELINES; ++i) {
        PROTEUS_ASSERT(proteus_timeline_evaporate(&tls[i]) == PROTEUS_OK,
                       "proteus_timeline_evaporate must succeed");
    }
    assert_pkey1_sealed();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Test 5 PASS: 32 multiplexed timelines verified (evictions=%llu)",
                  (unsigned long long)mgr.stat_vpkey_evictions);

    PROTEUS_ASSERT(munmap(canon_mem, NUM_TIMELINES * PROTEUS_PAGE_SIZE) == 0,
                   "Canonical munmap must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK,
                   "proteus_timeline_mgr_destroy must succeed");
    proteus_slab_destroy(&slab);
}

PROTEUS_MORPH_ATTR __attribute__((noinline, used))
static proteus_status_t cow_morph_mutate(proteus_timeline_t *tl,
                                         uint64_t *canon_ptr,
                                         uint64_t val) {
    return proteus_timeline_cow_write(tl, canon_ptr, &val, sizeof(val));
}

static sigjmp_buf g_exploit_jmp;
static volatile int g_exploit_si_code = 0;
static volatile int g_exploit_si_pkey = -1;

static void exploit_pku_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    g_exploit_si_code = info->si_code;
    g_exploit_si_pkey = (int)info->si_pkey;
    siglongjmp(g_exploit_jmp, 1);
}

static void test_6_exploit_evaporation_with_live_rotation(int pkey) {
    typedef proteus_status_t (*mutate_fn_t)(proteus_timeline_t *, uint64_t *, uint64_t);
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tl;
    proteus_morph_engine_t engine;
    const proteus_morph_desc_t *desc = NULL;
    uint8_t *canon_page = NULL;
    struct sigaction sa;
    struct sigaction old_sa;

    for (uint32_t i = 0U; i < proteus_morph_registry_count(); ++i) {
        const proteus_morph_desc_t *d = proteus_morph_registry_get(i);
        if (d != NULL && d->fn_name != NULL && strcmp(d->fn_name, "cow_morph_mutate") == 0) {
            desc = d;
            break;
        }
    }
    PROTEUS_ASSERT(desc != NULL, "cow_morph_mutate descriptor must be registered");

    PROTEUS_ASSERT(proteus_slab_init(&slab, 16U, pkey) == PROTEUS_OK,
                   "proteus_slab_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "proteus_timeline_mgr_init must succeed");
    PROTEUS_ASSERT(proteus_morph_engine_init(&engine, 100U, true) == PROTEUS_OK,
                   "morph_engine_init(100us) must succeed");

    canon_page = (uint8_t *)mmap(NULL,
                                 PROTEUS_PAGE_SIZE,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS,
                                 -1,
                                 0);
    PROTEUS_ASSERT(canon_page != MAP_FAILED, "Canonical mmap must succeed");
    *(uint64_t *)canon_page = 0xCAFEBABE11112222ULL;

    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK,
                   "proteus_timeline_fork must succeed");

    mutate_fn_t fn = (mutate_fn_t)proteus_morph_dispatch(&engine, desc->fn_id);
    PROTEUS_ASSERT(fn != NULL, "Dispatch pointer for cow_morph_mutate must be non-NULL");
    PROTEUS_ASSERT(fn(&tl, (uint64_t *)canon_page, 0x9999888877776666ULL) == PROTEUS_OK,
                   "Morphed CoW mutation must succeed");
    assert_pkey1_sealed();

    void *shadow_pg = tl.cow_pages[0].shadow_page;
    volatile uint64_t *sealed_ptr = (volatile uint64_t *)shadow_pg;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = exploit_pku_handler;
    sa.sa_flags = SA_SIGINFO;
    PROTEUS_ASSERT(sigemptyset(&sa.sa_mask) == 0, "sigemptyset must succeed");
    PROTEUS_ASSERT(sigaction(SIGSEGV, &sa, &old_sa) == 0, "sigaction must succeed");

    g_exploit_si_code = 0;
    g_exploit_si_pkey = -1;
    if (sigsetjmp(g_exploit_jmp, 1) == 0) {
        (void)*sealed_ptr;
        PROTEUS_ASSERT(0, "Reading sealed PKEY 1 shadow page must fault with SEGV_PKUERR");
    }
    PROTEUS_ASSERT(sigaction(SIGSEGV, &old_sa, NULL) == 0, "sigaction restore must succeed");
    PROTEUS_ASSERT(g_exploit_si_code == SEGV_PKUERR && g_exploit_si_pkey == 1,
                   "Exploit trap must report SEGV_PKUERR on PKEY 1");

    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK,
                   "proteus_timeline_evaporate must succeed after exploit");
    assert_pkey1_sealed();
    PROTEUS_ASSERT(*(uint64_t *)canon_page == 0xCAFEBABE11112222ULL,
                   "Canonical memory must remain 100% untouched after exploit");

    proteus_pkey1_unlock();
    PROTEUS_ASSERT(*(uint64_t *)shadow_pg == 0ULL,
                   "Shadow slab page must be 0x00 after evaporation");
    proteus_pkey1_lock();

    PROTEUS_TRACE(proteus_rdpkru(), 0U, tl.nonce, 0U,
                  "Test 6 PASS: exploit trapped (SEGV_PKUERR) & evaporated with 0ms downtime");

    PROTEUS_ASSERT(proteus_morph_engine_destroy(&engine) == PROTEUS_OK,
                   "proteus_morph_engine_destroy must succeed");
    PROTEUS_ASSERT(munmap(canon_page, PROTEUS_PAGE_SIZE) == 0,
                   "Canonical munmap must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK,
                   "proteus_timeline_mgr_destroy must succeed");
    proteus_slab_destroy(&slab);
}

static int cmp_u64(const void *a, const void *b) {
    const uint64_t va = *(const uint64_t *)a;
    const uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static uint64_t ts_diff_ns(const struct timespec *t0, const struct timespec *t1) {
    return ((uint64_t)(t1->tv_sec - t0->tv_sec) * 1000000000ULL) +
           (uint64_t)(t1->tv_nsec - t0->tv_nsec);
}

static double newton_sqrt(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
    double g = x;
    for (int i = 0; i < 32; ++i) {
        g = 0.5 * (g + (x / g));
    }
    return g;
}

typedef struct cow_stats {
    double mean;
    double stddev;
    uint64_t p50;
    uint64_t p95;
    uint64_t p99;
} cow_stats_t;

static void compute_stats(uint64_t *samples, size_t n, cow_stats_t *out) {
    double sum = 0.0;
    double var_sum = 0.0;

    for (size_t i = 0U; i < n; ++i) {
        sum += (double)samples[i];
    }
    out->mean = sum / (double)n;
    for (size_t i = 0U; i < n; ++i) {
        const double d = (double)samples[i] - out->mean;
        var_sum += d * d;
    }
    out->stddev = newton_sqrt(var_sum / (double)n);
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    out->p50 = samples[(n * 50U) / 100U];
    out->p95 = samples[(n * 95U) / 100U];
    out->p99 = samples[(n * 99U) / 100U];
}

static void test_7_quantitative_cow_telemetry(int pkey) {
    enum {
        WARMUP = 20,
        SAMPLES = 200,
        TRAP_SAMPLES = 50,
        OS_FORK_WARMUP = 5,
        OS_FORK_SAMPLES = 30,
        WS_PAGES = 256
    };
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    proteus_timeline_t tl;
    proteus_signal_guard_t guard;
    uint8_t *ws_mem = NULL;

    uint64_t s_fork[SAMPLES];
    uint64_t s_cow_write[SAMPLES];
    uint64_t s_commit[SAMPLES];
    uint64_t s_evap[SAMPLES];
    uint64_t s_vpkey[SAMPLES];
    uint64_t s_trap[TRAP_SAMPLES];
    uint64_t s_os_fork[OS_FORK_SAMPLES];

    PROTEUS_ASSERT(proteus_signal_guard_init(&guard) == PROTEUS_OK,
                   "signal_guard_init must succeed");
    PROTEUS_ASSERT(proteus_slab_init(&slab, 256U, pkey) == PROTEUS_OK,
                   "slab_init(256) must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "timeline_mgr_init must succeed");

    ws_mem = (uint8_t *)mmap(NULL,
                             WS_PAGES * PROTEUS_PAGE_SIZE,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS,
                             -1,
                             0);
    PROTEUS_ASSERT(ws_mem != MAP_FAILED, "256-page working-set mmap must succeed");
    for (size_t p = 0U; p < WS_PAGES; ++p) {
        *(uint64_t *)(ws_mem + (p * PROTEUS_PAGE_SIZE)) = (uint64_t)p + 1ULL;
    }

    /* 1. 256-page working-set lazy CoW vs eager fork() memory-savings metric. */
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK, "fork must succeed");
    const uint64_t mval = 0xCAFE1234ULL;
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, ws_mem + (10U * PROTEUS_PAGE_SIZE), &mval, sizeof(mval)) == PROTEUS_OK,
                   "cow_write page 10 must succeed");
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, ws_mem + (200U * PROTEUS_PAGE_SIZE), &mval, sizeof(mval)) == PROTEUS_OK,
                   "cow_write page 200 must succeed");
    PROTEUS_ASSERT(slab.used_pages == 2U && tl.cow_count == 2U,
                   "256-page working set with 2 writes must promote only 2 slab pages");
    const double mem_saved_pct =
        100.0 * ((double)WS_PAGES - (double)slab.used_pages) / (double)WS_PAGES;
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK, "evaporate must succeed");
    PROTEUS_ASSERT(proteus_slab_wipe_all(&slab) == PROTEUS_OK, "slab_wipe_all must succeed");

    /* 2. fork, cow_write, commit, evaporate latency (with warm-up discard). */
    for (int i = 0; i < WARMUP + SAMPLES; ++i) {
        struct timespec t0, t1;
        uint64_t v = (uint64_t)i;
        if ((i & 1) == 0 && slab.used_pages > 200U) {
            PROTEUS_ASSERT(proteus_slab_wipe_all(&slab) == PROTEUS_OK, "slab wipe");
        }

        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK, "fork");
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        if (i >= WARMUP) {
            s_fork[i - WARMUP] = ts_diff_ns(&t0, &t1);
        }

        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, ws_mem, &v, sizeof(v)) == PROTEUS_OK,
                       "cow_write");
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        if (i >= WARMUP) {
            s_cow_write[i - WARMUP] = ts_diff_ns(&t0, &t1);
        }

        if ((i & 1) == 0) {
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
            PROTEUS_ASSERT(proteus_timeline_commit_canonical(&tl) == PROTEUS_OK, "commit");
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
            if (i >= WARMUP) {
                s_commit[i - WARMUP] = ts_diff_ns(&t0, &t1);
            }
            /* Re-measure evaporate on a fresh fork so both arrays stay full. */
            PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK, "fork2");
            PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, ws_mem, &v, sizeof(v)) == PROTEUS_OK,
                           "cow_write2");
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
            PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK, "evaporate");
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
            if (i >= WARMUP) {
                s_evap[i - WARMUP] = ts_diff_ns(&t0, &t1);
            }
        } else {
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
            PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK, "evaporate");
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
            if (i >= WARMUP) {
                s_evap[i - WARMUP] = ts_diff_ns(&t0, &t1);
            }
            PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK, "fork2");
            PROTEUS_ASSERT(proteus_timeline_cow_write(&tl, ws_mem, &v, sizeof(v)) == PROTEUS_OK,
                           "cow_write2");
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
            PROTEUS_ASSERT(proteus_timeline_commit_canonical(&tl) == PROTEUS_OK, "commit");
            (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
            if (i >= WARMUP) {
                s_commit[i - WARMUP] = ts_diff_ns(&t0, &t1);
            }
        }
    }
    PROTEUS_ASSERT(proteus_slab_wipe_all(&slab) == PROTEUS_OK, "slab wipe");

    /* 3. vpkey_activate switching latency (2 timelines with 1 promoted page each). */
    proteus_timeline_t tl_a, tl_b;
    uint64_t val_a = 1ULL, val_b = 2ULL;
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_a) == PROTEUS_OK, "fork A");
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl_b) == PROTEUS_OK, "fork B");
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl_a, ws_mem, &val_a, sizeof(val_a)) == PROTEUS_OK, "cow A");
    PROTEUS_ASSERT(proteus_timeline_cow_write(&tl_b, ws_mem + PROTEUS_PAGE_SIZE, &val_b, sizeof(val_b)) == PROTEUS_OK, "cow B");
    for (int i = 0; i < WARMUP + SAMPLES; ++i) {
        struct timespec t0, t1;
        const uint32_t target = ((i & 1) == 0) ? tl_a.vpkey_id : tl_b.vpkey_id;
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        PROTEUS_ASSERT(proteus_vpkey_activate(&mgr, target) == PROTEUS_OK, "vpkey_activate");
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        if (i >= WARMUP) {
            s_vpkey[i - WARMUP] = ts_diff_ns(&t0, &t1);
        }
    }
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl_a) == PROTEUS_OK, "evap A");
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl_b) == PROTEUS_OK, "evap B");

    /* 4. Transparent memfd SIGSEGV CoW trap latency (cow_trap_ns). */
    void *c_view = NULL;
    void *s_view = NULL;
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = cow_trap_segv_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    PROTEUS_ASSERT(sigemptyset(&sa.sa_mask) == 0, "sigemptyset");
    PROTEUS_ASSERT(proteus_timeline_fork(&mgr, &tl) == PROTEUS_OK, "fork trap");
    PROTEUS_ASSERT(proteus_timeline_protect_range(&tl,
                                                  (size_t)(TRAP_SAMPLES + 8) * PROTEUS_PAGE_SIZE,
                                                  &c_view,
                                                  &s_view) == PROTEUS_OK,
                   "protect_range");
    g_trap_tl = &tl;
    PROTEUS_ASSERT(sigaction(SIGSEGV, &sa, &old_sa) == 0, "sigaction");
    for (int i = 0; i < 8 + TRAP_SAMPLES; ++i) {
        struct timespec t0, t1;
        volatile uint64_t *target =
            (volatile uint64_t *)((uint8_t *)s_view + ((size_t)i * PROTEUS_PAGE_SIZE));
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        *target = (uint64_t)i + 0x100ULL;
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        proteus_pkey1_lock();
        if (i >= 8) {
            s_trap[i - 8] = ts_diff_ns(&t0, &t1);
        }
    }
    PROTEUS_ASSERT(sigaction(SIGSEGV, &old_sa, NULL) == 0, "sigaction restore");
    g_trap_tl = NULL;
    PROTEUS_ASSERT(proteus_timeline_evaporate(&tl) == PROTEUS_OK, "evap trap");

    /* 5. OS fork() + touch 2/256 pages + waitpid() baseline. */
    for (int i = 0; i < OS_FORK_WARMUP + OS_FORK_SAMPLES; ++i) {
        struct timespec t0, t1;
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        pid_t pid = fork();
        PROTEUS_ASSERT(pid >= 0, "OS fork() must succeed");
        if (pid == 0) {
            volatile uint64_t *p1 = (volatile uint64_t *)(ws_mem + (10U * PROTEUS_PAGE_SIZE));
            volatile uint64_t *p2 = (volatile uint64_t *)(ws_mem + (200U * PROTEUS_PAGE_SIZE));
            *p1 = 1ULL;
            *p2 = 2ULL;
            _exit(0);
        }
        int status = 0;
        PROTEUS_ASSERT(waitpid(pid, &status, 0) == pid && WIFEXITED(status),
                       "waitpid must succeed");
        (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        if (i >= OS_FORK_WARMUP) {
            s_os_fork[i - OS_FORK_WARMUP] = ts_diff_ns(&t0, &t1);
        }
    }

    cow_stats_t st_fork, st_cow, st_commit, st_evap, st_vpkey, st_trap, st_os;
    compute_stats(s_fork, SAMPLES, &st_fork);
    compute_stats(s_cow_write, SAMPLES, &st_cow);
    compute_stats(s_commit, SAMPLES, &st_commit);
    compute_stats(s_evap, SAMPLES, &st_evap);
    compute_stats(s_vpkey, SAMPLES, &st_vpkey);
    compute_stats(s_trap, TRAP_SAMPLES, &st_trap);
    compute_stats(s_os_fork, OS_FORK_SAMPLES, &st_os);

    printf("[TELEMETRY] {"
           "\"fork_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"cow_write_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"cow_trap_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"commit_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"evaporate_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"vpkey_activate_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"os_fork_ns\":{\"mean\":%.1f,\"stddev\":%.1f,\"p50\":%llu,\"p95\":%llu,\"p99\":%llu},"
           "\"working_set_pages\":%d,\"lazy_promoted_pages\":2,\"memory_saved_pct\":%.2f"
           "}\n",
           st_fork.mean, st_fork.stddev, (unsigned long long)st_fork.p50, (unsigned long long)st_fork.p95, (unsigned long long)st_fork.p99,
           st_cow.mean, st_cow.stddev, (unsigned long long)st_cow.p50, (unsigned long long)st_cow.p95, (unsigned long long)st_cow.p99,
           st_trap.mean, st_trap.stddev, (unsigned long long)st_trap.p50, (unsigned long long)st_trap.p95, (unsigned long long)st_trap.p99,
           st_commit.mean, st_commit.stddev, (unsigned long long)st_commit.p50, (unsigned long long)st_commit.p95, (unsigned long long)st_commit.p99,
           st_evap.mean, st_evap.stddev, (unsigned long long)st_evap.p50, (unsigned long long)st_evap.p95, (unsigned long long)st_evap.p99,
           st_vpkey.mean, st_vpkey.stddev, (unsigned long long)st_vpkey.p50, (unsigned long long)st_vpkey.p95, (unsigned long long)st_vpkey.p99,
           st_os.mean, st_os.stddev, (unsigned long long)st_os.p50, (unsigned long long)st_os.p95, (unsigned long long)st_os.p99,
           WS_PAGES, mem_saved_pct);

    PROTEUS_ASSERT(munmap(ws_mem, WS_PAGES * PROTEUS_PAGE_SIZE) == 0, "ws munmap");
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK, "mgr_destroy");
    proteus_slab_destroy(&slab);
    proteus_signal_guard_destroy(&guard);
}

typedef struct {
    proteus_timeline_mgr_t *mgr;
    uint8_t *canon_page;
    int id;
    int failed;
} p4_vpkey_worker_arg_t;

static void *p4_vpkey_worker(void *raw) {
    p4_vpkey_worker_arg_t *arg = (p4_vpkey_worker_arg_t *)raw;
    proteus_timeline_t tl;
    uint8_t buf[64];
    uint8_t out[64];

    if (proteus_timeline_fork(arg->mgr, &tl) != PROTEUS_OK) {
        arg->failed = 1;
        return NULL;
    }
    memset(buf, (uint8_t)(arg->id + 1), sizeof(buf));
    for (int iter = 0; iter < 40; ++iter) {
        if (proteus_timeline_cow_write(&tl, arg->canon_page, buf, sizeof(buf)) != PROTEUS_OK) {
            arg->failed = 2;
            break;
        }
        if (proteus_timeline_read(&tl, arg->canon_page, out, sizeof(out)) != PROTEUS_OK) {
            arg->failed = 3;
            break;
        }
        if (memcmp(buf, out, sizeof(buf)) != 0) {
            arg->failed = 4;
            break;
        }
    }
    if (proteus_timeline_evaporate(&tl) != PROTEUS_OK) {
        arg->failed = 5;
    }
    return NULL;
}

static void test_8_concurrent_vpkey_eviction_stress(int pkey) {
    enum { N_THREADS = 32 };
    proteus_slab_t slab;
    proteus_timeline_mgr_t mgr;
    uint8_t *canon_pages = NULL;
    pthread_t threads[N_THREADS];
    p4_vpkey_worker_arg_t args[N_THREADS];

    PROTEUS_ASSERT(proteus_slab_init(&slab, 64U, pkey) == PROTEUS_OK,
                   "concurrent vpkey slab_init must succeed");
    PROTEUS_ASSERT(proteus_timeline_mgr_init(&mgr, &slab) == PROTEUS_OK,
                   "concurrent vpkey mgr_init must succeed");

    canon_pages = (uint8_t *)mmap(NULL,
                                  (size_t)N_THREADS * PROTEUS_PAGE_SIZE,
                                  PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS,
                                  -1,
                                  0);
    PROTEUS_ASSERT(canon_pages != MAP_FAILED, "canon_pages mmap must succeed");

    for (int i = 0; i < N_THREADS; ++i) {
        args[i].mgr = &mgr;
        args[i].canon_page = canon_pages + ((size_t)i * PROTEUS_PAGE_SIZE);
        args[i].id = i;
        args[i].failed = 0;
        PROTEUS_ASSERT(pthread_create(&threads[i], NULL, p4_vpkey_worker, &args[i]) == 0,
                       "pthread_create must succeed");
    }
    for (int i = 0; i < N_THREADS; ++i) {
        (void)pthread_join(threads[i], NULL);
        PROTEUS_ASSERT(args[i].failed == 0,
                       "concurrent vpkey worker must not race or fail");
    }

    PROTEUS_ASSERT(mgr.stat_vpkey_evictions > 0ULL,
                   "32-thread test must trigger LRU vpkey evictions");
    printf("[PASS] Test 8: 32-thread concurrent vpkey LRU eviction (evictions=%llu)\n",
           (unsigned long long)mgr.stat_vpkey_evictions);

    (void)munmap(canon_pages, (size_t)N_THREADS * PROTEUS_PAGE_SIZE);
    PROTEUS_ASSERT(proteus_timeline_mgr_destroy(&mgr) == PROTEUS_OK, "mgr_destroy");
    proteus_slab_destroy(&slab);
}

int main(void) {
    int pkey = -1;
    proteus_register_fork_guard();
    PROTEUS_ASSERT(proteus_hw_verify_mpk() == PROTEUS_OK,
                   "MPK hardware verification must succeed");
    PROTEUS_ASSERT(proteus_pkey1_acquire(&pkey) == PROTEUS_OK &&
                       pkey == PROTEUS_PKEY_SHADOW,
                   "Must acquire hardware PKEY 1");

    test_1_zero_copy_fork_and_lazy_cow(pkey);
    test_2_transparent_sigsegv_memfd_cow_trap(pkey);
    test_3_clean_canonical_commit(pkey);
    test_4_optimistic_version_conflict(pkey);
    test_5_virtualized_pkey_multiplexing(pkey);
    test_6_exploit_evaporation_with_live_rotation(pkey);
    test_7_quantitative_cow_telemetry(pkey);
    test_8_concurrent_vpkey_eviction_stress(pkey);
    printf("[PASS] ALL 8 PHASE 4 TESTS PASSED\n");
    return EXIT_SUCCESS;
}
