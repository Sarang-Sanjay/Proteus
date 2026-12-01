/**
 * @file pkru_cet_core.c
 * @brief Hardware MPK/WRPKRU + LFENCE primitives, PKEY 1 slab pool allocator,
 *        and Intel CET (IBT + SHSTK) runtime helpers.
 */

#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <asm/prctl.h>
#include <cpuid.h>
#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PROTEUS_CPUID_PKU_BIT   (1U << 3)
#define PROTEUS_CPUID_OSPKE_BIT (1U << 4)
#define PROTEUS_XCR0_PKRU_BIT   (1U << 9)

static uint64_t proteus_xgetbv0(void) {
    uint32_t eax;
    uint32_t edx;

    __asm__ __volatile__("xgetbv"
                         : "=a"(eax), "=d"(edx)
                         : "c"(0U));
    return ((uint64_t)edx << 32) | (uint64_t)eax;
}

proteus_status_t proteus_hw_verify_mpk(void) {
    unsigned int eax = 0;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;

    if (__get_cpuid_max(0, NULL) < 7U) {
        PROTEUS_TRACE(0U, 0U, 0ULL, 0U, "CPUID max leaf < 7; MPK unsupported");
        return PROTEUS_ERR_UNSUPPORTED;
    }

    __cpuid_count(7U, 0U, eax, ebx, ecx, edx);
    if ((ecx & PROTEUS_CPUID_PKU_BIT) == 0U ||
        (ecx & PROTEUS_CPUID_OSPKE_BIT) == 0U) {
        PROTEUS_TRACE(0U, 0U, 0ULL, 0U,
                      "MPK missing in CPUID.07H.ECX=0x%08x", ecx);
        return PROTEUS_ERR_UNSUPPORTED;
    }

    uint64_t xcr0 = proteus_xgetbv0();
    if ((xcr0 & PROTEUS_XCR0_PKRU_BIT) == 0ULL) {
        PROTEUS_TRACE(0U, 0U, 0ULL, 0U,
                      "XCR0[9] PKRU bit disabled (XCR0=0x%llx)",
                      (unsigned long long)xcr0);
        return PROTEUS_ERR_UNSUPPORTED;
    }

    uint32_t pkru = proteus_rdpkru();
    PROTEUS_TRACE(pkru, 0U, 0ULL, 0U,
                  "MPK hardware verified (CPUID.07H.ECX=0x%08x XCR0=0x%llx)",
                  ecx, (unsigned long long)xcr0);
    return PROTEUS_OK;
}

proteus_status_t proteus_pkey1_acquire(int *out_pkey) {
    if (out_pkey == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    proteus_status_t hw_rc = proteus_hw_verify_mpk();
    if (hw_rc != PROTEUS_OK) {
        return hw_rc;
    }

    int pkey = pkey_alloc(0U, PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE);
    if (pkey < 0) {
        int saved_errno = errno;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "pkey_alloc failed: errno=%d (%s)",
                      saved_errno, strerror(saved_errno));
        if (saved_errno == ENOSYS || saved_errno == EINVAL) {
            return PROTEUS_ERR_UNSUPPORTED;
        }
        return PROTEUS_ERR_PKEY;
    }

    if (pkey != PROTEUS_PKEY_SHADOW) {
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "Expected PKEY %d but pkey_alloc returned %d",
                      PROTEUS_PKEY_SHADOW, pkey);
        (void)pkey_free(pkey);
        return PROTEUS_ERR_PKEY;
    }

    *out_pkey = pkey;
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Acquired Shadow Reality hardware PKEY %d", pkey);
    return PROTEUS_OK;
}

proteus_status_t proteus_slab_init(proteus_slab_t *slab,
                                   size_t num_pages,
                                   int pkey_id) {
    if (slab == NULL || num_pages == 0U || num_pages > PROTEUS_SLAB_MAX_PAGES ||
        pkey_id <= 0 || pkey_id >= (int)PROTEUS_PKEY_MAX_HW) {
        return PROTEUS_ERR_INVALID;
    }

    memset(slab, 0, sizeof(*slab));
    size_t total_bytes = num_pages * PROTEUS_PAGE_SIZE;

    void *mem = mmap(NULL,
                     total_bytes,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS,
                     -1,
                     0);
    if (mem == MAP_FAILED) {
        int saved_errno = errno;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "slab mmap(%zu bytes) failed: errno=%d (%s)",
                      total_bytes, saved_errno, strerror(saved_errno));
        return PROTEUS_ERR_NOMEM;
    }

    if (pkey_mprotect(mem, total_bytes, PROT_READ | PROT_WRITE, pkey_id) != 0) {
        int saved_errno = errno;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "pkey_mprotect(pkey=%d) failed: errno=%d (%s)",
                      pkey_id, saved_errno, strerror(saved_errno));
        (void)munmap(mem, total_bytes);
        return PROTEUS_ERR_PKEY;
    }

    /* Pre-fault and zero-init PKEY 1 pages while temporarily unlocked, then re-seal. */
    proteus_pkey1_unlock();
    explicit_bzero(mem, total_bytes);
    proteus_pkey1_lock();

    if (pthread_mutex_init(&slab->lock, NULL) != 0) {
        (void)munmap(mem, total_bytes);
        return PROTEUS_ERR_SYSCALL;
    }

    slab->base = mem;
    slab->total_pages = num_pages;
    slab->used_pages = 0U;
    slab->pkey = pkey_id;

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Initialized PKEY %d slab at %p (%zu pages, %zu bytes)",
                  pkey_id, mem, num_pages, total_bytes);
    return PROTEUS_OK;
}

void proteus_slab_destroy(proteus_slab_t *slab) {
    if (slab == NULL || (slab->base == NULL && slab->total_pages == 0U)) {
        return;
    }

    size_t total_bytes = slab->total_pages * PROTEUS_PAGE_SIZE;
    (void)munmap(slab->base, total_bytes);
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Destroyed PKEY %d slab at %p (%zu bytes)",
                  slab->pkey, slab->base, total_bytes);

    (void)pthread_mutex_destroy(&slab->lock);
    explicit_bzero(slab, sizeof(*slab));
}

proteus_status_t proteus_slab_alloc_page(proteus_slab_t *slab, void **out_page) {
    if (slab == NULL || out_page == NULL ||
        slab->base == NULL || slab->total_pages == 0U ||
        slab->total_pages > PROTEUS_SLAB_MAX_PAGES) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&slab->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    if (slab->used_pages >= slab->total_pages) {
        (void)pthread_mutex_unlock(&slab->lock);
        return PROTEUS_ERR_NOMEM;
    }

    size_t num_words = (slab->total_pages + 63U) / 64U;
    for (size_t w = 0U; w < num_words; ++w) {
        uint64_t word = slab->alloc_bitmap[w];
        if (word == UINT64_MAX) {
            continue;
        }

        unsigned int bit = (unsigned int)__builtin_ctzll(~word);
        size_t page_idx = (w * 64U) + (size_t)bit;
        if (page_idx >= slab->total_pages) {
            break;
        }

        slab->alloc_bitmap[w] = word | (1ULL << bit);
        slab->used_pages++;
        *out_page = (void *)((uint8_t *)slab->base +
                             (page_idx * PROTEUS_PAGE_SIZE));

        size_t used_now = slab->used_pages;
        (void)pthread_mutex_unlock(&slab->lock);

        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "Allocated PKEY %d page idx=%zu ptr=%p (%zu/%zu used)",
                      slab->pkey, page_idx, *out_page, used_now, slab->total_pages);
        return PROTEUS_OK;
    }

    (void)pthread_mutex_unlock(&slab->lock);
    return PROTEUS_ERR_NOMEM;
}

proteus_status_t proteus_slab_free_page(proteus_slab_t *slab, void *page) {
    if (slab == NULL || page == NULL ||
        slab->base == NULL || slab->total_pages == 0U ||
        slab->total_pages > PROTEUS_SLAB_MAX_PAGES) {
        return PROTEUS_ERR_INVALID;
    }

    uintptr_t base_addr = (uintptr_t)slab->base;
    uintptr_t page_addr = (uintptr_t)page;
    uintptr_t end_addr  = base_addr + (slab->total_pages * PROTEUS_PAGE_SIZE);
    if (page_addr < base_addr || page_addr >= end_addr ||
        ((page_addr - base_addr) % PROTEUS_PAGE_SIZE) != 0U) {
        return PROTEUS_ERR_INVALID;
    }

    size_t page_idx = (size_t)((page_addr - base_addr) / PROTEUS_PAGE_SIZE);
    size_t w        = page_idx / 64U;
    unsigned int bit = (unsigned int)(page_idx % 64U);
    uint64_t mask   = (1ULL << bit);

    if (pthread_mutex_lock(&slab->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    if ((slab->alloc_bitmap[w] & mask) == 0ULL) {
        (void)pthread_mutex_unlock(&slab->lock);
        return PROTEUS_ERR_INVALID;
    }

    slab->alloc_bitmap[w] &= ~mask;
    if (slab->used_pages > 0U) {
        slab->used_pages--;
    }
    (void)pthread_mutex_unlock(&slab->lock);
    return PROTEUS_OK;
}

proteus_status_t proteus_slab_wipe_all(proteus_slab_t *slab) {
    if (slab == NULL || slab->base == NULL ||
        slab->total_pages == 0U || slab->total_pages > PROTEUS_SLAB_MAX_PAGES) {
        return PROTEUS_ERR_INVALID;
    }

    if (pthread_mutex_lock(&slab->lock) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    size_t scrubbed_pages = 0U;
    size_t num_words = (slab->total_pages + 63U) / 64U;

    proteus_pkey1_unlock();
    for (size_t w = 0U; w < num_words; ++w) {
        uint64_t word = slab->alloc_bitmap[w];
        while (word != 0ULL) {
            unsigned int bit = (unsigned int)__builtin_ctzll(word);
            size_t page_idx = (w * 64U) + (size_t)bit;
            if (page_idx < slab->total_pages) {
                void *page = (void *)((uint8_t *)slab->base +
                                      (page_idx * PROTEUS_PAGE_SIZE));
                explicit_bzero(page, PROTEUS_PAGE_SIZE);
                scrubbed_pages++;
            }
            word &= (word - 1ULL);
        }
        slab->alloc_bitmap[w] = 0ULL;
    }
    slab->used_pages = 0U;
    proteus_pkey1_lock();

    (void)pthread_mutex_unlock(&slab->lock);

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Wiped %zu PKEY %d slab pages; PKEY 1 re-sealed",
                  scrubbed_pages, slab->pkey);
    return PROTEUS_OK;
}

proteus_status_t proteus_cet_get_status(uint64_t *out_flags) {
    if (out_flags == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    unsigned long flags = 0UL;
    if (syscall(SYS_arch_prctl, ARCH_SHSTK_STATUS, &flags) != 0) {
        int saved_errno = errno;
        *out_flags = 0ULL;
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "arch_prctl(ARCH_SHSTK_STATUS) failed: errno=%d (%s)",
                      saved_errno, strerror(saved_errno));
        if (saved_errno == ENOSYS || saved_errno == EINVAL ||
            saved_errno == EOPNOTSUPP) {
            return PROTEUS_ERR_UNSUPPORTED;
        }
        return PROTEUS_ERR_SYSCALL;
    }

    *out_flags = (uint64_t)flags;
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "CET status flags=0x%llx (SHSTK=%u WRSS=%u)",
                  (unsigned long long)*out_flags,
                  ((*out_flags & ARCH_SHSTK_SHSTK) != 0ULL) ? 1U : 0U,
                  ((*out_flags & ARCH_SHSTK_WRSS) != 0ULL) ? 1U : 0U);
    return PROTEUS_OK;
}

proteus_status_t proteus_cet_wrussq(uint64_t *addr, uint64_t val) {
    if (addr == NULL || ((uintptr_t)addr & 0x7ULL) != 0ULL) {
        return PROTEUS_ERR_INVALID;
    }

    uint64_t flags = 0ULL;
    proteus_status_t st = proteus_cet_get_status(&flags);
    if (st != PROTEUS_OK || (flags & ARCH_SHSTK_WRSS) == 0ULL) {
        PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                      "WRUSSQ skipped safely: ARCH_SHSTK_WRSS inactive (flags=0x%llx)",
                      (unsigned long long)flags);
        return PROTEUS_ERR_UNSUPPORTED;
    }

    __asm__ __volatile__("wrussq %1, %0"
                         : "=m"(*addr)
                         : "r"(val)
                         : "memory");
    return PROTEUS_OK;
}

static pthread_once_t g_fork_guard_once = PTHREAD_ONCE_INIT;
static int g_fork_guard_rc = 0;

static void proteus_fork_child_seal(void) {
    proteus_pkey1_lock();
}

static void proteus_register_fork_guard_once(void) {
    g_fork_guard_rc = pthread_atfork(NULL, NULL, proteus_fork_child_seal);
}

proteus_status_t proteus_register_fork_guard(void) {
    if (pthread_once(&g_fork_guard_once, proteus_register_fork_guard_once) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    if (g_fork_guard_rc != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "Registered pthread_atfork PKEY 1 child-seal guard");
    return PROTEUS_OK;
}
