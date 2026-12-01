#ifndef PROTEUS_PKRU_CET_H
#define PROTEUS_PKRU_CET_H

/**
 * @file pkru_cet.h
 * @brief Hardware WRPKRU/RDPKRU + LFENCE speculative fencing primitives,
 *        PKEY 1 CoW slab allocator, and Intel CET (IBT + SHSTK) helpers.
 */

#include "proteus/proteus_abi.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Inline MPK / PKRU + LFENCE Speculative Fencing Primitives
 * ========================================================================= */

/**
 * @brief Issue an LFENCE speculative execution barrier.
 */
__attribute__((unused))
static inline void proteus_lfence(void) {
    __asm__ __volatile__("lfence" ::: "memory");
}

/**
 * @brief Read the current 32-bit x86_64 PKRU register via RDPKRU.
 *
 * @return Current PKRU permission bitmap.
 */
__attribute__((unused))
static inline uint32_t proteus_rdpkru(void) {
    uint32_t eax;
    uint32_t edx;

    __asm__ __volatile__("rdpkru"
                         : "=a"(eax), "=d"(edx)
                         : "c"(0U));
    (void)edx;
    return eax;
}

/**
 * @brief Write the 32-bit x86_64 PKRU register via WRPKRU, immediately
 *        followed by LFENCE in the same asm block for Meltdown-PK immunity.
 *
 * @param pkru New 32-bit PKRU value.
 */
__attribute__((unused))
static inline void proteus_wrpkru(uint32_t pkru) {
    __asm__ __volatile__(
        "1: wrpkru\n\t"
        "lfence\n\t"
        ".pushsection .proteus_authorized_wrpkru,\"\",@progbits\n\t"
        ".quad 1b\n\t"
        ".popsection"
        :
        : "a"(pkru), "c"(0U), "d"(0U)
        : "memory");
}

/**
 * @brief Seal Shadow Reality (PKEY 1) by setting AD|WD (0xC) in PKRU,
 *        preserving all other protection key bits.
 */
__attribute__((unused))
static inline void proteus_pkey1_lock(void) {
    uint32_t pkru = proteus_rdpkru();
    pkru = (pkru & ~PROTEUS_PKRU_PKEY1_MASK) | PROTEUS_PKRU_PKEY1_LOCK;
    proteus_wrpkru(pkru);
}

/**
 * @brief Unseal Shadow Reality (PKEY 1) by clearing AD|WD (0x0 = RW) in PKRU,
 *        preserving all other protection key bits.
 */
__attribute__((unused))
static inline void proteus_pkey1_unlock(void) {
    uint32_t pkru = proteus_rdpkru();
    pkru = (pkru & ~PROTEUS_PKRU_PKEY1_MASK) | PROTEUS_PKRU_PKEY1_RW;
    proteus_wrpkru(pkru);
}

/**
 * @brief Explicitly seal PKEY 1 on thread entry or after clone/pthread_create
 *        so a child thread never inherits an unlocked PKEY 1 from its parent.
 */
__attribute__((unused))
static inline void proteus_thread_seal_pkru(void) {
    proteus_pkey1_lock();
}

/**
 * @brief Register a process-wide pthread_atfork() child handler (idempotent)
 *        that seals PKEY 1 immediately in any forked child process.
 *
 * @return PROTEUS_OK on success, or PROTEUS_ERR_SYSCALL on failure.
 */
proteus_status_t proteus_register_fork_guard(void);

/* =========================================================================
 * Hardware MPK / PKEY 1 Capability & Slab Pool Allocator
 * ========================================================================= */

/**
 * @brief Verify that x86_64 MPK/PKU is active in hardware (CPUID + XCR0[9]).
 *
 * @return PROTEUS_OK if PKU and OSPKE/XCR0[9] are enabled, else PROTEUS_ERR_UNSUPPORTED.
 */
proteus_status_t proteus_hw_verify_mpk(void);

/**
 * @brief Acquire hardware protection key 1 (Shadow Reality) via pkey_alloc().
 *
 * Explicitly verifies that the allocated key equals PROTEUS_PKEY_SHADOW (1).
 *
 * @param[out] out_pkey Receives the allocated protection key ID.
 * @return PROTEUS_OK on success, or negative proteus_status_t on failure.
 */
proteus_status_t proteus_pkey1_acquire(int *out_pkey);

/**
 * @brief Initialize a pre-allocated PKEY 1 Copy-on-Write slab pool.
 *
 * Maps num_pages * PROTEUS_PAGE_SIZE bytes via mmap(), zeroes them with
 * PKEY 1 unlocked, binds them to pkey_id via pkey_mprotect(), and seals PKEY 1.
 *
 * @param[out] slab      Slab descriptor to initialize.
 * @param[in]  num_pages Number of 4 KiB pages (1..PROTEUS_SLAB_MAX_PAGES).
 * @param[in]  pkey_id   Hardware protection key (PROTEUS_PKEY_SHADOW).
 * @return PROTEUS_OK on success, or negative proteus_status_t on failure.
 */
proteus_status_t proteus_slab_init(proteus_slab_t *slab,
                                   size_t num_pages,
                                   int pkey_id);

/**
 * @brief Allocate one 4 KiB page from the pre-allocated PKEY 1 slab pool.
 *
 * @param[in,out] slab     Initialized slab pool.
 * @param[out]    out_page Receives pointer to the allocated 4 KiB page.
 * @return PROTEUS_OK on success, PROTEUS_ERR_NOMEM if pool is exhausted.
 */
proteus_status_t proteus_slab_alloc_page(proteus_slab_t *slab, void **out_page);

/**
 * @brief Return a previously allocated 4KB Shadow Reality page to the slab pool.
 *
 * @param[in,out] slab Initialized slab pool.
 * @param[in]     page Page pointer previously returned by proteus_slab_alloc_page().
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID if not owned/allocated.
 */
proteus_status_t proteus_slab_free_page(proteus_slab_t *slab, void *page);

/**
 * @brief Instantly scrub all slab pages with explicit_bzero(), reset the
 *        allocation bitmap, and re-seal PKEY 1.
 *
 * @param[in,out] slab Initialized slab pool.
 * @return PROTEUS_OK on success, or negative proteus_status_t on failure.
 */
proteus_status_t proteus_slab_wipe_all(proteus_slab_t *slab);

/**
 * @brief Unmap the slab backing region and destroy its synchronization lock.
 *
 * @param[in,out] slab Slab descriptor to tear down.
 */
void proteus_slab_destroy(proteus_slab_t *slab);

/* =========================================================================
 * Intel CET (IBT + Shadow Stack) Primitives
 * ========================================================================= */

/** Emit an ENDBR64 indirect branch tracking landing pad. */
#define PROTEUS_ENDBR64() __asm__ __volatile__("endbr64")

/**
 * @brief Query active Intel CET Shadow Stack flags via arch_prctl(ARCH_SHSTK_STATUS).
 *
 * @param[out] out_flags Bitmask of active ARCH_SHSTK_* flags (0 if inactive).
 * @return PROTEUS_OK on success, PROTEUS_ERR_UNSUPPORTED if CET is unavailable.
 */
proteus_status_t proteus_cet_get_status(uint64_t *out_flags);

/**
 * @brief Write a 64-bit value to a Shadow Stack slot via WRUSSQ.
 *
 * Verifies ARCH_SHSTK_WRSS is active before issuing wrussq; returns
 * PROTEUS_ERR_UNSUPPORTED without faulting if WRSS is not enabled.
 *
 * @param[in] addr Target shadow-stack-aligned address.
 * @param[in] val  64-bit return address or token to write.
 * @return PROTEUS_OK on success, PROTEUS_ERR_UNSUPPORTED if WRSS is inactive.
 */
proteus_status_t proteus_cet_wrussq(uint64_t *addr, uint64_t val);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_PKRU_CET_H */
