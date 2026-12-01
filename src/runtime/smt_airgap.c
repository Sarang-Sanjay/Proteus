/**
 * @file smt_airgap.c
 * @brief Layer 3 topology-aware L3/SMT air-gap: sysfs CPU list parser,
 *        hybrid P-core / LP E-core discovery, SMT sibling exclusion,
 *        thread pinning, and VERW (md_clear) microarchitectural scrubbing.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "proteus/smt_airgap.h"
#include "proteus/pkru_cet.h"
#include "proteus/trace.h"

#include <cpuid.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Part 1: Bounds-Safe Linux sysfs CPU List Parser & Topology Readers
 * ========================================================================= */

/**
 * @brief Parses a Linux sysfs CPU list string (e.g. "0-3", "0,2,4-5\n") into
 *        a @c cpu_set_t bitmask with strict bounds and syntax validation.
 */
static proteus_status_t proteus_parse_cpulist(const char *str, cpu_set_t *out_set) {
    const char *p = str;

    if (str == NULL || out_set == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    CPU_ZERO(out_set);

    while (*p != '\0' && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0') {
        return PROTEUS_OK;
    }

    while (*p != '\0') {
        char *end_ptr = NULL;
        unsigned long lo = 0UL;
        unsigned long hi = 0UL;

        if (!isdigit((unsigned char)*p)) {
            CPU_ZERO(out_set);
            return PROTEUS_ERR_INVALID;
        }

        errno = 0;
        lo = strtoul(p, &end_ptr, 10);
        if (errno != 0 || end_ptr == p || lo >= (unsigned long)CPU_SETSIZE) {
            CPU_ZERO(out_set);
            return PROTEUS_ERR_INVALID;
        }
        p = end_ptr;
        hi = lo;

        if (*p == '-') {
            ++p;
            if (!isdigit((unsigned char)*p)) {
                CPU_ZERO(out_set);
                return PROTEUS_ERR_INVALID;
            }
            errno = 0;
            hi = strtoul(p, &end_ptr, 10);
            if (errno != 0 || end_ptr == p || hi >= (unsigned long)CPU_SETSIZE || hi < lo) {
                CPU_ZERO(out_set);
                return PROTEUS_ERR_INVALID;
            }
            p = end_ptr;
        }

        for (unsigned long cpu = lo; cpu <= hi; ++cpu) {
            CPU_SET(cpu, out_set);
        }

        if (*p == ',') {
            ++p;
            if (*p == '\0' || isspace((unsigned char)*p)) {
                CPU_ZERO(out_set);
                return PROTEUS_ERR_INVALID;
            }
            continue;
        }

        while (*p != '\0' && isspace((unsigned char)*p)) {
            ++p;
        }
        if (*p != '\0') {
            CPU_ZERO(out_set);
            return PROTEUS_ERR_INVALID;
        }
    }

    return PROTEUS_OK;
}

/**
 * @brief Reads and parses a sysfs CPU list file into @p out_set.
 *        Returns PROTEUS_ERR_UNSUPPORTED if the sysfs node is absent.
 */
static proteus_status_t proteus_read_sysfs_cpulist(const char *path, cpu_set_t *out_set) {
    FILE *fp = NULL;
    char buf[512];
    size_t nread = 0U;

    if (path == NULL || out_set == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    CPU_ZERO(out_set);
    fp = fopen(path, "r");
    if (fp == NULL) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    nread = fread(buf, 1U, sizeof(buf) - 1U, fp);
    (void)fclose(fp);
    buf[nread] = '\0';

    return proteus_parse_cpulist(buf, out_set);
}

/**
 * @brief Reads hybrid core cluster masks (cpu_core, cpu_atom) and per-CPU
 *        shared L3 cache topology (identifying NO_L3 LP E-cores).
 */
static void proteus_read_hybrid_sysfs_masks(proteus_cpu_topology_t *topo) {
    cpu_set_t l3_shared;
    char path_buf[128];

    if (proteus_read_sysfs_cpulist("/sys/devices/system/cpu/online",
                                   &topo->online_mask) != PROTEUS_OK) {
        topo->online_mask = topo->allowed_mask;
    }

    (void)proteus_read_sysfs_cpulist("/sys/devices/cpu_core/cpus", &topo->pcore_mask);
    (void)proteus_read_sysfs_cpulist("/sys/devices/cpu_atom/cpus", &topo->ecore_mask);

    CPU_ZERO(&topo->no_l3_mask);
    for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
        if (!CPU_ISSET(cpu, &topo->online_mask)) {
            continue;
        }
        (void)snprintf(path_buf, sizeof(path_buf),
                       "/sys/devices/system/cpu/cpu%u/cache/index3/shared_cpu_list",
                       cpu);
        if (proteus_read_sysfs_cpulist(path_buf, &l3_shared) != PROTEUS_OK ||
            CPU_COUNT(&l3_shared) == 0) {
            CPU_SET(cpu, &topo->no_l3_mask);
        }
    }
}

/* =========================================================================
 * Part 2: SMT Sibling Exclusion & Canonical/Shadow Mask Synthesis
 * ========================================================================= */

static bool proteus_masks_share_smt_sibling(const proteus_cpu_topology_t *topo,
                                            const cpu_set_t *a,
                                            const cpu_set_t *b) {
    cpu_set_t overlap;

    CPU_AND(&overlap, a, b);
    if (CPU_COUNT(&overlap) > 0) {
        return true;
    }

    for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
        if (!CPU_ISSET(cpu, a)) {
            continue;
        }
        CPU_AND(&overlap, &topo->sibling_masks[cpu], b);
        if (CPU_COUNT(&overlap) > 0) {
            return true;
        }
    }
    return false;
}

static void proteus_exclude_siblings(const proteus_cpu_topology_t *topo,
                                     const cpu_set_t *src,
                                     cpu_set_t *dst) {
    for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
        if (!CPU_ISSET(cpu, src)) {
            continue;
        }
        for (uint32_t sib = 0U; sib < PROTEUS_AIRGAP_MAX_CPUS; ++sib) {
            if (CPU_ISSET(sib, &topo->sibling_masks[cpu])) {
                CPU_CLR(sib, dst);
            }
        }
    }
}

proteus_status_t proteus_topology_discover(proteus_cpu_topology_t *topo) {
    cpu_set_t usable;
    char path_buf[128];
    unsigned int eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;

    if (topo == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    explicit_bzero(topo, sizeof(*topo));

    if (sched_getaffinity(0, sizeof(topo->allowed_mask), &topo->allowed_mask) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    proteus_read_hybrid_sysfs_masks(topo);

    CPU_AND(&usable, &topo->online_mask, &topo->allowed_mask);
    if (CPU_COUNT(&usable) == 0) {
        usable = topo->allowed_mask;
    }

    for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
        if (!CPU_ISSET(cpu, &usable)) {
            continue;
        }
        (void)snprintf(path_buf, sizeof(path_buf),
                       "/sys/devices/system/cpu/cpu%u/topology/thread_siblings_list",
                       cpu);
        if (proteus_read_sysfs_cpulist(path_buf, &topo->sibling_masks[cpu]) != PROTEUS_OK ||
            CPU_COUNT(&topo->sibling_masks[cpu]) == 0) {
            CPU_ZERO(&topo->sibling_masks[cpu]);
            CPU_SET(cpu, &topo->sibling_masks[cpu]);
        }
        if (CPU_COUNT(&topo->sibling_masks[cpu]) > 1) {
            topo->has_smt = true;
        }
    }

    /* Canonical Reality (PKEY 0): prefer P-cores (cpu_core). */
    CPU_AND(&topo->canonical_mask, &topo->pcore_mask, &usable);
    if (CPU_COUNT(&topo->canonical_mask) == 0) {
        for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
            if (CPU_ISSET(cpu, &usable) && !CPU_ISSET(cpu, &topo->no_l3_mask)) {
                CPU_SET(cpu, &topo->canonical_mask);
            }
        }
    }
    if (CPU_COUNT(&topo->canonical_mask) == 0) {
        for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
            if (CPU_ISSET(cpu, &usable)) {
                CPU_SET(cpu, &topo->canonical_mask);
                break;
            }
        }
    }

    /* Shadow Reality (PKEY 1): prefer NO_L3 LP E-cores, then cpu_atom, else disjoint. */
    CPU_AND(&topo->shadow_mask, &topo->no_l3_mask, &usable);
    if (CPU_COUNT(&topo->shadow_mask) == 0) {
        CPU_AND(&topo->shadow_mask, &topo->ecore_mask, &usable);
    }
    if (CPU_COUNT(&topo->shadow_mask) == 0) {
        topo->shadow_mask = usable;
    }

    /* Guarantee zero SMT physical-core sibling overlap with Canonical Reality. */
    proteus_exclude_siblings(topo, &topo->canonical_mask, &topo->shadow_mask);

    if (CPU_COUNT(&topo->shadow_mask) == 0 && CPU_COUNT(&usable) > 1) {
        /* Homogeneous multi-core fallback: split first physical core vs rest. */
        CPU_ZERO(&topo->canonical_mask);
        for (uint32_t cpu = 0U; cpu < PROTEUS_AIRGAP_MAX_CPUS; ++cpu) {
            if (CPU_ISSET(cpu, &usable)) {
                CPU_SET(cpu, &topo->canonical_mask);
                break;
            }
        }
        topo->shadow_mask = usable;
        proteus_exclude_siblings(topo, &topo->canonical_mask, &topo->shadow_mask);
    }

    topo->has_hybrid_l3_isolation =
        (CPU_COUNT(&topo->canonical_mask) > 0 &&
         CPU_COUNT(&topo->shadow_mask) > 0 &&
         !proteus_masks_share_smt_sibling(topo, &topo->canonical_mask, &topo->shadow_mask));

    if (CPU_COUNT(&topo->shadow_mask) == 0) {
        topo->shadow_mask = usable;
    }

    topo->online_count = (uint32_t)CPU_COUNT(&topo->online_mask);
    topo->pcore_count = (uint32_t)CPU_COUNT(&topo->pcore_mask);
    topo->ecore_count = (uint32_t)CPU_COUNT(&topo->ecore_mask);
    topo->no_l3_count = (uint32_t)CPU_COUNT(&topo->no_l3_mask);

    if (__get_cpuid_max(0U, NULL) >= 7U) {
        __cpuid_count(7U, 0U, eax, ebx, ecx, edx);
        (void)eax;
        (void)ebx;
        (void)ecx;
        topo->md_clear_supported = ((edx & (1U << 10)) != 0U);
    }

    topo->discovered = true;

    PROTEUS_TRACE(proteus_rdpkru(), 0U, 0ULL, 0U,
                  "topology_discover: online=%u pcore=%u ecore=%u no_l3=%u smt=%d isolated=%d md_clear=%d",
                  topo->online_count,
                  topo->pcore_count,
                  topo->ecore_count,
                  topo->no_l3_count,
                  topo->has_smt ? 1 : 0,
                  topo->has_hybrid_l3_isolation ? 1 : 0,
                  topo->md_clear_supported ? 1 : 0);
    return PROTEUS_OK;
}

/* =========================================================================
 * Part 3: pthread_setaffinity_np Core Pinning & Isolation Verification
 * ========================================================================= */

static const cpu_set_t *proteus_domain_mask(const proteus_cpu_topology_t *topo,
                                            proteus_reality_domain_t domain) {
    if (topo == NULL || !topo->discovered) {
        return NULL;
    }
    switch (domain) {
        case PROTEUS_DOMAIN_CANONICAL:
            return &topo->canonical_mask;
        case PROTEUS_DOMAIN_SHADOW:
            return &topo->shadow_mask;
        default:
            return NULL;
    }
}

proteus_status_t proteus_airgap_pin_thread(pthread_t thread,
                                           const proteus_cpu_topology_t *topo,
                                           proteus_reality_domain_t domain) {
    const cpu_set_t *mask = proteus_domain_mask(topo, domain);

    if (mask == NULL || CPU_COUNT(mask) == 0) {
        return PROTEUS_ERR_INVALID;
    }
    if (pthread_setaffinity_np(thread, sizeof(*mask), mask) != 0) {
        return PROTEUS_ERR_SYSCALL;
    }
    return PROTEUS_OK;
}

proteus_status_t proteus_airgap_pin_canonical(const proteus_cpu_topology_t *topo) {
    return proteus_airgap_pin_thread(pthread_self(), topo, PROTEUS_DOMAIN_CANONICAL);
}

proteus_status_t proteus_airgap_pin_shadow(const proteus_cpu_topology_t *topo) {
    return proteus_airgap_pin_thread(pthread_self(), topo, PROTEUS_DOMAIN_SHADOW);
}

proteus_status_t proteus_airgap_verify_isolation(const proteus_cpu_topology_t *topo,
                                                 proteus_reality_domain_t domain,
                                                 int *out_cpu) {
    const cpu_set_t *mask = proteus_domain_mask(topo, domain);
    int cpu = -1;

    if (mask == NULL) {
        return PROTEUS_ERR_INVALID;
    }

    cpu = sched_getcpu();
    if (cpu < 0) {
        return PROTEUS_ERR_SYSCALL;
    }

    if (out_cpu != NULL) {
        *out_cpu = cpu;
    }

    return CPU_ISSET((size_t)cpu, mask) ? PROTEUS_OK : PROTEUS_ERR_CONFLICT;
}

/* =========================================================================
 * Part 4: VERW (md_clear) Microarchitectural Buffer Scrubbing
 * ========================================================================= */

proteus_status_t proteus_airgap_scrub_buffers(void) {
    unsigned int eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;
    uint16_t ds_sel = 0U;

    if (__get_cpuid_max(0U, NULL) < 7U) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    __cpuid_count(7U, 0U, eax, ebx, ecx, edx);
    (void)eax;
    (void)ebx;
    (void)ecx;

    if ((edx & (1U << 10)) == 0U) {
        return PROTEUS_ERR_UNSUPPORTED;
    }

    __asm__ __volatile__(
        "mov %%ds, %0\n\t"
        "verw %0"
        : "+m"(ds_sel)
        :
        : "cc", "memory");
    proteus_lfence();

    return PROTEUS_OK;
}
