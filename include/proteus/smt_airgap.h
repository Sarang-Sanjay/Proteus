#ifndef PROTEUS_SMT_AIRGAP_H
#define PROTEUS_SMT_AIRGAP_H

/**
 * @file smt_airgap.h
 * @brief Layer 3 topology-aware L3/SMT air-gap: hybrid P-core / LP E-core
 *        discovery, SMT sibling exclusion, thread pinning, and VERW scrubbing.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proteus/proteus_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Topology Constants & Reality Domain Classification
 * ========================================================================= */

/** Maximum logical CPUs tracked in per-CPU SMT sibling tables. */
#define PROTEUS_AIRGAP_MAX_CPUS 128U

/**
 * @brief Execution reality domain for topology-aware core pinning.
 */
typedef enum proteus_reality_domain {
    PROTEUS_DOMAIN_CANONICAL = 0, /**< Canonical Reality (PKEY 0 -> P-cores). */
    PROTEUS_DOMAIN_SHADOW = 1     /**< Shadow Reality (PKEY 1 -> NO_L3 / SMT-disjoint). */
} proteus_reality_domain_t;

/**
 * @brief Discovered host CPU, cache, and SMT sibling topology for Layer 3
 *        microarchitectural air-gapping.
 */
typedef struct proteus_cpu_topology {
    cpu_set_t online_mask;    /**< Online logical CPUs (/sys/devices/system/cpu/online). */
    cpu_set_t allowed_mask;   /**< Process-allowed CPUs from sched_getaffinity(). */
    cpu_set_t pcore_mask;     /**< Performance cores (/sys/devices/cpu_core/cpus). */
    cpu_set_t ecore_mask;     /**< Efficiency / LP E-cores (/sys/devices/cpu_atom/cpus). */
    cpu_set_t no_l3_mask;     /**< CPUs lacking shared L3 cache (SoC LP E-core cluster). */
    cpu_set_t canonical_mask; /**< Target CPUs for Canonical Reality (PKEY 0). */
    cpu_set_t shadow_mask;    /**< Target CPUs for Shadow Reality (PKEY 1), SMT-disjoint. */
    cpu_set_t sibling_masks[PROTEUS_AIRGAP_MAX_CPUS]; /**< Per-CPU SMT sibling masks. */
    uint32_t online_count;    /**< Number of online logical CPUs. */
    uint32_t pcore_count;     /**< Number of P-cores in canonical/pcore set. */
    uint32_t ecore_count;     /**< Number of E-cores / LP E-cores. */
    uint32_t no_l3_count;     /**< Number of CPUs with no shared L3 cache. */
    bool has_smt;             /**< True if any physical core has >1 SMT sibling. */
    bool has_hybrid_l3_isolation; /**< True if canonical & shadow are L3/SMT disjoint. */
    bool md_clear_supported;  /**< True if CPUID(0x07,0).EDX[10] (MD_CLEAR/VERW) is set. */
    bool discovered;          /**< True after proteus_topology_discover() succeeds. */
} proteus_cpu_topology_t;

/* =========================================================================
 * Topology Discovery, Core Pinning & VERW Buffer Scrubbing APIs
 * ========================================================================= */

/**
 * @brief Discovers host P-cores, E-cores / LP E-cores (NO_L3), SMT siblings,
 *        and MD_CLEAR (VERW) capability from sysfs, sched_getaffinity(), and CPUID.
 *
 * Partitions Canonical Reality (PKEY 0) and Shadow Reality (PKEY 1) masks
 * with guaranteed SMT sibling exclusion.
 *
 * @param topo Output topology descriptor.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_INVALID / PROTEUS_ERR_SYSCALL.
 */
proteus_status_t proteus_topology_discover(proteus_cpu_topology_t *topo);

/**
 * @brief Pins the calling thread to Canonical Reality CPUs (P-cores).
 *
 * @param topo Discovered topology descriptor.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on invalid/empty mask.
 */
proteus_status_t proteus_airgap_pin_canonical(const proteus_cpu_topology_t *topo);

/**
 * @brief Pins the calling thread to Shadow Reality CPUs (NO_L3 / SMT-disjoint).
 *
 * @param topo Discovered topology descriptor.
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on invalid/empty mask.
 */
proteus_status_t proteus_airgap_pin_shadow(const proteus_cpu_topology_t *topo);

/**
 * @brief Pins an arbitrary pthread to the CPU mask for @p domain.
 *
 * @param thread Target pthread handle.
 * @param topo   Discovered topology descriptor.
 * @param domain Target reality domain (CANONICAL or SHADOW).
 * @return PROTEUS_OK on success, or PROTEUS_ERR_* on failure.
 */
proteus_status_t proteus_airgap_pin_thread(pthread_t thread,
                                           const proteus_cpu_topology_t *topo,
                                           proteus_reality_domain_t domain);

/**
 * @brief Verifies that the calling thread is currently scheduled on a CPU
 *        belonging to @p domain's air-gapped mask (via sched_getcpu()).
 *
 * @param topo    Discovered topology descriptor.
 * @param domain  Expected reality domain.
 * @param out_cpu Optional output for the observed logical CPU ID (may be NULL).
 * @return PROTEUS_OK if isolated, PROTEUS_ERR_CONFLICT if outside mask, or
 *         PROTEUS_ERR_* on invalid arguments / syscall failure.
 */
proteus_status_t proteus_airgap_verify_isolation(const proteus_cpu_topology_t *topo,
                                                 proteus_reality_domain_t domain,
                                                 int *out_cpu);

/**
 * @brief Scrubs microarchitectural CPU buffers (VERW on %ds + LFENCE) upon
 *        exiting Shadow Reality when CPUID(0x07,0).EDX[10] (MD_CLEAR) is set.
 *
 * @return PROTEUS_OK on scrub, or PROTEUS_ERR_UNSUPPORTED if MD_CLEAR absent.
 */
proteus_status_t proteus_airgap_scrub_buffers(void);

#ifdef __cplusplus
}
#endif

#endif /* PROTEUS_SMT_AIRGAP_H */
