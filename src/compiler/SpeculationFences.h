#ifndef PROTEUS_SPECULATION_FENCES_H
#define PROTEUS_SPECULATION_FENCES_H

/**
 * @file SpeculationFences.h
 * @brief Speculative execution hardening helpers for ProteusPass (LLVM 18).
 */

#include <cstdint>

namespace llvm {
class Module;
} // namespace llvm

namespace proteus {

/**
 * @brief Summary counters from SpeculationFences pass execution.
 */
struct SpeculationFenceStats {
    uint32_t fences_inserted = 0; /**< LFENCE barriers inserted after WRPKRU. */
    uint32_t masks_inserted = 0;  /**< Branchless PKEY1 pointer masks inserted. */
};

/**
 * @brief Enforces LFENCE immediately after every WRPKRU and applies branchless
 *        pointer masking to untrusted pointer loads inside morphed functions.
 */
SpeculationFenceStats insertSpeculationFences(llvm::Module &M);

} // namespace proteus

#endif // PROTEUS_SPECULATION_FENCES_H
