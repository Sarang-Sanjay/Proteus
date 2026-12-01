#ifndef PROTEUS_PDG_SUMMARIZER_H
#define PROTEUS_PDG_SUMMARIZER_H

/**
 * @file PDGSummarizer.h
 * @brief Static LLVM 18 Program Dependence Graph (PDG) summarizer for
 *        builtin memory/libc intrinsics and intra-procedural taint transfer.
 */

#include "llvm/ADT/DenseMap.h"

#include <cstddef>
#include <cstdint>

namespace llvm {
class CallBase;
class Function;
class Module;
class raw_ostream;
} // namespace llvm

namespace proteus {

/**
 * @brief Summary classification for call-site taint propagation.
 */
enum class TransferKind {
    None = 0,         /**< No taint transfer summary. */
    CopyBytes,        /**< Bulk byte-taint copy from srcParamIdx to dstParamIdx. */
    FillBytes,        /**< Bulk byte-taint fill across dstParamIdx. */
    MergeParamsToRet, /**< Explicit data-flow merge from retParamMask to return value. */
    SanitizeGate      /**< CET-guarded __proteus_sanitize() declassification gate. */
};

/**
 * @brief Static taint transfer summary for a function or intrinsic.
 */
struct PDGSummary {
    TransferKind kind = TransferKind::None;
    int dstParamIdx = -1;
    int srcParamIdx = -1;
    int lenParamIdx = -1;
    int valParamIdx = -1;
    uint32_t retParamMask = 0U;
    bool isBuiltin = false;
};

/**
 * @brief Computes and caches static PDG taint transfer summaries per module.
 */
class PDGSummarizer {
public:
    /**
     * @brief Populates summaries for all builtin intrinsics/libc calls and
     *        internal functions in @p M.
     */
    void summarizeModule(llvm::Module &M);

    /**
     * @brief Looks up a precomputed summary for @p F, or nullptr if none.
     */
    const PDGSummary *lookup(const llvm::Function *F) const;

    /**
     * @brief Resolves the effective PDG summary for a direct call site @p CB.
     */
    PDGSummary summarizeCall(const llvm::CallBase *CB) const;

    /**
     * @brief Returns the number of cached function summaries.
     */
    size_t size() const { return summaries_.size(); }

    /**
     * @brief Emits summary statistics to @p OS.
     */
    void dumpStats(llvm::raw_ostream &OS) const;

private:
    llvm::DenseMap<const llvm::Function *, PDGSummary> summaries_;
};

} // namespace proteus

#endif // PROTEUS_PDG_SUMMARIZER_H
