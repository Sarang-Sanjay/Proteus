/**
 * @file PDGSummarizer.cpp
 * @brief Static LLVM 18 PDG summarizer for builtin memory/libc intrinsics
 *        and intra-procedural parameter-to-return / pointer-arg taint edges.
 */

#include "PDGSummarizer.h"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/Debug.h"
#include "llvm/Support/raw_ostream.h"

#include <optional>

namespace proteus {
namespace {

std::optional<PDGSummary> matchBuiltinSummary(const llvm::Function *F) {
    if (F == nullptr) {
        return std::nullopt;
    }

    const llvm::Intrinsic::ID id = F->getIntrinsicID();
    if (id == llvm::Intrinsic::memcpy || id == llvm::Intrinsic::memmove ||
        id == llvm::Intrinsic::memcpy_inline) {
        PDGSummary s;
        s.kind = TransferKind::CopyBytes;
        s.dstParamIdx = 0;
        s.srcParamIdx = 1;
        s.lenParamIdx = 2;
        s.isBuiltin = true;
        return s;
    }
    if (id == llvm::Intrinsic::memset || id == llvm::Intrinsic::memset_inline) {
        PDGSummary s;
        s.kind = TransferKind::FillBytes;
        s.dstParamIdx = 0;
        s.valParamIdx = 1;
        s.lenParamIdx = 2;
        s.isBuiltin = true;
        return s;
    }

    const llvm::StringRef name = F->getName();
    if (name == "memcpy" || name == "memcpy.inline" ||
        name == "memmove" || name == "memmove.inline" ||
        name == "__memcpy_chk" || name == "__memmove_chk") {
        PDGSummary s;
        s.kind = TransferKind::CopyBytes;
        s.dstParamIdx = 0;
        s.srcParamIdx = 1;
        s.lenParamIdx = 2;
        s.isBuiltin = true;
        return s;
    }
    if (name == "memset" || name == "memset.inline" ||
        name == "__memset_chk") {
        PDGSummary s;
        s.kind = TransferKind::FillBytes;
        s.dstParamIdx = 0;
        s.valParamIdx = 1;
        s.lenParamIdx = 2;
        s.isBuiltin = true;
        return s;
    }
    if (name == "strcpy" || name == "strcpy.inline" ||
        name == "__strcpy_chk") {
        PDGSummary s;
        s.kind = TransferKind::CopyBytes;
        s.dstParamIdx = 0;
        s.srcParamIdx = 1;
        s.lenParamIdx = -1; // Runtime strlen(src) + 1
        s.isBuiltin = true;
        return s;
    }
    if (name == "strncpy" || name == "strncpy.inline" ||
        name == "__strncpy_chk") {
        PDGSummary s;
        s.kind = TransferKind::CopyBytes;
        s.dstParamIdx = 0;
        s.srcParamIdx = 1;
        s.lenParamIdx = 2;
        s.isBuiltin = true;
        return s;
    }
    if (name == "strlen") {
        PDGSummary s;
        s.kind = TransferKind::MergeParamsToRet;
        s.retParamMask = 0x1U; // arg 0 (pointer/content) -> return length
        s.isBuiltin = true;
        return s;
    }
    if (name == "memcmp" || name == "bcmp") {
        PDGSummary s;
        s.kind = TransferKind::MergeParamsToRet;
        s.retParamMask = 0x3U; // arg 0 | arg 1 -> return value
        s.isBuiltin = true;
        return s;
    }
    if (name == "__proteus_sanitize") {
        PDGSummary s;
        s.kind = TransferKind::SanitizeGate;
        s.dstParamIdx = 1; // (ctx, addr, len, sanitizer_id, ...)
        s.lenParamIdx = 2;
        s.isBuiltin = true;
        return s;
    }

    return std::nullopt;
}

std::optional<PDGSummary> computeIntraProceduralSummary(
    const llvm::Function &F,
    const llvm::DenseMap<const llvm::Function *, PDGSummary> &existing) {
    if (F.isDeclaration() || F.isVarArg() ||
        F.getName().starts_with("__proteus_")) {
        return std::nullopt;
    }

    llvm::DenseMap<const llvm::Value *, uint32_t> valMask;
    llvm::DenseMap<const llvm::AllocaInst *, uint32_t> allocaMask;

    unsigned argIdx = 0U;
    for (const llvm::Argument &arg : F.args()) {
        if (argIdx < 32U) {
            valMask[&arg] = (1U << argIdx);
        }
        ++argIdx;
    }

    bool changed = true;
    unsigned iter = 0U;
    constexpr unsigned kMaxFixpointIters = 16U;

    while (changed && iter < kMaxFixpointIters) {
        changed = false;
        ++iter;

        for (const llvm::BasicBlock &BB : F) {
            for (const llvm::Instruction &I : BB) {
                if (const auto *SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                    const uint32_t srcMask = valMask.lookup(SI->getValueOperand());
                    if (srcMask == 0U) {
                        continue;
                    }
                    const llvm::Value *ptr =
                        SI->getPointerOperand()->stripPointerCasts();
                    if (const auto *AI = llvm::dyn_cast<llvm::AllocaInst>(ptr)) {
                        uint32_t &slot = allocaMask[AI];
                        const uint32_t merged = slot | srcMask;
                        if (merged != slot) {
                            slot = merged;
                            changed = true;
                        }
                    }
                    continue;
                }

                uint32_t outMask = 0U;
                if (const auto *LI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                    const llvm::Value *ptr =
                        LI->getPointerOperand()->stripPointerCasts();
                    if (const auto *AI = llvm::dyn_cast<llvm::AllocaInst>(ptr)) {
                        outMask = allocaMask.lookup(AI);
                    } else {
                        outMask = valMask.lookup(LI->getPointerOperand());
                    }
                } else if (const auto *Sel = llvm::dyn_cast<llvm::SelectInst>(&I)) {
                    // Implicit-flow suppression: ignore Sel->getCondition().
                    outMask = valMask.lookup(Sel->getTrueValue()) |
                              valMask.lookup(Sel->getFalseValue());
                } else if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                    const llvm::Function *callee = CB->getCalledFunction();
                    if (callee != nullptr) {
                        auto it = existing.find(callee);
                        if (it != existing.end() &&
                            it->second.kind == TransferKind::MergeParamsToRet) {
                            const uint32_t pmask = it->second.retParamMask;
                            for (unsigned a = 0U;
                                 a < CB->arg_size() && a < 32U;
                                 ++a) {
                                if ((pmask & (1U << a)) != 0U) {
                                    outMask |= valMask.lookup(CB->getArgOperand(a));
                                }
                            }
                        }
                    }
                } else if (llvm::isa<llvm::BinaryOperator>(&I) ||
                           llvm::isa<llvm::UnaryOperator>(&I) ||
                           llvm::isa<llvm::CastInst>(&I) ||
                           llvm::isa<llvm::GetElementPtrInst>(&I) ||
                           llvm::isa<llvm::PHINode>(&I) ||
                           llvm::isa<llvm::FreezeInst>(&I) ||
                           llvm::isa<llvm::ExtractValueInst>(&I) ||
                           llvm::isa<llvm::InsertValueInst>(&I)) {
                    for (const llvm::Use &op : I.operands()) {
                        outMask |= valMask.lookup(op.get());
                    }
                }

                if (outMask != 0U) {
                    uint32_t &slot = valMask[&I];
                    const uint32_t merged = slot | outMask;
                    if (merged != slot) {
                        slot = merged;
                        changed = true;
                    }
                }
            }
        }
    }

    uint32_t retMask = 0U;
    for (const llvm::BasicBlock &BB : F) {
        if (const auto *RI = llvm::dyn_cast<llvm::ReturnInst>(BB.getTerminator())) {
            if (RI->getReturnValue() != nullptr) {
                retMask |= valMask.lookup(RI->getReturnValue());
            }
        }
    }

    if (retMask == 0U) {
        return std::nullopt;
    }

    PDGSummary summary;
    summary.kind = TransferKind::MergeParamsToRet;
    summary.retParamMask = retMask;
    summary.isBuiltin = false;
    return summary;
}

} // namespace

void PDGSummarizer::summarizeModule(llvm::Module &M) {
    summaries_.clear();

    for (const llvm::Function &F : M) {
        if (std::optional<PDGSummary> builtin = matchBuiltinSummary(&F)) {
            summaries_[&F] = *builtin;
        }
    }

    for (const llvm::Function &F : M) {
        if (summaries_.count(&F) != 0U) {
            continue;
        }
        if (std::optional<PDGSummary> intra =
                computeIntraProceduralSummary(F, summaries_)) {
            summaries_[&F] = *intra;
        }
    }
}

const PDGSummary *PDGSummarizer::lookup(const llvm::Function *F) const {
    auto it = summaries_.find(F);
    if (it == summaries_.end()) {
        return nullptr;
    }
    return &it->second;
}

PDGSummary PDGSummarizer::summarizeCall(const llvm::CallBase *CB) const {
    if (CB == nullptr) {
        return PDGSummary{};
    }
    const llvm::Function *callee = CB->getCalledFunction();
    if (callee == nullptr) {
        return PDGSummary{};
    }
    if (const PDGSummary *found = lookup(callee)) {
        return *found;
    }
    if (std::optional<PDGSummary> builtin = matchBuiltinSummary(callee)) {
        return *builtin;
    }
    return PDGSummary{};
}

void PDGSummarizer::dumpStats(llvm::raw_ostream &OS) const {
    size_t builtins = 0U;
    size_t intra = 0U;
    for (const auto &kv : summaries_) {
        if (kv.second.isBuiltin) {
            ++builtins;
        } else {
            ++intra;
        }
    }
    OS << "[ProteusPDG] total=" << summaries_.size()
       << " builtin=" << builtins
       << " intraprocedural=" << intra << "\n";
}

} // namespace proteus
