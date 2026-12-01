/**
 * @file SpeculationFences.cpp
 * @brief Enforces Meltdown-PK speculative fencing (WRPKRU -> LFENCE) and
 *        branchless pointer masking in LLVM 18 IR.
 */

#include "SpeculationFences.h"

#include "proteus/compiler_rt.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/IntrinsicsX86.h"
#include "llvm/IR/Module.h"

namespace proteus {
namespace {

bool containsTokenInsensitive(llvm::StringRef haystack, llvm::StringRef needle) {
    return haystack.contains_insensitive(needle);
}

bool isLfenceCall(const llvm::Instruction *I) {
    if (I == nullptr) {
        return false;
    }
    if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(I)) {
        if (II->getIntrinsicID() == llvm::Intrinsic::x86_sse2_lfence) {
            return true;
        }
    }
    if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(I)) {
        if (const auto *IA = llvm::dyn_cast<llvm::InlineAsm>(CB->getCalledOperand())) {
            if (containsTokenInsensitive(IA->getAsmString(), "lfence")) {
                return true;
            }
        }
    }
    return false;
}

bool isUnfencedWrpkruCall(const llvm::CallBase *CB) {
    if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(CB)) {
        if (II->getIntrinsicID() == llvm::Intrinsic::x86_wrpkru) {
            return true;
        }
    }
    if (const auto *IA = llvm::dyn_cast<llvm::InlineAsm>(CB->getCalledOperand())) {
        llvm::StringRef asmStr = IA->getAsmString();
        if (containsTokenInsensitive(asmStr, "wrpkru")) {
            // Single inline-asm blocks that already pair wrpkru with lfence
            // (e.g., proteus_wrpkru()) do not need a duplicate barrier.
            const size_t wrPos = asmStr.find_insensitive("wrpkru");
            const size_t lfPos = asmStr.find_insensitive("lfence");
            if (lfPos != llvm::StringRef::npos && lfPos > wrPos) {
                return false;
            }
            return true;
        }
    }
    return false;
}

uint32_t enforceWrpkruFences(llvm::Module &M) {
    uint32_t inserted = 0;
    llvm::Function *lfenceFn = nullptr;

    for (llvm::Function &F : M) {
        if (F.isDeclaration()) {
            continue;
        }

        llvm::SmallVector<llvm::CallBase *, 8> wrpkruSites;
        for (llvm::BasicBlock &BB : F) {
            for (llvm::Instruction &I : BB) {
                if (auto *CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                    if (isUnfencedWrpkruCall(CB)) {
                        wrpkruSites.push_back(CB);
                    }
                }
            }
        }

        for (llvm::CallBase *CB : wrpkruSites) {
            llvm::Instruction *nextInst = CB->getNextNonDebugInstruction();
            if (isLfenceCall(nextInst)) {
                continue;
            }

            if (lfenceFn == nullptr) {
                lfenceFn = llvm::Intrinsic::getDeclaration(
                    &M, llvm::Intrinsic::x86_sse2_lfence);
            }

            llvm::IRBuilder<> builder(CB->getNextNode());
            builder.CreateCall(lfenceFn);
            ++inserted;
        }
    }

    return inserted;
}

bool isMorphedTargetFunction(const llvm::Function &F) {
    if (F.isDeclaration()) {
        return false;
    }
    if (F.hasFnAttribute("proteus-morphed")) {
        return true;
    }
    return F.getName().starts_with("__proteus_v");
}

uint32_t maskUntrustedMemOps(llvm::Module &M) {
    uint32_t masked = 0;

    for (llvm::Function &F : M) {
        if (!isMorphedTargetFunction(F)) {
            continue;
        }

        llvm::SmallVector<std::pair<llvm::Instruction *, unsigned>, 16> candidateOps;
        for (llvm::BasicBlock &BB : F) {
            for (llvm::Instruction &I : BB) {
                const llvm::Value *ptrOp = nullptr;
                unsigned ptrOpIdx = 0U;

                if (auto *LI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                    if (LI->getPointerAddressSpace() != 0U) {
                        continue;
                    }
                    ptrOp = LI->getPointerOperand();
                    ptrOpIdx = 0U;
                } else if (auto *SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                    if (SI->getPointerAddressSpace() != 0U) {
                        continue;
                    }
                    ptrOp = SI->getPointerOperand();
                    ptrOpIdx = 1U;
                } else if (auto *ARMW = llvm::dyn_cast<llvm::AtomicRMWInst>(&I)) {
                    if (ARMW->getPointerAddressSpace() != 0U) {
                        continue;
                    }
                    ptrOp = ARMW->getPointerOperand();
                    ptrOpIdx = 0U;
                } else if (auto *ACX = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&I)) {
                    if (ACX->getPointerAddressSpace() != 0U) {
                        continue;
                    }
                    ptrOp = ACX->getPointerOperand();
                    ptrOpIdx = 0U;
                } else {
                    continue;
                }

                llvm::SmallVector<const llvm::Value *, 4> underlyingObjs;
                llvm::getUnderlyingObjects(ptrOp, underlyingObjs);
                if (underlyingObjs.empty()) {
                    continue;
                }

                bool hasUntrustedSource = false;
                for (const llvm::Value *obj : underlyingObjs) {
                    if (llvm::isa<llvm::AllocaInst>(obj) ||
                        llvm::isa<llvm::GlobalValue>(obj)) {
                        continue;
                    }
                    if (llvm::isa<llvm::Argument>(obj) ||
                        llvm::isa<llvm::LoadInst>(obj) ||
                        llvm::isa<llvm::CallBase>(obj) ||
                        llvm::isa<llvm::IntToPtrInst>(obj)) {
                        hasUntrustedSource = true;
                        break;
                    }
                }

                if (hasUntrustedSource) {
                    candidateOps.emplace_back(&I, ptrOpIdx);
                }
            }
        }

        for (const auto &entry : candidateOps) {
            llvm::Instruction *memInst = entry.first;
            const unsigned ptrOpIdx = entry.second;
            llvm::IRBuilder<> builder(memInst);
            llvm::Value *ptrOp = memInst->getOperand(ptrOpIdx);
            llvm::Type *i64Ty = builder.getInt64Ty();
            llvm::Value *asInt = builder.CreatePtrToInt(ptrOp, i64Ty, "proteus.ptr.int");
            llvm::Value *maskedInt = builder.CreateAnd(
                asInt,
                builder.getInt64(PROTEUS_PKEY1_PTR_MASK),
                "proteus.ptr.masked_int");
            llvm::Value *maskedPtr = builder.CreateIntToPtr(
                maskedInt,
                ptrOp->getType(),
                "proteus.ptr.masked");
            memInst->setOperand(ptrOpIdx, maskedPtr);
            ++masked;
        }
    }

    return masked;
}

} // namespace

SpeculationFenceStats insertSpeculationFences(llvm::Module &M) {
    SpeculationFenceStats stats;
    stats.fences_inserted = enforceWrpkruFences(M);
    stats.masks_inserted = maskUntrustedMemOps(M);
    return stats;
}

} // namespace proteus
