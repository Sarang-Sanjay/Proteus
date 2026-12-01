/**
 * @file TaintInstrumenter.cpp
 * @brief LLVM 18 Causalis taint instrumentation pass: discovers proteus_taint
 *        functions, suppresses implicit control-flow edges, tracks explicit SSA
 *        taint across PHI/Select/Cast/GEP/Load/Store/ALU, and lowers PDG calls.
 */

#include "TaintInstrumenter.h"
#include "PDGSummarizer.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/IntrinsicsX86.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/raw_ostream.h"

namespace proteus {
namespace {

bool extractAnnotationString(const llvm::Constant *C, llvm::StringRef &out) {
    if (C == nullptr) {
        return false;
    }
    const llvm::Value *stripped = C->stripPointerCasts();
    const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(stripped);
    if (GV == nullptr || !GV->hasInitializer()) {
        return false;
    }
    const auto *CDA =
        llvm::dyn_cast<llvm::ConstantDataArray>(GV->getInitializer());
    if (CDA == nullptr || !CDA->isCString()) {
        return false;
    }
    out = CDA->getAsCString();
    return true;
}

llvm::SmallVector<llvm::Function *, 16> collectTaintTargets(llvm::Module &M) {
    llvm::SmallVector<llvm::Function *, 16> targets;
    llvm::SmallPtrSet<llvm::Function *, 16> seen;

    llvm::GlobalVariable *annos =
        M.getGlobalVariable("llvm.global.annotations");
    if (annos == nullptr || !annos->hasInitializer()) {
        return targets;
    }

    auto *arr = llvm::dyn_cast<llvm::ConstantArray>(annos->getInitializer());
    if (arr == nullptr) {
        return targets;
    }

    for (unsigned i = 0U; i < arr->getNumOperands(); ++i) {
        auto *entry = llvm::dyn_cast<llvm::ConstantStruct>(arr->getOperand(i));
        if (entry == nullptr || entry->getNumOperands() < 2U) {
            continue;
        }

        llvm::Value *fnVal = entry->getOperand(0)->stripPointerCasts();
        auto *F = llvm::dyn_cast<llvm::Function>(fnVal);
        if (F == nullptr || F->isDeclaration() || F->isVarArg()) {
            continue;
        }
        if (F->getName().starts_with("__proteus_")) {
            continue;
        }

        llvm::StringRef annoStr;
        const auto *strConst =
            llvm::dyn_cast<llvm::Constant>(entry->getOperand(1));
        if (!extractAnnotationString(strConst, annoStr)) {
            continue;
        }
        if (annoStr != "proteus_taint") {
            continue;
        }

        if (seen.insert(F).second) {
            targets.push_back(F);
        }
    }

    return targets;
}

struct TaintRuntimeHooks {
    llvm::FunctionCallee loadFn;
    llvm::FunctionCallee storeFn;
    llvm::FunctionCallee aluFn;
    llvm::FunctionCallee memcpyFn;
    llvm::FunctionCallee memsetFn;
};

TaintRuntimeHooks getOrDeclareHooks(llvm::Module &M) {
    llvm::LLVMContext &ctx = M.getContext();
    llvm::Type *voidTy = llvm::Type::getVoidTy(ctx);
    llvm::Type *i8Ty = llvm::Type::getInt8Ty(ctx);
    llvm::Type *i64Ty = llvm::Type::getInt64Ty(ctx);
    llvm::Type *ptrTy = llvm::PointerType::getUnqual(ctx);

    TaintRuntimeHooks hooks;
    hooks.loadFn = M.getOrInsertFunction(
        "__proteus_taint_load",
        llvm::FunctionType::get(i8Ty, {ptrTy, i64Ty}, false));
    hooks.storeFn = M.getOrInsertFunction(
        "__proteus_taint_store",
        llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i8Ty}, false));
    hooks.aluFn = M.getOrInsertFunction(
        "__proteus_taint_alu",
        llvm::FunctionType::get(i8Ty, {i8Ty, i8Ty}, false));
    hooks.memcpyFn = M.getOrInsertFunction(
        "__proteus_taint_memcpy",
        llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false));
    hooks.memsetFn = M.getOrInsertFunction(
        "__proteus_taint_memset",
        llvm::FunctionType::get(voidTy, {ptrTy, i8Ty, i64Ty}, false));
    return hooks;
}

bool isZeroConst(const llvm::Value *V) {
    if (const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(V)) {
        return CI->isZero();
    }
    return false;
}

llvm::Value *getValueTaint(
    const llvm::Value *V,
    const llvm::DenseMap<const llvm::Value *, llvm::Value *> &taintMap,
    llvm::Type *i8Ty) {
    if (V == nullptr) {
        return llvm::ConstantInt::get(i8Ty, 0U);
    }
    auto it = taintMap.find(V);
    if (it != taintMap.end()) {
        return it->second;
    }
    return llvm::ConstantInt::get(i8Ty, 0U);
}

llvm::Value *combineTaintSSA(llvm::IRBuilder<> &B,
                             const TaintRuntimeHooks &hooks,
                             llvm::Value *lhs,
                             llvm::Value *rhs,
                             llvm::Type *i8Ty) {
    if (isZeroConst(lhs)) {
        return rhs;
    }
    if (isZeroConst(rhs)) {
        return lhs;
    }
    (void)i8Ty;
    return B.CreateCall(hooks.aluFn, {lhs, rhs}, "proteus.taint.alu");
}

bool shouldSkipCall(const llvm::CallBase *CB) {
    if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(CB)) {
        if (II->getIntrinsicID() == llvm::Intrinsic::x86_wrpkru ||
            II->getIntrinsicID() == llvm::Intrinsic::x86_sse2_lfence) {
            return true;
        }
    }
    if (const auto *IA =
            llvm::dyn_cast<llvm::InlineAsm>(CB->getCalledOperand())) {
        if (llvm::StringRef(IA->getAsmString()).contains_insensitive("wrpkru")) {
            return true;
        }
    }
    if (const llvm::Function *callee = CB->getCalledFunction()) {
        if (callee->getName().starts_with("__proteus_taint_") ||
            callee->getName() == "__proteus_reentrancy_checkpoint") {
            return true;
        }
    }
    return false;
}

bool instrumentFunction(llvm::Function &F,
                        const PDGSummarizer &pdg,
                        const TaintRuntimeHooks &hooks) {
    if (F.empty()) {
        return false;
    }

    llvm::Module &M = *F.getParent();
    llvm::LLVMContext &ctx = M.getContext();
    llvm::Type *i8Ty = llvm::Type::getInt8Ty(ctx);
    llvm::Type *i64Ty = llvm::Type::getInt64Ty(ctx);
    llvm::Type *ptrTy = llvm::PointerType::getUnqual(ctx);
    const llvm::DataLayout &DL = M.getDataLayout();

    llvm::DenseMap<const llvm::Value *, llvm::Value *> taintMap;
    llvm::SmallVector<std::pair<llvm::PHINode *, llvm::PHINode *>, 8> phiPairs;
    llvm::SmallVector<llvm::Instruction *, 64> worklist;

    // 1. Pre-create shadow PHINodes so backedges resolve without dominance errors.
    for (llvm::BasicBlock &BB : F) {
        for (llvm::Instruction &I : BB) {
            if (auto *PN = llvm::dyn_cast<llvm::PHINode>(&I)) {
                llvm::PHINode *taintPN = llvm::PHINode::Create(
                    i8Ty,
                    PN->getNumIncomingValues(),
                    PN->getName() + ".taint",
                    PN);
                taintMap[PN] = taintPN;
                phiPairs.emplace_back(PN, taintPN);
                continue;
            }
            // Implicit-flow suppression: BranchInst/SwitchInst are never tracked.
            if (llvm::isa<llvm::BranchInst>(&I) ||
                llvm::isa<llvm::SwitchInst>(&I) ||
                llvm::isa<llvm::AllocaInst>(&I)) {
                continue;
            }
            if (llvm::isa<llvm::LoadInst>(&I) ||
                llvm::isa<llvm::StoreInst>(&I) ||
                llvm::isa<llvm::AtomicRMWInst>(&I) ||
                llvm::isa<llvm::AtomicCmpXchgInst>(&I) ||
                llvm::isa<llvm::BinaryOperator>(&I) ||
                llvm::isa<llvm::UnaryOperator>(&I) ||
                llvm::isa<llvm::CastInst>(&I) ||
                llvm::isa<llvm::FreezeInst>(&I) ||
                llvm::isa<llvm::SelectInst>(&I) ||
                llvm::isa<llvm::GetElementPtrInst>(&I) ||
                llvm::isa<llvm::ExtractValueInst>(&I) ||
                llvm::isa<llvm::InsertValueInst>(&I) ||
                llvm::isa<llvm::ExtractElementInst>(&I) ||
                llvm::isa<llvm::InsertElementInst>(&I) ||
                llvm::isa<llvm::ShuffleVectorInst>(&I) ||
                llvm::isa<llvm::CallBase>(&I)) {
                worklist.push_back(&I);
            }
        }
    }

    // 2. Lower collected explicit data-flow instructions.
    for (llvm::Instruction *I : worklist) {
        if (auto *LI = llvm::dyn_cast<llvm::LoadInst>(I)) {
            uint64_t widthBytes =
                DL.getTypeStoreSize(LI->getType()).getFixedValue();
            if (widthBytes == 0U) {
                widthBytes = 1U;
            }
            llvm::IRBuilder<> B(LI);
            llvm::Value *loadedTaint = B.CreateCall(
                hooks.loadFn,
                {LI->getPointerOperand(), llvm::ConstantInt::get(i64Ty, widthBytes)},
                "proteus.taint.ld");
            llvm::Value *ptrTaint =
                getValueTaint(LI->getPointerOperand(), taintMap, i8Ty);
            taintMap[LI] = combineTaintSSA(B, hooks, loadedTaint, ptrTaint, i8Ty);
        } else if (auto *SI = llvm::dyn_cast<llvm::StoreInst>(I)) {
            uint64_t widthBytes =
                DL.getTypeStoreSize(SI->getValueOperand()->getType())
                    .getFixedValue();
            if (widthBytes == 0U) {
                widthBytes = 1U;
            }
            llvm::IRBuilder<> B(SI);
            llvm::Value *valTaint =
                getValueTaint(SI->getValueOperand(), taintMap, i8Ty);
            llvm::Value *ptrTaint =
                getValueTaint(SI->getPointerOperand(), taintMap, i8Ty);
            llvm::Value *combined =
                combineTaintSSA(B, hooks, valTaint, ptrTaint, i8Ty);
            B.CreateCall(
                hooks.storeFn,
                {SI->getPointerOperand(),
                 llvm::ConstantInt::get(i64Ty, widthBytes),
                 combined});
        } else if (auto *ARMW = llvm::dyn_cast<llvm::AtomicRMWInst>(I)) {
            uint64_t widthBytes =
                DL.getTypeStoreSize(ARMW->getType()).getFixedValue();
            if (widthBytes == 0U) {
                widthBytes = 1U;
            }
            llvm::IRBuilder<> B(ARMW);
            llvm::Value *oldMemTaint = B.CreateCall(
                hooks.loadFn,
                {ARMW->getPointerOperand(), llvm::ConstantInt::get(i64Ty, widthBytes)},
                "proteus.taint.armw_ld");
            llvm::Value *ptrTaint =
                getValueTaint(ARMW->getPointerOperand(), taintMap, i8Ty);
            llvm::Value *valTaint =
                getValueTaint(ARMW->getValOperand(), taintMap, i8Ty);
            llvm::Value *retTaint =
                combineTaintSSA(B, hooks, oldMemTaint, ptrTaint, i8Ty);
            taintMap[ARMW] = retTaint;
            llvm::Value *newMemTaint =
                combineTaintSSA(B, hooks, retTaint, valTaint, i8Ty);
            B.CreateCall(
                hooks.storeFn,
                {ARMW->getPointerOperand(),
                 llvm::ConstantInt::get(i64Ty, widthBytes),
                 newMemTaint});
        } else if (auto *ACX = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(I)) {
            uint64_t widthBytes =
                DL.getTypeStoreSize(ACX->getNewValOperand()->getType())
                    .getFixedValue();
            if (widthBytes == 0U) {
                widthBytes = 1U;
            }
            llvm::IRBuilder<> B(ACX);
            llvm::Value *oldMemTaint = B.CreateCall(
                hooks.loadFn,
                {ACX->getPointerOperand(), llvm::ConstantInt::get(i64Ty, widthBytes)},
                "proteus.taint.acx_ld");
            llvm::Value *ptrTaint =
                getValueTaint(ACX->getPointerOperand(), taintMap, i8Ty);
            llvm::Value *newValTaint =
                getValueTaint(ACX->getNewValOperand(), taintMap, i8Ty);
            llvm::Value *retTaint =
                combineTaintSSA(B, hooks, oldMemTaint, ptrTaint, i8Ty);
            taintMap[ACX] = retTaint;
            llvm::Value *mergedMemTaint =
                combineTaintSSA(B, hooks, retTaint, newValTaint, i8Ty);
            B.CreateCall(
                hooks.storeFn,
                {ACX->getPointerOperand(),
                 llvm::ConstantInt::get(i64Ty, widthBytes),
                 mergedMemTaint});
        } else if (auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(I)) {
            llvm::Value *lhs = getValueTaint(BO->getOperand(0), taintMap, i8Ty);
            llvm::Value *rhs = getValueTaint(BO->getOperand(1), taintMap, i8Ty);
            llvm::IRBuilder<> B(BO);
            taintMap[BO] = combineTaintSSA(B, hooks, lhs, rhs, i8Ty);
        } else if (auto *UO = llvm::dyn_cast<llvm::UnaryOperator>(I)) {
            taintMap[UO] = getValueTaint(UO->getOperand(0), taintMap, i8Ty);
        } else if (auto *CI = llvm::dyn_cast<llvm::CastInst>(I)) {
            taintMap[CI] = getValueTaint(CI->getOperand(0), taintMap, i8Ty);
        } else if (auto *FI = llvm::dyn_cast<llvm::FreezeInst>(I)) {
            taintMap[FI] = getValueTaint(FI->getOperand(0), taintMap, i8Ty);
        } else if (auto *EEI = llvm::dyn_cast<llvm::ExtractElementInst>(I)) {
            taintMap[EEI] =
                getValueTaint(EEI->getVectorOperand(), taintMap, i8Ty);
        } else if (auto *IEI = llvm::dyn_cast<llvm::InsertElementInst>(I)) {
            llvm::IRBuilder<> B(IEI);
            llvm::Value *vecT =
                getValueTaint(IEI->getOperand(0), taintMap, i8Ty);
            llvm::Value *elemT =
                getValueTaint(IEI->getOperand(1), taintMap, i8Ty);
            taintMap[IEI] = combineTaintSSA(B, hooks, vecT, elemT, i8Ty);
        } else if (auto *SVI = llvm::dyn_cast<llvm::ShuffleVectorInst>(I)) {
            llvm::IRBuilder<> B(SVI);
            llvm::Value *v0T =
                getValueTaint(SVI->getOperand(0), taintMap, i8Ty);
            llvm::Value *v1T =
                getValueTaint(SVI->getOperand(1), taintMap, i8Ty);
            taintMap[SVI] = combineTaintSSA(B, hooks, v0T, v1T, i8Ty);
        } else if (auto *Sel = llvm::dyn_cast<llvm::SelectInst>(I)) {
            // Implicit-flow suppression: ignore Sel->getCondition() (op 0).
            llvm::Value *tTrue =
                getValueTaint(Sel->getTrueValue(), taintMap, i8Ty);
            llvm::Value *tFalse =
                getValueTaint(Sel->getFalseValue(), taintMap, i8Ty);
            if (isZeroConst(tTrue) && isZeroConst(tFalse)) {
                taintMap[Sel] = llvm::ConstantInt::get(i8Ty, 0U);
            } else {
                llvm::IRBuilder<> B(Sel);
                taintMap[Sel] = B.CreateSelect(
                    Sel->getCondition(), tTrue, tFalse, "proteus.taint.sel");
            }
        } else if (auto *GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(I)) {
            llvm::IRBuilder<> B(GEP);
            llvm::Value *acc =
                getValueTaint(GEP->getPointerOperand(), taintMap, i8Ty);
            for (const llvm::Value *idx : GEP->indices()) {
                acc = combineTaintSSA(
                    B, hooks, acc, getValueTaint(idx, taintMap, i8Ty), i8Ty);
            }
            taintMap[GEP] = acc;
        } else if (auto *EVI = llvm::dyn_cast<llvm::ExtractValueInst>(I)) {
            taintMap[EVI] =
                getValueTaint(EVI->getAggregateOperand(), taintMap, i8Ty);
        } else if (auto *IVI = llvm::dyn_cast<llvm::InsertValueInst>(I)) {
            llvm::IRBuilder<> B(IVI);
            llvm::Value *aggT =
                getValueTaint(IVI->getAggregateOperand(), taintMap, i8Ty);
            llvm::Value *valT =
                getValueTaint(IVI->getInsertedValueOperand(), taintMap, i8Ty);
            taintMap[IVI] = combineTaintSSA(B, hooks, aggT, valT, i8Ty);
        } else if (auto *CB = llvm::dyn_cast<llvm::CallBase>(I)) {
            if (shouldSkipCall(CB)) {
                continue;
            }
            if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(CB)) {
                const llvm::Intrinsic::ID iid = II->getIntrinsicID();
                if ((iid == llvm::Intrinsic::sadd_with_overflow ||
                     iid == llvm::Intrinsic::uadd_with_overflow ||
                     iid == llvm::Intrinsic::ssub_with_overflow ||
                     iid == llvm::Intrinsic::usub_with_overflow ||
                     iid == llvm::Intrinsic::smul_with_overflow ||
                     iid == llvm::Intrinsic::umul_with_overflow ||
                     iid == llvm::Intrinsic::sadd_sat ||
                     iid == llvm::Intrinsic::uadd_sat ||
                     iid == llvm::Intrinsic::ssub_sat ||
                     iid == llvm::Intrinsic::usub_sat) &&
                    CB->arg_size() >= 2U) {
                    llvm::IRBuilder<> B(CB);
                    llvm::Value *lhs =
                        getValueTaint(CB->getArgOperand(0U), taintMap, i8Ty);
                    llvm::Value *rhs =
                        getValueTaint(CB->getArgOperand(1U), taintMap, i8Ty);
                    taintMap[CB] = combineTaintSSA(B, hooks, lhs, rhs, i8Ty);
                    continue;
                }
            }
            const PDGSummary summary = pdg.summarizeCall(CB);
            llvm::IRBuilder<> B(CB);

            if (summary.kind == TransferKind::CopyBytes &&
                summary.dstParamIdx >= 0 && summary.srcParamIdx >= 0 &&
                static_cast<unsigned>(summary.dstParamIdx) < CB->arg_size() &&
                static_cast<unsigned>(summary.srcParamIdx) < CB->arg_size()) {
                llvm::Value *dst = CB->getArgOperand(
                    static_cast<unsigned>(summary.dstParamIdx));
                llvm::Value *src = CB->getArgOperand(
                    static_cast<unsigned>(summary.srcParamIdx));
                llvm::Value *lenI64 = nullptr;

                if (summary.lenParamIdx >= 0 &&
                    static_cast<unsigned>(summary.lenParamIdx) < CB->arg_size()) {
                    llvm::Value *rawLen = CB->getArgOperand(
                        static_cast<unsigned>(summary.lenParamIdx));
                    lenI64 = B.CreateZExtOrTrunc(rawLen, i64Ty, "proteus.pdg.len");
                } else {
                    llvm::FunctionCallee strlenFn = M.getOrInsertFunction(
                        "strlen",
                        llvm::FunctionType::get(i64Ty, {ptrTy}, false));
                    llvm::Value *slen = B.CreateCall(strlenFn, {src}, "proteus.pdg.slen");
                    lenI64 = B.CreateAdd(slen, B.getInt64(1ULL), "proteus.pdg.slen1");
                }

                B.CreateCall(hooks.memcpyFn, {dst, src, lenI64});
                if (!CB->getType()->isVoidTy()) {
                    taintMap[CB] = getValueTaint(dst, taintMap, i8Ty);
                }
            } else if (summary.kind == TransferKind::FillBytes &&
                       summary.dstParamIdx >= 0 &&
                       summary.valParamIdx >= 0 &&
                       summary.lenParamIdx >= 0 &&
                       static_cast<unsigned>(summary.dstParamIdx) < CB->arg_size() &&
                       static_cast<unsigned>(summary.valParamIdx) < CB->arg_size() &&
                       static_cast<unsigned>(summary.lenParamIdx) < CB->arg_size()) {
                llvm::Value *dst = CB->getArgOperand(
                    static_cast<unsigned>(summary.dstParamIdx));
                llvm::Value *valTaint = getValueTaint(
                    CB->getArgOperand(static_cast<unsigned>(summary.valParamIdx)),
                    taintMap,
                    i8Ty);
                llvm::Value *lenI64 = B.CreateZExtOrTrunc(
                    CB->getArgOperand(static_cast<unsigned>(summary.lenParamIdx)),
                    i64Ty,
                    "proteus.pdg.flen");

                B.CreateCall(hooks.memsetFn, {dst, valTaint, lenI64});
                if (!CB->getType()->isVoidTy()) {
                    taintMap[CB] = getValueTaint(dst, taintMap, i8Ty);
                }
            } else if (summary.kind == TransferKind::MergeParamsToRet &&
                       !CB->getType()->isVoidTy()) {
                llvm::Value *acc = llvm::ConstantInt::get(i8Ty, 0U);
                for (unsigned a = 0U; a < CB->arg_size() && a < 32U; ++a) {
                    if ((summary.retParamMask & (1U << a)) == 0U) {
                        continue;
                    }
                    llvm::Value *arg = CB->getArgOperand(a);
                    llvm::Value *argTaint = getValueTaint(arg, taintMap, i8Ty);
                    if (summary.isBuiltin && arg->getType()->isPointerTy()) {
                        llvm::Value *memTaint = B.CreateCall(
                            hooks.loadFn,
                            {arg, B.getInt64(1ULL)},
                            "proteus.pdg.argld");
                        argTaint =
                            combineTaintSSA(B, hooks, argTaint, memTaint, i8Ty);
                    }
                    acc = combineTaintSSA(B, hooks, acc, argTaint, i8Ty);
                }
                taintMap[CB] = acc;
            }
        }
    }

    // 3. Populate shadow PHINode incoming values after all definitions are lowered.
    for (const auto &pair : phiPairs) {
        llvm::PHINode *origPN = pair.first;
        llvm::PHINode *taintPN = pair.second;
        for (unsigned i = 0U; i < origPN->getNumIncomingValues(); ++i) {
            llvm::Value *inVal = origPN->getIncomingValue(i);
            llvm::BasicBlock *inBB = origPN->getIncomingBlock(i);
            taintPN->addIncoming(getValueTaint(inVal, taintMap, i8Ty), inBB);
        }
    }

    if (llvm::verifyFunction(F, &llvm::errs())) {
        llvm::report_fatal_error(
            "TaintInstrumenter: function failed IR verification");
    }
    return true;
}

} // namespace

llvm::PreservedAnalyses TaintInstrumenter::run(llvm::Module &M,
                                               llvm::ModuleAnalysisManager & /*AM*/) {
    llvm::SmallVector<llvm::Function *, 16> targets = collectTaintTargets(M);
    if (targets.empty()) {
        return llvm::PreservedAnalyses::all();
    }

    PDGSummarizer pdg;
    pdg.summarizeModule(M);

    const TaintRuntimeHooks hooks = getOrDeclareHooks(M);
    bool modified = false;
    for (llvm::Function *F : targets) {
        modified |= instrumentFunction(*F, pdg, hooks);
    }

    if (!modified) {
        return llvm::PreservedAnalyses::all();
    }

    if (llvm::verifyModule(M, &llvm::errs())) {
        llvm::report_fatal_error(
            "TaintInstrumenter: module failed IR verification");
    }
    return llvm::PreservedAnalyses::none();
}

} // namespace proteus
