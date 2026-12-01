/**
 * @file ProteusPass.cpp
 * @brief LLVM 18 module pass discovering proteus_morph functions, cloning 4
 *        diversified variants, inserting re-entrancy checkpoints, and emitting
 *        .init_array registration descriptors.
 */

#include "ProteusPass.h"
#include "SpeculationFences.h"

#include "proteus/compiler_rt.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/Alignment.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "llvm/Transforms/Utils/ValueMapper.h"

#include <array>
#include <string>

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
    const auto *CDA = llvm::dyn_cast<llvm::ConstantDataArray>(GV->getInitializer());
    if (CDA == nullptr || !CDA->isCString()) {
        return false;
    }
    out = CDA->getAsCString();
    return true;
}

llvm::SmallVector<llvm::Function *, 16> collectMorphTargets(llvm::Module &M) {
    llvm::SmallVector<llvm::Function *, 16> targets;
    llvm::SmallPtrSet<llvm::Function *, 16> seen;

    llvm::GlobalVariable *annos = M.getGlobalVariable("llvm.global.annotations");
    if (annos == nullptr || !annos->hasInitializer()) {
        return targets;
    }

    auto *arr = llvm::dyn_cast<llvm::ConstantArray>(annos->getInitializer());
    if (arr == nullptr) {
        return targets;
    }

    for (unsigned i = 0; i < arr->getNumOperands(); ++i) {
        auto *entry = llvm::dyn_cast<llvm::ConstantStruct>(arr->getOperand(i));
        if (entry == nullptr || entry->getNumOperands() < 2) {
            continue;
        }

        llvm::Value *fnVal = entry->getOperand(0)->stripPointerCasts();
        auto *F = llvm::dyn_cast<llvm::Function>(fnVal);
        if (F == nullptr || F->isDeclaration() || F->isVarArg()) {
            continue;
        }
        if (F->getName().starts_with("__proteus_v")) {
            continue;
        }

        llvm::StringRef annoStr;
        const auto *strConst = llvm::dyn_cast<llvm::Constant>(entry->getOperand(1));
        if (!extractAnnotationString(strConst, annoStr)) {
            continue;
        }
        if (annoStr != "proteus_morph") {
            continue;
        }

        if (seen.insert(F).second) {
            targets.push_back(F);
        }
    }

    return targets;
}

constexpr std::array<uint32_t, PROTEUS_MAX_VARIANTS> kStackShiftBytes = {
    0U, 16U, 32U, 64U
};

constexpr std::array<const char *, PROTEUS_MAX_VARIANTS> kRegClobbers = {
    "~{rbx},~{memory}",
    "~{r12},~{memory}",
    "~{r13},~{r14},~{memory}",
    "~{r15},~{memory}"
};

constexpr std::array<uint32_t, PROTEUS_MAX_VARIANTS> kRegMask = {
    0x01U, 0x02U, 0x0CU, 0x10U
};

void injectStackPadding(llvm::Function *F, uint32_t padBytes) {
    if (F == nullptr || padBytes == 0U || F->empty()) {
        return;
    }

    llvm::BasicBlock &entryBB = F->getEntryBlock();
    llvm::IRBuilder<> builder(&entryBB, entryBB.getFirstInsertionPt());

    const uint64_t numQwords = padBytes / sizeof(uint64_t);
    llvm::Type *arrTy = llvm::ArrayType::get(builder.getInt64Ty(), numQwords);
    llvm::AllocaInst *padAlloca = builder.CreateAlloca(arrTy, nullptr, "proteus.stack_pad");
    padAlloca->setAlignment(llvm::Align(16));

    llvm::FunctionType *asmTy = llvm::FunctionType::get(
        builder.getVoidTy(), {padAlloca->getType()}, false);
    llvm::InlineAsm *anchorAsm = llvm::InlineAsm::get(
        asmTy, "", "r,~{memory}", /*hasSideEffects=*/true);
    builder.CreateCall(anchorAsm, {padAlloca});
}

void injectRegDiversification(llvm::Function *F, uint32_t variantIdx) {
    if (F == nullptr || F->empty()) {
        return;
    }

    llvm::BasicBlock &entryBB = F->getEntryBlock();
    llvm::IRBuilder<> builder(&entryBB, entryBB.getFirstInsertionPt());
    llvm::FunctionType *asmTy = llvm::FunctionType::get(builder.getVoidTy(), false);
    llvm::InlineAsm *clobberAsm = llvm::InlineAsm::get(
        asmTy, "", kRegClobbers[variantIdx], /*hasSideEffects=*/true);
    builder.CreateCall(clobberAsm);
}

llvm::FunctionCallee getCheckpointCallee(llvm::Module &M) {
    llvm::LLVMContext &ctx = M.getContext();
    llvm::Type *voidTy = llvm::Type::getVoidTy(ctx);
    llvm::Type *i32Ty = llvm::Type::getInt32Ty(ctx);
    llvm::FunctionType *fnTy = llvm::FunctionType::get(voidTy, {i32Ty, i32Ty}, false);
    return M.getOrInsertFunction("__proteus_reentrancy_checkpoint", fnTy);
}

uint32_t injectReentrancyCheckpoints(llvm::Function *F, uint32_t fnId) {
    if (F == nullptr || F->empty()) {
        return 0U;
    }

    llvm::Module &M = *F->getParent();
    llvm::FunctionCallee cpFn = getCheckpointCallee(M);
    uint32_t cpCount = 0U;

    // 1. Function entry checkpoint (placed after initial allocas).
    llvm::BasicBlock &entryBB = F->getEntryBlock();
    llvm::Instruction *insertPt = &*entryBB.getFirstInsertionPt();
    while (llvm::isa<llvm::AllocaInst>(insertPt)) {
        insertPt = insertPt->getNextNode();
    }
    {
        llvm::IRBuilder<> builder(insertPt);
        builder.CreateCall(cpFn, {builder.getInt32(fnId), builder.getInt32(cpCount++)});
    }

    // 2. Loop backedge checkpoints (branches targeting an earlier/same BB).
    llvm::DenseMap<const llvm::BasicBlock *, uint32_t> bbOrder;
    uint32_t idx = 0U;
    for (const llvm::BasicBlock &BB : *F) {
        bbOrder[&BB] = idx++;
    }

    llvm::SmallVector<llvm::BranchInst *, 8> backedgeBranches;
    for (llvm::BasicBlock &BB : *F) {
        auto *BI = llvm::dyn_cast<llvm::BranchInst>(BB.getTerminator());
        if (BI == nullptr) {
            continue;
        }
        const uint32_t srcIdx = bbOrder[&BB];
        for (unsigned s = 0; s < BI->getNumSuccessors(); ++s) {
            const llvm::BasicBlock *succ = BI->getSuccessor(s);
            if (bbOrder[succ] <= srcIdx) {
                backedgeBranches.push_back(BI);
                break;
            }
        }
    }

    for (llvm::BranchInst *BI : backedgeBranches) {
        llvm::IRBuilder<> builder(BI);
        builder.CreateCall(cpFn, {builder.getInt32(fnId), builder.getInt32(cpCount++)});
    }

    return cpCount;
}

llvm::Function *cloneVariant(llvm::Function *origFn,
                             uint32_t fnId,
                             uint32_t variantIdx,
                             uint32_t &outCheckpoints) {
    llvm::ValueToValueMapTy vmap;
    llvm::Function *cloned = llvm::CloneFunction(origFn, vmap);
    cloned->setName(
        "__proteus_v" + std::to_string(variantIdx) + "_" + origFn->getName());
    cloned->setLinkage(llvm::GlobalValue::InternalLinkage);

    // Strip optnone so -O0 debug builds still honor stack/register diversity.
    cloned->removeFnAttr(llvm::Attribute::OptimizeNone);
    cloned->addFnAttr("proteus-morphed");

    injectStackPadding(cloned, kStackShiftBytes[variantIdx]);
    injectRegDiversification(cloned, variantIdx);
    outCheckpoints = injectReentrancyCheckpoints(cloned, fnId);

    if (llvm::verifyFunction(*cloned, &llvm::errs())) {
        llvm::report_fatal_error("ProteusPass: cloned variant failed IR verification");
    }
    return cloned;
}

llvm::GlobalVariable *emitMorphDescriptor(
    llvm::Module &M,
    uint32_t fnId,
    uint32_t checkpointCount,
    llvm::Function *origFn,
    const std::array<llvm::Function *, PROTEUS_MAX_VARIANTS> &variants) {
    llvm::LLVMContext &ctx = M.getContext();
    llvm::Type *ptrTy = llvm::PointerType::getUnqual(ctx);
    llvm::Type *i32Ty = llvm::Type::getInt32Ty(ctx);

    llvm::ArrayType *ptrArrTy = llvm::ArrayType::get(ptrTy, PROTEUS_MAX_VARIANTS);
    llvm::ArrayType *u32ArrTy = llvm::ArrayType::get(i32Ty, PROTEUS_MAX_VARIANTS);

    llvm::StructType *slotTy = llvm::StructType::get(
        ctx, {ptrArrTy, i32Ty, u32ArrTy, u32ArrTy}, /*isPacked=*/false);
    llvm::StructType *descTy = llvm::StructType::get(
        ctx, {i32Ty, i32Ty, ptrTy, ptrTy, slotTy}, /*isPacked=*/false);

    std::array<llvm::Constant *, PROTEUS_MAX_VARIANTS> fnPtrs{};
    std::array<llvm::Constant *, PROTEUS_MAX_VARIANTS> shiftVals{};
    std::array<llvm::Constant *, PROTEUS_MAX_VARIANTS> regVals{};
    for (uint32_t i = 0; i < PROTEUS_MAX_VARIANTS; ++i) {
        fnPtrs[i] = variants[i];
        shiftVals[i] = llvm::ConstantInt::get(i32Ty, kStackShiftBytes[i]);
        regVals[i] = llvm::ConstantInt::get(i32Ty, kRegMask[i]);
    }

    llvm::IRBuilder<> strBuilder(ctx);
    llvm::Constant *fnNameStr = llvm::ConstantDataArray::getString(
        ctx, origFn->getName(), /*AddNull=*/true);
    auto *fnNameGV = new llvm::GlobalVariable(
        M,
        fnNameStr->getType(),
        /*isConstant=*/true,
        llvm::GlobalValue::PrivateLinkage,
        fnNameStr,
        "__proteus_name_" + origFn->getName());
    fnNameGV->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);

    llvm::Constant *slotInit = llvm::ConstantStruct::get(
        slotTy,
        {
            llvm::ConstantArray::get(ptrArrTy, fnPtrs),
            llvm::ConstantInt::get(i32Ty, 0U),
            llvm::ConstantArray::get(u32ArrTy, shiftVals),
            llvm::ConstantArray::get(u32ArrTy, regVals),
        });

    llvm::Constant *descInit = llvm::ConstantStruct::get(
        descTy,
        {
            llvm::ConstantInt::get(i32Ty, fnId),
            llvm::ConstantInt::get(i32Ty, checkpointCount),
            fnNameGV,
            origFn,
            slotInit,
        });

    auto *descGV = new llvm::GlobalVariable(
        M,
        descTy,
        /*isConstant=*/true,
        llvm::GlobalValue::InternalLinkage,
        descInit,
        "__proteus_desc_" + origFn->getName());
    descGV->setAlignment(llvm::Align(8));
    return descGV;
}

void emitGlobalRegistrationCtor(
    llvm::Module &M,
    const llvm::SmallVector<llvm::GlobalVariable *, 16> &descs) {
    if (descs.empty()) {
        return;
    }

    llvm::LLVMContext &ctx = M.getContext();
    llvm::Type *voidTy = llvm::Type::getVoidTy(ctx);
    llvm::Type *ptrTy = llvm::PointerType::getUnqual(ctx);

    llvm::FunctionType *regTy = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    llvm::FunctionCallee regFn =
        M.getOrInsertFunction("__proteus_register_morph_desc", regTy);

    llvm::FunctionType *ctorTy = llvm::FunctionType::get(voidTy, false);
    llvm::Function *ctorFn = llvm::Function::Create(
        ctorTy,
        llvm::GlobalValue::InternalLinkage,
        "__proteus_module_init",
        &M);
    llvm::BasicBlock *bb = llvm::BasicBlock::Create(ctx, "entry", ctorFn);
    llvm::IRBuilder<> builder(bb);

    for (llvm::GlobalVariable *descGV : descs) {
        builder.CreateCall(regFn, {descGV});
    }
    builder.CreateRetVoid();

    llvm::appendToGlobalCtors(M, ctorFn, /*Priority=*/65535);
}

uint32_t computeStableFnId(const llvm::Module &M,
                           const llvm::Function *F,
                           llvm::DenseSet<uint32_t> &usedIds) {
    uint32_t hash = 2166136261U;
    auto mix = [&hash](llvm::StringRef s) {
        for (unsigned char c : s) {
            hash ^= static_cast<uint32_t>(c);
            hash *= 16777619U;
        }
    };
    mix(M.getSourceFileName());
    mix(":");
    mix(F->getName());

    while (hash == UINT32_MAX || !usedIds.insert(hash).second) {
        ++hash;
    }
    return hash;
}

} // namespace

llvm::PreservedAnalyses ProteusPass::run(llvm::Module &M,
                                         llvm::ModuleAnalysisManager & /*AM*/) {
    llvm::SmallVector<llvm::Function *, 16> targets = collectMorphTargets(M);
    llvm::SmallVector<llvm::GlobalVariable *, 16> descs;
    llvm::DenseSet<uint32_t> usedIds;

    for (llvm::Function *origFn : targets) {
        const uint32_t fnId = computeStableFnId(M, origFn, usedIds);
        std::array<llvm::Function *, PROTEUS_MAX_VARIANTS> variants{};
        uint32_t cpCount = 0U;
        for (uint32_t v = 0; v < PROTEUS_MAX_VARIANTS; ++v) {
            uint32_t variantCps = 0U;
            variants[v] = cloneVariant(origFn, fnId, v, variantCps);
            if (v == 0U) {
                cpCount = variantCps;
            }
        }
        descs.push_back(emitMorphDescriptor(M, fnId, cpCount, origFn, variants));
    }

    emitGlobalRegistrationCtor(M, descs);

    const SpeculationFenceStats fenceStats = insertSpeculationFences(M);
    const bool modified = !targets.empty() ||
                          fenceStats.fences_inserted > 0U ||
                          fenceStats.masks_inserted > 0U;

    if (!modified) {
        return llvm::PreservedAnalyses::all();
    }

    if (llvm::verifyModule(M, &llvm::errs())) {
        llvm::report_fatal_error("ProteusPass: module failed IR verification");
    }

    return llvm::PreservedAnalyses::none();
}

} // namespace proteus
