/**
 * @file PassRegistration.cpp
 * @brief LLVM 18 New Pass Manager plugin entry point for ProteusPass.so.
 */

#include "ProteusPass.h"
#include "TaintInstrumenter.h"

#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/Compiler.h"

namespace {

void registerProteusPass(llvm::PassBuilder &PB) {
    // PipelineStartEPCallback runs across -O0, -O1, -O2, and -O3 in clang-18.
    // TaintInstrumenter runs before ProteusPass so all 4 cloned variants
    // (__proteus_v0..v3) inherit identical Causalis taint instrumentation.
    PB.registerPipelineStartEPCallback(
        [](llvm::ModulePassManager &MPM, llvm::OptimizationLevel /*Level*/) {
            MPM.addPass(proteus::TaintInstrumenter());
            MPM.addPass(proteus::ProteusPass());
        });

    PB.registerPipelineParsingCallback(
        [](llvm::StringRef Name,
           llvm::ModulePassManager &MPM,
           llvm::ArrayRef<llvm::PassBuilder::PipelineElement>) {
            if (Name == "proteus-taint") {
                MPM.addPass(proteus::TaintInstrumenter());
                return true;
            }
            if (Name == "proteus-morph") {
                MPM.addPass(proteus::ProteusPass());
                return true;
            }
            return false;
        });
}

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK __attribute__((visibility("default")))
::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {
        LLVM_PLUGIN_API_VERSION,
        "ProteusPass",
        "0.1.0",
        registerProteusPass
    };
}
