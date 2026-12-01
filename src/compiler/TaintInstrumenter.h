#ifndef PROTEUS_TAINT_INSTRUMENTER_H
#define PROTEUS_TAINT_INSTRUMENTER_H

/**
 * @file TaintInstrumenter.h
 * @brief LLVM 18 New Pass Manager pass for Layer 0 Causalis byte-level taint
 *        instrumentation with implicit-flow suppression and PDG bulk lowering.
 */

#include "llvm/IR/PassManager.h"

namespace proteus {

/**
 * @brief Module pass instrumenting __attribute__((annotate("proteus_taint")))
 *        functions prior to ProteusPass 4-variant polymorphic cloning.
 */
class TaintInstrumenter : public llvm::PassInfoMixin<TaintInstrumenter> {
public:
    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &AM);
};

} // namespace proteus

#endif // PROTEUS_TAINT_INSTRUMENTER_H
