#ifndef PROTEUS_PASS_H
#define PROTEUS_PASS_H

/**
 * @file ProteusPass.h
 * @brief LLVM 18 New Pass Manager plugin pass for 4-variant polymorphic
 *        code generation and speculative execution hardening.
 */

#include "llvm/IR/PassManager.h"

namespace proteus {

/**
 * @brief Module pass transforming __attribute__((annotate("proteus_morph")))
 *        functions into 4 diversified variants with runtime registration.
 */
class ProteusPass : public llvm::PassInfoMixin<ProteusPass> {
public:
    llvm::PreservedAnalyses run(llvm::Module &M,
                                llvm::ModuleAnalysisManager &AM);
};

} // namespace proteus

#endif // PROTEUS_PASS_H
