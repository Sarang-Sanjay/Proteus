# src/compiler/CMakeLists.txt — LLVM 18 New Pass Manager plugin (ProteusPass.so)
#
# IMPORTANT: ProteusPass.so is loaded dynamically into clang-18 / opt-18.
# It MUST NOT link against libLLVM-18.so (which causes LLVM's
# "Option registered more than once" fatal error) and MUST NOT pass
# -Wl,-z,defs so LLVM symbols resolve against the host clang-18 binary.

include(FindLLVM18)

add_library(ProteusPass MODULE
    PassRegistration.cpp
    ProteusPass.cpp
    SpeculationFences.cpp
    PDGSummarizer.cpp
    TaintInstrumenter.cpp
)

set_target_properties(ProteusPass PROPERTIES
    PREFIX ""
    OUTPUT_NAME "ProteusPass"
    CXX_VISIBILITY_PRESET hidden
)

target_include_directories(ProteusPass PRIVATE
    "${PROTEUS_INCLUDE_DIR}"
)

target_include_directories(ProteusPass SYSTEM PRIVATE
    ${LLVM_INCLUDE_DIRS}
)

target_compile_definitions(ProteusPass PRIVATE
    ${PROTEUS_LLVM_DEFINITIONS}
    $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>
)

target_compile_options(ProteusPass PRIVATE
    -Wall
    -Wextra
    -Werror
    -fcf-protection=full
    -mshstk
    -fstack-protector-all
)

if(NOT LLVM_ENABLE_RTTI)
    target_compile_options(ProteusPass PRIVATE -fno-rtti)
endif()

# Full RELRO + non-executable stack; omit -Wl,-z,defs for clang-18 symbol resolution.
target_link_options(ProteusPass PRIVATE
    -Wl,-z,relro,-z,now
    -Wl,-z,noexecstack
)
