# FindLLVM18.cmake — Locate LLVM 18.x CMake package, headers, RTTI ABI, and clang-18
#
# Exposes:
#   LLVM_PACKAGE_VERSION      - Full LLVM version (e.g. 18.1.3)
#   LLVM_VERSION_MAJOR        - Major LLVM version (verified == 18)
#   LLVM_INCLUDE_DIRS         - LLVM 18 header include directories
#   LLVM_DEFINITIONS          - Raw LLVM preprocessor definitions
#   PROTEUS_LLVM_DEFINITIONS  - Separate-argument list of LLVM definitions
#   LLVM_ENABLE_RTTI          - Whether LLVM 18 was built with RTTI (OFF on Ubuntu)
#   CLANG18_EXECUTABLE        - Path to clang-18 binary
#   CLANGXX18_EXECUTABLE      - Path to clang++-18 binary

include_guard(GLOBAL)

find_package(LLVM CONFIG REQUIRED
    HINTS /usr/lib/llvm-18/lib/cmake/llvm
)

if(NOT LLVM_FOUND OR NOT LLVM_VERSION_MAJOR EQUAL 18)
    message(FATAL_ERROR
        "Proteus requires LLVM 18.x, but found '${LLVM_PACKAGE_VERSION}' "
        "(LLVM_FOUND=${LLVM_FOUND})"
    )
endif()

separate_arguments(PROTEUS_LLVM_DEFINITIONS NATIVE_COMMAND "${LLVM_DEFINITIONS}")

# Export into cache so sibling subdirectories (tests/, src/compiler/) see them
# even when FindLLVM18.cmake's include_guard(GLOBAL) skips re-execution.
set(LLVM_PACKAGE_VERSION "${LLVM_PACKAGE_VERSION}" CACHE INTERNAL "LLVM 18 version")
set(LLVM_VERSION_MAJOR "${LLVM_VERSION_MAJOR}" CACHE INTERNAL "LLVM major version")
set(LLVM_INCLUDE_DIRS "${LLVM_INCLUDE_DIRS}" CACHE INTERNAL "LLVM 18 include dirs")
set(LLVM_DEFINITIONS "${LLVM_DEFINITIONS}" CACHE INTERNAL "LLVM 18 raw definitions")
set(PROTEUS_LLVM_DEFINITIONS "${PROTEUS_LLVM_DEFINITIONS}" CACHE INTERNAL "LLVM 18 definitions list")
set(LLVM_ENABLE_RTTI "${LLVM_ENABLE_RTTI}" CACHE INTERNAL "LLVM 18 RTTI flag")

find_program(CLANG18_EXECUTABLE
    NAMES clang-18
    HINTS "${LLVM_TOOLS_BINARY_DIR}" /usr/lib/llvm-18/bin /usr/bin
    REQUIRED
)

find_program(CLANGXX18_EXECUTABLE
    NAMES clang++-18
    HINTS "${LLVM_TOOLS_BINARY_DIR}" /usr/lib/llvm-18/bin /usr/bin
)

message(STATUS
    "Found LLVM ${LLVM_PACKAGE_VERSION} "
    "(RTTI=${LLVM_ENABLE_RTTI}, include=${LLVM_INCLUDE_DIRS}, clang-18=${CLANG18_EXECUTABLE})"
)
