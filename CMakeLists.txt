cmake_minimum_required(VERSION 3.22)

project(Proteus
    VERSION 0.1.0
    DESCRIPTION "Hardware-enforced, self-mutating multiverse execution engine for x86_64 Linux"
    LANGUAGES C CXX
)

# Language standards
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# CMake modules & mandatory hardening rules
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(HardeningFlags)

# Build configuration options
option(PROTEUS_TRACE_ENABLED "Enable deterministic PROTEUS_TRACE diagnostics" ON)
option(PROTEUS_BUILD_COMPILER "Build LLVM 18 ProteusPass and GadgetScrubber (Phase 2+)" OFF)
option(PROTEUS_BUILD_BPF "Build Linux BPF LSM mirage and PMU daemon (Phase 6+)" OFF)
option(PROTEUS_BUILD_EVAL "Build evaluation and benchmark targets (Phase 7)" OFF)

# Public header include path
set(PROTEUS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include")

# CTest integration
enable_testing()

if(PROTEUS_BUILD_BPF)
    find_package(BPF REQUIRED)
endif()

# Phase 1: Core runtime & verification tests
add_subdirectory(src/runtime)
add_subdirectory(tests)

# Later phases (enabled progressively)
if(PROTEUS_BUILD_COMPILER)
    add_subdirectory(src/compiler)
    add_subdirectory(src/tools)
endif()

if(PROTEUS_BUILD_BPF)
    add_subdirectory(src/bpf)
    add_subdirectory(src/daemon)
endif()

if(PROTEUS_BUILD_EVAL)
    add_subdirectory(eval)
endif()
