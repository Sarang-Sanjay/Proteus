# src/runtime/CMakeLists.txt — Proteus user-space runtime library (Phase 1+)

find_package(Threads REQUIRED)

add_library(proteus_runtime STATIC
    pkru_cet_core.c
    signal_guard.c
    morph_registry.c
    morph_engine.c
    smt_airgap.c
    timeline_fork.c
    causal_taint.c
    convergence_oracle.c
)

target_include_directories(proteus_runtime PUBLIC
    "${PROTEUS_INCLUDE_DIR}"
)

target_compile_definitions(proteus_runtime PUBLIC
    _GNU_SOURCE
    $<$<BOOL:${PROTEUS_TRACE_ENABLED}>:PROTEUS_TRACE_ENABLED=1>
)

target_link_libraries(proteus_runtime PUBLIC
    Threads::Threads
    ${CMAKE_DL_LIBS}
)

proteus_apply_hardening(proteus_runtime)
