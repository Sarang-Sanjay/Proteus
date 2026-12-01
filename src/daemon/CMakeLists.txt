# src/daemon/CMakeLists.txt — Layer 3 PMU Immune Trigger & Layer 4 Mirage Daemon

find_package(Threads REQUIRED)

add_library(proteus_daemon_lib STATIC
    pmu_immune.c
    proteus_daemon.c
)

set_target_properties(proteus_daemon_lib PROPERTIES
    OUTPUT_NAME "proteus_daemon"
)

target_include_directories(proteus_daemon_lib
    PUBLIC
        "${PROTEUS_INCLUDE_DIR}"
    PRIVATE
        SYSTEM "${PROTEUS_BPF_BINARY_DIR}"
)

target_compile_definitions(proteus_daemon_lib
    PUBLIC
        _GNU_SOURCE
        $<$<BOOL:${PROTEUS_TRACE_ENABLED}>:PROTEUS_TRACE_ENABLED=1>
)

target_link_libraries(proteus_daemon_lib
    PUBLIC
        proteus_runtime
        Proteus::libbpf
        Threads::Threads
)

proteus_apply_hardening(proteus_daemon_lib)
add_dependencies(proteus_daemon_lib proteus_mirage_skel)

add_executable(proteus_daemon
    proteus_daemon.c
)

target_include_directories(proteus_daemon
    PRIVATE
        "${PROTEUS_INCLUDE_DIR}"
        SYSTEM "${PROTEUS_BPF_BINARY_DIR}"
)

target_compile_definitions(proteus_daemon
    PRIVATE
        _GNU_SOURCE
        PROTEUS_DAEMON_MAIN=1
        $<$<BOOL:${PROTEUS_TRACE_ENABLED}>:PROTEUS_TRACE_ENABLED=1>
)

target_link_libraries(proteus_daemon
    PRIVATE
        proteus_daemon_lib
)

proteus_apply_hardening(proteus_daemon)
add_dependencies(proteus_daemon proteus_mirage_skel)

if(PROTEUS_BUILD_COMPILER)
    add_custom_command(TARGET proteus_daemon POST_BUILD
        COMMAND $<TARGET_FILE:gadget_scrubber> --verify $<TARGET_FILE:proteus_daemon>
        COMMENT "Verifying proteus_daemon binary with GadgetScrubber"
        VERBATIM
    )
endif()
