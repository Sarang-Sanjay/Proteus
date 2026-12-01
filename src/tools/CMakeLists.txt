# src/tools/CMakeLists.txt — Post-link ELF security tools

add_executable(gadget_scrubber
    gadget_scrubber.cpp
)

target_include_directories(gadget_scrubber PRIVATE
    "${PROTEUS_INCLUDE_DIR}"
)

proteus_apply_hardening(gadget_scrubber)

add_executable(proteus_replay
    proteus_replay.c
)

target_include_directories(proteus_replay PRIVATE
    "${PROTEUS_INCLUDE_DIR}"
)

target_link_libraries(proteus_replay PRIVATE
    proteus_runtime
)

proteus_apply_hardening(proteus_replay)
add_dependencies(proteus_replay gadget_scrubber)

add_custom_command(TARGET proteus_replay POST_BUILD
    COMMAND $<TARGET_FILE:gadget_scrubber> --verify $<TARGET_FILE:proteus_replay>
    COMMENT "Verifying proteus_replay binary with GadgetScrubber"
    VERBATIM
)
