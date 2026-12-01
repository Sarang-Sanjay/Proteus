# tests/CMakeLists.txt — Proteus verification test suite (Phase 1+)

add_executable(test_phase1_pkru
    test_phase1_pkru.c
)

target_link_libraries(test_phase1_pkru PRIVATE
    proteus_runtime
)

proteus_apply_hardening(test_phase1_pkru)

add_test(NAME phase1_pkru COMMAND test_phase1_pkru)

if(PROTEUS_BUILD_COMPILER)
    include(FindLLVM18)
    separate_arguments(PROTEUS_EXTRA_C_FLAGS NATIVE_COMMAND "${CMAKE_C_FLAGS}")

    function(proteus_add_morphed_test target_name source_file ctest_name)
        set(obj_file "${CMAKE_CURRENT_BINARY_DIR}/${target_name}.o")

        add_custom_command(
            OUTPUT "${obj_file}"
            COMMAND "${CLANG18_EXECUTABLE}"
                -std=c11
                -D_GNU_SOURCE
                $<$<BOOL:${PROTEUS_TRACE_ENABLED}>:-DPROTEUS_TRACE_ENABLED=1>
                $<$<NOT:$<CONFIG:Debug>>:-O2>
                $<$<NOT:$<CONFIG:Debug>>:-g>
                $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>
                $<$<CONFIG:Debug>:-O0>
                $<$<CONFIG:Debug>:-g3>
                ${PROTEUS_EXTRA_C_FLAGS}
                "-I${PROTEUS_INCLUDE_DIR}"
                -Wall -Wextra -Werror
                -fcf-protection=full -mshstk -fstack-protector-all
                "-fpass-plugin=$<TARGET_FILE:ProteusPass>"
                -c "${CMAKE_CURRENT_SOURCE_DIR}/${source_file}"
                -o "${obj_file}"
            DEPENDS
                "${CMAKE_CURRENT_SOURCE_DIR}/${source_file}"
                ProteusPass
            COMMENT "Compiling ${source_file} with clang-18 + ProteusPass.so"
            VERBATIM
        )

        set_source_files_properties("${obj_file}" PROPERTIES
            EXTERNAL_OBJECT TRUE
            GENERATED TRUE
        )

        add_executable("${target_name}"
            "${obj_file}"
        )

        set_target_properties("${target_name}" PROPERTIES
            LINKER_LANGUAGE C
        )

        target_link_libraries("${target_name}" PRIVATE
            proteus_runtime
        )

        proteus_apply_hardening("${target_name}")
        add_dependencies("${target_name}" ProteusPass gadget_scrubber)

        add_custom_command(
            TARGET "${target_name}" POST_BUILD
            COMMAND "$<TARGET_FILE:gadget_scrubber>" --verify "$<TARGET_FILE:${target_name}>"
            COMMENT "Verifying ${target_name} with gadget_scrubber"
            VERBATIM
        )

        add_test(NAME "${ctest_name}" COMMAND "${target_name}")
    endfunction()

    proteus_add_morphed_test(test_phase2_morph test_phase2_morph.c phase2_morph)
    proteus_add_morphed_test(test_phase3_rotation test_phase3_rotation.c phase3_rotation)
    proteus_add_morphed_test(test_phase4_cow test_phase4_cow.c phase4_cow)
    proteus_add_morphed_test(test_phase5_taint test_phase5_taint.c phase5_taint)

    if(PROTEUS_BUILD_BPF)
        proteus_add_morphed_test(test_phase6_mirage test_phase6_mirage.c phase6_mirage)
        target_link_libraries(test_phase6_mirage PRIVATE
            proteus_daemon_lib
            Proteus::libbpf
            m
        )

        proteus_add_morphed_test(test_phase7_convergence test_phase7_convergence.c phase7_convergence)
        target_link_libraries(test_phase7_convergence PRIVATE
            proteus_daemon_lib
            Proteus::libbpf
            m
        )

        # Standalone Zero-Crash Multiverse Server binary (not a CTest unit test)
        set(ZCS_OBJ "${CMAKE_CURRENT_BINARY_DIR}/proteus_zero_crash_srv.o")
        add_custom_command(
            OUTPUT "${ZCS_OBJ}"
            COMMAND "${CLANG18_EXECUTABLE}"
                -std=c11
                -D_GNU_SOURCE
                $<$<BOOL:${PROTEUS_TRACE_ENABLED}>:-DPROTEUS_TRACE_ENABLED=1>
                $<$<NOT:$<CONFIG:Debug>>:-O2>
                $<$<NOT:$<CONFIG:Debug>>:-g>
                $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>
                $<$<CONFIG:Debug>:-O0>
                $<$<CONFIG:Debug>:-g3>
                ${PROTEUS_EXTRA_C_FLAGS}
                "-I${PROTEUS_INCLUDE_DIR}"
                -Wall -Wextra -Werror
                -fcf-protection=full -mshstk -fstack-protector-all
                "-fpass-plugin=$<TARGET_FILE:ProteusPass>"
                -c "${CMAKE_CURRENT_SOURCE_DIR}/proteus_zero_crash_srv.c"
                -o "${ZCS_OBJ}"
            DEPENDS
                "${CMAKE_CURRENT_SOURCE_DIR}/proteus_zero_crash_srv.c"
                ProteusPass
            COMMENT "Compiling proteus_zero_crash_srv.c with clang-18 + ProteusPass.so"
            VERBATIM
        )
        set_source_files_properties("${ZCS_OBJ}" PROPERTIES
            EXTERNAL_OBJECT TRUE
            GENERATED TRUE
        )
        add_executable(proteus_zero_crash_srv "${ZCS_OBJ}")
        set_target_properties(proteus_zero_crash_srv PROPERTIES LINKER_LANGUAGE C)
        target_link_libraries(proteus_zero_crash_srv PRIVATE
            proteus_runtime
            proteus_daemon_lib
            Proteus::libbpf
            m
        )
        proteus_apply_hardening(proteus_zero_crash_srv)
        add_dependencies(proteus_zero_crash_srv ProteusPass gadget_scrubber)
        add_custom_command(
            TARGET proteus_zero_crash_srv POST_BUILD
            COMMAND "$<TARGET_FILE:gadget_scrubber>" --verify "$<TARGET_FILE:proteus_zero_crash_srv>"
            COMMENT "Verifying proteus_zero_crash_srv with gadget_scrubber"
            VERBATIM
        )
    endif()
endif()
