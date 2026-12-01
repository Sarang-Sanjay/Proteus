# HardeningFlags.cmake — Mandatory compiler and linker hardening for Proteus
#
# Defines proteus_apply_hardening(<target>) to enforce:
#   - Strict warnings: -Wall -Wextra -Werror
#   - Intel CET (IBT + Shadow Stack): -fcf-protection=full -mshstk
#   - Stack smashing protection: -fstack-protector-all
#   - Fortified glibc checks (non-Debug builds): -D_FORTIFY_SOURCE=2
#   - Full RELRO & non-executable stack: -Wl,-z,relro,-z,now -Wl,-z,noexecstack

include_guard(GLOBAL)

function(proteus_apply_hardening target)
    if(NOT TARGET "${target}")
        message(FATAL_ERROR "proteus_apply_hardening: '${target}' is not a valid CMake target")
    endif()

    target_compile_options("${target}" PRIVATE
        -Wall
        -Wextra
        -Werror
        -fcf-protection=full
        -mshstk
        -fstack-protector-all
    )

    # _FORTIFY_SOURCE=2 requires optimization (> -O0); guard with generator
    # expression so Debug (-O0) builds do not fail on glibc's #warning under -Werror.
    target_compile_definitions("${target}" PRIVATE
        $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>
    )

    target_link_options("${target}" PRIVATE
        -Wl,-z,relro,-z,now
        -Wl,-z,noexecstack
    )
endfunction()
