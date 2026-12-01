# FindBPF.cmake — Locate Linux CO-RE eBPF toolchain, libbpf, libelf, zlib, and vmlinux BTF
#
# Exports:
#   BPF_FOUND            - TRUE when all required CO-RE eBPF tools/libraries are found
#   PROTEUS_BPF_CLANG    - Path to clang-18 supporting -target bpf
#   PROTEUS_BPFTOOL      - Path to bpftool (>= 7.0)
#   PROTEUS_VMLINUX_BTF  - Path to /sys/kernel/btf/vmlinux
#   LIBBPF_INCLUDE_DIR   - Include directory containing <bpf/libbpf.h>
#   Proteus::libbpf      - Imported target linking libbpf, libelf, and zlib

include_guard(GLOBAL)

find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(PC_LIBBPF QUIET libbpf>=1.0)
    pkg_check_modules(PC_LIBELF QUIET libelf)
    pkg_check_modules(PC_ZLIB QUIET zlib)
endif()

find_program(PROTEUS_BPF_CLANG
    NAMES clang-18
    HINTS /usr/lib/llvm-18/bin /usr/bin
)

if(PROTEUS_BPF_CLANG)
    execute_process(
        COMMAND "${PROTEUS_BPF_CLANG}" -target bpf -dM -E -
        INPUT_FILE /dev/null
        OUTPUT_QUIET
        ERROR_QUIET
        RESULT_VARIABLE _PROTEUS_BPF_CLANG_RC
    )
    if(NOT _PROTEUS_BPF_CLANG_RC EQUAL 0)
        message(WARNING "Found ${PROTEUS_BPF_CLANG}, but '-target bpf' failed")
        set(PROTEUS_BPF_CLANG "PROTEUS_BPF_CLANG-NOTFOUND" CACHE FILEPATH "" FORCE)
    endif()
endif()

find_program(PROTEUS_BPFTOOL
    NAMES bpftool
    HINTS /usr/sbin /usr/bin /sbin /bin
)

set(_PROTEUS_BPFTOOL_VERSION "")
if(PROTEUS_BPFTOOL)
    execute_process(
        COMMAND "${PROTEUS_BPFTOOL}" version
        OUTPUT_VARIABLE _PROTEUS_BPFTOOL_OUT
        ERROR_QUIET
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _PROTEUS_BPFTOOL_RC
    )
    if(_PROTEUS_BPFTOOL_RC EQUAL 0 AND _PROTEUS_BPFTOOL_OUT MATCHES "v([0-9]+\\.[0-9]+(\\.[0-9]+)?)")
        set(_PROTEUS_BPFTOOL_VERSION "${CMAKE_MATCH_1}")
        if(_PROTEUS_BPFTOOL_VERSION VERSION_LESS "7.0")
            message(WARNING "bpftool ${_PROTEUS_BPFTOOL_VERSION} < 7.0 is too old for Proteus CO-RE")
            set(PROTEUS_BPFTOOL "PROTEUS_BPFTOOL-NOTFOUND" CACHE FILEPATH "" FORCE)
        endif()
    endif()
endif()

find_path(LIBBPF_INCLUDE_DIR
    NAMES bpf/libbpf.h
    HINTS ${PC_LIBBPF_INCLUDE_DIRS} /usr/include /usr/local/include
)

find_library(LIBBPF_LIBRARY
    NAMES bpf
    HINTS ${PC_LIBBPF_LIBRARY_DIRS} /usr/lib/x86_64-linux-gnu /usr/lib /usr/local/lib
)

find_library(LIBELF_LIBRARY
    NAMES elf
    HINTS ${PC_LIBELF_LIBRARY_DIRS} /usr/lib/x86_64-linux-gnu /usr/lib /usr/local/lib
)

find_library(ZLIB_LIBRARY
    NAMES z
    HINTS ${PC_ZLIB_LIBRARY_DIRS} /usr/lib/x86_64-linux-gnu /usr/lib /usr/local/lib
)

find_file(PROTEUS_VMLINUX_BTF
    NAMES vmlinux
    PATHS /sys/kernel/btf
    NO_DEFAULT_PATH
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(BPF
    REQUIRED_VARS
        PROTEUS_BPF_CLANG
        PROTEUS_BPFTOOL
        LIBBPF_INCLUDE_DIR
        LIBBPF_LIBRARY
        LIBELF_LIBRARY
        ZLIB_LIBRARY
        PROTEUS_VMLINUX_BTF
    VERSION_VAR PC_LIBBPF_VERSION
)

if(BPF_FOUND)
    set(BPF_FOUND TRUE CACHE INTERNAL "BPF toolchain found")
    set(PROTEUS_BPF_CLANG "${PROTEUS_BPF_CLANG}" CACHE INTERNAL "BPF clang-18 executable")
    set(PROTEUS_BPFTOOL "${PROTEUS_BPFTOOL}" CACHE INTERNAL "bpftool executable")
    set(PROTEUS_VMLINUX_BTF "${PROTEUS_VMLINUX_BTF}" CACHE INTERNAL "Kernel vmlinux BTF path")
    set(LIBBPF_INCLUDE_DIR "${LIBBPF_INCLUDE_DIR}" CACHE INTERNAL "libbpf include dir")

    if(NOT TARGET Proteus::libbpf)
        add_library(Proteus::libbpf INTERFACE IMPORTED)
        set_target_properties(Proteus::libbpf PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${LIBBPF_INCLUDE_DIR}"
            INTERFACE_LINK_LIBRARIES "${LIBBPF_LIBRARY};${LIBELF_LIBRARY};${ZLIB_LIBRARY}"
        )
    endif()

    message(STATUS
        "Found BPF toolchain: clang=${PROTEUS_BPF_CLANG}, "
        "bpftool=${PROTEUS_BPFTOOL} (${_PROTEUS_BPFTOOL_VERSION}), "
        "libbpf=${LIBBPF_LIBRARY}, vmlinux=${PROTEUS_VMLINUX_BTF}"
    )
endif()
