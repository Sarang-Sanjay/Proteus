# src/bpf/CMakeLists.txt — CO-RE BPF LSM Syscall Mirage build rules

set(PROTEUS_BPF_BINARY_DIR "${CMAKE_CURRENT_BINARY_DIR}" CACHE INTERNAL "BPF generated header dir")

set(PROTEUS_VMLINUX_H "${CMAKE_CURRENT_BINARY_DIR}/vmlinux.h")
set(PROTEUS_MIRAGE_BPF_SRC "${CMAKE_CURRENT_SOURCE_DIR}/proteus_mirage.bpf.c")
set(PROTEUS_MIRAGE_BPF_OBJ "${CMAKE_CURRENT_BINARY_DIR}/proteus_mirage.bpf.o")
set(PROTEUS_MIRAGE_SKEL_H "${CMAKE_CURRENT_BINARY_DIR}/proteus_mirage.skel.h")

add_custom_command(
    OUTPUT "${PROTEUS_VMLINUX_H}"
    COMMAND "${PROTEUS_BPFTOOL}" btf dump file "${PROTEUS_VMLINUX_BTF}" format c > "${PROTEUS_VMLINUX_H}"
    DEPENDS "${PROTEUS_VMLINUX_BTF}"
    COMMENT "Generating out-of-tree vmlinux.h from ${PROTEUS_VMLINUX_BTF}"
    VERBATIM
)

add_custom_command(
    OUTPUT "${PROTEUS_MIRAGE_BPF_OBJ}"
    COMMAND "${PROTEUS_BPF_CLANG}"
        -g -O2
        -target bpf
        -D__TARGET_ARCH_x86
        -Wall -Wextra -Werror
        -isystem "${CMAKE_CURRENT_BINARY_DIR}"
        -I "${PROTEUS_INCLUDE_DIR}"
        -I "${LIBBPF_INCLUDE_DIR}"
        -c "${PROTEUS_MIRAGE_BPF_SRC}"
        -o "${PROTEUS_MIRAGE_BPF_OBJ}"
    DEPENDS
        "${PROTEUS_MIRAGE_BPF_SRC}"
        "${PROTEUS_VMLINUX_H}"
        "${PROTEUS_INCLUDE_DIR}/proteus/uapi/bpf_mirage_types.h"
    COMMENT "Compiling CO-RE eBPF object proteus_mirage.bpf.o"
    VERBATIM
)

add_custom_command(
    OUTPUT "${PROTEUS_MIRAGE_SKEL_H}"
    COMMAND "${PROTEUS_BPFTOOL}" gen skeleton "${PROTEUS_MIRAGE_BPF_OBJ}" name proteus_mirage_bpf > "${PROTEUS_MIRAGE_SKEL_H}"
    DEPENDS "${PROTEUS_MIRAGE_BPF_OBJ}"
    COMMENT "Generating libbpf skeleton proteus_mirage.skel.h"
    VERBATIM
)

add_custom_target(proteus_mirage_bpf DEPENDS "${PROTEUS_MIRAGE_BPF_OBJ}")
add_custom_target(proteus_mirage_skel DEPENDS "${PROTEUS_MIRAGE_SKEL_H}")
