#!/usr/bin/env bash
# ==============================================================================
# Proteus 14-Point Pre-Flight Environment Verification
# ==============================================================================
# Verifies x86_64 hardware primitives (PKU, CET, VERW/IBPB, hybrid P/LP-E
# topology), Linux 6.8+ kernel interfaces (BPF LSM, BTF, io_uring), and the
# Phase 1-7 build toolchain (LLVM/Clang 18, GCC >= 13, CMake >= 3.28, Ninja,
# bpftool >= 7.0, libbpf, binutils, Python >= 3.10).
#
# Exit codes:
#   0  All required checks passed (warnings, if any, are non-fatal)
#   1  One or more required checks failed
# ==============================================================================

set -uo pipefail

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

if [[ -t 1 ]]; then
    C_GREEN=$'\033[0;32m'
    C_YELLOW=$'\033[0;33m'
    C_RED=$'\033[0;31m'
    C_BOLD=$'\033[1m'
    C_RESET=$'\033[0m'
else
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_BOLD=""
    C_RESET=""
fi

ver_ge() {
    local actual="$1"
    local required="$2"
    awk -v a="$actual" -v b="$required" '
        BEGIN {
            na = split(a, va, ".")
            nb = split(b, vb, ".")
            n = (na > nb) ? na : nb
            for (i = 1; i <= n; i++) {
                xa = (i <= na && va[i] ~ /^[0-9]+$/) ? va[i] + 0 : 0
                xb = (i <= nb && vb[i] ~ /^[0-9]+$/) ? vb[i] + 0 : 0
                if (xa > xb) exit 0
                if (xa < xb) exit 1
            }
            exit 0
        }
    '
}

has_cpu_flag() {
    local flag="$1"
    [[ " ${CPU_FLAGS} " == *" ${flag} "* ]]
}

record_row() {
    local idx="$1"
    local name="$2"
    local status="$3"
    local details="$4"
    local badge=""

    case "$status" in
        PASS)
            PASS_COUNT=$((PASS_COUNT + 1))
            badge="${C_GREEN}[PASS]${C_RESET}"
            ;;
        WARN)
            WARN_COUNT=$((WARN_COUNT + 1))
            badge="${C_YELLOW}[WARN]${C_RESET}"
            ;;
        FAIL)
            FAIL_COUNT=$((FAIL_COUNT + 1))
            badge="${C_RED}[FAIL]${C_RESET}"
            ;;
    esac

    printf "%-3s %-40s %-17s %s\n" "$idx" "$name" "$badge" "$details"
}

CPU_FLAGS=""
if [[ -r /proc/cpuinfo ]]; then
    CPU_FLAGS="$(awk -F: '/^flags[[:space:]]*:/ { sub(/^[[:space:]]+/, "", $2); print $2; exit }' /proc/cpuinfo)"
fi

printf "\n%sProteus Pre-Flight Environment Verification%s\n" "${C_BOLD}" "${C_RESET}"
printf "Host: %s | Kernel: %s | Date: %s\n\n" "$(hostname)" "$(uname -r)" "$(date -Iseconds)"
printf "%-3s %-40s %-8s %s\n" "#" "Check" "Status" "Observed / Details"
printf "%-3s %-40s %-8s %s\n" "---" "----------------------------------------" "------" "--------------------------------------------------"

# 1. x86_64 architecture & Intel PKU (pku, ospke)
arch="$(uname -m)"
has_pku=0; has_ospke=0
has_cpu_flag "pku" && has_pku=1
has_cpu_flag "ospke" && has_ospke=1
if [[ "$arch" == "x86_64" && "$has_pku" -eq 1 && "$has_ospke" -eq 1 ]]; then
    record_row "01" "x86_64 & Intel PKU (pku, ospke)" "PASS" "arch=${arch}, pku=1, ospke=1"
else
    record_row "01" "x86_64 & Intel PKU (pku, ospke)" "FAIL" "arch=${arch}, pku=${has_pku}, ospke=${has_ospke}"
fi

# 2. Intel CET (ibt, user_shstk / shstk)
has_ibt=0; shstk_flag="none"
has_cpu_flag "ibt" && has_ibt=1
if has_cpu_flag "user_shstk"; then
    shstk_flag="user_shstk"
elif has_cpu_flag "shstk"; then
    shstk_flag="shstk"
fi
if [[ "$has_ibt" -eq 1 && "$shstk_flag" != "none" ]]; then
    record_row "02" "Intel CET (ibt, user_shstk/shstk)" "PASS" "ibt=1, ${shstk_flag}=1"
else
    record_row "02" "Intel CET (ibt, user_shstk/shstk)" "FAIL" "ibt=${has_ibt}, shstk=${shstk_flag}"
fi

# 3. Microarchitectural mitigations (md_clear for VERW, ibpb)
has_md_clear=0; has_ibpb=0
has_cpu_flag "md_clear" && has_md_clear=1
has_cpu_flag "ibpb" && has_ibpb=1
if [[ "$has_md_clear" -eq 1 && "$has_ibpb" -eq 1 ]]; then
    record_row "03" "Microarch mitigations (md_clear, ibpb)" "PASS" "md_clear=1 (VERW), ibpb=1"
elif [[ "$has_md_clear" -eq 1 || "$has_ibpb" -eq 1 ]]; then
    record_row "03" "Microarch mitigations (md_clear, ibpb)" "WARN" "partial: md_clear=${has_md_clear}, ibpb=${has_ibpb}"
else
    record_row "03" "Microarch mitigations (md_clear, ibpb)" "FAIL" "md_clear=0, ibpb=0"
fi

# 4. Hybrid P-core / NO_L3 LP E-core topology (/sys/devices/system/cpu/)
if [[ -r /sys/devices/system/cpu/online ]]; then
    online_cpus="$(< /sys/devices/system/cpu/online)"
    pcore_cpus="none"
    ecore_cpus="none"
    [[ -r /sys/devices/cpu_core/cpus ]] && pcore_cpus="$(< /sys/devices/cpu_core/cpus)"
    [[ -r /sys/devices/cpu_atom/cpus ]] && ecore_cpus="$(< /sys/devices/cpu_atom/cpus)"

    l3_count=0
    no_l3_list=()
    for cpu_dir in /sys/devices/system/cpu/cpu[0-9]*; do
        cpu_name="${cpu_dir##*/}"
        if [[ -r "${cpu_dir}/cache/index3/shared_cpu_list" ]]; then
            l3_count=$((l3_count + 1))
        else
            no_l3_list+=("${cpu_name#cpu}")
        fi
    done
    no_l3_str="none"
    if [[ "${#no_l3_list[@]}" -gt 0 ]]; then
        no_l3_str="$(IFS=,; echo "${no_l3_list[*]}")"
    fi

    if [[ "$pcore_cpus" != "none" && "${#no_l3_list[@]}" -gt 0 ]]; then
        record_row "04" "Hybrid P-core / NO_L3 LP E-core topology" "PASS" "online=${online_cpus}, P=${pcore_cpus}, atom=${ecore_cpus}, NO_L3=[${no_l3_str}]"
    else
        record_row "04" "Hybrid P-core / NO_L3 LP E-core topology" "WARN" "online=${online_cpus}, P=${pcore_cpus}, atom=${ecore_cpus}, NO_L3=[${no_l3_str}] (disjoint fallback)"
    fi
else
    record_row "04" "Hybrid P-core / NO_L3 LP E-core topology" "FAIL" "/sys/devices/system/cpu/online unreadable"
fi

# 5. Linux kernel version (>= 6.8)
krel="$(uname -r)"
kver="${krel%%-*}"
if ver_ge "$kver" "6.8"; then
    record_row "05" "Linux kernel version (>= 6.8)" "PASS" "${krel}"
else
    record_row "05" "Linux kernel version (>= 6.8)" "FAIL" "${krel} (< 6.8)"
fi

# 6. Active bpf LSM in /sys/kernel/security/lsm
if [[ -r /sys/kernel/security/lsm ]]; then
    lsm_list="$(< /sys/kernel/security/lsm)"
    if [[ ",${lsm_list}," == *",bpf,"* ]]; then
        record_row "06" "Active bpf LSM (/sys/kernel/security/lsm)" "PASS" "${lsm_list}"
    else
        record_row "06" "Active bpf LSM (/sys/kernel/security/lsm)" "WARN" "bpf missing (${lsm_list}; daemon fallback only)"
    fi
else
    record_row "06" "Active bpf LSM (/sys/kernel/security/lsm)" "FAIL" "/sys/kernel/security/lsm unreadable"
fi

# 7. Kernel BTF availability (/sys/kernel/btf/vmlinux)
if [[ -r /sys/kernel/btf/vmlinux ]]; then
    btf_bytes="$(stat -c %s /sys/kernel/btf/vmlinux 2>/dev/null || echo 0)"
    btf_mb="$(awk -v b="$btf_bytes" 'BEGIN { printf "%.1fM", b / 1048576 }')"
    record_row "07" "Kernel BTF (/sys/kernel/btf/vmlinux)" "PASS" "readable (${btf_mb})"
else
    record_row "07" "Kernel BTF (/sys/kernel/btf/vmlinux)" "FAIL" "/sys/kernel/btf/vmlinux missing or unreadable"
fi

# 8. io_uring availability (/proc/sys/kernel/io_uring_disabled)
if [[ -r /proc/sys/kernel/io_uring_disabled ]]; then
    iouring_val="$(< /proc/sys/kernel/io_uring_disabled)"
    if [[ "$iouring_val" == "0" ]]; then
        record_row "08" "io_uring availability" "PASS" "io_uring_disabled=0 (enabled)"
    elif [[ "$iouring_val" == "1" ]]; then
        record_row "08" "io_uring availability" "WARN" "io_uring_disabled=1 (unprivileged disabled)"
    else
        record_row "08" "io_uring availability" "WARN" "io_uring_disabled=${iouring_val} (pread/pwrite fallback)"
    fi
else
    record_row "08" "io_uring availability" "WARN" "/proc/sys/kernel/io_uring_disabled unreadable (fallback)"
fi

# 9. clang-18 & llvm-18 (llvm-config-18 / opt-18)
clang18_bin="$(command -v clang-18 || true)"
llvmcfg18_bin="$(command -v llvm-config-18 || true)"
opt18_bin="$(command -v opt-18 || true)"
clang18_ver=""
llvm18_ver=""
bpf_target_ok=0
if [[ -n "$clang18_bin" ]]; then
    clang18_ver="$("$clang18_bin" --version 2>/dev/null | head -n1 | sed -E 's/.*version ([0-9]+\.[0-9]+\.[0-9]+).*/\1/')"
    if "$clang18_bin" -target bpf -dM -E - </dev/null >/dev/null 2>&1; then
        bpf_target_ok=1
    fi
fi
if [[ -n "$llvmcfg18_bin" ]]; then
    llvm18_ver="$("$llvmcfg18_bin" --version 2>/dev/null || true)"
fi
if [[ -n "$clang18_bin" && -n "$llvmcfg18_bin" && -n "$opt18_bin" && "$llvm18_ver" == 18.* && "$bpf_target_ok" -eq 1 ]]; then
    record_row "09" "clang-18 & llvm-18 (llvm-config-18, opt-18)" "PASS" "clang=${clang18_ver} (-target bpf ok), llvm=${llvm18_ver}"
else
    record_row "09" "clang-18 & llvm-18 (llvm-config-18, opt-18)" "FAIL" "clang-18=${clang18_bin:-missing}, llvm-config-18=${llvm18_ver:-missing}, opt-18=${opt18_bin:-missing}, bpf_target=${bpf_target_ok}"
fi

# 10. gcc (>= 13)
gcc_bin="$(command -v gcc || true)"
if [[ -n "$gcc_bin" ]]; then
    gcc_ver="$("$gcc_bin" -dumpfullversion -dumpversion 2>/dev/null || true)"
    if ver_ge "$gcc_ver" "13"; then
        record_row "10" "gcc (>= 13)" "PASS" "gcc ${gcc_ver}"
    else
        record_row "10" "gcc (>= 13)" "FAIL" "gcc ${gcc_ver} (< 13)"
    fi
else
    record_row "10" "gcc (>= 13)" "FAIL" "gcc not found"
fi

# 11. cmake (>= 3.28) & ninja
cmake_bin="$(command -v cmake || true)"
ninja_bin="$(command -v ninja || true)"
cmake_ver=""
ninja_ver=""
if [[ -n "$cmake_bin" ]]; then
    cmake_ver="$("$cmake_bin" --version 2>/dev/null | head -n1 | awk '{print $3}')"
fi
if [[ -n "$ninja_bin" ]]; then
    ninja_ver="$("$ninja_bin" --version 2>/dev/null | head -n1)"
fi
if [[ -n "$cmake_bin" && -n "$ninja_bin" ]] && ver_ge "$cmake_ver" "3.28"; then
    record_row "11" "cmake (>= 3.28) & ninja" "PASS" "cmake ${cmake_ver}, ninja ${ninja_ver}"
else
    record_row "11" "cmake (>= 3.28) & ninja" "FAIL" "cmake=${cmake_ver:-missing}, ninja=${ninja_ver:-missing}"
fi

# 12. bpftool (>= 7.0) & libbpf headers/library
bpftool_bin="$(command -v bpftool || true)"
bpftool_ver=""
if [[ -n "$bpftool_bin" ]]; then
    bpftool_ver="$("$bpftool_bin" version 2>/dev/null | head -n1 | sed -nE 's/.*v([0-9]+\.[0-9]+(\.[0-9]+)?).*/\1/p')"
fi
libbpf_hdr=""
for d in /usr/include /usr/local/include; do
    if [[ -f "${d}/bpf/libbpf.h" ]]; then
        libbpf_hdr="${d}/bpf/libbpf.h"
        break
    fi
done
libbpf_ver="$(pkg-config --modversion libbpf 2>/dev/null || true)"
libbpf_lib_ok=0
if [[ -n "$libbpf_ver" ]] || ldconfig -p 2>/dev/null | grep -q 'libbpf\.so'; then
    libbpf_lib_ok=1
fi
if [[ -n "$bpftool_bin" && -n "$bpftool_ver" && -n "$libbpf_hdr" && "$libbpf_lib_ok" -eq 1 ]] && ver_ge "$bpftool_ver" "7.0"; then
    record_row "12" "bpftool (>= 7.0) & libbpf" "PASS" "bpftool v${bpftool_ver}, libbpf ${libbpf_ver:-present} (${libbpf_hdr})"
else
    record_row "12" "bpftool (>= 7.0) & libbpf" "FAIL" "bpftool=${bpftool_ver:-missing}, hdr=${libbpf_hdr:-missing}, lib=${libbpf_lib_ok}"
fi

# 13. readelf & objdump (binutils)
readelf_bin="$(command -v readelf || true)"
objdump_bin="$(command -v objdump || true)"
if [[ -n "$readelf_bin" && -n "$objdump_bin" ]]; then
    binutils_ver="$("$readelf_bin" --version 2>/dev/null | head -n1 | awk '{print $NF}')"
    record_row "13" "readelf & objdump (binutils)" "PASS" "binutils ${binutils_ver} (readelf, objdump)"
else
    record_row "13" "readelf & objdump (binutils)" "FAIL" "readelf=${readelf_bin:-missing}, objdump=${objdump_bin:-missing}"
fi

# 14. python3 (>= 3.10)
py3_bin="$(command -v python3 || true)"
if [[ -n "$py3_bin" ]]; then
    py3_ver="$("$py3_bin" --version 2>/dev/null | awk '{print $2}')"
    if ver_ge "$py3_ver" "3.10"; then
        record_row "14" "python3 (>= 3.10)" "PASS" "python3 ${py3_ver}"
    else
        record_row "14" "python3 (>= 3.10)" "FAIL" "python3 ${py3_ver} (< 3.10)"
    fi
else
    record_row "14" "python3 (>= 3.10)" "FAIL" "python3 not found"
fi

printf "\nSummary: PASS=%d | WARN=%d | FAIL=%d (Total=14)\n" "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
if [[ "$FAIL_COUNT" -eq 0 ]]; then
    printf "Result: %sENVIRONMENT READY%s (exit 0)\n\n" "${C_GREEN}" "${C_RESET}"
    exit 0
else
    printf "Result: %sENVIRONMENT CHECK FAILED%s (exit 1)\n\n" "${C_RED}" "${C_RESET}"
    exit 1
fi
