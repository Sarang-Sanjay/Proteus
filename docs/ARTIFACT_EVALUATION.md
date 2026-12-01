# Proteus Artifact Evaluation (AE) Guide

This guide provides step-by-step instructions to reproduce all functional, security, and performance claims for **Proteus** across x86_64 hardware primitives, LLVM 18 compiler passes, Linux `6.8+` CO-RE BPF LSM, `io_uring` convergence, binary hardening, and deterministic forensic replay.

---

## 1. Hardware & Kernel Pre-Flight Verification

Run the 14-point diagnostic script ([verify_environment.sh](../scripts/verify_environment.sh)) from the repository root:

```bash
bash scripts/verify_environment.sh
```

Expected output on a fully equipped host (`PASS=14 | WARN=0 | FAIL=0`, exit `0`):
- **Hardware:** `x86_64` with `pku`, `ospke`, `ibt`, `user_shstk` (or `shstk`), `md_clear` (`VERW`), `ibpb`, and hybrid P-core / `NO_L3` LP E-core topology (`cpu_core` + `cpu_atom`).
- **Kernel:** Linux `>= 6.8`, active `bpf` in `/sys/kernel/security/lsm`, readable `/sys/kernel/btf/vmlinux`, and `/proc/sys/kernel/io_uring_disabled` (`0`).
- **Toolchain:** `clang-18` (with `-target bpf`), `llvm-config-18`, `opt-18`, `gcc >= 13`, `cmake >= 3.28`, `ninja`, `bpftool >= 7.0`, `libbpf`, `readelf`/`objdump`, and `python3 >= 3.10`.

> **VM / Container / Unprivileged Sandbox Notes:**
> - Without `CAP_BPF` / `CAP_SYS_ADMIN`, [proteus_daemon.c](../src/daemon/proteus_daemon.c) automatically enters **User-Space Mirage Fallback Mode** (`bpf_attached=false`), keeping all Ghost Queue, SipHash-2-4 MAC, and PMU Immune Trigger tests runnable in unprivileged `ctest`.
> - If `io_uring_setup(2)` returns `ENOSYS` or `EPERM` under seccomp, [convergence_oracle.c](../src/runtime/convergence_oracle.c) automatically sets `iouring_fallback=true` and executes deterministic `pread`/`pwrite` fallback.

---

## 2. Build Matrix & CTest Verification

All presets are defined in [CMakePresets.json](../CMakePresets.json) and [CMakeLists.txt](../CMakeLists.txt).

### 2.1 Default (`RelWithDebInfo`) & Debug (`-O0 -g3`) Presets

```bash
cmake --preset default && cmake --build build
ctest --test-dir build --output-on-failure

cmake --preset debug && cmake --build build-debug
ctest --test-dir build-debug --output-on-failure
```

Expected: `100% tests passed, 0 tests failed out of 7` (`phase1_pkru` through `phase7_convergence`).

### 2.2 Clang 18 `ASan + UBSan + LSan` Build

```bash
cmake -S . -B /tmp/proteus-asan -G Ninja \
  -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" \
  -DPROTEUS_BUILD_COMPILER=ON -DPROTEUS_BUILD_BPF=ON
cmake --build /tmp/proteus-asan
ASAN_OPTIONS=allow_user_segv_handler=1:detect_leaks=1 \
  UBSAN_OPTIONS=print_stacktrace=1 \
  ctest --test-dir /tmp/proteus-asan --output-on-failure
```

- **Why `ASAN_OPTIONS=allow_user_segv_handler=1:detect_leaks=1`:** Proteus tests intentionally trigger hardware `SEGV_PKUERR` (`PKEY 1` sealing proof) and `memfd_create` CoW `SIGSEGV` traps handled by user-space signal handlers; `allow_user_segv_handler=1` prevents ASan from intercepting those expected hardware faults, while `detect_leaks=1` verifies zero memory leaks.

### 2.3 Clang 18 `TSan` Build

```bash
cmake -S . -B /tmp/proteus-tsan -G Ninja \
  -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="-O2 -g -fsanitize=thread" \
  -DCMAKE_CXX_FLAGS="-O2 -g -fsanitize=thread" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=thread" \
  -DPROTEUS_BUILD_COMPILER=ON -DPROTEUS_BUILD_BPF=ON
cmake --build /tmp/proteus-tsan
TSAN_OPTIONS=report_signal_unsafe=0 \
  ctest --test-dir /tmp/proteus-tsan -R "phase(3_rotation|4_cow|5_taint|6_mirage|7_convergence)" --output-on-failure
```

- **Why `TSAN_OPTIONS=report_signal_unsafe=0`:** Suppresses TSan's async-signal-unsafe warning on diagnostic/lock-free state inspection inside hardware `SIGSEGV` / `SIGUSR1` handlers during concurrent `vpkey` and rotation stress tests (`5/5` pass with `0` data races).

### 2.4 Feature-Flag Build Matrix

```bash
# Runtime-only (no LLVM pass, no BPF daemon) -> 1/1 CTest (phase1_pkru)
cmake -S . -B /tmp/proteus-min -G Ninja -DPROTEUS_BUILD_COMPILER=OFF -DPROTEUS_BUILD_BPF=OFF

# Compiler-only (no BPF daemon) -> 5/5 CTest (phase1..phase5)
cmake -S . -B /tmp/proteus-comp -G Ninja -DPROTEUS_BUILD_COMPILER=ON -DPROTEUS_BUILD_BPF=OFF

# Full stack with PROTEUS_TRACE disabled -> 7/7 CTest
cmake -S . -B /tmp/proteus-notrace -G Ninja -DPROTEUS_BUILD_COMPILER=ON -DPROTEUS_BUILD_BPF=ON -DPROTEUS_TRACE_ENABLED=OFF
```

---

## 3. Automated Benchmark & Telemetry Harness

Run [run_ae_benchmarks.py](../eval/run_ae_benchmarks.py) to execute all 7 test suites, `proteus_zero_crash_srv --requests 1000`, `gadget_scrubber --verify --json` across all 10 executables, and end-to-end forensic capsule replay, writing [results_summary.json](../eval/results_summary.json):

```bash
python3 eval/run_ae_benchmarks.py --build-dir build --requests 1000 --json-out eval/results_summary.json
```

### Expected Latency & Throughput Bounds (Baseline Reference)

| Subsystem / Metric | Reference `p50` | Reference `p95` / `p99` | Source Suite |
| :--- | ---: | ---: | :--- |
| Morphed Dispatch | ~98 ns | ~103 / ~104 ns | `test_phase3_rotation` |
| Variant Rotation | ~185 ns | ~188 / ~189 ns | `test_phase3_rotation` |
| `VERW` (`md_clear`) Scrub | ~2,410 ns | ~2,650 / ~2,653 ns | `test_phase3_rotation` |
| Hardware Timeline Fork | ~4,036 ns | ~5,391 / ~5,876 ns | `test_phase4_cow` |
| OS `fork()` Baseline | ~627,728 ns | ~1,244,910 / ~1,298,120 ns | `test_phase4_cow` |
| CoW Memory Saved | 99.22% | `2/256` pages promoted | `test_phase4_cow` |
| Timeline Evaporate | ~5,883 ns | ~6,600 / ~9,805 ns | `test_phase4_cow` |
| PDG Bulk `memcpy` Speedup | ~114.19x | vs bytewise taint copy | `test_phase5_taint` |
| CET Sanitize Gate | ~3,133 ns | ~6,250 / ~24,767 ns | `test_phase5_taint` |
| SipHash-2-4 `kernel_nonce` MAC | ~126 ns | ~241 / ~511 ns | `test_phase5_taint` |
| Ghost Ring Emit | ~192 ns | ~282 / ~452 ns | `test_phase6_mirage` |
| PMU Adaptive Collapse | ~79 ns | ~85 / ~182 ns | `test_phase6_mirage` |
| Clean 4-Gate Convergence | ~4,922 ns | ~6,681 / ~50,813 ns | `test_phase7_convergence` |
| `io_uring` / Fallback Batch | ~6,134 ns | ~9,244 / ~35,140 ns | `test_phase7_convergence` |
| Quarantine + Evaporate | ~28,067 ns | ~31,557 / ~448,331 ns | `test_phase7_convergence` |
| Forensic Capsule Verify | ~9,622 ns | ~10,308 ns (`p95`) | `test_phase7_convergence` |

---

## 4. Privileged Live Kernel BPF LSM & Native `io_uring` Verification

On a host with `bpf` LSM active and `CAP_BPF` / `CAP_SYS_ADMIN` (via `sudo`), run:

```bash
sudo ./build/tests/test_phase6_mirage
sudo ./build/tests/test_phase7_convergence
sudo ./build/tests/proteus_zero_crash_srv --requests 1000
```

Expected live-kernel indicators:
- `test_phase6_mirage`: `"bpf_attached":true` in `[TELEMETRY]`, `lsm/bprm_check_security` / `file_open` / `socket_connect` / `socket_sendmsg` enforcing `-EPERM`.
- `test_phase7_convergence`: `"iouring_fallback":false` (native `io_uring_setup` + `io_uring_enter` path active when `io_uring_disabled=0`).
- `proteus_zero_crash_srv --requests 1000`: `[zero_crash_srv] committed=750 quarantined=250 downtime_ms=0`.

---

## 5. Binary Hardening, Intel CET, & `gadget_scrubber` Verification

Verify ELF hardening (`NOW PIE`, `GNU_RELRO` + `BIND_NOW`, `GNU_STACK RW`, `IBT, SHSTK`, `__stack_chk_fail`) and `WRPKRU+LFENCE` / `0 XRSTOR` invariants across all 10 built executables (and `strip --strip-all` copies):

```bash
for bin in \
  build/tests/test_phase1_pkru build/tests/test_phase2_morph \
  build/tests/test_phase3_rotation build/tests/test_phase4_cow \
  build/tests/test_phase5_taint build/tests/test_phase6_mirage \
  build/tests/test_phase7_convergence build/tests/proteus_zero_crash_srv \
  build/src/tools/proteus_replay build/src/daemon/proteus_daemon; do
  ./build/src/tools/gadget_scrubber --verify --json "$bin"
  readelf -h -lW -d -n "$bin" | grep -E "Type:|GNU_STACK|GNU_RELRO|BIND_NOW|IBT|SHSTK"
done
```

Expected: Every binary reports `"wrpkru_unfenced":0`, `"wrpkru_unauthorized":0`, `"xrstor_total":0`, `"pass":true`, `DYN (Position-Independent Executable file)`, `GNU_RELRO`, `BIND_NOW`, `GNU_STACK` (`RW`), and `IBT, SHSTK` properties.

---

## 6. Offline Forensic Capsule Inspection & Deterministic Replay

Generate a `.proteus_replay` forensic capsule from a quarantined exploit timeline in [proteus_zero_crash_srv.c](../tests/proteus_zero_crash_srv.c) and inspect/verify/replay it with [proteus_replay.c](../src/tools/proteus_replay.c):

```bash
./build/tests/proteus_zero_crash_srv --requests 16 --capsule /tmp/ae_sample.proteus_replay
./build/src/tools/proteus_replay --inspect /tmp/ae_sample.proteus_replay
./build/src/tools/proteus_replay --verify-mac /tmp/ae_sample.proteus_replay
./build/src/tools/proteus_replay --replay /tmp/ae_sample.proteus_replay --json
rm -f /tmp/ae_sample.proteus_replay
```

Expected `--replay --json` output:
```json
{"timeline_id":4,"kernel_nonce":"0x...","active_variant_id":0,"gate_verdict":"QUARANTINED_TAINT","dirty_page_count":0,"provenance_count":3,"event_count":0,"mac_status":"CTX_KEY_REQUIRED","replayed":true,"replay_verdict":"QUARANTINED_TAINT","deterministic":true}
```
