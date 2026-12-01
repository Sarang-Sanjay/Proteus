<div align="center">

# Proteus: Hardware-Enforced Self-Mutating Multiverse Execution Engine for x86_64 Linux

[![CI](https://img.shields.io/badge/Proteus%20CI-passing-brightgreen?logo=github)](https://github.com/Sarang-Sanjay/Proteus/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![LLVM: 18.1.3](https://img.shields.io/badge/LLVM-18.1.3-blueviolet.svg)](cmake/FindLLVM18.cmake)
[![Hardware: Intel PKU + CET](https://img.shields.io/badge/Hardware-Intel%20PKU%20%2B%20CET-0071c5.svg)](include/proteus/pkru_cet.h)
[![Kernel: Linux 6.8+ CO-RE BPF LSM](https://img.shields.io/badge/Kernel-Linux%206.8%2B%20CO--RE%20BPF%20LSM-orange.svg)](src/bpf/proteus_mirage.bpf.c)
[![I/O: Batched io_uring](https://img.shields.io/badge/I%2FO-Batched%20io__uring-brightgreen.svg)](src/runtime/convergence_oracle.c)
[![CTest: 7/7 Pass + ASan + TSan](https://img.shields.io/badge/CTest-7%2F7%20Pass%20%2B%20ASan%20%2B%20TSan-success.svg)](eval/results_summary.json)

**Proteus** is a hardware-enforced, self-mutating multiverse execution engine for `x86_64` Linux (`6.8+`). Instead of terminating compromised processes with crash-based defenses (`SIGSEGV`), Proteus traps untrusted execution inside a taint-triggered, Copy-on-Write **Shadow Reality (`PKEY 1`)** whose machine code **continuously mutates mid-flight (`5000 µs` -> `100 µs` under probe)** via live `WRPKRU+LFENCE` and Intel CET rotations, while **Linux CO-RE BPF LSM** hooks divert external side effects into an in-memory **Ghost Commit Queue**. Clean timelines merge atomically into **Canonical Reality (`PKEY 0`)** via batched `io_uring`; exploit timelines evaporate instantaneously with **0 ms server downtime**, **114.19x** PDG taint acceleration, and deterministic offline **`.proteus_replay`** forensic capsules.

[Architecture](#3-6-layer-multiverse-defense-in-depth-architecture) · [Security Matrix](#2-controlled-adversarial--exploit-neutralization-matrix) · [Benchmarks](#4-empirical-performance--comparative-evaluation) · [Quickstart](#5-quickstart-zero-crash-server-demo--forensic-replay-walkthrough) · [Threat Model](docs/THREAT_MODEL.md)

</div>

---

## 1. Why Proteus? (Static Layouts & Crash DoS vs. Multiverse Execution)

Modern server software suffers from two structural vulnerabilities:

1. **Static Memory & Code Layouts:** Once a binary is loaded, stack frame offsets and callee-saved register allocations remain frozen for the lifetime of the process. Memory disclosures allow attackers to reliably chain ROP/JOP/COP gadgets.
2. **Crash-Based Self-Inflicted DoS:** Traditional hardware/compiler defenses (Intel CET, Clang CFI, sanitizers) respond to corruption by aborting the process (`SIGSEGV` / `SIGABRT`), turning every exploit probe into a server availability outage.

**Proteus resolves both simultaneously:**
- **Mid-Flight Polymorphism:** Ahead-of-time LLVM 18 compilation ([ProteusPass.cpp](src/compiler/ProteusPass.cpp)) clones `proteus_morph` functions into 4 variants (`__proteus_v0..v3`) with shifted stack frames (`0/16/32/64B`) and diversified callee-saved registers, rotated live through 64-byte aligned `ENDBR64 + INT3` W^X trampolines.
- **Zero-Crash Containment & Evaporation:** Untrusted requests fork into hardware-sealed `PKEY 1` timelines (`4036 ns` p50 vs `627728 ns` p50 OS `fork()`). Compromised timelines fail the 4-Gate Convergence Oracle and evaporate via `explicit_bzero()` + `VERW` (`md_clear`) scrub, keeping Canonical Reality (`PKEY 0`) serving at **0 ms downtime**.

---

## 2. Controlled Adversarial & Exploit Neutralization Matrix

| Attack Vector | Layer | Hardware / Kernel Mechanism | Outcome |
| :--- | :---: | :--- | :--- |
| **Unauthorized `PKEY 1` Probing** | L1 | `PKRU=0x5555555c` (`AD\|WD`), `WRPKRU+LFENCE`, `pthread_atfork` child-seal | `SEGV_PKUERR` trapped; **0 ms downtime** |
| **ROP / JOP / COP Gadget Harvesting** | L2 | 4-variant shifted stack frames (`0/16/32/64B`), `ENDBR64+INT3` W^X rotation (`100 µs`), CET `IBT+SHSTK` | Gadget offsets invalidated mid-flight |
| **Spectre-v1 / `SelectInst` Pointer Forgery** | L2 | `LFENCE` + `0x00007FFFFFFFFFFF` masking on `Load`/`Store`/`Atomic`/`PHI`/`Select` | Speculative OOB pointers clamped |
| **Branch Target Reuse (BTR) Probing** | L2 | `prctl(PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE)` + `LFENCE` per rotation | Cross-variant BTB poisoning blocked |
| **SMT / L3 Cache Side-Channels** | L3 | P-core (`0–3`) vs `NO_L3` LP E-core (`4–7`) air-gap, SMT exclusion, `VERW` scrub | Zero shared L3/SMT leakage |
| **Unsanitized SQLi / CmdInjection / PathTraversal** | L0 | Byte-level `PKEY 1` taint, PDG summaries, `ENDBR64` `__proteus_sanitize()`, Gate 2 | Quarantined at sink (`QUARANTINED_TAINT`) |
| **`execve` RCE, File Write, & Net Exfiltration** | L4 | CO-RE BPF LSM (`bprm_check_security`, `file_open`, `socket_connect`, `socket_sendmsg`) + `fork` inherit | Kernel `-EPERM` + Ghost Queue capture |
| **SipHash-2-4 `kernel_nonce` MAC Forgery / Replay** | L0 / L5 | Constant-time SipHash-2-4 + 256-entry `(kernel_nonce, seq)` replay cache | Rejected at Gate 3 (`QUARANTINED_MAC`) |
| **TOCTOU CoW Commit Races** | L1 / L5 | Gate 1 optimistic `base_version` validation against 1024-slot page-version table | Conflicting timeline evaporated (`QUARANTINED_CONFLICT`) |
| **SROP `rt_sigreturn` `PKRU` Overwrite** | L4 | `PKEY 0` `sigaltstack`, async deferral, XSAVE `FP_XSTATE_MAGIC1` + `PKEY 0` RW check | Forged `ucontext_t` rejected (`PROTEUS_ERR_INVALID`) |
| **Wild `WRPKRU` / `XRSTOR` Gadgets** | L2 | `gadget_scrubber --verify` enforces `.proteus_authorized_wrpkru` + `0` `XRSTOR` bytes | Build-time verification (`598/598` clean) |

---

## 3. 6-Layer Multiverse Defense-in-Depth Architecture

```mermaid
flowchart TD
    REQ["Untrusted Request / Payload"] --> L0["Layer 0: Causalis Engine<br/>(PKEY 1 Taint Shadow, PDG Summaries, SipHash-2-4 Nonce)"]
    L0 --> L1["Layer 1: Hardware Timeline Forking<br/>(PKEY 0 vs PKEY 1, WRPKRU+LFENCE, Lazy CoW, 64-vPKEY LRU)"]
    L1 --> L2["Layer 2: Polymorphic Code Engine<br/>(ProteusPass v0..v3, 64B ENDBR64+INT3 Rotation, GadgetScrubber)"]
    L1 --> L3["Layer 3: PMU Immune & SMT/L3 Air-Gap<br/>(P-Cores 0-3 vs NO_L3 LP E-Cores 4-7, VERW, perf_event EWMA)"]
    L1 --> L4["Layer 4: Syscall Mirage & Signal Guard<br/>(PKEY 0 sigaltstack + Linux 6.8+ CO-RE BPF LSM Ghost Ring)"]
    L2 --> L5["Layer 5: Wavefunction Collapse Oracle<br/>(4-Gate Commit / Quarantine & .proteus_replay Capsule)"]
    L3 --> L5
    L4 --> L5
    L5 -->|"Gates 1-4 Pass"| COMMIT["Atomic PKEY 1 -> PKEY 0 Merge<br/>+ Batched io_uring Flush"]
    L5 -->|"Gate / Mirage Fail"| QUAR["Instant Evaporation (explicit_bzero + VERW)<br/>+ QUARANTINE PID + .proteus_replay (0 ms Downtime)"]
```

```text
  Canonical Reality (PKEY 0, P-Cores 0-3, 12M L3)       Shadow Reality (PKEY 1, NO_L3 LP E-Cores 4-7)
 +-----------------------------------------------+     +-----------------------------------------------+
 | Canonical Heap / Globals / PKEY 0 sigaltstack |<--->| Lazy CoW 4KiB Pages + 1B/1B Taint Shadow Map  |
 | Optimistic Page-Version Table (1024 slots)    |     | WRPKRU+LFENCE Windows (0x55555550->0x5555555c)|
 +-----------------------------------------------+     +-----------------------------------------------+
                         ^                                                     |
                         | Gate 4: Batched io_uring Commit                     v Syscall Mirage (-EPERM / Divert)
                         +-------------------[ 4-Gate Oracle ]<----[ BPF LSM Ghost Ring (128B events) ]
                                                    |
                                                    +--> Fail: explicit_bzero + VERW + .proteus_replay
```

| Layer | Subsystem | Primary Files |
| :---: | :--- | :--- |
| **0** | Causalis Taint & SipHash-2-4 Provenance | [causal_taint.h](include/proteus/causal_taint.h), [causal_taint.c](src/runtime/causal_taint.c), [PDGSummarizer.cpp](src/compiler/PDGSummarizer.cpp), [TaintInstrumenter.cpp](src/compiler/TaintInstrumenter.cpp) |
| **1** | Hardware Timeline Forking & MPK/CET | [proteus_abi.h](include/proteus/proteus_abi.h), [pkru_cet.h](include/proteus/pkru_cet.h), [pkru_cet_core.c](src/runtime/pkru_cet_core.c), [timeline.h](include/proteus/timeline.h), [timeline_fork.c](src/runtime/timeline_fork.c) |
| **2** | Polymorphic Code Engine & Scrubber | [morph.h](include/proteus/morph.h), [morph_registry.c](src/runtime/morph_registry.c), [morph_engine.c](src/runtime/morph_engine.c), [ProteusPass.cpp](src/compiler/ProteusPass.cpp), [SpeculationFences.cpp](src/compiler/SpeculationFences.cpp), [gadget_scrubber.cpp](src/tools/gadget_scrubber.cpp) |
| **3** | SMT/L3 Air-Gap & PMU Immune Trigger | [smt_airgap.h](include/proteus/smt_airgap.h), [smt_airgap.c](src/runtime/smt_airgap.c), [pmu_telemetry_types.h](include/proteus/uapi/pmu_telemetry_types.h), [pmu_immune.c](src/daemon/pmu_immune.c) |
| **4** | Signal Guard & CO-RE BPF LSM Mirage | [signal_guard.h](include/proteus/signal_guard.h), [signal_guard.c](src/runtime/signal_guard.c), [bpf_mirage_types.h](include/proteus/uapi/bpf_mirage_types.h), [proteus_mirage.bpf.c](src/bpf/proteus_mirage.bpf.c), [proteus_daemon.c](src/daemon/proteus_daemon.c) |
| **5** | Wavefunction Collapse & Forensic Replay | [convergence.h](include/proteus/convergence.h), [convergence_oracle.c](src/runtime/convergence_oracle.c), [proteus_replay.c](src/tools/proteus_replay.c), [proteus_zero_crash_srv.c](tests/proteus_zero_crash_srv.c) |

---

## 4. Empirical Performance & Comparative Evaluation

### Analytical Performance & Availability Model

$$
\Delta_{\text{collapse}} = T_{\text{Gate1 (CoW)}} + T_{\text{Gate2 (Causalis/Mirage)}} + T_{\text{Gate3 (SipHash-2-4)}} + T_{\text{Gate4 (io-uring / Evaporate)}}
$$

$$
S_{\text{PDG}} = \frac{T_{\text{bytewise taint 4K}}}{T_{\text{PDG bulk 4K}}}, \qquad A_{\text{availability}} = \frac{T_{\text{total}} - T_{\text{downtime}}}{T_{\text{total}}} = 100\% \quad (T_{\text{downtime}} = 0\text{ ms})
$$

### Measured Baseline Telemetry ([eval/results_summary.json](eval/results_summary.json))

| Metric / Operation | `p50` | `p95` | `p99` | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Morphed Variant Dispatch** (`ENDBR64` trampoline) | `98 ns` | `103 ns` | `104 ns` | `31.75M` calls/s at `100 µs` rotation |
| **Live Variant Rotation** (`v0..v3`) | `185 ns` | `188 ns` | `189 ns` | Lock-free atomic pointer swap |
| **`VERW` (`md_clear`) Buffer Scrub** | `2,410 ns` | `2,650 ns` | `2,653 ns` | Microarchitectural buffer clear |
| **Hardware Timeline Fork** (`PKEY 1`) | `4,036 ns` | `5,391 ns` | `5,876 ns` | **155.5x** faster than OS `fork()` (`627,728 ns` p50) |
| **CoW Memory Saved** (256-page working set) | `99.22%` | — | — | Only `2/256` dirty pages promoted |
| **Timeline Evaporation** (`explicit_bzero` + `VERW`) | `5,883 ns` | `6,600 ns` | `9,805 ns` | Zero-leakage rollback |
| **PDG Bulk `memcpy` 4 KiB Speedup ($S_{\text{PDG}}$)** | `114.19x` | — | — | `4,314 ns` PDG vs `492,595 ns` bytewise |
| **CET `__proteus_sanitize()` Gate** | `3,133 ns` | `6,250 ns` | `24,767 ns` | `ENDBR64` + provenance log |
| **SipHash-2-4 `kernel_nonce` MAC** | `126 ns` | `241 ns` | `511 ns` | Constant-time 64-bit MAC |
| **BPF Ghost Ring Emit / PMU Collapse** | `192 ns` / `79 ns` | `282 ns` / `85 ns` | `452 ns` / `182 ns` | Non-blocking ring + EWMA trigger |
| **Clean 4-Gate Convergence ($\Delta_{\text{collapse}}$)** | `4,922 ns` | `6,681 ns` | `50,813 ns` | Includes `6,134 ns` p50 batched I/O |
| **Quarantine + Evaporate + Capsule** | `28,067 ns` | `31,557 ns` | `448,331 ns` | `9,622 ns` p50 capsule verification |
| **Zero-Crash Server (`--requests 1000`)** | **0 ms downtime** | — | — | `committed=750`, `quarantined=250` |
| **Gadget Scrubber (`10/10` Binaries)** | **598 / 598 PASS** | — | — | `0` unfenced/unauthorized `WRPKRU`, `0` `XRSTOR` |

### Comparative Positioning

| Capability | Intel CET Alone | Clang CFI | Seccomp-BPF | WebAssembly (Wasmtime) | Static PKU Compartments | **Proteus** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Mid-Flight Code/Stack Mutation** | No | No | No | No | No | **Yes (`100 µs`)** |
| **Zero-Crash Exploit Survival** | No (`SIGSEGV`) | No (`SIGILL`) | No (`SIGSYS`) | Trap/Restart | Manual | **Yes (`0 ms` downtime)** |
| **Byte-Level Data-Flow Taint + PDG** | No | No | No | No | No | **Yes (`114.19x` PDG)** |
| **Kernel Syscall Mirage (`BPF LSM`)** | No | No | Static Filter | Hostcall Sandbox | No | **Yes (Ghost Queue)** |
| **SMT / `NO_L3` Core Air-Gap + `VERW`** | No | No | No | No | No | **Yes** |
| **Deterministic Forensic Replay** | No | No | No | No | No | **Yes (`.proteus_replay`)** |

---

## 5. Quickstart, Zero-Crash Server Demo, & Forensic Replay Walkthrough

### Minimal C Integration

```c
PROTEUS_MORPH_ATTR
static proteus_status_t handle_request(proteus_timeline_mgr_t *mgr,
    proteus_causal_ctx_t *ctx, proteus_convergence_oracle_t *oracle,
    const char *req, size_t len, int out_fd) {
    proteus_timeline_t tl;
    proteus_convergence_report_t rep;
    proteus_timeline_fork(mgr, &tl);                                  // Fork into PKEY 1 CoW timeline
    proteus_causal_mark_taint(ctx, req, len, PROTEUS_TAINT_UNTRUSTED);
    __proteus_sanitize(ctx, req, len, san_id, tl.timeline_id, 0U);    // CET-guarded declassification
    proteus_convergence_stage_io(oracle, PROTEUS_IO_OP_WRITE_FD, out_fd,
        (void *)req, len, 0ULL, PROTEUS_SINK_SQL, true);
    return proteus_convergence_evaluate(oracle, &tl, &rep, NULL);     // 4-gate io_uring commit or evaporate
}
```

### Build, Demo, & Forensic Replay

```bash
# 1. Verify hardware (PKU, CET, VERW, hybrid P/LP-E), kernel (6.8+, BPF LSM, BTF), and toolchain
bash scripts/verify_environment.sh

# 2. Configure, build, and run all 7 CTest suites
cmake --preset default && cmake --build --preset default
ctest --test-dir build --output-on-failure

# 3. Run the 1,000-request Zero-Crash Multiverse Server and capture a forensic capsule
./build/tests/proteus_zero_crash_srv --requests 1000 --capsule /tmp/proteus_demo.proteus_replay

# 4. Inspect and deterministically replay the quarantined exploit timeline
./build/src/tools/proteus_replay --inspect /tmp/proteus_demo.proteus_replay
./build/src/tools/proteus_replay --replay /tmp/proteus_demo.proteus_replay --json
rm -f /tmp/proteus_demo.proteus_replay

# 5. Verify WRPKRU+LFENCE and zero XRSTOR gadgets across binaries
./build/src/tools/gadget_scrubber --verify --json ./build/tests/proteus_zero_crash_srv

# 6. Reproduce full Artifact Evaluation summary & JSON telemetry
python3 eval/run_ae_benchmarks.py
```

Sample `proteus_replay --replay --json` output:
```json
{
  "timeline_id": 4,
  "kernel_nonce": "0xa55b49a0071d9329",
  "active_variant_id": 0,
  "gate_verdict": "QUARANTINED_TAINT",
  "dirty_page_count": 0,
  "provenance_count": 3,
  "event_count": 0,
  "mac_status": "CTX_KEY_REQUIRED",
  "replayed": true,
  "replay_verdict": "QUARANTINED_TAINT",
  "deterministic": true
}
```

---

## 6. Repository Layout, Documentation, & License

- **Architecture & Internals:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Threat Model & Invariants:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Artifact Evaluation Guide:** [docs/ARTIFACT_EVALUATION.md](docs/ARTIFACT_EVALUATION.md)
- **Security Policy & TCB Boundaries:** [SECURITY.md](SECURITY.md)
- **Academic Citation Metadata:** [CITATION.cff](CITATION.cff)
- **Pre-Flight Script & AE Harness:** [scripts/verify_environment.sh](scripts/verify_environment.sh), [eval/run_ae_benchmarks.py](eval/run_ae_benchmarks.py), [eval/results_summary.json](eval/results_summary.json)
- **Build Configuration:** [CMakeLists.txt](CMakeLists.txt), [CMakePresets.json](CMakePresets.json), [cmake/HardeningFlags.cmake](cmake/HardeningFlags.cmake)
- **License:** Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)).
