# Proteus System Architecture

**Proteus** is a hardware-enforced, self-mutating multiverse execution engine for `x86_64` Linux (`6.8+`). It eliminates static memory/code disclosures and crash-based self-inflicted Denial-of-Service (`SIGSEGV`) by executing untrusted inputs inside a taint-triggered, Copy-on-Write **Shadow Reality (`PKEY 1`)** whose machine code continuously mutates mid-flight while **Linux BPF LSM** hooks divert external side effects into an in-memory **Ghost Commit Queue**. Clean timelines merge atomically into **Canonical Reality (`PKEY 0`)** via batched `io_uring`; compromised timelines evaporate instantaneously with **0 ms server downtime**.

---

## 1. End-to-End 6-Layer Architecture

```mermaid
flowchart TD
    IN["Untrusted Input (Socket / File / Payload)"] --> L0["Layer 0: Causalis Engine<br/>(Byte-level PKEY 1 Taint & SipHash-2-4 Nonce)"]
    L0 --> L1["Layer 1: Hardware Timeline Forking<br/>(PKEY 0 vs PKEY 1, WRPKRU+LFENCE, Lazy CoW, 64-vPKEY LRU)"]
    L1 --> L2["Layer 2: Polymorphic Code Engine<br/>(ProteusPass.so v0..v3, 64B ENDBR64+INT3 Trampolines, GadgetScrubber)"]
    L1 --> L3["Layer 3: PMU Immune & SMT/L3 Air-Gap<br/>(P-cores 0-3 vs NO_L3 LP E-cores 4-7, VERW, perf_event_open EWMA)"]
    L1 --> L4["Layer 4: Syscall Mirage & Signal Guard<br/>(PKEY 0 sigaltstack + Linux 6.8+ CO-RE BPF LSM Ghost Ring)"]
    L2 --> L5["Layer 5: Wavefunction Collapse Oracle<br/>(4-Gate Commit / Quarantine & .proteus_replay Capsule)"]
    L3 --> L5
    L4 --> L5
    L5 -->|"All 4 Gates Pass"| COMMIT["Atomic PKEY 1 -> PKEY 0 Merge<br/>+ Batched io_uring Flush"]
    L5 -->|"Gate 1/2/3/Mirage Fail"| QUAR["Instant Evaporation (explicit_bzero + VERW)<br/>+ QUARANTINE PID + .proteus_replay (0ms Downtime)"]
```

### Memory & Execution Plane Layout

```text
+-----------------------------------------------------------------------------------+
|                        CANONICAL REALITY (PKEY 0, PKRU[1:0]=00 RW)                |
|  - Pinned to P-cores (cpu_core: 0-3, shared 12 MiB L3) via smt_airgap.c           |
|  - Canonical heap/globals, PKEY 0 sigaltstack, committed I/O buffers              |
|  - Optimistic 4 KiB page-version table (PROTEUS_TIMELINE_VERSION_SLOTS = 1024)    |
+-----------------------------------------------------------------------------------+
         ^  Gate 4 Atomic Commit (PKEY 1 -> PKEY 0)         |  Lazy CoW Fork
         |  + Batched io_uring_setup / io_uring_enter       v  (memfd_create / slab)
+-----------------------------------------------------------------------------------+
|                        SHADOW REALITY (PKEY 1, PKRU[3:2]=11 AD|WD Sealed)         |
|  - Pinned to NO_L3 LP E-cores (cpu_atom: 4-7) + VERW (md_clear) buffer scrub      |
|  - Unsealed strictly inside WRPKRU + LFENCE windows (0x55555550 -> 0x5555555c)    |
|  - 4 KiB CoW shadow pages + 4 KiB byte-level taint shadow pages (1B tag / 1B VA)  |
|  - Tamper-evident provenance log (PROTEUS_TAINT_PROVENANCE_CAP = 256)             |
|  - 64-slot virtualized PKEY LRU multiplexer (PROTEUS_VPKEY_MAX_LOGICAL = 64)      |
+-----------------------------------------------------------------------------------+
         |  Syscall Mirage (SHADOW / QUARANTINE TGID)       ^  PMU Immune Trigger
         v  128B proteus_ghost_event_t -> BPF RingBuf       |  (5000 us <-> 100 us)
+-----------------------------------------------------------------------------------+
|                 KERNEL BOUNDARY (Linux 6.8+ CO-RE BPF LSM & perf_event)           |
|  - lsm/bprm_check_security, lsm/file_open, lsm/socket_connect, lsm/socket_sendmsg |
|  - tp_btf/sched_process_fork (containment inheritance), tp_btf/sched_process_exit |
+-----------------------------------------------------------------------------------+
```

---

## 2. Layer-by-Layer Implementation Walkthrough

### Layer 0 — Causalis Engine (Data-Flow Lineage & Cryptographic Provenance)
- **Files:** [causal_taint.h](../include/proteus/causal_taint.h), [causal_taint.c](../src/runtime/causal_taint.c), [PDGSummarizer.h](../src/compiler/PDGSummarizer.h), [PDGSummarizer.cpp](../src/compiler/PDGSummarizer.cpp), [TaintInstrumenter.h](../src/compiler/TaintInstrumenter.h), [TaintInstrumenter.cpp](../src/compiler/TaintInstrumenter.cpp)
- **Shadow Taint Map:** Maintains an open-addressed hash table (`PROTEUS_TAINT_SHADOW_SLOTS = 1024`) mapping canonical 4 KiB pages to `PKEY 1`-sealed 4 KiB shadow-taint pages (1 tag byte per canonical byte). Tag bits encode `PROTEUS_TAINT_UNTRUSTED` (`0x01`), `PROTEUS_TAINT_SANITIZED` (`0x02`), `PROTEUS_TAINT_DERIVED` (`0x04`), `PROTEUS_TAINT_SINK_BLOCKED` (`0x08`), and a 4-bit `SANITIZED_BY_ID` (`bits [7:4]`, IDs `1..15`).
- **Compiler Instrumentation & PDG Summaries:** `TaintInstrumenter` propagates taint strictly along explicit data-flow (suppressing implicit control-flow taint explosion), covering `BinaryOperator`, `@llvm.*.with.overflow`, `AtomicRMWInst`, `AtomicCmpXchgInst`, `UnaryOperator`, `FreezeInst`, and SIMD vector ops (`InsertElementInst`, `ExtractElementInst`, `ShuffleVectorInst`). `PDGSummarizer` replaces bytewise loops with O(1) bulk taint transfers for `memcpy`, `memmove`, `memset`, `strcpy`, `strncpy`, `strlen`, `memcmp` (including `-D_FORTIFY_SOURCE=2` `*.inline` variants), achieving `114.19x` speedup in Phase 5 benchmarks.
- **CET-Guarded Declassification & SipHash-2-4 MACs:** Only registered, `ENDBR64`-guarded `__proteus_sanitize()` gates stamp `PROTEUS_TAINT_SANITIZED | (id << 4)` and append to a 256-entry `PKEY 1` provenance ring (`PROTEUS_TAINT_PROVENANCE_CAP = 256`). External Mirage events are authenticated with a 64-bit constant-time **SipHash-2-4** MAC (`PROTEUS_SIPHASH_KEY_BYTES = 16` CSPRNG key) bound to `(kernel_nonce, seq, syscall_kind, args, verdict, active_variant_id)`.

### Layer 1 — Hardware Timeline Forking & Speculative Fencing
- **Files:** [proteus_abi.h](../include/proteus/proteus_abi.h), [pkru_cet.h](../include/proteus/pkru_cet.h), [pkru_cet_core.c](../src/runtime/pkru_cet_core.c), [timeline.h](../include/proteus/timeline.h), [timeline_fork.c](../src/runtime/timeline_fork.c)
- **MPK/PKRU + `LFENCE` Primitives:** `PKEY 0` (`PROTEUS_PKEY_CANONICAL`) remains RW (`0x0`), while `PKEY 1` (`PROTEUS_PKEY_SHADOW`) defaults to `AD|WD` sealed (`0x5555555c`, vs Linux `init_pkru = 0x55555554`). Every `proteus_wrpkru()` pairs `wrpkru` + `lfence` inside a single inline `asm` block and emits its instruction pointer into `.proteus_authorized_wrpkru`. A `pthread_atfork()` child-seal guard (`proteus_thread_seal_pkru()`) prevents forked/cloned threads from inheriting an unlocked `PKEY 1`.
- **Lazy CoW Promotion & Dual-View Traps:** `proteus_timeline_fork()` captures a 64-bit `kernel_nonce` and forks execution in `4036 ns` (p50) vs `627728 ns` (p50) for OS `fork()`. Dirty 4 KiB pages are lazily promoted into `PKEY 1` slabs (`PROTEUS_TIMELINE_MAX_COW_PAGES = 512`), including `memfd_create` dual-view `SIGSEGV` CoW traps with `ucontext_t` XSAVE `PKRU` restoration (`99.22%` memory saved on a 256-page working set).
- **Optimistic Versioning & 64-vPKEY Multiplexing:** Each promoted page records `base_version` from a 1024-slot canonical page-version table. Up to `PROTEUS_VPKEY_MAX_LOGICAL = 64` concurrent timelines multiplex onto hardware PKEYs via thread-safe LRU eviction (`mprotect(..., PROT_NONE)`). Compromised timelines evaporate via `explicit_bzero()` + `VERW` scrub in `5883 ns` (p50).

### Layer 2 — Polymorphic Code Engine
- **Files:** [compiler_rt.h](../include/proteus/compiler_rt.h), [morph.h](../include/proteus/morph.h), [morph_registry.c](../src/runtime/morph_registry.c), [morph_engine.c](../src/runtime/morph_engine.c), [ProteusPass.h](../src/compiler/ProteusPass.h), [ProteusPass.cpp](../src/compiler/ProteusPass.cpp), [SpeculationFences.h](../src/compiler/SpeculationFences.h), [SpeculationFences.cpp](../src/compiler/SpeculationFences.cpp), [PassRegistration.cpp](../src/compiler/PassRegistration.cpp), [gadget_scrubber.cpp](../src/tools/gadget_scrubber.cpp)
- **AOT 4-Variant Cloning:** `ProteusPass.so` (LLVM 18 New Pass Manager) clones `proteus_morph`-annotated functions into 4 variants (`__proteus_v0`..`__proteus_v3`) with shifted stack frames (`0, 16, 32, 64` bytes), diversified callee-saved register allocation, `ENDBR64` landing pads, Safe Re-entrancy Checkpoints, and `.init_array` registration keyed by FNV-1a(`source_file:fn_name`).
- **Speculative Pointer Masking & Gadget Scrubbing:** `SpeculationFences` inserts `LFENCE` + `0x00007FFFFFFFFFFF` user-space canonical address masking on untrusted `LoadInst`, `StoreInst`, `AtomicRMWInst`, `AtomicCmpXchgInst`, `PHINode`, and `SelectInst` operands. `gadget_scrubber` disassembles final ELF binaries, verifies every `WRPKRU` site is registered in `.proteus_authorized_wrpkru` and followed by `LFENCE`, and enforces zero `XRSTOR` (`0F AE /5`) gadgets.
- **Live W^X Trampoline Rotation:** `morph_engine.c` allocates 64-byte cache-line-aligned `ENDBR64` + `INT3` W^X (`r-xp`) dispatch trampolines (`98 ns` p50 dispatch, `185 ns` p50 rotation) with `prctl(PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE)` + `LFENCE` Branch Target Reuse (BTR) barriers, rotating every `5000 µs` (default) or `100 µs` (under probe).

### Layer 3 — Adversarial PMU Immune Trigger & SMT/L3 Air-Gap
- **Files:** [smt_airgap.h](../include/proteus/smt_airgap.h), [smt_airgap.c](../src/runtime/smt_airgap.c), [pmu_telemetry_types.h](../include/proteus/uapi/pmu_telemetry_types.h), [pmu_immune.c](../src/daemon/pmu_immune.c)
- **SMT/L3 Air-Gap:** `proteus_topology_discover()` parses `/sys/devices/cpu_core/cpus`, `/sys/devices/cpu_atom/cpus`, `/sys/devices/system/cpu/cpu*/cache/index3/shared_cpu_list`, and `thread_siblings_list`. Canonical Reality (`PKEY 0`) pins to P-cores (`0–3` with shared 12 MiB L3), while Shadow Reality (`PKEY 1`) pins to `NO_L3` LP E-cores (`4–7`), excluding SMT siblings and issuing `VERW` (`md_clear`) microarchitectural buffer scrubs (`2410 ns` p50).
- **PMU Immune Trigger:** `pmu_immune.c` monitors `PERF_COUNT_HW_CACHE_MISSES`, `PERF_COUNT_HW_BRANCH_MISSES`, and `PERF_COUNT_SW_PAGE_FAULTS_MIN` via `perf_event_open(2)` (with deterministic software fallback when restricted). An EWMA + spike-ratio detector (`79 ns` p50 adaptive collapse) drops `morph_engine` rotation cadence from `5000 µs` to `100 µs` on cache/branch probing bursts.

### Layer 4 — Syscall Mirage & Kernel Boundary Hardening
- **Files:** [signal_guard.h](../include/proteus/signal_guard.h), [signal_guard.c](../src/runtime/signal_guard.c), [bpf_mirage_types.h](../include/proteus/uapi/bpf_mirage_types.h), [proteus_mirage.bpf.c](../src/bpf/proteus_mirage.bpf.c), [proteus_daemon.c](../src/daemon/proteus_daemon.c)
- **Signal & XSAVE Guard:** `signal_guard.c` allocates a `PKEY 0`-protected `sigaltstack` (`>= 16384` bytes, `owner_tid`-checked), defers async signals during unsealed `PKEY 1` windows so the kernel never resets `PKRU` to `init_pkru` mid-mutation, and validates `ucontext_t` XSAVE `PKRU` slots (`FP_XSTATE_MAGIC1`, `xfeatures` bit 9, `PKEY 0` RW invariant).
- **CO-RE BPF LSM Mirage:** `proteus_mirage.bpf.c` attaches to `lsm/bprm_check_security`, `lsm/file_open`, `lsm/socket_connect`, `lsm/socket_sendmsg`, `tp_btf/sched_process_fork` (inheriting `SHADOW`/`QUARANTINE` TGID containment across `fork()`), and `tp_btf/sched_process_exit`. Events emit 128-byte `proteus_ghost_event_t` records into a 256 KiB `BPF_MAP_TYPE_RINGBUF` (`proteus_ghost_ring`) with zero-contention `PERCPU_ARRAY` telemetry. `proteus_daemon.c` supports both live `CAP_BPF` attachment and deterministic user-space fallback mode.

### Layer 5 — Wavefunction Collapse, Quarantine, & Forensic Replay
- **Files:** [convergence.h](../include/proteus/convergence.h), [convergence_oracle.c](../src/runtime/convergence_oracle.c), [proteus_replay.c](../src/tools/proteus_replay.c), [proteus_zero_crash_srv.c](../tests/proteus_zero_crash_srv.c)
- **4-Gate Convergence Oracle:** `proteus_convergence_evaluate()` executes atomically under `oracle->lock` (`4922 ns` p50 clean path):
  1. **Gate 1 (CoW Version):** `proteus_timeline_validate()` verifies zero optimistic canonical page version conflicts (`PROTEUS_GATE_QUARANTINED_CONFLICT`).
  2. **Gate 2 (Causalis & Mirage):** Verifies every staged `WRITE_FD` buffer passes `proteus_causal_check_sink()` and no Ghost event carries `PROTEUS_MIRAGE_VERDICT_BLOCK_EPERM` (`PROTEUS_GATE_QUARANTINED_TAINT` / `PROTEUS_GATE_QUARANTINED_MIRAGE`).
  3. **Gate 3 (SipHash-2-4 MAC & Replay Cache):** Verifies every staged Ghost event MAC against `(kernel_nonce, seq, syscall_kind, args, verdict, variant_id)` and rejects duplicate `(kernel_nonce, seq)` pairs via a 256-entry ring (`PROTEUS_CONVERGENCE_REPLAY_CACHE = 256`) (`PROTEUS_GATE_QUARANTINED_MAC`).
  4. **Gate 4 (Commit vs. Quarantine):** On pass, merges dirty `PKEY 1` pages into `PKEY 0` (`proteus_timeline_commit_canonical()`) and flushes up to `64` staged I/O ops via direct `io_uring_setup` / `io_uring_enter` syscalls (with `pread`/`pwrite` fallback). On any failure, invokes `proteus_convergence_quarantine_timeline()` (`explicit_bzero` + `VERW` + daemon `QUARANTINE` hook) and serializes a `.proteus_replay` binary forensic capsule (`PROTEUS_REPLAY_MAGIC = 0x50524F5452504C59`, SipHash-2-4 integrity tag) inspectable via `proteus_replay --replay --json`.
