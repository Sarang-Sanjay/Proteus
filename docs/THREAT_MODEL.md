# Proteus Threat Model & Security Invariants

## 1. Trusted Computing Base (TCB) & Adversary Model

### Trusted Computing Base (TCB)
1. **x86_64 Hardware Silicon Primitives:** Intel MPK/PKU (`PKRU`, `WRPKRU`, `RDPKRU`), Intel CET (`IBT` `ENDBR64` + `SHSTK`), `LFENCE` speculative execution barriers, `VERW` (`md_clear`), `IBPB`, and hardware PMUs.
2. **Linux `6.8+` Kernel:** Virtual memory / `pkey_mprotect(2)`, `io_uring_setup(2)`/`io_uring_enter(2)`, signal delivery / XSAVE `ucontext_t`, and eBPF CO-RE verifier + `bpf` LSM (`lsm/*`, `tp_btf/*`).
3. **AOT Build & Verification Pipeline:** LLVM 18 [ProteusPass.cpp](../src/compiler/ProteusPass.cpp), [SpeculationFences.cpp](../src/compiler/SpeculationFences.cpp), [PDGSummarizer.cpp](../src/compiler/PDGSummarizer.cpp), [TaintInstrumenter.cpp](../src/compiler/TaintInstrumenter.cpp), and [gadget_scrubber.cpp](../src/tools/gadget_scrubber.cpp), plus mandatory ELF hardening ([HardeningFlags.cmake](../cmake/HardeningFlags.cmake): `-fcf-protection=full -mshstk -fstack-protector-all`, Full RELRO `BIND_NOW`, `NOW PIE`, `GNU_STACK RW`).
4. **Proteus Runtime & Mirage Daemon:** `libproteus_runtime.a` ([pkru_cet_core.c](../src/runtime/pkru_cet_core.c), [signal_guard.c](../src/runtime/signal_guard.c), [morph_engine.c](../src/runtime/morph_engine.c), [smt_airgap.c](../src/runtime/smt_airgap.c), [timeline_fork.c](../src/runtime/timeline_fork.c), [causal_taint.c](../src/runtime/causal_taint.c), [convergence_oracle.c](../src/runtime/convergence_oracle.c)) and `CAP_BPF`-privileged [proteus_daemon.c](../src/daemon/proteus_daemon.c) + [proteus_mirage.bpf.c](../src/bpf/proteus_mirage.bpf.c).

### Adversary Capabilities
The adversary is a **remote or local application-level attacker** controlling untrusted inputs (network payloads, files, request parameters) with:
- Arbitrary user-space memory read/write primitives inside `proteus_morph` execution contexts.
- ROP/JOP/COP gadget-chain construction and indirect branch target probing.
- Data-only attacks (SQL injection, command injection, path traversal) and confused-deputy sanitizer bypass attempts.
- Shell-spawning RCE (`execve`/`execveat`), unauthorized file writes (`open`/`openat`), and network exfiltration (`connect`/`sendto`/`sendmsg`).
- Microarchitectural transient/side-channel probing (`Meltdown-PK`, Spectre-v1, Branch Target Reuse, SMT/L3 cache timing).
- State-tampering attacks: forged `kernel_nonce` MACs, MAC replay, TOCTOU CoW commit races, SROP `rt_sigreturn` `PKRU` overwrites, and forged `.proteus_replay` capsules.

---

## 2. Controlled Exploit & Mitigation Matrix

| Attack Vector | Mechanism & Target | Proteus Mitigation | Enforcing Modules |
| :--- | :--- | :--- | :--- |
| **Unauthorized `PKEY 1` Probing** | Direct read/write to Shadow Reality CoW, taint, or provenance pages | `PKRU` defaults to `0x5555555c` (`AD\|WD`); hardware `SIGSEGV`/`SEGV_PKUERR`; `pthread_atfork` child-seal; `Meltdown-PK` `WRPKRU+LFENCE` | [pkru_cet.h](../include/proteus/pkru_cet.h), [pkru_cet_core.c](../src/runtime/pkru_cet_core.c) |
| **ROP / JOP / COP Chains** | Static stack frame offsets & frozen callee-saved registers | 4-variant AOT cloning (`0/16/32/64B` stack shifts, register diversity), `ENDBR64`+`INT3` W^X trampolines rotating every `5000 µs` (`100 µs` under probe), CET `IBT`+`SHSTK` | [ProteusPass.cpp](../src/compiler/ProteusPass.cpp), [morph_engine.c](../src/runtime/morph_engine.c) |
| **Spectre-v1 / `SelectInst` Pointer Forgery** | Speculative bounds bypass on `Load`/`Store`/`Atomic`/`PHI`/`Select` | `LFENCE` + `0x00007FFFFFFFFFFF` canonical pointer masking on untrusted underlying objects | [SpeculationFences.cpp](../src/compiler/SpeculationFences.cpp) |
| **Branch Target Reuse (BTR) Probing** | Cross-context indirect branch predictor poisoning | `prctl(PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE)` + `LFENCE` on rotation & dispatch | [morph_engine.c](../src/runtime/morph_engine.c) |
| **SMT / L3 Cache Side-Channels** | Co-resident L3 contention or SMT sibling snooping (`PKEY 0` vs `PKEY 1`) | Canonical pinned to P-cores (`0–3`), Shadow pinned to `NO_L3` LP E-cores (`4–7`), SMT sibling exclusion, `VERW` (`md_clear`) scrub | [smt_airgap.c](../src/runtime/smt_airgap.c), [pmu_immune.c](../src/daemon/pmu_immune.c) |
| **Unsanitized SQLi / CmdInjection / PathTraversal** | Data-only tainted payload reaching external sink without sanitization | Byte-level `PKEY 1` shadow taint + PDG summaries + `ENDBR64`-guarded `__proteus_sanitize()` stamping `SANITIZED_BY_ID`; Gate 2 blocks unsanitized sinks | [causal_taint.c](../src/runtime/causal_taint.c), [convergence_oracle.c](../src/runtime/convergence_oracle.c) |
| **`execve` RCE, File Write, & Net Exfiltration** | Escaping Shadow Reality via syscalls or `fork()` | Kernel-enforced BPF LSM (`lsm/bprm_check_security`, `file_open`, `socket_connect`, `socket_sendmsg`) returning `-EPERM` + `tp_btf/sched_process_fork` inheritance | [proteus_mirage.bpf.c](../src/bpf/proteus_mirage.bpf.c) |
| **MAC Forgery & Replay** | Forging or replaying Ghost Commit Queue event MACs | Constant-time SipHash-2-4 bound to CSPRNG key + `(kernel_nonce, seq, syscall, args, verdict, variant_id)` + 256-entry `(kernel_nonce, seq)` replay cache | [causal_taint.c](../src/runtime/causal_taint.c), [convergence_oracle.c](../src/runtime/convergence_oracle.c) |
| **TOCTOU CoW Commit Races** | Concurrent canonical mutation between Shadow fork and Gate 4 commit | Gate 1 optimistic `base_version` validation against 1024-slot page-version table under `oracle->lock`; conflict triggers instant quarantine | [timeline_fork.c](../src/runtime/timeline_fork.c), [convergence_oracle.c](../src/runtime/convergence_oracle.c) |
| **SROP `rt_sigreturn` `PKRU` Overwrite** | Forged `ucontext_t` XSAVE frame locking `PKEY 0` or unlocking `PKEY 1` | `PKEY 0` `sigaltstack`, async signal deferral, `FP_XSTATE_MAGIC1` + `xfeatures[9]` + `(pkru & PKEY0_MASK) == PKEY0_RW` validation | [signal_guard.c](../src/runtime/signal_guard.c) |
| **Wild `WRPKRU` / `XRSTOR` Gadgets** | Unfenced `WRPKRU` or `XRSTOR` byte sequences bypassing MPK | `gadget_scrubber --verify` rejects any `WRPKRU` outside `.proteus_authorized_wrpkru`, any unfenced `WRPKRU`, and any `XRSTOR` byte | [gadget_scrubber.cpp](../src/tools/gadget_scrubber.cpp) |

---

## 3. Formal Security Invariants & Out-of-Scope Assumptions

### Enforced Security Invariants
1. **Shadow Sealing Invariant:** Outside authorized `proteus_wrpkru()` windows in `.proteus_authorized_wrpkru`, `PKRU` keeps `PKEY 1` `AD|WD` (`0x0C`) and `PKEY 0` `RW` (`0x00`). Every `WRPKRU` is immediately followed by `LFENCE`.
2. **Zero-Leakage Evaporation Invariant:** Any timeline failing Gate 1, Gate 2, Gate 3, or Mirage containment undergoes `explicit_bzero()` + `VERW` scrub and `PKEY 1` re-seal without flushing any staged `io_uring` operation, keeping `downtime_ms == 0`.
3. **Non-Bypassable Containment Inheritance:** A `SHADOW` or `QUARANTINE` TGID cannot escape via `fork()`/`clone()` (`tp_btf/sched_process_fork` copies containment state atomically in-kernel).
4. **Tamper-Evident Forensic Capsules:** `.proteus_replay` capsules carry `PROTEUS_REPLAY_MAGIC` (`0x50524F5452504C59`), bounded provenance/event counts (`<= 64`), and a constant-time SipHash-2-4 `capsule_mac` verified before deterministic replay.

### Out-of-Scope Assumptions
- **Kernel-Level (Ring-0) Exploits:** Compromising the Linux kernel, eBPF verifier, or `CAP_BPF`-privileged `proteus_daemon` itself is outside the threat model.
- **Physical & Hardware Fault Attacks:** Cold-boot attacks, bus probing, voltage/clock glitching, and microcode-level silicon errata not mitigated by `VERW`/`IBPB`/`LFENCE` are out of scope.
- **Uninstrumented Third-Party Shared Libraries:** Code not compiled with `ProteusPass.so` or lacking `proteus_morph` annotations does not receive AOT 4-variant code polymorphism (though its memory accesses remain subject to `PKEY 1` hardware sealing and BPF LSM containment).
