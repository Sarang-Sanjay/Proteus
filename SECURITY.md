# Security Policy

## Supported Targets & Versions

| Component / Target | Supported Configuration |
| :--- | :--- |
| **Release** | `v1.0.0` (`main` branch) |
| **Architecture** | `x86_64` with Intel MPK/PKU (`pku`, `ospke`), Intel CET (`ibt`, `user_shstk`/`shstk`), `md_clear` (`VERW`), and `ibpb` |
| **Kernel** | Linux `6.8+` with `CONFIG_BPF_LSM=y`, `bpf` active in `/sys/kernel/security/lsm`, `/sys/kernel/btf/vmlinux`, and `io_uring` |
| **Privileges** | `CAP_BPF` / `CAP_SYS_ADMIN` for live kernel BPF LSM attachment (unprivileged user-space fallback is for evaluation/testing only) |

## Trusted Computing Base (TCB) & Scope

Proteus's security guarantees rely on the integrity of:
1. `x86_64` silicon primitives (MPK/PKU, CET `IBT` + `SHSTK`, `LFENCE`, `VERW`, `IBPB`, hardware PMUs).
2. The Linux `6.8+` kernel, eBPF verifier, `bpf` LSM hooks, and `CAP_BPF`-privileged `proteus_daemon`.
3. Ahead-of-time LLVM 18 instrumentation (`ProteusPass.so`) and `gadget_scrubber --verify` ELF validation.

Ring-0 kernel compromises, physical hardware fault attacks, and uninstrumented third-party shared libraries are outside the threat model. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete exploit/mitigation matrix and formal security invariants.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities or TCB bypasses.

Send a detailed report (reproduction steps, affected layer/file, kernel/CPU environment, and `.proteus_replay` capsule if applicable) to:

- **Email:** `sarangsanjay0506@gmail.com`

You will receive an acknowledgment within 72 hours, followed by coordinated remediation and disclosure once a fix is verified.
