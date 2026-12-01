#!/usr/bin/env python3
"""Proteus Artifact Evaluation (AE) Benchmark & Verification Harness.

Runs all 7 Phase test suites, the Zero-Crash Multiverse Server, GadgetScrubber
binary verification across all 10 built executables, and an end-to-end
forensic capsule capture + deterministic replay check.

Outputs a publication-ready Markdown summary to stdout and structured JSON
results to --json-out. Uses Python 3 standard library only.
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import time


TEST_SUITES = [
    ("phase1_pkru", "tests/test_phase1_pkru"),
    ("phase2_morph", "tests/test_phase2_morph"),
    ("phase3_rotation", "tests/test_phase3_rotation"),
    ("phase4_cow", "tests/test_phase4_cow"),
    ("phase5_taint", "tests/test_phase5_taint"),
    ("phase6_mirage", "tests/test_phase6_mirage"),
    ("phase7_convergence", "tests/test_phase7_convergence"),
]

GADGET_TARGETS = [
    "tests/test_phase1_pkru",
    "tests/test_phase2_morph",
    "tests/test_phase3_rotation",
    "tests/test_phase4_cow",
    "tests/test_phase5_taint",
    "tests/test_phase6_mirage",
    "tests/test_phase7_convergence",
    "tests/proteus_zero_crash_srv",
    "src/tools/proteus_replay",
    "src/daemon/proteus_daemon",
]

TELEMETRY_RE = re.compile(r"^\[TELEMETRY\]\s*(\{.*\})\s*$")
PASS_LINE_RE = re.compile(r"^(?:\[PASS\]|.*ALL\s+\d+\s+PHASE\s+\d+\s+TESTS\s+PASSED.*)$")
ZCS_RE = re.compile(
    r"\[zero_crash_srv\]\s+committed=(\d+)\s+quarantined=(\d+)\s+downtime_ms=(\d+)"
)


def run_cmd(cmd: list[str], cwd: pathlib.Path) -> tuple[int, str, str, float]:
    """Execute a command and return (returncode, stdout, stderr, elapsed_ms)."""
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def run_test_suites(build_dir: pathlib.Path, repo_root: pathlib.Path) -> list[dict]:
    """Run all 7 phase test suites and extract [TELEMETRY] and [PASS] lines."""
    results = []
    for name, rel_bin in TEST_SUITES:
        bin_path = build_dir / rel_bin
        if not bin_path.is_file():
            results.append(
                {
                    "suite": name,
                    "binary": str(bin_path),
                    "passed": False,
                    "returncode": -1,
                    "elapsed_ms": 0.0,
                    "summary": "binary not found",
                    "pass_lines": [],
                    "telemetry": [],
                }
            )
            continue

        rc, out, err, elapsed_ms = run_cmd([str(bin_path)], repo_root)
        combined = "\n".join([out, err]).splitlines()
        telemetry = []
        pass_lines = []
        for line in combined:
            m_tel = TELEMETRY_RE.match(line.strip())
            if m_tel:
                try:
                    telemetry.append(json.loads(m_tel.group(1)))
                except json.JSONDecodeError:
                    pass
                continue
            if PASS_LINE_RE.match(line.strip()):
                pass_lines.append(line.strip())

        summary = pass_lines[-1] if pass_lines else ("PASS" if rc == 0 else "FAIL")
        results.append(
            {
                "suite": name,
                "binary": str(bin_path),
                "passed": (rc == 0),
                "returncode": rc,
                "elapsed_ms": round(elapsed_ms, 2),
                "summary": summary,
                "pass_lines": pass_lines,
                "telemetry": telemetry,
            }
        )
    return results


def run_zero_crash_srv(
    build_dir: pathlib.Path, repo_root: pathlib.Path, requests: int
) -> dict:
    """Run proteus_zero_crash_srv --requests <N> and parse availability metrics."""
    srv_bin = build_dir / "tests/proteus_zero_crash_srv"
    if not srv_bin.is_file():
        return {"passed": False, "error": f"missing {srv_bin}"}

    rc, out, err, elapsed_ms = run_cmd(
        [str(srv_bin), "--requests", str(requests)], repo_root
    )
    combined = "\n".join([out, err])
    m = ZCS_RE.search(combined)
    if not m:
        return {
            "passed": False,
            "returncode": rc,
            "elapsed_ms": round(elapsed_ms, 2),
            "error": "failed to parse [zero_crash_srv] summary line",
        }

    committed = int(m.group(1))
    quarantined = int(m.group(2))
    downtime_ms = int(m.group(3))
    return {
        "passed": (rc == 0 and downtime_ms == 0 and (committed + quarantined) == requests),
        "returncode": rc,
        "requests": requests,
        "committed": committed,
        "quarantined": quarantined,
        "downtime_ms": downtime_ms,
        "elapsed_ms": round(elapsed_ms, 2),
    }


def run_gadget_scrubber(build_dir: pathlib.Path, repo_root: pathlib.Path) -> dict:
    """Run gadget_scrubber --verify --json across all 10 built executables."""
    scrubber = build_dir / "src/tools/gadget_scrubber"
    if not scrubber.is_file():
        return {"passed": False, "error": f"missing {scrubber}", "targets": []}

    entries = []
    all_pass = True
    total_wrpkru = 0
    total_unfenced = 0
    total_unauthorized = 0
    total_xrstor = 0

    for rel_target in GADGET_TARGETS:
        target_path = build_dir / rel_target
        if not target_path.is_file():
            all_pass = False
            entries.append({"target": str(target_path), "pass": False, "error": "missing"})
            continue

        rc, out, _err, _ms = run_cmd(
            [str(scrubber), "--verify", "--json", str(target_path)], repo_root
        )
        try:
            data = json.loads(out.strip())
        except json.JSONDecodeError:
            all_pass = False
            entries.append(
                {
                    "target": str(target_path),
                    "pass": False,
                    "returncode": rc,
                    "error": "invalid JSON output",
                }
            )
            continue

        target_ok = bool(data.get("pass", False)) and (rc == 0)
        if not target_ok:
            all_pass = False
        total_wrpkru += int(data.get("wrpkru_total", 0))
        total_unfenced += int(data.get("wrpkru_unfenced", 0))
        total_unauthorized += int(data.get("wrpkru_unauthorized", 0))
        total_xrstor += int(data.get("xrstor_total", 0))
        entries.append(data)

    return {
        "passed": all_pass,
        "checked_count": len(entries),
        "total_wrpkru": total_wrpkru,
        "total_unfenced": total_unfenced,
        "total_unauthorized": total_unauthorized,
        "total_xrstor": total_xrstor,
        "targets": entries,
    }


def run_forensic_replay(build_dir: pathlib.Path, repo_root: pathlib.Path) -> dict:
    """Capture a quarantine capsule via proteus_zero_crash_srv and replay it."""
    srv_bin = build_dir / "tests/proteus_zero_crash_srv"
    replay_bin = build_dir / "src/tools/proteus_replay"
    if not srv_bin.is_file() or not replay_bin.is_file():
        return {"passed": False, "error": "missing server or replay binary"}

    cap_path = pathlib.Path(f"/tmp/proteus_ae_cap_{os.getpid()}.proteus_replay")
    try:
        rc_srv, _out, _err, _ms = run_cmd(
            [str(srv_bin), "--requests", "16", "--capsule", str(cap_path)], repo_root
        )
        if rc_srv != 0 or not cap_path.is_file():
            return {
                "passed": False,
                "error": f"capsule generation failed (rc={rc_srv})",
            }

        rc_rep, out_rep, _err_rep, ms_rep = run_cmd(
            [str(replay_bin), "--replay", str(cap_path), "--json"], repo_root
        )
        try:
            rep_data = json.loads(out_rep.strip())
        except json.JSONDecodeError:
            return {
                "passed": False,
                "returncode": rc_rep,
                "error": "invalid JSON from proteus_replay",
            }

        passed = (
            rc_rep == 0
            and bool(rep_data.get("replayed", False))
            and bool(rep_data.get("deterministic", False))
        )
        rep_data["passed"] = passed
        rep_data["elapsed_ms"] = round(ms_rep, 2)
        return rep_data
    finally:
        cap_path.unlink(missing_ok=True)


def extract_telemetry_map(suites: list[dict]) -> dict[str, dict]:
    """Map suite name -> merged telemetry dictionary."""
    tmap: dict[str, dict] = {}
    for s in suites:
        merged = {}
        for item in s.get("telemetry", []):
            if isinstance(item, dict):
                merged.update(item)
        if merged:
            tmap[s["suite"]] = merged
    return tmap


def print_markdown_summary(report: dict) -> None:
    """Print a publication-ready Markdown summary table to stdout."""
    print("# Proteus Artifact Evaluation Summary\n")
    print(f"- **Build directory:** `{report['build_dir']}`")
    print(f"- **Timestamp:** `{report['timestamp']}`")
    print(f"- **Overall Status:** `{'PASS' if report['all_passed'] else 'FAIL'}`\n")

    print("## 1. Phase 1–7 Verification Suites\n")
    print("| Suite | Status | Elapsed (ms) | Summary |")
    print("| :--- | :---: | ---: | :--- |")
    for s in report["test_suites"]:
        badge = "PASS" if s["passed"] else "FAIL"
        print(f"| `{s['suite']}` | **{badge}** | {s['elapsed_ms']:.2f} | {s['summary']} |")
    print()

    tmap = extract_telemetry_map(report["test_suites"])
    print("## 2. Layer 1–5 Quantitative Telemetry\n")
    print("| Layer / Metric | Value | Unit / Detail |")
    print("| :--- | ---: | :--- |")
    if "phase3_rotation" in tmap:
        p3 = tmap["phase3_rotation"]
        print(f"| Morphed Dispatch (`p50`) | {p3['dispatch_ns']['p50']} | ns (`p99={p3['dispatch_ns']['p99']} ns`) |")
        print(f"| Variant Rotation (`p50`) | {p3['rotate_ns']['p50']} | ns (`p99={p3['rotate_ns']['p99']} ns`) |")
        print(f"| `VERW` Scrub (`p50`) | {p3['verw_ns']['p50']} | ns (`p99={p3['verw_ns']['p99']} ns`) |")
    if "phase4_cow" in tmap:
        p4 = tmap["phase4_cow"]
        print(f"| Hardware Timeline Fork (`p50`) | {p4['fork_ns']['p50']} | ns (vs OS `fork()` `p50={p4['os_fork_ns']['p50']} ns`) |")
        print(f"| CoW Memory Saved | {p4['memory_saved_pct']:.2f}% | `{p4['lazy_promoted_pages']}/{p4['working_set_pages']}` pages promoted |")
        print(f"| Timeline Evaporate (`p50`) | {p4['evaporate_ns']['p50']} | ns |")
    if "phase5_taint" in tmap:
        p5 = tmap["phase5_taint"]
        print(f"| PDG Bulk `memcpy` Speedup | {p5['pdg_speedup_x']:.2f}x | vs bytewise taint copy |")
        print(f"| CET Sanitize Gate (`p50`) | {p5['sanitize_gate_ns']['p50']:.1f} | ns |")
        print(f"| SipHash-2-4 MAC (`p50`) | {p5['siphash_mac_ns']['p50']:.1f} | ns |")
    if "phase6_mirage" in tmap:
        p6 = tmap["phase6_mirage"]
        print(f"| Ghost Ring Emit (`p50`) | {p6['ghost_ring_emit_ns']['p50']:.1f} | ns (`bpf_attached={p6['bpf_attached']}`) |")
        print(f"| PMU Adaptive Collapse (`p50`) | {p6['adaptive_collapse_ns']['p50']:.1f} | ns |")
    if "phase7_convergence" in tmap:
        p7 = tmap["phase7_convergence"]
        print(f"| Clean 4-Gate Convergence (`p50`) | {p7['convergence_clean_ns']['p50']:.1f} | ns (`iouring_fallback={p7['iouring_fallback']}`) |")
        print(f"| `io_uring` / Fallback Batch (`p50`) | {p7['iouring_batch_ns']['p50']:.1f} | ns |")
        print(f"| Quarantine + Evaporate (`p50`) | {p7['quarantine_evaporate_ns']['p50']:.1f} | ns |")
        print(f"| Forensic Capsule Verify (`p50`) | {p7['capsule_verify_ns']['p50']:.1f} | ns |")
    print()

    zcs = report["zero_crash_srv"]
    rep = report["forensic_replay"]
    gs = report["gadget_scrubber"]
    print("## 3. Zero-Crash Server, Forensic Replay, & Binary Hardening\n")
    print("| Check | Status | Details |")
    print("| :--- | :---: | :--- |")
    print(
        f"| `proteus_zero_crash_srv` (`--requests {zcs.get('requests', 0)}`) | "
        f"**{'PASS' if zcs.get('passed') else 'FAIL'}** | "
        f"committed={zcs.get('committed', 0)}, quarantined={zcs.get('quarantined', 0)}, "
        f"downtime_ms={zcs.get('downtime_ms', -1)} |"
    )
    print(
        f"| `proteus_replay --replay --json` | "
        f"**{'PASS' if rep.get('passed') else 'FAIL'}** | "
        f"timeline_id={rep.get('timeline_id', '-')}, verdict={rep.get('replay_verdict', '-')}, "
        f"deterministic={rep.get('deterministic', False)} |"
    )
    print(
        f"| `gadget_scrubber --verify --json` ({gs.get('checked_count', 0)}/10 bins) | "
        f"**{'PASS' if gs.get('passed') else 'FAIL'}** | "
        f"wrpkru_total={gs.get('total_wrpkru', 0)}, unfenced={gs.get('total_unfenced', 0)}, "
        f"unauthorized={gs.get('total_unauthorized', 0)}, xrstor={gs.get('total_xrstor', 0)} |"
    )
    print()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Proteus Artifact Evaluation (AE) benchmark and verification runner."
    )
    parser.add_argument(
        "--build-dir",
        default="build",
        help="CMake build directory (default: build)",
    )
    parser.add_argument(
        "--requests",
        type=int,
        default=1000,
        help="Request count for proteus_zero_crash_srv (default: 1000)",
    )
    parser.add_argument(
        "--json-out",
        default="eval/results_summary.json",
        help="Output JSON summary path (default: eval/results_summary.json)",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    build_dir = pathlib.Path(args.build_dir)
    if not build_dir.is_absolute():
        build_dir = (repo_root / build_dir).resolve()

    if not build_dir.is_dir():
        print(f"ERROR: build directory not found: {build_dir}", file=sys.stderr)
        return 1

    suites = run_test_suites(build_dir, repo_root)
    zcs = run_zero_crash_srv(build_dir, repo_root, args.requests)
    scrubber = run_gadget_scrubber(build_dir, repo_root)
    replay = run_forensic_replay(build_dir, repo_root)

    all_passed = (
        all(s["passed"] for s in suites)
        and bool(zcs.get("passed", False))
        and bool(scrubber.get("passed", False))
        and bool(replay.get("passed", False))
    )

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "build_dir": str(build_dir),
        "all_passed": all_passed,
        "test_suites": suites,
        "zero_crash_srv": zcs,
        "gadget_scrubber": scrubber,
        "forensic_replay": replay,
    }

    json_out = pathlib.Path(args.json_out)
    if not json_out.is_absolute():
        json_out = (repo_root / json_out).resolve()
    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print_markdown_summary(report)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
