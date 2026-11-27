#!/usr/bin/env python3
"""MemDrift Zero-Dependency CI/CD Sovereign AI Memory Governance Compiler CLI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

CLI_DIR = Path(__file__).resolve().parent
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from md_compliance import compile_governance, recalibrate_and_certify, to_cyclonedx_mbom, to_sarif_report
from md_core import normalize_input


def _load_demo_text() -> str:
    fixture = CLI_DIR.parent / "examples" / "fintech-90day-drift.json"
    if fixture.exists():
        return fixture.read_text(encoding="utf-8")
    raise FileNotFoundError(f"Demo fixture not found at {fixture}")


def _load_baseline_seal(path_str: str) -> Any:
    raw = Path(path_str).read_text(encoding="utf-8").strip()
    if raw.startswith("{"):
        return json.loads(raw)
    return raw


def _print_human_summary(rep: dict[str, Any]) -> None:
    comp = rep["compliance"]
    drift = rep["drift"]
    temp = rep["temporal"]
    threats = rep["threats"]
    sdiff = rep["sealDiff"]
    print("=" * 76)
    print(f"MEMDRIFT // SOVEREIGN AI MEMORY COMPILER  [FORMAT: {rep['detectedFormat']}]")
    print("=" * 76)
    print(f"Agent ID          : {rep['dump']['agentId']}")
    print(f"Verdict           : {rep['verdict']}  (Integrity Score: {rep['integrityScore']}/100)")
    print(f"16-Law Readiness  : {comp['passCount']}/16 PASS | {comp['warnCount']} WARN | {comp['failCount']} FAIL ({comp['readinessPercent']}%)")
    print(f"Epoch Drift       : D_JS={drift['jsDivergence']:.4f} bits | PSI={drift['psi']:.4f} | CFI={drift['catastrophicForgettingIndex']:.4f} [{drift['driftSeverity']}]")
    print(f"Bitemporal DAG    : {len(temp['supersessions'])} Supersession(s) | {len(temp['cascadeStale'])} Cascade-Stale | {len(temp['cycles'])} Cycle(s)")
    print(f"Threat & Erasure  : {len(threats['poisonings'])} ASI06 Poisoning(s) ({threats['totalHiddenChars']} hidden chars) | {len(threats['zombies'])} Zombie(s)")
    print(f"Merkle Root       : {rep['seal']['merkleRoot']}")
    if sdiff["hasBaseline"]:
        status_label = "INTACT" if sdiff["intact"] else f"TAMPERED ({len(sdiff['items'])} diff(s))"
        print(f"Seal Verification : {status_label}")
    print("-" * 76)
    for fw in comp["frameworks"]:
        clauses = ", ".join(fw["triggeredClauses"] or fw["clauses"][:2])
        print(f"  [{fw['status']:4s}] {fw['name']:28s} ({clauses}) -> {fw['findingSummary']}")
    print("=" * 76)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MemDrift Sovereign AI Memory Governance Compiler")
    parser.add_argument("--demo", action="store_true", help="Audit built-in FinTech 90-day drift bundle")
    parser.add_argument("--input", type=str, help="Input agent memory dump (.json or MEMORY.md)")
    parser.add_argument("--json", action="store_true", help="Emit full deterministic JSON compilation report")
    parser.add_argument("--seal", type=str, help="Write RFC-8785 SHA-256 Merkle Seal JSON to file")
    parser.add_argument("--verify", type=str, help="Verify input against baseline Merkle Seal file")
    parser.add_argument("--sarif", type=str, help="Export OASIS SARIF 2.1.0 report to file")
    parser.add_argument("--mbom", type=str, help="Export CycloneDX 1.6 Memory-BOM to file")
    parser.add_argument("--recalibrate", type=str, help="Auto-heal, cascade-tombstone, re-seal & write certified dump")
    args = parser.parse_args(argv)

    if not args.demo and not args.input:
        parser.error("Provide either --demo or --input <file>.")

    raw_text = _load_demo_text() if args.demo else Path(args.input).read_text(encoding="utf-8")
    dump, fmt = normalize_input(raw_text)
    baseline = _load_baseline_seal(args.verify) if args.verify else None

    if args.recalibrate:
        healed_bundle = recalibrate_and_certify(dump, baseline)
        Path(args.recalibrate).write_text(json.dumps(healed_bundle["healedDump"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        rep = healed_bundle["report"]
        rep["detectedFormat"] = fmt
    else:
        rep = compile_governance(dump, baseline, fmt)

    if args.seal:
        Path(args.seal).write_text(json.dumps(rep["seal"], indent=2) + "\n", encoding="utf-8")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif_report(rep), indent=2) + "\n", encoding="utf-8")
    if args.mbom:
        Path(args.mbom).write_text(json.dumps(to_cyclonedx_mbom(rep), indent=2) + "\n", encoding="utf-8")

    if args.json:
        out = {
            "agentId": rep["dump"]["agentId"],
            "detectedFormat": rep["detectedFormat"],
            "verdict": rep["verdict"],
            "integrityScore": rep["integrityScore"],
            "merkleRoot": rep["seal"]["merkleRoot"],
            "sealIntact": rep["sealDiff"]["intact"],
            "proofOfErasure": rep["proofOfErasure"],
            "drift": rep["drift"],
            "temporal": rep["temporal"],
            "threats": rep["threats"],
            "compliance": rep["compliance"],
        }
        print(json.dumps(out, indent=2))
    else:
        _print_human_summary(rep)

    if rep["verdict"] == "CRITICAL DECAY" or rep["compliance"]["failCount"] > 0 or (rep["sealDiff"]["hasBaseline"] and not rep["sealDiff"]["intact"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
