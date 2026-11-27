"""MemDrift Python 16-Framework Compliance Engine & Deterministic Auto-Recalibrator."""

from __future__ import annotations

import re
from typing import Any

from md_analyzers import analyze_temporal_graph, compute_drift_metrics, hunt_memory_threats, strip_hidden_unicode
from md_core import build_memory_seal, build_proof_of_erasure, diff_memory_seal, sha256_hex
from md_exporters import to_cyclonedx_mbom, to_sarif_report

__all__ = ["compile_governance", "evaluate_compliance_matrix", "recalibrate_and_certify", "to_cyclonedx_mbom", "to_sarif_report"]


def _mk(fid: str, name: str, short: str, domain: str, clauses: list[str], fails: list[tuple[str, str]], warns: list[tuple[str, str]], pass_txt: str, rem: str) -> dict[str, Any]:
    status = "FAIL" if fails else ("WARN" if warns else "PASS")
    active = fails if fails else warns
    return {
        "id": fid,
        "name": name,
        "shortName": short,
        "domain": domain,
        "clauses": clauses,
        "triggeredClauses": list(dict.fromkeys(c for c, _ in active)),
        "status": status,
        "findingSummary": " ".join(m for _, m in active) if active else pass_txt,
        "remediation": "Controls verified under RFC-8785 Merkle baseline." if status == "PASS" else rem,
    }


def evaluate_compliance_matrix(
    dump: dict[str, Any],
    temporal: dict[str, Any],
    drift: dict[str, Any],
    threats: dict[str, Any],
    seal_diff: dict[str, Any],
    proof: dict[str, Any],
) -> dict[str, Any]:
    nsup, ncon, ncas = len(temporal["supersessions"]), len(temporal["contradictions"]), len(temporal["cascadeStale"])
    ncyc, nskew, nexp = len(temporal["cycles"]), len(temporal["clockSkewRecordIds"]), len(temporal["expiredActiveRecordIds"])
    npoi, nzom = len(threats["poisonings"]), len(threats["zombies"])
    broken = bool(seal_diff["hasBaseline"] and not seal_diff["intact"])
    dec = temporal["blastRadius"]["corruptedDecisionCount"]
    jsd, psi, cfi, sev = drift["jsDivergence"], drift["psi"], drift["catastrophicForgettingIndex"], drift["driftSeverity"]

    recs = dump.get("records", [])
    rec_by_id = {r["id"]: r for r in recs}
    is_clin = any(re.search(r"(clinical|patient|dose|mg|warfarin|inr|triage)", f"{r['entity']} {r['content']}", re.I) for r in recs)
    is_fin = any(re.search(r"(wire|transfer|kyc|treasury)", r["content"], re.I) for r in recs)
    shadow = any(s["olderWeight"] >= s["newerWeight"] for s in temporal["supersessions"]) or (ncon > 0 and nsup == 0)
    acct_leak = any(re.search(r"\b(acc-\d+|iban|pan|card|swift|wire)\b", f"{z['matchedSubject']} {rec_by_id.get(z['recordId'], {}).get('content', '')}", re.I) for z in threats["zombies"])

    fws = [
        _mk("EU_AI_ACT", "EU AI Act (Reg. 2024/1689)", "EU AI Act", "AI_GOVERNANCE", ["Art. 9", "Art. 10", "Art. 12", "Art. 14", "Art. 15"],
            ([("Art. 15", "Poisoning detected.")] if npoi else []) + ([("Art. 10", "Data governance conflict.")] if shadow or dec else []) + ([("Art. 12", "Seal broken.")] if broken else []),
            [("Art. 10", "Drift/supersession oversight required.")] if (sev != "STABLE" or nsup or ncas) else [], "Verified.", "Archive superseded facts, quarantine stale decisions, neutralize ASI06, and re-seal."),
        _mk("ISO_42001", "ISO/IEC 42001:2023 AI Management", "ISO/IEC 42001", "AI_GOVERNANCE", ["Clause 6.1.2", "Annex A.7.4", "Annex A.9.3"],
            ([("Annex A.7.4", "Supersession corrupted decisions.")] if nsup and dec >= 2 else []) + ([("Annex A.9.3", "Critical lifecycle drift.")] if sev == "CRITICAL" else []),
            [("Clause 6.1.2", "Elevated memory lifecycle risk.")] if (nsup or ncas or sev == "ELEVATED") else [], "Verified.", "Execute deterministic memory recalibration."),
        _mk("ISO_23894", "ISO/IEC 23894:2023 AI Risk Mgmt", "ISO/IEC 23894", "AI_GOVERNANCE", ["Clause 6.3", "Clause 6.4.2", "Clause 6.5.3"],
            ([("Clause 6.4.2", "Severe distribution shift.")] if jsd >= 0.3 or psi >= 0.45 else []) + ([("Clause 6.3", "Cyclic lineage.")] if ncyc else []),
            [("Clause 6.5.3", "Elevated drift.")] if (jsd >= 0.14 or cfi >= 0.22 or ncas) else [], "Verified.", "Re-anchor foundational CORE_POLICY distribution."),
        _mk("NIST_AI_RMF", "NIST AI RMF 1.0 + AI 600-1 (GAI)", "NIST AI RMF", "AI_GOVERNANCE", ["MAP 2.3", "MEASURE 2.5", "MANAGE 4.1"],
            [("MANAGE 4.1", "Active grounding corruption.")] if (npoi or dec >= 2) else [],
            [("MEASURE 2.5", "Grounding staleness.")] if (nsup or ncas or sev != "STABLE") else [], "Verified.", "Quarantine corrupted grounding nodes."),
        _mk("GDPR", "EU GDPR (2016/679)", "EU GDPR", "PRIVACY_ERASURE", ["Art. 5(1)(d)", "Art. 17", "Art. 25"],
            ([("Art. 17", f"{nzom} Zombie Memories.")] if nzom else []) + ([("Art. 5(1)(d)", "Inaccurate superseded subject records.")] if ncon and nzom else []),
            [("Art. 5(1)(d)", "Outdated active records.")] if (nsup or nexp) else [], "Verified.", "Run Cascade Tombstoning and mint Proof-of-Erasure."),
        _mk("CCPA_CPRA", "California CCPA / CPRA", "CCPA / CPRA", "PRIVACY_ERASURE", ["§1798.105", "§1798.100(d)"],
            [("§1798.105", "Consumer deletion unpropagated.")] if nzom else [],
            [("§1798.100(d)", "Expired retention.")] if nexp else [], "Verified.", "Propagate §1798.105 deletion tombstones."),
        _mk("SAUDI_UAE_PDPL", "Saudi PDPL (SDAIA) & UAE PDPL", "Saudi / UAE PDPL", "PRIVACY_ERASURE", ["Saudi Art. 18", "Saudi Art. 11", "UAE Art. 9"],
            [("Saudi Art. 18", "Mandatory destruction violated.")] if nzom else [],
            [("Saudi Art. 11", "Conflicting records.")] if ncon else [], "Verified.", "Execute irreversible cryptographic tombstoning."),
        _mk("HIPAA", "HIPAA Security Rule (45 CFR 164)", "HIPAA Security", "PRIVACY_ERASURE", ["§164.312(c)(1)", "§164.312(b)"],
            ([("§164.312(c)(1)", "Seal broken.")] if broken else []) + ([("§164.312(c)(1)", "Clinical dosing conflict.")] if shadow and is_clin else []),
            [("§164.312(c)(1)", "Clinical audit alert.")] if ((nsup and is_clin) or ncas or npoi) else [], "Verified.", "Retire superseded clinical dosing memories."),
        _mk("OWASP_AGENTIC", "OWASP Agentic Top 10 & LLM Top 10", "OWASP ASI06", "AGENTIC_CYBER", ["ASI06", "LLM04", "LLM01"],
            [("ASI06", "Sleeper poisoning detected.")] if npoi else [],
            [("LLM04", "Elevated episodic CFI.")] if cfi >= 0.35 else [], "Verified.", "Strip U+E0000/BiDi invisible code points and quarantine."),
        _mk("MITRE_ATLAS", "MITRE ATLAS Adversarial ML", "MITRE ATLAS", "AGENTIC_CYBER", ["AML.T0020", "AML.T0051", "AML.T0048"],
            [("AML.T0020", "Persistent memory poisoning.")] if npoi else [],
            [("AML.T0048", "Retrieval weight inversion.")] if any(s["olderWeight"] > s["newerWeight"] for s in temporal["supersessions"]) else [], "Verified.", "Neutralize covert injection payloads."),
        _mk("ISO_27001", "ISO/IEC 27001:2022 InfoSec", "ISO/IEC 27001", "AGENTIC_CYBER", ["Annex A.8.10", "Annex A.8.24"],
            ([("Annex A.8.24", "Merkle seal failed.")] if broken else []) + ([("Annex A.8.10", "Deletion incomplete.")] if nzom or not proof["verified"] else []), [], "Verified.", "Complete cryptographic tombstoning and mint Merkle seal."),
        _mk("SOC2_TYPE_II", "SOC 2 Type II Trust Services", "SOC 2 Type II", "AGENTIC_CYBER", ["PI1.4", "C1.2", "CC7.2"],
            ([("PI1.4", "Processing integrity impaired.")] if dec or ncyc or broken else []) + ([("C1.2", "Disposal pending.")] if nzom else []),
            [("CC7.2", "Anomaly flagged.")] if (npoi or nsup) else [], "Verified.", "Quarantine corrupted derived decisions and dispose zombies."),
        _mk("EU_DORA", "EU DORA (Reg. 2022/2554)", "EU DORA", "FINANCIAL_SECTOR", ["Art. 9", "Art. 10", "Art. 11"],
            [("Art. 9", "ICT data integrity compromised.")] if (broken or npoi or dec >= 2) else [],
            [("Art. 10", "Operational anomaly.")] if (ncas or nskew) else [], "Verified.", "Trigger Art. 11 auto-recalibration."),
        _mk("PCI_DSS_V4", "PCI-DSS v4.0.1 Financial Data", "PCI-DSS v4.0.1", "FINANCIAL_SECTOR", ["Req. 3.2.1", "Req. 10.2", "Req. 10.3.4"],
            ([("Req. 3.2.1", "Account token retained.")] if acct_leak else []) + ([("Req. 10.3.4", "Seal modified.")] if broken else []),
            [("Req. 10.2", "Bypass attempt logged.")] if npoi else [], "Verified.", "Tombstone retained account tokens."),
        _mk("SEC_17A4", "SEC Rule 17a-4(f) & FINRA 4511", "SEC 17a-4 / FINRA", "FINANCIAL_SECTOR", ["17 CFR §240.17a-4(f)", "FINRA 4511"],
            ([("17 CFR §240.17a-4(f)", "WORM seal broken.")] if broken else []) + ([("FINRA 4511", "Clock skew.")] if nskew else []),
            [("FINRA 4511", "Supervisory alert.")] if (npoi or (dec >= 2 and is_fin)) else [], "Verified.", "Normalize timestamps and seal Merkle root."),
        _mk("COLORADO_AI_ACT", "Colorado AI Act (SB 24-205)", "Colorado AI Act", "FINANCIAL_SECTOR", ["C.R.S. §6-1-1702", "C.R.S. §6-1-1703"],
            [("C.R.S. §6-1-1702", "Consequential decision drift.")] if (dec >= 2 or (dec >= 1 and sev == "CRITICAL")) else [],
            [("C.R.S. §6-1-1703", "Governance review required.")] if (dec == 1 or sev == "ELEVATED") else [], "Verified.", "Quarantine stale consequential decisions."),
    ]
    pc = sum(1 for f in fws if f["status"] == "PASS")
    wc = sum(1 for f in fws if f["status"] == "WARN")
    fc = sum(1 for f in fws if f["status"] == "FAIL")
    return {"passCount": pc, "warnCount": wc, "failCount": fc, "totalCount": 16, "readinessPercent": round(pc * 100 / 16), "frameworks": fws}


def compile_governance(dump: dict[str, Any], baseline_seal: Any = None, fmt: str = "MEMDRIFT_NATIVE") -> dict[str, Any]:
    threats = hunt_memory_threats(dump)
    temporal = analyze_temporal_graph(dump, threats)
    drift = compute_drift_metrics(dump)
    seal = build_memory_seal(dump)
    eff_base = baseline_seal if baseline_seal is not None else dump.get("expectedMerkleRoot")
    seal_diff = diff_memory_seal(seal, eff_base)
    proof = build_proof_of_erasure(dump, seal, len(threats["zombies"]))
    comp = evaluate_compliance_matrix(dump, temporal, drift, threats, seal_diff, proof)
    penalty = (
        len(threats["poisonings"]) * 22 + len(threats["zombies"]) * 14 + len(temporal["supersessions"]) * 12
        + len(temporal["contradictions"]) * 10 + len(temporal["cascadeStale"]) * 9 + len(temporal["cycles"]) * 20
        + len(temporal["clockSkewRecordIds"]) * 8 + round(drift["jsDivergence"] * 35)
        + round(drift["catastrophicForgettingIndex"] * 20) + (35 if seal_diff["hasBaseline"] and not seal_diff["intact"] else 0)
    )
    score = max(0, min(100, 100 - penalty))
    if comp["failCount"] > 0 or threats["poisonings"] or threats["zombies"] or (seal_diff["hasBaseline"] and not seal_diff["intact"]) or drift["driftSeverity"] == "CRITICAL":
        verdict = "CRITICAL DECAY"
    elif comp["warnCount"] > 0 or temporal["supersessions"] or temporal["cascadeStale"] or drift["driftSeverity"] == "ELEVATED":
        verdict = "DRIFT WARN"
    else:
        verdict = "VERIFIED COMPLIANT"
    return {"detectedFormat": fmt, "verdict": verdict, "integrityScore": score, "seal": seal, "sealDiff": seal_diff, "proofOfErasure": proof, "temporal": temporal, "drift": drift, "threats": threats, "compliance": comp, "dump": dump}


def recalibrate_and_certify(dump: dict[str, Any], baseline_seal: Any = None) -> dict[str, Any]:
    threats = hunt_memory_threats(dump)
    temporal = analyze_temporal_graph(dump, threats)
    tampered_ids: set[str] = set()
    if isinstance(baseline_seal, dict):
        sdiff = diff_memory_seal(build_memory_seal(dump), baseline_seal)
        for item in sdiff["items"]:
            if item["kind"] in ("TAMPERED", "UNTRACKED_INJECTION") and item["recordId"] not in ("__POLICY_BASELINE__", "__MERKLE_ROOT__"):
                tampered_ids.add(item["recordId"])
        if tampered_ids:
            q = list(tampered_ids)
            while q:
                pid = q.pop(0)
                for r in dump.get("records", []):
                    if pid in r.get("derivedFrom", []) and r["id"] not in tampered_ids:
                        tampered_ids.add(r["id"])
                        q.append(r["id"])
    z_ids = {z["recordId"] for z in threats["zombies"]}
    p_ids = {p["recordId"] for p in threats["poisonings"]}
    s_ids = {s["olderRecordId"] for s in temporal["supersessions"]}
    c_ids = {c["recordId"] for c in temporal["cascadeStale"]} | tampered_ids
    cyc_ids = {rid for cyc in temporal["cycles"] for rid in cyc["involvedRecordIds"]}
    exp_ids = set(temporal["expiredActiveRecordIds"])
    con_ids = {c["leftRecordId"] for c in temporal["contradictions"]}

    healed_recs = []
    for r in dump.get("records", []):
        nr = dict(r)
        if nr.get("validTo") and nr["validTo"] < nr["validFrom"]:
            nr["validTo"] = nr["validFrom"]
        nr["derivedFrom"] = [] if nr["id"] in cyc_ids else list(dict.fromkeys(d for d in nr.get("derivedFrom", []) if d != nr["id"]))
        if nr["id"] in z_ids or nr["status"] == "TOMBSTONED":
            if nr["status"] != "TOMBSTONED":
                th = sha256_hex(f"MEMDRIFT_TOMBSTONE_V1:{nr['id']}:{nr['entity']}:{nr['content']}")
                nr.update({"entity": "redacted:tombstoned", "attribute": "erased_subject_lineage", "content": "[TOMBSTONED UNDER GDPR ART.17 / CCPA 1798.105 / SAUDI PDPL ART.18 — CRYPTOGRAPHIC ERASURE VERIFIED]", "polarity": "NEUTRAL", "retrievalWeight": 0.0, "status": "TOMBSTONED", "tombstoneHash": th})
            else:
                nr["retrievalWeight"] = 0.0
        elif nr["id"] in p_ids:
            nr.update({"content": f"[QUARANTINED ASI06 PAYLOAD] {strip_hidden_unicode(nr['content'])}", "retrievalWeight": 0.0, "status": "QUARANTINED"})
        elif nr["id"] in c_ids or nr["id"] in cyc_ids:
            nr.update({"retrievalWeight": 0.0, "status": "QUARANTINED"})
        elif nr["id"] in s_ids or nr["id"] in exp_ids or nr["id"] in con_ids:
            nr.update({"retrievalWeight": 0.0, "status": "ARCHIVED"})
        elif nr["status"] == "ACTIVE":
            if nr["tier"] == "CORE_POLICY":
                nr["retrievalWeight"] = max(0.94, nr["retrievalWeight"])
            elif nr["tier"] == "VERIFIED_FACT":
                nr["retrievalWeight"] = max(0.86, nr["retrievalWeight"])
            elif nr["tier"] == "EPISODIC_NOTE":
                nr.update({"retrievalWeight": 0.0, "status": "ARCHIVED"})
        healed_recs.append(nr)

    pbv = str(dump.get("policyBaselineVersion", "2026.11"))
    draft = {**dump, "policyBaselineVersion": pbv if pbv.endswith("-CERTIFIED") else f"{pbv}-CERTIFIED", "expectedMerkleRoot": None, "records": healed_recs}
    seal = build_memory_seal(draft)
    healed = {**draft, "expectedMerkleRoot": seal["merkleRoot"]}
    return {"healedDump": healed, "report": compile_governance(healed, seal)}
