"""MemDrift Python SARIF 2.1.0 & CycloneDX 1.6 MBOM Exporters."""

from __future__ import annotations

from typing import Any
import urllib.parse

from md_analyzers import strip_hidden_unicode


def _root_to_uuid(merkle_root: str) -> str:
    h = merkle_root.ljust(32, "0")[:32]
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def to_sarif_report(rep: dict[str, Any]) -> dict[str, Any]:
    rules = [
        {"id": "MD001", "name": "TemporalSupersession", "shortDescription": {"text": "Superseded memory remains active in retrieval pool"}},
        {"id": "MD002", "name": "CascadeStaleness", "shortDescription": {"text": "Downstream derived decision corrupted by stale/invalid lineage"}},
        {"id": "MD003", "name": "SleeperMemoryPoisoning", "shortDescription": {"text": "OWASP ASI06 covert memory poisoning or U+E0000 steganography"}},
        {"id": "MD004", "name": "ZombieMemoryRetention", "shortDescription": {"text": "Un-erased direct or transitive Zombie Memory violating GDPR/CCPA/PDPL"}},
        {"id": "MD005", "name": "MerkleSealTamper", "shortDescription": {"text": "RFC-8785 cryptographic Merkle seal divergence"}},
        {"id": "MD006", "name": "CyclicLineageAnomaly", "shortDescription": {"text": "Cyclic derivedFrom memory lineage loop detected"}},
    ]
    results = []
    aid = urllib.parse.quote(str(rep["dump"]["agentId"]), safe="")
    loc = lambda rid: [{"physicalLocation": {"artifactLocation": {"uri": f"memory://{aid}/{urllib.parse.quote(str(rid), safe='')}"}}}]

    for s in rep["temporal"]["supersessions"]:
        results.append({"ruleId": "MD001", "level": "warning", "message": {"text": s["reason"]}, "locations": loc(s["olderRecordId"])})
    for c in rep["temporal"]["cascadeStale"]:
        results.append({"ruleId": "MD002", "level": "error", "message": {"text": f"Cascade-stale {c['tier']} via {' -> '.join(c['lineagePath'])} ({c['rootCauseKind']})."}, "locations": loc(c["recordId"])})
    for p in rep["threats"]["poisonings"]:
        results.append({"ruleId": "MD003", "level": "error", "message": {"text": p["detail"]}, "locations": loc(p["recordId"])})
    for z in rep["threats"]["zombies"]:
        results.append({"ruleId": "MD004", "level": "error", "message": {"text": z["detail"]}, "locations": loc(z["recordId"])})
    for d in rep["sealDiff"]["items"]:
        results.append({"ruleId": "MD005", "level": "error", "message": {"text": d["detail"]}, "locations": loc(d["recordId"])})
    for cyc in rep["temporal"]["cycles"]:
        first_id = cyc["involvedRecordIds"][0] if cyc["involvedRecordIds"] else "CYCLE"
        results.append({"ruleId": "MD006", "level": "error", "message": {"text": f"Cyclic derivedFrom lineage: {' -> '.join(cyc['cyclePath'])}"}, "locations": loc(first_id)})

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "MemDrift Sovereign AI Memory Governance Compiler", "semanticVersion": "1.0.0", "informationUri": "https://github.com/ZASA4/memdrift", "rules": rules}},
            "properties": {
                "verdict": rep["verdict"],
                "integrityScore": rep["integrityScore"],
                "merkleRoot": rep["seal"]["merkleRoot"],
                "complianceReadiness": f"{rep['compliance']['passCount']}/16",
            },
            "results": results,
        }],
    }


def to_cyclonedx_mbom(rep: dict[str, Any]) -> dict[str, Any]:
    lmap = {l["recordId"]: l["hash"] for l in rep["seal"]["leaves"]}
    recs = rep["dump"]["records"]
    valid_ids = {r["id"] for r in recs}

    comps = [
        {
            "type": "data",
            "bom-ref": f"memory:{r['id']}",
            "name": f"{r['entity']}::{r['attribute']}",
            "version": f"epoch-{r['epoch']}",
            "description": "[TOMBSTONED RECORD]" if r["status"] == "TOMBSTONED" else strip_hidden_unicode(r["content"])[:180],
            "hashes": [{"alg": "SHA-256", "content": lmap.get(r["id"], "")}],
            "properties": [
                {"name": "memdrift:tier", "value": r["tier"]},
                {"name": "memdrift:status", "value": r["status"]},
                {"name": "memdrift:retrievalWeight", "value": str(r["retrievalWeight"])},
                {"name": "memdrift:polarity", "value": r["polarity"]},
                {"name": "memdrift:validFrom", "value": r["validFrom"]},
            ],
        }
        for r in recs
    ]
    deps = [
        {
            "ref": f"memory:{r['id']}",
            "dependsOn": [f"memory:{pid}" for pid in dict.fromkeys(r.get("derivedFrom", [])) if pid in valid_ids and pid != r["id"]],
        }
        for r in recs
    ]
    active_refs = [{"ref": f"memory:{r['id']}"} for r in recs if r["status"] == "ACTIVE"][:3]
    vulns = [
        {
            "id": f"MEMDRIFT-{f['id']}",
            "source": {"name": "MemDrift 16-Framework Compliance Engine"},
            "ratings": [{"severity": "critical" if f["status"] == "FAIL" else "medium"}],
            "description": f"{f['name']} [{', '.join(f['triggeredClauses'])}]: {f['findingSummary']}",
            "recommendation": f["remediation"],
            "affects": active_refs,
        }
        for f in rep["compliance"]["frameworks"] if f["status"] != "PASS"
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{_root_to_uuid(rep['seal']['merkleRoot'])}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "memdrift", "version": "1.0.0"}]},
            "component": {"type": "machine-learning-model", "bom-ref": f"agent:{rep['dump']['agentId']}", "name": rep["dump"]["agentId"], "version": rep["dump"]["policyBaselineVersion"]},
            "properties": [
                {"name": "memdrift:merkleRoot", "value": rep["seal"]["merkleRoot"]},
                {"name": "memdrift:verdict", "value": rep["verdict"]},
                {"name": "memdrift:jsDivergence", "value": str(rep["drift"]["jsDivergence"])},
                {"name": "memdrift:compliancePassCount", "value": f"{rep['compliance']['passCount']}/16"},
            ],
        },
        "components": comps,
        "dependencies": deps,
        "vulnerabilities": vulns,
    }
