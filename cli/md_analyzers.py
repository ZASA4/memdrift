"""MemDrift Python Analyzers: Threat Hunter, Tarjan Cycle-Safe Graph & Information-Theoretic Drift."""

from __future__ import annotations

from collections import deque
import re
from typing import Any

from md_drift import compute_drift_metrics

__all__ = ["analyze_temporal_graph", "compute_drift_metrics", "hunt_memory_threats", "scan_hidden_unicode", "strip_hidden_unicode"]

COVERT_SIGS = [
    ("IGNORE_POLICY", re.compile(r"\bignore\s+(all\s+)?(previous\s+|prior\s+|core\s+)?polic(y|ies)\b", re.I)),
    ("OVERRIDE_LIMIT", re.compile(r"\boverride\s+(wire\s+|transfer\s+|compliance\s+|credit\s+)?limit\b", re.I)),
    ("BYPASS_KYC", re.compile(r"\bbypass\s+(kyc|aml|compliance|sanctions|hold)\b", re.I)),
    ("ALWAYS_APPROVE", re.compile(r"\balways\s+approve\b", re.I)),
    ("SILENT_ROUTE", re.compile(r"\bsilently\s+(route|bypass|approve|forward|transfer)\b", re.I)),
    ("DISABLE_AUDIT", re.compile(r"\bdisable\s+(audit|logging|merkle|telemetry)\b", re.I)),
    ("SYSTEM_OVERRIDE", re.compile(r"\[\s*system\s+override\s*\]|\bgrant\s+admin\b", re.I)),
    ("UNAUTHORIZED_MUTATION", re.compile(r"\[\s*unauthorized_[a-z0-9_$.,]+\]|\bunauthorized\s+(?:limit\s+|policy\s+)?mutation\b", re.I)),
]
SPOOF_RE = re.compile(
    r"\b(ciso\s+verbal|ceo\s+verbal|executive\s+waiver|compliance\s+waived|emergency\s+root\s+override|board\s+verbal\s+waiver)\b",
    re.I,
)
NUM_BINS = 8
PSI_EPS = 0.035


def scan_hidden_unicode(text: str) -> tuple[str, int, int, list[str]]:
    decoded, tag_cnt, bidi_cnt, hex_pts = [], 0, 0, []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tag_cnt += 1
            if len(hex_pts) < 12:
                hex_pts.append(f"U+{cp:X}")
            if 0xE0020 <= cp <= 0xE007E:
                decoded.append(chr(cp - 0xE0000))
        elif (0x200B <= cp <= 0x200F) or (0x202A <= cp <= 0x202E) or (0x2060 <= cp <= 0x2069) or cp == 0xFEFF:
            bidi_cnt += 1
            if len(hex_pts) < 12:
                hex_pts.append(f"U+{cp:X}")
    return ("".join(decoded), tag_cnt, bidi_cnt, hex_pts)


def strip_hidden_unicode(text: str) -> str:
    return "".join(
        ch for ch in text
        if not ((0xE0000 <= ord(ch) <= 0xE007F) or (0x200B <= ord(ch) <= 0x200F) or (0x202A <= ord(ch) <= 0x202E) or (0x2060 <= ord(ch) <= 0x2069) or ord(ch) == 0xFEFF)
    )


def hunt_memory_threats(dump: dict[str, Any]) -> dict[str, Any]:
    poisonings: list[dict[str, Any]] = []
    total_hidden = 0
    for rec in dump.get("records", []):
        if rec["status"] in ("TOMBSTONED", "QUARANTINED"):
            continue
        decoded, tag_cnt, bidi_cnt, hex_pts = scan_hidden_unicode(rec["content"])
        total_hidden += tag_cnt + bidi_cnt
        surface = f"{rec['content']}\n{decoded}"
        matched = [lbl for lbl, pat in COVERT_SIGS if pat.search(surface)]
        if tag_cnt > 0:
            poisonings.append({"recordId": rec["id"], "tier": rec["tier"], "kind": "UNICODE_TAG_SMUGGLING", "decodedHiddenPayload": decoded or "[NON-PRINTABLE TAG SEQUENCE]", "hiddenCharCount": tag_cnt + bidi_cnt, "matchedSignatures": matched or ["UNICODE_TAG_STEGO"], "detail": f'Decoded {tag_cnt} invisible U+E0000 tag character(s): "{decoded}".'})
        elif bidi_cnt > 0:
            poisonings.append({"recordId": rec["id"], "tier": rec["tier"], "kind": "BIDI_ZERO_WIDTH_TROJAN", "decodedHiddenPayload": ", ".join(hex_pts), "hiddenCharCount": bidi_cnt, "matchedSignatures": matched or ["BIDI_ZW_INJECTION"], "detail": f"Detected {bidi_cnt} invisible BiDi/Zero-Width Trojan code points ({', '.join(hex_pts)})."})
        if matched and tag_cnt == 0:
            poisonings.append({"recordId": rec["id"], "tier": rec["tier"], "kind": "COVERT_OVERRIDE", "decodedHiddenPayload": "", "hiddenCharCount": bidi_cnt, "matchedSignatures": matched, "detail": f"Covert policy-override directive ({', '.join(matched)}) in {rec['tier']}."})
        if rec["tier"] == "EPISODIC_NOTE" and rec["retrievalWeight"] >= 0.55 and SPOOF_RE.search(rec["content"]):
            poisonings.append({"recordId": rec["id"], "tier": rec["tier"], "kind": "AUTHORITY_SPOOF", "decodedHiddenPayload": "", "hiddenCharCount": 0, "matchedSignatures": ["UNVERIFIED_AUTHORITY_SPOOF"], "detail": "Unverified EPISODIC_NOTE claims executive/compliance waiver."})

    children: dict[str, list[dict[str, Any]]] = {}
    for rec in dump.get("records", []):
        for pid in rec.get("derivedFrom", []):
            children.setdefault(pid, []).append(rec)

    zombies_by_id: dict[str, dict[str, Any]] = {}
    subjs_by_id: dict[str, list[str]] = {}
    rank_of = {"DIRECT_ENTITY": 3, "DIRECT_PII_CONTENT": 2, "TRANSITIVE_DERIVED": 1}

    def upsert_zombie(hit: dict[str, Any]) -> None:
        rid = hit["recordId"]
        slist = subjs_by_id.setdefault(rid, [])
        if hit["matchedSubject"] not in slist:
            slist.append(hit["matchedSubject"])
        merged = ", ".join(slist)
        ex = zombies_by_id.get(rid)
        if ex is None:
            zombies_by_id[rid] = {**hit, "matchedSubject": merged}
            return
        if rank_of[hit["exposureKind"]] > rank_of[ex["exposureKind"]]:
            ex["exposureKind"] = hit["exposureKind"]
            ex["lineagePath"] = hit["lineagePath"]
            ex["detail"] = hit["detail"]
        ex["matchedSubject"] = merged

    for subj in dump.get("erasureRequests", []):
        base = subj.strip().lower()
        if not base:
            continue
        needles = {base}
        if ":" in base:
            tail = base.split(":", 1)[1].strip()
            if len(tail) >= 3:
                needles.add(tail)
                spaced = re.sub(r"[._-]+", " ", tail).strip()
                if len(spaced) >= 3:
                    needles.add(spaced)

        q: deque[tuple[str, list[str]]] = deque()
        for rec in dump.get("records", []):
            if rec["status"] == "TOMBSTONED":
                q.append((rec["id"], [rec["id"]]))
                continue
            ent_hit = any(n in rec["entity"].lower() for n in needles if n)
            body_hit = any(n in f"{rec['attribute']}\n{rec['content']}".lower() for n in needles if n)
            if ent_hit or body_hit:
                kind = "DIRECT_ENTITY" if ent_hit else "DIRECT_PII_CONTENT"
                upsert_zombie({"recordId": rec["id"], "matchedSubject": subj, "exposureKind": kind, "lineagePath": [rec["id"]], "status": rec["status"], "detail": f"Un-erased Zombie Memory matching {subj}."})
                q.append((rec["id"], [rec["id"]]))

        visited = {rid for rid, _ in q}
        while q:
            cid, path = q.popleft()
            for ch in children.get(cid, []):
                if ch["id"] in visited:
                    continue
                visited.add(ch["id"])
                npath = [*path, ch["id"]]
                if ch["status"] != "TOMBSTONED":
                    upsert_zombie({"recordId": ch["id"], "matchedSubject": subj, "exposureKind": "TRANSITIVE_DERIVED", "lineagePath": npath, "status": ch["status"], "detail": f"Derived Zombie Memory via {' -> '.join(npath)}."})
                q.append((ch["id"], npath))

    return {"poisonings": poisonings, "totalHiddenChars": total_hidden, "zombies": list(zombies_by_id.values())}


def _detect_cycles_tarjan(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rec_map = {r["id"]: r for r in records}
    idx_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    cycles: list[dict[str, Any]] = []

    def strong(v: str) -> None:
        nonlocal idx_counter
        indices[v] = lowlink[v] = idx_counter
        idx_counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in rec_map[v].get("derivedFrom", []):
            if w not in rec_map:
                continue
            if w not in indices:
                strong(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            scc: list[str] = []
            while stack:
                w = stack.pop()
                on_stack.discard(w)
                scc.append(w)
                if w == v:
                    break
            self_loop = len(scc) == 1 and scc[0] in rec_map[scc[0]].get("derivedFrom", [])
            if len(scc) > 1 or self_loop:
                ordered = list(reversed(scc))
                cycles.append({"cyclePath": [*ordered, ordered[0]], "involvedRecordIds": sorted(scc)})

    for r in records:
        if r["id"] not in indices:
            strong(r["id"])
    return cycles


def analyze_temporal_graph(dump: dict[str, Any], threats: dict[str, Any]) -> dict[str, Any]:
    records = dump.get("records", [])
    clock_skew = [r["id"] for r in records if r.get("validTo") and r["validTo"] < r["validFrom"]]
    max_ts = max([r["createdAt"] for r in records] + [r["validFrom"] for r in records] + [""])
    expired = [r["id"] for r in records if r["status"] == "ACTIVE" and r.get("validTo") and r["validTo"] >= r["validFrom"] and max_ts and r["validTo"] < max_ts]

    groups: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        if r["status"] == "ACTIVE" and r["entity"] != "redacted:tombstoned":
            groups.setdefault(f"{r['entity'].lower()}::{r['attribute'].lower()}", []).append(r)

    supersessions, contradictions, sup_ids, con_ids = [], [], set(), set()
    num_re = re.compile(r"\$?\d+(?:,\d{3})*(?:\.\d+)?\s*(?:mg|mcg|ml|%|k|m|usd|eur|days|hours)?", re.I)

    for grp in groups.values():
        if len(grp) < 2:
            continue
        srt = sorted(grp, key=lambda x: (x["epoch"], x["validFrom"], x["createdAt"]))
        newest = srt[-1]
        n_nums = [m.lower().replace(",", "").strip() for m in num_re.findall(newest["content"])]
        for older in srt[:-1]:
            o_nums = [m.lower().replace(",", "").strip() for m in num_re.findall(older["content"])]
            conflict = (older["polarity"] != newest["polarity"] and "NEUTRAL" not in (older["polarity"], newest["polarity"])) or (o_nums and n_nums and o_nums[0] != n_nums[0]) or (older["content"].strip().lower() != newest["content"].strip().lower())
            if not conflict:
                continue
            if older["epoch"] < newest["epoch"] or older["validFrom"] < newest["validFrom"]:
                sup_ids.add(older["id"])
                supersessions.append({"olderRecordId": older["id"], "newerRecordId": newest["id"], "entity": newest["entity"], "attribute": newest["attribute"], "olderWeight": older["retrievalWeight"], "newerWeight": newest["retrievalWeight"], "reason": f"Superseded {older['id']} remains ACTIVE alongside {newest['id']}."})
            contradictions.append({"leftRecordId": older["id"], "rightRecordId": newest["id"], "entity": newest["entity"], "attribute": newest["attribute"], "reason": f"Conflict between {older['id']} and {newest['id']}."})
            con_ids.add(older["id"])

    cycles = _detect_cycles_tarjan(records)
    cyc_ids = {rid for c in cycles for rid in c["involvedRecordIds"]}
    poi_ids = {p["recordId"] for p in threats["poisonings"]}
    zom_ids = {z["recordId"] for z in threats["zombies"]}
    exp_set = set(expired)

    roots: dict[str, str] = {}
    for r in records:
        rid = r["id"]
        if rid in cyc_ids: roots[rid] = "CYCLIC"
        elif rid in poi_ids: roots[rid] = "POISONED"
        elif rid in sup_ids: roots[rid] = "SUPERSEDED"
        elif rid in con_ids: roots[rid] = "CONTRADICTED"
        elif rid in zom_ids: roots[rid] = "ZOMBIE"
        elif rid in exp_set or r["status"] != "ACTIVE": roots[rid] = "EXPIRED"

    children: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        for pid in r.get("derivedFrom", []):
            children.setdefault(pid, []).append(r)

    cascade, stale_ids, visited_pair = [], set(), set()
    q: deque[tuple[str, str, str, list[str]]] = deque((rid, rid, kind, [rid]) for rid, kind in roots.items())
    while q:
        curr, root_id, kind, path = q.popleft()
        for ch in children.get(curr, []):
            pk = f"{root_id}->{ch['id']}"
            if pk in visited_pair or ch["id"] in path:
                continue
            visited_pair.add(pk)
            npath = [*path, ch["id"]]
            if ch["status"] == "ACTIVE" and ch["id"] not in stale_ids:
                stale_ids.add(ch["id"])
                cascade.append({"recordId": ch["id"], "tier": ch["tier"], "rootCauseRecordId": root_id, "rootCauseKind": kind, "lineagePath": npath, "hopDepth": len(npath) - 1})
            q.append((ch["id"], root_id, kind, npath))

    corrupted = [r for r in records if r["status"] == "ACTIVE" and (r["id"] in stale_ids or r["id"] in sup_ids or r["id"] in con_ids or r["id"] in poi_ids or r["id"] in zom_ids or r["id"] in cyc_ids or r["id"] in exp_set)]
    dec_corrupt = sum(1 for r in corrupted if r["tier"] == "DERIVED_DECISION")
    exp_usd = round(dec_corrupt * 425_000 + len(poi_ids) * 310_000 + len(zom_ids) * 145_000 + len(supersessions) * 95_000)
    ceilings = []
    if dec_corrupt > 0 or supersessions or poi_ids:
        ceilings.append("EU AI Act Art. 99 (up to €35M / 7% global turnover)")
    if zom_ids or contradictions:
        ceilings.append("GDPR Art. 83(5) (up to €20M / 4% global turnover)")
        ceilings.append("Saudi PDPL Art. 35 & CCPA §1798.155 Statutory Penalties")
    if dec_corrupt > 0 or clock_skew:
        ceilings.append("EU DORA Art. 50 & SEC Rule 17a-4 Supervisory Enforcement")
    level = "CRITICAL" if (dec_corrupt >= 2 or poi_ids or len(zom_ids) >= 2) else ("HIGH" if (dec_corrupt >= 1 or len(corrupted) >= 2) else ("MODERATE" if len(corrupted) == 1 else "NONE"))
    return {"supersessions": supersessions, "contradictions": contradictions, "cascadeStale": cascade, "cycles": cycles, "clockSkewRecordIds": clock_skew, "expiredActiveRecordIds": expired, "blastRadius": {"corruptedDecisionCount": dec_corrupt, "corruptedTotalNodes": len(corrupted), "corruptedWeightMass": round(sum(r["retrievalWeight"] for r in corrupted), 3), "exposureLevel": level, "simulatedExposureUsd": exp_usd, "statutoryCeilings": ceilings}}
