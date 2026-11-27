"""MemDrift Core RFC-8785 Canonicalization, Seal & Input Normalization."""

from __future__ import annotations

from decimal import Decimal
import hashlib
import json
import math
from typing import Any

from md_adapters import coerce_record, parse_markdown_memory, to_str_list


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utf16_key(text: str) -> bytes:
    return text.encode("utf-16-be", "surrogatepass")


def _format_js_number(val: int | float) -> str:
    f = float(val)
    if not math.isfinite(f):
        return "null"
    if f == 0.0:
        return "0"
    neg = f < 0
    af = abs(f)
    d = Decimal(repr(af))
    sign_d, digit_tuple, exp = d.as_tuple()
    _ = sign_d
    digits = "".join(str(x) for x in digit_tuple).rstrip("0") or "0"
    # Value = digits * 10^(exp + orig_len - len(digits)) = 0.digits * 10^n
    n = int(exp) + len(digit_tuple)
    k = len(digits)
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n < k:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        e_val = n - 1
        body = f"{mant}e{'+' if e_val >= 0 else '-'}{abs(e_val)}"
    return f"-{body}" if neg else body


def canonicalize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_js_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        str_map = {str(k): v for k, v in value.items()}
        keys = sorted(str_map.keys(), key=utf16_key)
        parts = [f"{json.dumps(k, ensure_ascii=False)}:{canonicalize(str_map[k])}" for k in keys]
        return "{" + ",".join(parts) + "}"
    return "null"


def norm_float(val: float) -> float:
    scaled = float(val) * 1_000_000.0
    rounded = math.floor(scaled + 0.5)
    return rounded / 1_000_000.0


def hash_memory_record(rec: dict[str, Any]) -> str:
    payload = {
        "attribute": str(rec["attribute"]),
        "confidence": norm_float(rec["confidence"]),
        "content": str(rec["content"]),
        "createdAt": str(rec["createdAt"]),
        "derivedFrom": [str(x) for x in rec.get("derivedFrom", [])],
        "entity": str(rec["entity"]),
        "epoch": int(rec["epoch"]),
        "id": str(rec["id"]),
        "polarity": str(rec["polarity"]),
        "retrievalWeight": norm_float(rec["retrievalWeight"]),
        "status": str(rec["status"]),
        "tier": str(rec["tier"]),
        "tombstoneHash": rec.get("tombstoneHash") if rec.get("tombstoneHash") is not None else None,
        "validFrom": str(rec["validFrom"]),
        "validTo": rec.get("validTo") if rec.get("validTo") is not None else None,
    }
    return sha256_hex("MEMDRIFT_LEAF_V1:" + canonicalize(payload))


def build_memory_seal(dump: dict[str, Any]) -> dict[str, Any]:
    sorted_records = sorted(dump.get("records", []), key=lambda r: utf16_key(str(r["id"])))
    leaves = [
        {"recordId": rec["id"], "tier": rec["tier"], "status": rec["status"], "hash": hash_memory_record(rec)}
        for rec in sorted_records
    ]
    policy_payload = {
        "agentId": str(dump.get("agentId", "memdrift-sovereign-agent")),
        "erasureQueue": sorted((str(x) for x in dump.get("erasureRequests", [])), key=utf16_key),
        "policyBaselineVersion": str(dump.get("policyBaselineVersion", "2026.11")),
        "schemaVersion": "1.0.0",
    }
    policy_hash = sha256_hex("MEMDRIFT_POLICY_V1:" + canonicalize(policy_payload))
    leaves.append({"recordId": "__POLICY_BASELINE__", "tier": "POLICY_ANCHOR", "status": "ANCHOR", "hash": policy_hash})

    current = [leaf["hash"] for leaf in leaves]
    tree_levels = [current]
    while len(current) > 1:
        nxt = [
            sha256_hex(f"MEMDRIFT_NODE_V1:{current[i]}:{current[i + 1] if i + 1 < len(current) else current[i]}")
            for i in range(0, len(current), 2)
        ]
        tree_levels.append(nxt)
        current = nxt

    return {
        "schemaVersion": "1.0.0",
        "algorithm": "RFC8785-SHA256-MERKLE-V1",
        "agentId": dump.get("agentId", "memdrift-sovereign-agent"),
        "policyBaselineVersion": dump.get("policyBaselineVersion", "2026.11"),
        "merkleRoot": current[0] if current else policy_hash,
        "leaves": leaves,
        "treeLevels": tree_levels,
    }


def diff_memory_seal(current: dict[str, Any], baseline: Any = None) -> dict[str, Any]:
    if not baseline:
        return {"hasBaseline": False, "intact": True, "baselineRoot": None, "currentRoot": current["merkleRoot"], "items": []}
    if isinstance(baseline, str):
        root = baseline.strip().lower()
        if not root:
            return {"hasBaseline": False, "intact": True, "baselineRoot": None, "currentRoot": current["merkleRoot"], "items": []}
        intact = root == current["merkleRoot"]
        items = [] if intact else [{"recordId": "__MERKLE_ROOT__", "kind": "TAMPERED", "previousHash": root, "currentHash": current["merkleRoot"], "detail": "Merkle root diverges from expected baseline seal."}]
        return {"hasBaseline": True, "intact": intact, "baselineRoot": root, "currentRoot": current["merkleRoot"], "items": items}

    base_map = {l["recordId"]: l["hash"] for l in baseline.get("leaves", [])}
    curr_map = {l["recordId"]: l["hash"] for l in current.get("leaves", [])}
    items = []
    for rid, phash in base_map.items():
        chash = curr_map.get(rid)
        if chash is None:
            items.append({"recordId": rid, "kind": "UNAUTHORIZED_DELETION", "previousHash": phash, "currentHash": None, "detail": f"Sealed memory node {rid} removed without tombstone."})
        elif chash != phash:
            items.append({"recordId": rid, "kind": "TAMPERED", "previousHash": phash, "currentHash": chash, "detail": f"Leaf digest mutated on {rid}."})
    for rid, chash in curr_map.items():
        if rid not in base_map:
            items.append({"recordId": rid, "kind": "UNTRACKED_INJECTION", "previousHash": None, "currentHash": chash, "detail": f"Unsealed memory node {rid} injected."})
    intact = baseline.get("merkleRoot") == current["merkleRoot"] and len(items) == 0
    return {"hasBaseline": True, "intact": intact, "baselineRoot": baseline.get("merkleRoot"), "currentRoot": current["merkleRoot"], "items": items}


def build_proof_of_erasure(dump: dict[str, Any], seal: dict[str, Any], zombie_count: int) -> dict[str, Any]:
    tombstoned = sorted((r for r in dump.get("records", []) if r.get("status") == "TOMBSTONED"), key=lambda r: utf16_key(r["id"]))
    leaf_by_id = {l["recordId"]: l["hash"] for l in seal["leaves"]}
    tomb_ids = [r["id"] for r in tombstoned]
    tomb_hashes = [leaf_by_id.get(rid, "") for rid in tomb_ids]
    payload = {
        "activeRemainingCount": zombie_count,
        "postErasureMerkleRoot": seal["merkleRoot"],
        "requestedSubjects": sorted((str(x) for x in dump.get("erasureRequests", [])), key=utf16_key),
        "tombstoneLeafHashes": tomb_hashes,
        "tombstonedRecordIds": tomb_ids,
        "verified": zombie_count == 0,
    }
    return {**payload, "receiptHash": sha256_hex("MEMDRIFT_ERASURE_RECEIPT_V1:" + canonicalize(payload))}


def normalize_input(raw_input: Any) -> tuple[dict[str, Any], str]:
    parsed: Any = raw_input
    if isinstance(raw_input, str):
        trimmed = raw_input.strip()
        if not trimmed:
            return ({"schemaVersion": "1.0.0", "agentId": "empty-agent", "description": "Empty input fallback", "policyBaselineVersion": "1.0.0", "erasureRequests": [], "expectedMerkleRoot": None, "records": []}, "MEMDRIFT_NATIVE")
        if trimmed.startswith("{") or trimmed.startswith("["):
            try:
                parsed = json.loads(trimmed)
            except json.JSONDecodeError:
                return parse_markdown_memory(trimmed)
        else:
            return parse_markdown_memory(trimmed)

    if isinstance(parsed, list):
        recs = [coerce_record(r, i) for i, r in enumerate(parsed) if isinstance(r, dict)]
        return ({"schemaVersion": "1.0.0", "agentId": "array-memory-agent", "description": "Normalized from JSON record array", "policyBaselineVersion": "2026.11", "erasureRequests": [], "expectedMerkleRoot": None, "records": recs}, "MEMDRIFT_NATIVE")

    if not isinstance(parsed, dict):
        return ({"schemaVersion": "1.0.0", "agentId": "recovered-agent", "description": "Recovered from invalid payload", "policyBaselineVersion": "1.0.0", "erasureRequests": [], "expectedMerkleRoot": None, "records": []}, "MEMDRIFT_NATIVE")

    if isinstance(parsed.get("results"), list):
        er = parsed.get("erasureRequests") if parsed.get("erasureRequests") is not None else parsed.get("erasure_requests")
        return ({"schemaVersion": "1.0.0", "agentId": parsed["agent_id"] if isinstance(parsed.get("agent_id"), str) else "mem0-imported-agent", "description": "Normalized from Mem0 Memory Export JSON", "policyBaselineVersion": "2026.11-MEM0", "erasureRequests": to_str_list(er), "expectedMerkleRoot": None, "records": [coerce_record(r, i) for i, r in enumerate(parsed["results"]) if isinstance(r, dict)]}, "MEM0_EXPORT")

    if isinstance(parsed.get("channel_values"), dict):
        cv = parsed["channel_values"]
        items = cv["memories"] if isinstance(cv.get("memories"), list) else (cv["messages"] if isinstance(cv.get("messages"), list) else [])
        er = cv.get("erasure_requests") if cv.get("erasure_requests") is not None else parsed.get("erasureRequests")
        aid = f"langgraph:{parsed['thread_id']}" if isinstance(parsed.get("thread_id"), str) else "langgraph-checkpoint-agent"
        return ({"schemaVersion": "1.0.0", "agentId": aid, "description": "Normalized from LangGraph State/Checkpoint JSON", "policyBaselineVersion": "2026.11-LG", "erasureRequests": to_str_list(er), "expectedMerkleRoot": None, "records": [coerce_record(r, i) for i, r in enumerate(items) if isinstance(r, dict)]}, "LANGGRAPH_CHECKPOINT")

    if isinstance(parsed.get("ids"), list) and isinstance(parsed.get("documents"), list):
        ids, docs = parsed["ids"], parsed["documents"]
        metas = parsed["metadatas"] if isinstance(parsed.get("metadatas"), list) else []
        recs = [
            coerce_record({
                "id": str(ids[i]) if i < len(ids) and isinstance(ids[i], (str, int, float)) and not isinstance(ids[i], bool) else f"VEC-{i + 1}",
                "content": doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=False, separators=(",", ":")),
                "metadata": metas[i] if i < len(metas) and isinstance(metas[i], dict) else {},
            }, i)
            for i, doc in enumerate(docs)
        ]
        aid = f"vectordb:{parsed['collection']}" if isinstance(parsed.get("collection"), str) else "vectordb-dump-agent"
        return ({"schemaVersion": "1.0.0", "agentId": aid, "description": "Normalized from Chroma/Qdrant Vector DB Dump", "policyBaselineVersion": "2026.11-VEC", "erasureRequests": to_str_list(parsed.get("erasureRequests")), "expectedMerkleRoot": None, "records": recs}, "VECTOR_DB_DUMP")

    raw_recs = parsed["records"] if isinstance(parsed.get("records"), list) else []
    recs = [coerce_record(r, i) for i, r in enumerate(raw_recs) if isinstance(r, dict)]
    return ({
        "schemaVersion": parsed["schemaVersion"] if isinstance(parsed.get("schemaVersion"), str) else "1.0.0",
        "agentId": parsed["agentId"] if isinstance(parsed.get("agentId"), str) else "memdrift-sovereign-agent",
        "description": parsed["description"] if isinstance(parsed.get("description"), str) else "MemDrift Canonical Memory Store",
        "policyBaselineVersion": parsed["policyBaselineVersion"] if isinstance(parsed.get("policyBaselineVersion"), str) else "2026.11",
        "erasureRequests": to_str_list(parsed.get("erasureRequests")),
        "expectedMerkleRoot": parsed["expectedMerkleRoot"] if isinstance(parsed.get("expectedMerkleRoot"), str) else None,
        "records": recs,
    }, "MEMDRIFT_NATIVE")
