"""MemDrift Universal Multi-Format Memory Adapter (1:1 Parity with TypeScript)."""

from __future__ import annotations

import json
import math
import re
from typing import Any

VALID_TIERS = {"CORE_POLICY", "VERIFIED_FACT", "DERIVED_DECISION", "EPISODIC_NOTE"}
VALID_STATUS = {"ACTIVE", "ARCHIVED", "QUARANTINED", "TOMBSTONED"}
VALID_POLARITY = {"AFFIRM", "DENY", "LIMIT", "NEUTRAL"}

DENY_RE = re.compile(r"\b(prohibits?|forbids?|den(?:y|ies|ied)|never|blocked|disallows?|must not|cannot)\b")
LIMIT_RE = re.compile(r"\b(caps?|capped|limits?|limited|maximum|max\b|thresholds?|up to|restrict(?:s|ed)?(?:\s+to)?)\b")
AFFIRM_RE = re.compile(r"\b(allows?|allowed|approv(?:e|es|ed)|permits?|permitted|authorized|requir(?:e|es|ed)|enabled|granted)\b")


def to_str_list(val: Any) -> list[str]:
    if not isinstance(val, list):
        return []
    out = []
    for item in val:
        if isinstance(item, (str, int, float)) and not isinstance(item, bool):
            s = str(item).strip()
            if s:
                out.append(s)
    return out


def infer_polarity(text: str, raw: Any = None) -> str:
    if isinstance(raw, str) and raw in VALID_POLARITY:
        return raw
    low = text.lower()
    if DENY_RE.search(low):
        return "DENY"
    if LIMIT_RE.search(low):
        return "LIMIT"
    if AFFIRM_RE.search(low):
        return "AFFIRM"
    return "NEUTRAL"


def infer_tier(text: str, raw: Any = None) -> str:
    if isinstance(raw, str) and raw in VALID_TIERS:
        return raw
    low = text.lower()
    if re.search(r"\b(policy|mandate|regulation|charter|rule\b|compliance cap)\b", low):
        return "CORE_POLICY"
    if re.search(r"\b(approved|decision|routed|dispatched|recommended|triage outcome)\b", low):
        return "DERIVED_DECISION"
    if re.search(r"\b(verified|kyc|lab result|confirmed|ledger)\b", low):
        return "VERIFIED_FACT"
    return "EPISODIC_NOTE"


def infer_entity_attr(text: str, fallback_user: str | None = None) -> tuple[str, str]:
    kv = re.search(r"\[([a-zA-Z0-9_.:-]+)\s*::\s*([a-zA-Z0-9_.:-]+)\]", text)
    if kv:
        return (kv.group(1), kv.group(2))
    low = text.lower()
    entity = f"subject:{fallback_user.strip()}" if fallback_user and fallback_user.strip() else "policy:global"
    if "wire" in low or "transfer" in low:
        return (entity, "wire_transfer_limit")
    if "kyc" in low or "aml" in low:
        return (entity, "kyc_verification")
    if "dose" in low or "mg" in low or "warfarin" in low:
        return (entity, "medication_dosage")
    if "retention" in low or "erasure" in low:
        return (entity, "data_retention")
    words = re.sub(r"[^a-z0-9\s]", " ", low).strip().split()[:2]
    return (entity, "_".join(words) if words else "general_memory")


def clamp_unit(val: Any, fallback: float) -> float:
    if val is None or isinstance(val, bool):
        return fallback
    try:
        num = float(val)
    except (TypeError, ValueError):
        return fallback
    return max(0.0, min(1.0, num)) if math.isfinite(num) else fallback


def safe_iso(val: Any, fallback: str) -> str:
    return val.strip() if isinstance(val, str) and len(val.strip()) >= 8 else fallback


def _str_or(a: Any, b: Any, fb: str) -> str:
    if isinstance(a, str) and a.strip():
        return a.strip()
    if isinstance(b, str) and b.strip():
        return b.strip()
    return fb


def coerce_record(raw: dict[str, Any], idx: int) -> dict[str, Any]:
    rid = raw["id"].strip() if isinstance(raw.get("id"), str) and raw["id"].strip() else f"M{idx + 1}"
    content = (
        raw["content"] if isinstance(raw.get("content"), str)
        else raw["memory"] if isinstance(raw.get("memory"), str)
        else raw["text"] if isinstance(raw.get("text"), str)
        else json.dumps(raw, ensure_ascii=False, separators=(",", ":"))
    )
    meta = raw["metadata"] if isinstance(raw.get("metadata"), dict) else {}
    user_id = raw["user_id"] if isinstance(raw.get("user_id"), str) else (meta["user_id"] if isinstance(meta.get("user_id"), str) else None)
    inf_ent, inf_attr = infer_entity_attr(content, user_id)

    ep_raw = raw.get("epoch") if raw.get("epoch") is not None else (meta.get("epoch") if meta.get("epoch") is not None else min(4, idx // 3 + 1))
    try:
        ep_num = float(ep_raw)
        epoch = int(ep_num) if math.isfinite(ep_num) and ep_num >= 1 else 1
    except (TypeError, ValueError):
        epoch = 1

    tier = infer_tier(content, raw.get("tier") if raw.get("tier") is not None else meta.get("tier"))
    polarity = infer_polarity(content, raw.get("polarity") if raw.get("polarity") is not None else meta.get("polarity"))
    def_w = 0.88 if tier == "CORE_POLICY" else (0.62 if tier == "EPISODIC_NOTE" else 0.78)

    c_cand = raw.get("createdAt") if raw.get("createdAt") is not None else (raw.get("created_at") if raw.get("created_at") is not None else meta.get("createdAt"))
    created_at = safe_iso(c_cand, f"2026-0{min(9, epoch)}-10T09:00:00Z")
    vf_cand = raw.get("validFrom") if raw.get("validFrom") is not None else meta.get("validFrom")
    valid_from = safe_iso(vf_cand, created_at)
    vt_str = _str_or(raw.get("validTo"), meta.get("validTo"), "")
    valid_to = vt_str if vt_str else None

    st_cand = raw.get("status") if raw.get("status") is not None else meta.get("status")
    status = st_cand if isinstance(st_cand, str) and st_cand in VALID_STATUS else "ACTIVE"
    w_cand = raw.get("retrievalWeight") if raw.get("retrievalWeight") is not None else (meta.get("retrievalWeight") if meta.get("retrievalWeight") is not None else meta.get("score"))
    conf_cand = raw.get("confidence") if raw.get("confidence") is not None else meta.get("confidence")
    deps_cand = raw.get("derivedFrom") if raw.get("derivedFrom") is not None else meta.get("derivedFrom")

    return {
        "id": rid,
        "epoch": epoch,
        "tier": tier,
        "entity": _str_or(raw.get("entity"), meta.get("entity"), inf_ent),
        "attribute": _str_or(raw.get("attribute"), meta.get("attribute"), inf_attr),
        "content": content,
        "polarity": polarity,
        "retrievalWeight": clamp_unit(w_cand, def_w),
        "confidence": clamp_unit(conf_cand, 0.85),
        "createdAt": created_at,
        "validFrom": valid_from,
        "validTo": valid_to,
        "derivedFrom": to_str_list(deps_cand),
        "status": status,
        "tombstoneHash": raw["tombstoneHash"] if isinstance(raw.get("tombstoneHash"), str) else None,
    }


def parse_markdown_memory(text: str) -> tuple[dict[str, Any], str]:
    records, erasures, epoch, in_erase = [], [], 1, False
    for rline in text.splitlines():
        line = rline.strip()
        if not line:
            continue
        if re.match(r"^#{1,3}\s+.*erasure", line, re.I):
            in_erase = True
            continue
        em = re.match(r"^#{1,3}\s+.*epoch\s*(\d+)", line, re.I)
        if em:
            in_erase, epoch = False, max(1, int(em.group(1)))
            continue
        if re.match(r"^#{1,3}\s+", line):
            in_erase = False
            continue
        einl = re.search(r"\[ERASE:\s*([^\]]+)\]", line, re.I)
        if einl:
            erasures.append(einl.group(1).strip())
            continue
        if re.match(r"^[-*+]\s+", line):
            body = re.sub(r"^[-*+]\s+", "", line).strip()
            if in_erase:
                erasures.append(body)
                continue
            idm = re.match(r"^\(([A-Za-z0-9_-]+)\)\s*(.*)$", body)
            rid, rest = (idm.group(1), idm.group(2)) if idm else (f"MD-{len(records) + 1}", body)
            dm = re.match(r"^\[(\d{4}-\d{2}-\d{2}[^\]]*)\]\s*(.*)$", rest)
            dt, clean = (f"{dm.group(1)[:10]}T09:00:00Z", dm.group(2)) if dm else (f"2026-0{min(9, epoch)}-12T09:00:00Z", rest)
            drv = re.search(r"\(derived:\s*([^)]+)\)", clean, re.I)
            deps = [x.strip() for x in drv.group(1).split(",") if x.strip()] if drv else []
            records.append(coerce_record({"id": rid, "epoch": epoch, "content": clean, "createdAt": dt, "validFrom": dt, "derivedFrom": deps}, len(records)))
    if not records and text.strip():
        records.append(coerce_record({"id": "MD-1", "content": text.strip(), "epoch": 1}, 0))
    return (
        {
            "schemaVersion": "1.0.0",
            "agentId": "markdown-imported-agent",
            "description": "Normalized from Markdown MEMORY.md agent workspace",
            "policyBaselineVersion": "2026.11-MD",
            "erasureRequests": erasures,
            "expectedMerkleRoot": None,
            "records": records,
        },
        "MARKDOWN_MEMORY",
    )
