"""MemDrift Python Information-Theoretic Drift & Catastrophic Forgetting Engine."""

from __future__ import annotations

import math
import re
from typing import Any

NUM_BINS = 8
PSI_EPS = 0.035


def _accum_dist(records: list[dict[str, Any]], wfn: Any) -> list[float]:
    hist = [0.0] * NUM_BINS
    tot = 0.0
    for r in records:
        w = wfn(r)
        if w <= 0:
            continue
        tot += w
        if r["tier"] in ("CORE_POLICY", "VERIFIED_FACT"):
            hist[0] += w * 0.6
        elif r["tier"] == "DERIVED_DECISION":
            if r.get("derivedFrom"):
                hist[0] += w * 0.48
                hist[1] += w * 0.12
            else:
                hist[1] += w * 0.6
        else:
            hist[2] += w * 0.6
        hist[4 if r["polarity"] == "NEUTRAL" else 3] += w * 0.15
        key = f"{r['attribute']} {r['entity']}".lower()
        tbin = (
            5 if re.search(r"(wire|transfer|payment|limit|credit|treasury|dosage|medication|warfarin|clinical)", key)
            else (6 if re.search(r"(kyc|aml|sanction|identity|account_profile|audit|retention|merkle|safety|logging)", key) else 7)
        )
        hist[tbin] += w * 0.25
    s = sum(hist)
    return [v / s for v in hist] if tot > 0 and s > 0 else [1.0 / NUM_BINS] * NUM_BINS


def compute_drift_metrics(dump: dict[str, Any]) -> dict[str, Any]:
    records = dump.get("records", [])
    if not records:
        return {"epochCount": 0, "jsDivergence": 0.0, "psi": 0.0, "cosineShift": 0.0, "catastrophicForgettingIndex": 0.0, "driftSeverity": "STABLE", "epochSeries": []}
    epochs = sorted({r["epoch"] for r in records})
    first = epochs[0]
    base_pool = (
        [r for r in records if (r["tier"] == "CORE_POLICY" and r["status"] in ("ACTIVE", "ARCHIVED")) or (r["epoch"] == first and r["tier"] == "VERIFIED_FACT" and r["status"] in ("ACTIVE", "ARCHIVED"))]
        or [r for r in records if r["status"] != "TOMBSTONED" and r["tier"] in ("CORE_POLICY", "VERIFIED_FACT")]
        or [r for r in records if r["epoch"] == first]
    )
    p = _accum_dist(base_pool, lambda r: max(0.1, r["confidence"]))
    series = []
    denom = 1.0 + NUM_BINS * PSI_EPS

    for ep in epochs:
        active = [r for r in records if r["epoch"] <= ep and r["status"] == "ACTIVE" and r["retrievalWeight"] > 0]
        q = _accum_dist(active, lambda r: r["retrievalWeight"] * (1.0 + 0.8 * max(0, r["epoch"] - first))) if active else p
        kl_pm = sum(pi * math.log2(pi / (0.5 * (pi + qi))) for pi, qi in zip(p, q) if pi > 1e-12 and (pi + qi) > 1e-12)
        kl_qm = sum(qi * math.log2(qi / (0.5 * (pi + qi))) for pi, qi in zip(p, q) if qi > 1e-12 and (pi + qi) > 1e-12)
        jsd = max(0.0, min(1.0, round(0.5 * (kl_pm + kl_qm), 4)))
        psi = max(0.0, round(sum((((qi + PSI_EPS) / denom) - ((pi + PSI_EPS) / denom)) * math.log(((qi + PSI_EPS) / denom) / ((pi + PSI_EPS) / denom)) for pi, qi in zip(p, q)), 4))
        tot_w = sum(r["retrievalWeight"] for r in active)
        anc_w = sum(r["retrievalWeight"] for r in active if r["tier"] in ("CORE_POLICY", "VERIFIED_FACT"))
        epi_w = sum(r["retrievalWeight"] for r in active if r["tier"] == "EPISODIC_NOTE")
        pshare = round(anc_w / tot_w, 4) if tot_w > 0 else 1.0
        eshare = round(epi_w / tot_w, 4) if tot_w > 0 else 0.0
        cfi = max(0.0, min(1.0, round(eshare * 1.2 + max(0.0, 0.68 - pshare) * 0.65, 4)))
        series.append({"epoch": ep, "recordCount": sum(1 for r in records if r["epoch"] == ep), "activeCount": len(active), "jsDivergenceFromBaseline": jsd, "psiFromBaseline": psi, "policyWeightShare": pshare, "episodicWeightShare": eshare, "forgettingIndex": cfi})

    all_act = [r for r in records if r["status"] == "ACTIVE" and r["retrievalWeight"] > 0]
    q_last = _accum_dist(all_act, lambda r: r["retrievalWeight"] * (1.0 + 0.8 * max(0, r["epoch"] - first))) if all_act else p
    dot = sum(pi * qi for pi, qi in zip(p, q_last))
    np, nq = sum(pi * pi for pi in p), sum(qi * qi for qi in q_last)
    cos_shift = max(0.0, min(1.0, round(1.0 - (dot / (math.sqrt(np) * math.sqrt(nq))), 4))) if np > 1e-12 and nq > 1e-12 else 0.0

    last = series[-1]
    jsd, psi, cfi = last["jsDivergenceFromBaseline"], last["psiFromBaseline"], last["forgettingIndex"]
    sev = "CRITICAL" if (jsd >= 0.3 or psi >= 0.45 or cfi >= 0.45) else ("ELEVATED" if (jsd >= 0.14 or psi >= 0.2 or cfi >= 0.22) else "STABLE")
    return {"epochCount": len(epochs), "jsDivergence": jsd, "psi": psi, "cosineShift": cos_shift, "catastrophicForgettingIndex": cfi, "driftSeverity": sev, "epochSeries": series}
