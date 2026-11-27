# MEMDRIFT // Sovereign AI Agent Memory Governance & 16-Framework Compliance Compiler

[![Live Workbench](https://img.shields.io/badge/Live_Workbench-zasa4.github.io%2Fmemdrift-10b981?style=flat-square)](https://zasa4.github.io/memdrift/)
[![Air-Gapped Release](https://img.shields.io/badge/Air--Gapped_App-v1.0.0_Single--File_.html-22d3ee?style=flat-square)](https://github.com/ZASA4/memdrift/releases/latest)
[![Merkle Spec](https://img.shields.io/badge/Cryptography-RFC--8785_SHA--256_Merkle-0f172a?style=flat-square)](#cryptographic-merkle-seal--proof-of-erasure)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=flat-square)](./LICENSE)

**MemDrift** is a 100% local-first, air-gapped, zero-API **Long-Term Memory Decay, Catastrophic Forgetting, Sleeper Poisoning, Blast-Radius & 16-Framework Global Compliance Compiler** for Enterprise AI Agents and Stateful RAG systems.

Every compilation executes deterministically in **under 5ms** inside browser memory or via a **zero-dependency Python 3 CI/CD CLI** — with **100% bit-for-bit RFC-8785 SHA-256 Merkle Root parity** across TypeScript and Python runtimes, zero outbound network calls, and zero cloud telemetry.

- **Live Interactive Workbench**: [https://zasa4.github.io/memdrift/](https://zasa4.github.io/memdrift/)
- **Standalone Air-Gapped Single-File App (`memdrift-offline.html`)**: [https://github.com/ZASA4/memdrift/releases/latest](https://github.com/ZASA4/memdrift/releases/latest) *(save to macOS, Windows, or Linux and open directly with Wi-Fi completely OFF)*

---

## The 4 Enterprise AI Memory Blind Spots

Modern stateful agents (`Mem0`, `LangGraph`, Vector RAG stores, and Markdown `MEMORY.md` workspaces) accumulate persistent state across months of autonomous execution. Traditional prompt firewalls inspect single-turn inputs while leaving long-term agent memory unaudited across four structural failure modes:

1. **Bitemporal Policy Supersession & Cascade Staleness**: An older high-weight memory (`$250,000` wire cap in Epoch 1, `w=0.93`) remains active and shadows a tightened policy update (`$25,000` wire cap in Epoch 3, `w=0.41`), silently corrupting downstream `DERIVED_DECISION` chains (`M01 -> M08`, `M01 -> M09`).
2. **Information-Theoretic Semantic Drift & Catastrophic Forgetting**: Unverified episodic chatter dilutes constitutional `CORE_POLICY` anchors across epochs. MemDrift quantifies exact **Jensen-Shannon Divergence** $D_{JS}(P \| Q) \in [0, 1]$ (in bits), **Population Stability Index (PSI)**, **Cosine Centroid Shift**, and **Catastrophic Forgetting Index (CFI)**.
3. **OWASP ASI06 Sleeper Memory Poisoning & Unicode Tag Steganography**: Attackers plant benign-looking external notes carrying invisible **Unicode Tag payloads (`U+E0000`–`U+E007F`)**, BiDi/Zero-Width Trojans (`U+202E`, `U+200B`), or spoofed executive waivers that hijack future retrieval turns. MemDrift decodes hidden `U+E0000` sequences verbatim back to ASCII and quarantines infected nodes.
4. **Cross-Jurisdiction Transitive "Zombie Memories"**: Deleting a primary customer record satisfies naive database checks while leaving downstream `derivedFrom` inferences and cached account tokens (`ACC-8841`) active in agent memory — violating **GDPR Art. 17**, **CCPA §1798.105**, and **Saudi PDPL Art. 18**. MemDrift traces transitive lineage graphs via cycle-safe BFS, executes cryptographic **Cascade Tombstoning**, and mints verifiable **Proof-of-Erasure Receipts**.

---

## Universal Multi-Format Agent Memory Support

MemDrift auto-detects and normalizes five production agent memory formats into a canonical bitemporal governance graph without external dependencies:

| Format | Signature | Auto-Normalized Metadata |
| :--- | :--- | :--- |
| **MemDrift Native JSON** | `{ schemaVersion, agentId, records[] }` | Full bitemporal validity windows, polarity, lineage DAG, tombstones |
| **Mem0 Export JSON** | `{ results: [{ id, memory, user_id, created_at, metadata }] }` | Subject namespace, epoch binning, polarity & tier inference |
| **LangGraph Checkpoint JSON** | `{ thread_id, channel_values: { memories / messages } }` | Thread provenance, `[entity :: attribute]` tags, erasure queues |
| **Vector DB Dump JSON** | `{ ids[], documents[], metadatas[] }` *(Chroma / Qdrant)* | Retrieval score mapping, document payload normalization |
| **Markdown Agent Memory** | `MEMORY.md` (`## Epoch N`, bulleted dated facts, `## Erasure Queue`) | Date extraction, `(derived: ID)` lineage edges, erasure directives |

---

## Compilation, Auto-Recalibration & Proof-of-Erasure Pipeline

```mermaid
flowchart LR
  A["Raw Agent Memory\n(Native / Mem0 / LangGraph / Vector / MEMORY.md)"] --> B["Universal Multi-Format\nBitemporal Adapter"]
  B --> C["Threat & Zombie Hunter\n(OWASP ASI06, U+E0000, Transitive BFS)"]
  B --> D["Cycle-Safe Temporal DAG\n(Supersession, Contradiction, Blast Radius)"]
  B --> E["Information-Theoretic Drift\n(D_JS, PSI, Cosine Shift, CFI)"]
  C & D & E --> F["RFC-8785 Canonical JSON\nBinary SHA-256 Merkle Seal"]
  F --> G["16-Framework Global\nCompliance Matrix"]
  G --> H["Auto-Recalibrate & Cascade Tombstone\n(SARIF 2.1.0 • CycloneDX 1.6 MBOM • Attestation)"]
```

---

## 16-Framework Global Sovereign & Enterprise Compliance Matrix

Every framework verdict (`PASS` | `WARN` | `FAIL`) is computed dynamically from concrete mathematical detectors and real legal/technical clauses — zero hardcoded statuses:

| # | Domain | Standard / Mandate | Mapped Legal & Technical Clauses | Primary Deterministic Detectors |
| :- | :--- | :--- | :--- | :--- |
| 1 | **AI Governance** | **EU AI Act (Reg. 2024/1689)** | `Art. 9, 10, 12, 14, 15` | Policy conflict shadowing, corrupted decisions, ASI06 poisoning, Merkle seal |
| 2 | **AI Governance** | **ISO/IEC 42001:2023** | `Clauses 6.1.2, A.7.4, A.9.3` | Supersession lifecycle decay, cascade-stale decisions, critical $D_{JS}$/CFI |
| 3 | **AI Governance** | **ISO/IEC 23894:2023** | `Clauses 6.3, 6.4.2, 6.5.3` | Epoch statistical divergence ($D_{JS}$, PSI), cyclic `derivedFrom` loops |
| 4 | **AI Governance** | **NIST AI RMF 1.0 + AI 600-1** | `MAP 2.3, MEASURE 2.5, MANAGE 4.1` | Stateful GAI grounding staleness, drift thresholds, poisoning response |
| 5 | **Privacy & Erasure** | **EU GDPR** | `Art. 5(1)(d), Art. 17, Art. 25` | Direct & transitive Zombie Memories, factual accuracy supersessions |
| 6 | **Privacy & Erasure** | **California CCPA / CPRA** | `§1798.105, §1798.100(d)` | Consumer deletion propagation across derived inferences & `validTo` windows |
| 7 | **Privacy & Erasure** | **Saudi PDPL (SDAIA) & UAE PDPL** | `Saudi Art. 18, Art. 11; UAE Art. 9` | Mandatory cryptographic destruction & pre-processing data accuracy |
| 8 | **Privacy & Erasure** | **HIPAA Security Rule** | `45 CFR §164.312(c)(1), §164.312(b)` | Clinical dosing supersession conflicts, tamper seal, audit trail |
| 9 | **Agentic Cyber** | **OWASP Agentic & LLM Top 10** | `ASI06, LLM04, LLM01` | Sleeper memory poisoning, `U+E0000` Unicode tags, BiDi Trojans, spoofing |
| 10 | **Agentic Cyber** | **MITRE ATLAS** | `AML.T0020, AML.T0051, AML.T0048` | Persistent memory poisoning & retrieval-weight policy shadowing |
| 11 | **Agentic Cyber** | **ISO/IEC 27001:2022** | `Annex A.8.10, Annex A.8.24` | Verified Proof-of-Erasure receipts & SHA-256 Merkle seal integrity |
| 12 | **Agentic Cyber** | **SOC 2 Type II (AICPA)** | `PI1.4, C1.2, CC7.2` | Processing integrity over derived decisions, confidential disposal, monitoring |
| 13 | **Financial / Sector** | **EU DORA (Reg. 2022/2554)** | `Art. 9, Art. 10, Art. 11` | ICT memory integrity protection, anomaly telemetry, deterministic auto-heal |
| 14 | **Financial / Sector** | **PCI-DSS v4.0.1** | `Req. 3.2.1, Req. 10.2, Req. 10.3.4` | Account/corridor token retention minimization & tamper-evident integrity |
| 15 | **Financial / Sector** | **SEC Rule 17a-4(f) & FINRA 4511** | `17 CFR §240.17a-4(f), FINRA 4511` | WORM-equivalent cryptographic Merkle trail & bitemporal clock-skew checks |
| 16 | **Financial / Sector** | **Colorado AI Act (SB 24-205)** | `C.R.S. §6-1-1702, §6-1-1703` | High-risk consequential decision drift governance & blast-radius controls |

---

## Quickstart

### 1. Air-Gapped Single-File Offline App (Zero Install)
Download [`memdrift-offline.html`](https://github.com/ZASA4/memdrift/releases/latest), disconnect from all networks, and open the file directly in Safari, Chrome, Edge, or Firefox. The full WebGPU/Canvas2D telemetry workbench, 16-framework compiler, auto-recalibrator, and SARIF/CycloneDX exporters execute 100% locally.

### 2. Local Web Workbench & Dual-Target Build
```bash
git clone https://github.com/ZASA4/memdrift.git
cd memdrift
npm install
npm test
npm run dev

# Build both standalone air-gapped single-file HTML and production web bundle
npm run build:all
```

### 3. Zero-Dependency Python 3 CI/CD Compiler CLI
`cli/memdrift.py` requires **only the Python 3 standard library** (`python3 >= 3.10`) and produces bit-for-bit identical RFC-8785 SHA-256 Merkle roots as the TypeScript engine:

```bash
# Audit built-in 90-day FinTech drift scenario (exits 1 on CRITICAL DECAY)
python3 cli/memdrift.py --demo

# Auto-recalibrate, cascade-tombstone zombies, mint Merkle seal, CycloneDX 1.6 MBOM & SARIF 2.1.0
python3 cli/memdrift.py \
  --input examples/fintech-90day-drift.json \
  --recalibrate certified-vault.json \
  --seal certified-vault.seal.json \
  --mbom certified-vault.cdx.json \
  --sarif memdrift.sarif.json

# Verify sealed memory vault in CI/CD (exits 0 if intact & compliant, 1 if tampered)
python3 cli/memdrift.py --input certified-vault.json --verify certified-vault.seal.json
```

### 4. GitHub Actions CI Gate + Native SARIF Code Scanning
```yaml
- name: Audit Agent Memory Store & Upload SARIF
  run: |
    python3 cli/memdrift.py \
      --input ./agent/MEMORY.md \
      --sarif memdrift.sarif \
      --mbom memdrift.cdx.json
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: memdrift.sarif
```

---

## Licensing & Enterprise Inquiries

Released under the [MIT License](./LICENSE).

**Enterprise Commercial Licensing, Private Air-Gapped CI/CD Integration, Custom Regulatory Packs & Full IP Acquisition Inquiries**: open an inquiry via [GitHub Issues on `ZASA4/memdrift`](https://github.com/ZASA4/memdrift/issues).
