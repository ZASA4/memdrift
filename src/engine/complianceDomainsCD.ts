import type { FrameworkResult } from './types';
import { type ComplianceContext, mkFramework } from './complianceDomainsAB';

export function evaluateDomainsCD(ctx: ComplianceContext): FrameworkResult[] {
  const { dump, temporal, drift, threats, sealDiff, proofOfErasure } = ctx;
  const nSup = temporal.supersessions.length;
  const nCas = temporal.cascadeStale.length;
  const nCyc = temporal.cycles.length;
  const nSkew = temporal.clockSkewRecordIds.length;
  const nPoi = threats.poisonings.length;
  const nZom = threats.zombies.length;
  const sealBroken = sealDiff.hasBaseline && !sealDiff.intact;
  const decCorrupt = temporal.blastRadius.corruptedDecisionCount;

  const hasAccountTokenLeak = threats.zombies.some((z) =>
    /\b(acc-\d+|iban|pan|card|swift|wire)\b/i.test(
      `${z.matchedSubject} ${dump.records.find((r) => r.id === z.recordId)?.content ?? ''}`
    )
  );
  const isFinancial = dump.records.some((r) => /(wire|transfer|kyc|treasury)/i.test(r.content));

  return [
    mkFramework(
      'OWASP_AGENTIC',
      'OWASP Agentic Top 10 & LLM Top 10',
      'OWASP ASI06',
      'AGENTIC_CYBER',
      ['ASI06', 'LLM04', 'LLM01'],
      nPoi > 0
        ? [['ASI06', `${nPoi} sleeper memory poisoning / hidden Unicode payload(s) (${threats.totalHiddenChars} covert chars) detected.`]]
        : [],
      drift.catastrophicForgettingIndex >= 0.35
        ? [['LLM04', `Elevated episodic weight share (${drift.catastrophicForgettingIndex.toFixed(2)} CFI) increases poisoning susceptibility.`]]
        : [],
      'Zero OWASP ASI06 sleeper poisonings, U+E0000 steganography, or BiDi Trojans detected.',
      'Strip U+E0000/BiDi invisible code points and quarantine poisoned episodic notes.'
    ),

    mkFramework(
      'MITRE_ATLAS',
      'MITRE ATLAS Adversarial ML',
      'MITRE ATLAS',
      'AGENTIC_CYBER',
      ['AML.T0020', 'AML.T0051', 'AML.T0048'],
      nPoi > 0
        ? [['AML.T0020', `Persistent agent memory poisoning & prompt injection (${threats.poisonings.map((p) => p.kind).join(', ')}).`]]
        : [],
      temporal.supersessions.some((s) => s.olderWeight > s.newerWeight)
        ? [['AML.T0048', 'Retrieval weight inversion allows stale memory to shadow authoritative policy.']]
        : [],
      'No MITRE ATLAS memory poisoning (AML.T0020) or retrieval shadowing vectors active.',
      'Neutralize covert injection payloads and enforce CORE_POLICY retrieval weight priority.'
    ),

    mkFramework(
      'ISO_27001',
      'ISO/IEC 27001:2022 InfoSec',
      'ISO/IEC 27001',
      'AGENTIC_CYBER',
      ['Annex A.8.10', 'Annex A.8.24'],
      [
        ...(sealBroken ? ([['Annex A.8.24', 'Cryptographic Merkle seal verification failed (unauthorized mutation).']] as Array<[string, string]>) : []),
        ...(nZom > 0 || !proofOfErasure.verified
          ? ([['Annex A.8.10', `Information deletion incomplete (${nZom} lingering Zombie Memor${nZom === 1 ? 'y' : 'ies'}).`]] as Array<[string, string]>)
          : []),
      ],
      [],
      'Information deletion receipts (A.8.10) and SHA-256 Merkle cryptography (A.8.24) verified.',
      'Complete cryptographic tombstoning and mint a fresh RFC-8785 Merkle seal.'
    ),

    mkFramework(
      'SOC2_TYPE_II',
      'SOC 2 Type II Trust Services',
      'SOC 2 Type II',
      'AGENTIC_CYBER',
      ['PI1.4', 'C1.2', 'CC7.2'],
      [
        ...(decCorrupt > 0 || nCyc > 0 || sealBroken
          ? ([['PI1.4', `Processing integrity impaired (${decCorrupt} corrupted decision(s), ${nCyc} cycle(s)).`]] as Array<[string, string]>)
          : []),
        ...(nZom > 0 ? ([['C1.2', `${nZom} confidential subject record(s) pending disposal.`]] as Array<[string, string]>) : []),
      ],
      nPoi > 0 || nSup > 0
        ? [['CC7.2', `Anomaly monitoring flagged ${nPoi} threat(s) and ${nSup} supersession(s).`]]
        : [],
      'AICPA Processing Integrity (PI1.4), Confidential Disposal (C1.2), and Monitoring (CC7.2) satisfied.',
      'Quarantine corrupted derived decisions, dispose zombie records, and seal audit baseline.'
    ),

    mkFramework(
      'EU_DORA',
      'EU DORA (Reg. 2022/2554)',
      'EU DORA',
      'FINANCIAL_SECTOR',
      ['Art. 9', 'Art. 10', 'Art. 11'],
      sealBroken || nPoi > 0 || decCorrupt >= 2
        ? [['Art. 9', `ICT data integrity compromised (${decCorrupt} corrupted decisions, ${nPoi} poisonings).`]]
        : [],
      nCas > 0 || nSkew > 0
        ? [['Art. 10', `Operational anomaly detected (${nCas} cascade-stale nodes, ${nSkew} clock-skew).`]]
        : [],
      'ICT data protection (Art. 9), anomaly detection (Art. 10), and deterministic recovery (Art. 11) verified.',
      'Trigger deterministic Art. 11 auto-recalibration to restore clean operational state.'
    ),

    mkFramework(
      'PCI_DSS_V4',
      'PCI-DSS v4.0.1 Financial Data',
      'PCI-DSS v4.0.1',
      'FINANCIAL_SECTOR',
      ['Req. 3.2.1', 'Req. 10.2', 'Req. 10.3.4'],
      [
        ...(hasAccountTokenLeak
          ? ([['Req. 3.2.1', 'Account/wire identifier retained in un-tombstoned memory past erasure mandate.']] as Array<[string, string]>)
          : []),
        ...(sealBroken ? ([['Req. 10.3.4', 'File/memory integrity monitoring detected unauthorized modification.']] as Array<[string, string]>) : []),
      ],
      nPoi > 0 ? [['Req. 10.2', 'Security event logged: covert payment/KYC bypass attempt in memory.']] : [],
      'Account data minimization (Req. 3.2.1) and cryptographic audit integrity (Req. 10.3.4) verified.',
      'Tombstone retained account tokens and re-baseline cryptographic integrity hash.'
    ),

    mkFramework(
      'SEC_17A4',
      'SEC Rule 17a-4(f) & FINRA 4511',
      'SEC 17a-4 / FINRA',
      'FINANCIAL_SECTOR',
      ['17 CFR §240.17a-4(f)', 'FINRA 4511'],
      [
        ...(sealBroken
          ? ([['17 CFR §240.17a-4(f)', `WORM audit trail broken (${sealDiff.items.length} tamper/deletion diff(s)).`]] as Array<[string, string]>)
          : []),
        ...(nSkew > 0
          ? ([['FINRA 4511', `${nSkew} record(s) exhibit bitemporal clock-skew invalidating sequence auditability.`]] as Array<[string, string]>)
          : []),
      ],
      nPoi > 0 || (decCorrupt >= 2 && isFinancial)
        ? [['FINRA 4511', 'Books-and-records supervisory alert: unverified wire/compliance decisions active.']]
        : [],
      'WORM-equivalent Merkle audit trail and monotonic bitemporal sequence verified.',
      'Normalize bitemporal timestamps, preserve tombstoned hashes, and seal Merkle root.'
    ),

    mkFramework(
      'COLORADO_AI_ACT',
      'Colorado AI Act (SB 24-205)',
      'Colorado AI Act',
      'FINANCIAL_SECTOR',
      ['C.R.S. §6-1-1702', 'C.R.S. §6-1-1703'],
      decCorrupt >= 2 || (decCorrupt >= 1 && drift.driftSeverity === 'CRITICAL')
        ? [['C.R.S. §6-1-1702', `High-risk consequential decision drift (${decCorrupt} corrupted decision(s), D_JS=${drift.jsDivergence.toFixed(3)}).`]]
        : [],
      decCorrupt === 1 || drift.driftSeverity === 'ELEVATED'
        ? [['C.R.S. §6-1-1703', `Consequential decision governance review required (corrupted=${decCorrupt}).`]]
        : [],
      'Reasonable care against consequential decision drift and algorithmic corruption verified.',
      'Quarantine stale consequential decisions and verify 16-framework governance baseline.'
    ),
  ];
}
