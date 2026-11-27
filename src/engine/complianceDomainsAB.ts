import type {
  ComplianceDomain,
  ComplianceStatus,
  DriftMetricsReport,
  FrameworkResult,
  MemoryDump,
  ProofOfErasureReceipt,
  SealDiffResult,
  TemporalGraphReport,
  ThreatHuntReport,
} from './types';

export interface ComplianceContext {
  dump: MemoryDump;
  temporal: TemporalGraphReport;
  drift: DriftMetricsReport;
  threats: ThreatHuntReport;
  sealDiff: SealDiffResult;
  proofOfErasure: ProofOfErasureReceipt;
}

export function mkFramework(
  id: string,
  name: string,
  shortName: string,
  domain: ComplianceDomain,
  clauses: string[],
  fails: Array<[string, string]>,
  warns: Array<[string, string]>,
  passText: string,
  remediation: string
): FrameworkResult {
  const status: ComplianceStatus = fails.length > 0 ? 'FAIL' : warns.length > 0 ? 'WARN' : 'PASS';
  const active = fails.length > 0 ? fails : warns;
  return {
    id,
    name,
    shortName,
    domain,
    clauses,
    triggeredClauses: [...new Set(active.map((x) => x[0]))],
    status,
    findingSummary: active.length > 0 ? active.map((x) => x[1]).join(' ') : passText,
    remediation: status === 'PASS' ? 'Controls verified under RFC-8785 Merkle baseline.' : remediation,
  };
}

export function evaluateDomainsAB(ctx: ComplianceContext): FrameworkResult[] {
  const { dump, temporal, drift, threats, sealDiff } = ctx;
  const nSup = temporal.supersessions.length;
  const nCon = temporal.contradictions.length;
  const nCas = temporal.cascadeStale.length;
  const nCyc = temporal.cycles.length;
  const nExp = temporal.expiredActiveRecordIds.length;
  const nPoi = threats.poisonings.length;
  const nZom = threats.zombies.length;
  const sealBroken = sealDiff.hasBaseline && !sealDiff.intact;
  const decCorrupt = temporal.blastRadius.corruptedDecisionCount;

  const isClinical = dump.records.some((r) =>
    /(clinical|patient|dose|mg|warfarin|inr|triage)/i.test(`${r.entity} ${r.content}`)
  );
  const hasShadowingConflict =
    temporal.supersessions.some((s) => s.olderWeight >= s.newerWeight) ||
    (nCon > 0 && nSup === 0);

  return [
    mkFramework(
      'EU_AI_ACT',
      'EU AI Act (Reg. 2024/1689)',
      'EU AI Act',
      'AI_GOVERNANCE',
      ['Art. 9', 'Art. 10', 'Art. 12', 'Art. 14', 'Art. 15'],
      [
        ...(nPoi > 0 ? ([['Art. 15', `${nPoi} adversarial memory poisoning vector(s) compromise robustness.`]] as Array<[string, string]>) : []),
        ...(hasShadowingConflict || decCorrupt > 0
          ? ([['Art. 10', `${nCon} active policy conflict(s) and ${decCorrupt} corrupted decision(s) violate data governance.`]] as Array<[string, string]>)
          : []),
        ...(sealBroken ? ([['Art. 12', 'Tamper-evident record-keeping Merkle seal is broken.']] as Array<[string, string]>) : []),
      ],
      drift.driftSeverity !== 'STABLE' || nSup > 0 || nCas > 0
        ? [['Art. 10', `Stale memory drift (${nSup} supersession, D_JS=${drift.jsDivergence.toFixed(3)} bits) triggers Art. 14 oversight.`]]
        : [],
      'Bitemporal data governance, traceability logs, and poisoning resilience verified.',
      'Archive superseded facts, quarantine cascade-stale decisions, neutralize ASI06 payloads, and re-seal.'
    ),

    mkFramework(
      'ISO_42001',
      'ISO/IEC 42001:2023 AI Management',
      'ISO/IEC 42001',
      'AI_GOVERNANCE',
      ['Clause 6.1.2', 'Annex A.7.4', 'Annex A.9.3'],
      [
        ...(nSup > 0 && decCorrupt >= 2
          ? ([['Annex A.7.4', `${nSup} unarchived policy supersession(s) corrupted ${decCorrupt} downstream decisions.`]] as Array<[string, string]>)
          : []),
        ...(drift.driftSeverity === 'CRITICAL'
          ? ([['Annex A.9.3', `Critical lifecycle drift (D_JS=${drift.jsDivergence.toFixed(3)}, CFI=${drift.catastrophicForgettingIndex.toFixed(2)}).`]] as Array<[string, string]>)
          : []),
      ],
      nSup > 0 || nCas > 0 || drift.driftSeverity === 'ELEVATED'
        ? [['Clause 6.1.2', `Elevated AI memory lifecycle risk (${nSup} supersession, ${nCas} cascade-stale).`]]
        : [],
      'AIMS data quality lifecycle and continuous monitoring controls operating within bounds.',
      'Execute deterministic memory recalibration to restore CORE_POLICY weights and retire stale data.'
    ),

    mkFramework(
      'ISO_23894',
      'ISO/IEC 23894:2023 AI Risk Mgmt',
      'ISO/IEC 23894',
      'AI_GOVERNANCE',
      ['Clause 6.3', 'Clause 6.4.2', 'Clause 6.5.3'],
      [
        ...(drift.jsDivergence >= 0.3 || drift.psi >= 0.45
          ? ([['Clause 6.4.2', `Severe distribution shift (D_JS=${drift.jsDivergence.toFixed(3)}, PSI=${drift.psi.toFixed(3)}) exceeds risk tolerance.`]] as Array<[string, string]>)
          : []),
        ...(nCyc > 0 ? ([['Clause 6.3', `${nCyc} cyclic derivedFrom lineage loop(s) detected.`]] as Array<[string, string]>) : []),
      ],
      drift.jsDivergence >= 0.14 || drift.catastrophicForgettingIndex >= 0.22 || nCas > 0
        ? [['Clause 6.5.3', `Drift/forgetting indicators elevated (D_JS=${drift.jsDivergence.toFixed(3)}, CFI=${drift.catastrophicForgettingIndex.toFixed(2)}).`]]
        : [],
      'Statistical epoch divergence, PSI stability, and acyclic lineage risk thresholds satisfied.',
      'Re-anchor foundational CORE_POLICY distribution and prune unverified episodic noise.'
    ),

    mkFramework(
      'NIST_AI_RMF',
      'NIST AI RMF 1.0 + AI 600-1 (GAI)',
      'NIST AI RMF',
      'AI_GOVERNANCE',
      ['MAP 2.3', 'MEASURE 2.5', 'MANAGE 4.1'],
      nPoi > 0 || decCorrupt >= 2
        ? [['MANAGE 4.1', `Active GAI grounding corruption (${decCorrupt} bad decisions, ${nPoi} poisoning findings).`]]
        : [],
      nSup > 0 || nCas > 0 || drift.driftSeverity !== 'STABLE'
        ? [['MEASURE 2.5', `Grounding staleness (${nSup} superseded, ${nCas} cascade) degrades trustworthiness.`]]
        : [],
      'NIST AI 600-1 RAG grounding integrity, drift telemetry, and incident controls verified.',
      'Quarantine corrupted grounding nodes and establish post-recalibration baseline metrics.'
    ),

    mkFramework(
      'GDPR',
      'EU GDPR (2016/679)',
      'EU GDPR',
      'PRIVACY_ERASURE',
      ['Art. 5(1)(d)', 'Art. 17', 'Art. 25'],
      [
        ...(nZom > 0
          ? ([['Art. 17', `${nZom} un-erased direct/transitive Zombie Memor${nZom === 1 ? 'y' : 'ies'} violate Right to Erasure.`]] as Array<[string, string]>)
          : []),
        ...(nCon > 0 && nZom > 0
          ? ([['Art. 5(1)(d)', 'Inaccurate superseded records persist on regulated subjects.']] as Array<[string, string]>)
          : []),
      ],
      nSup > 0 || nExp > 0
        ? [['Art. 5(1)(d)', `${nSup + nExp} outdated active record(s) require accuracy rectification.`]]
        : [],
      'Factual accuracy (Art. 5(1)(d)) and cryptographic cascade erasure (Art. 17/25) verified.',
      'Run Cascade Tombstoning across all direct + derivedFrom subject lineages and mint Proof-of-Erasure.'
    ),

    mkFramework(
      'CCPA_CPRA',
      'California CCPA / CPRA',
      'CCPA / CPRA',
      'PRIVACY_ERASURE',
      ['§1798.105', '§1798.100(d)'],
      nZom > 0
        ? [['§1798.105', `${nZom} consumer memory/derived inference node(s) retained despite active deletion request.`]]
        : [],
      nExp > 0
        ? [['§1798.100(d)', `${nExp} record(s) retained active beyond stated validTo retention window.`]]
        : [],
      'Consumer deletion propagation across primary and derived inference records verified.',
      'Propagate §1798.105 deletion tombstones to all downstream derived agent memories.'
    ),

    mkFramework(
      'SAUDI_UAE_PDPL',
      'Saudi PDPL (SDAIA) & UAE PDPL',
      'Saudi / UAE PDPL',
      'PRIVACY_ERASURE',
      ['Saudi Art. 18', 'Saudi Art. 11', 'UAE Art. 9'],
      nZom > 0
        ? [['Saudi Art. 18', `${nZom} record(s) violate mandatory destruction upon erasure/purpose termination.`]]
        : [],
      nCon > 0
        ? [['Saudi Art. 11', `${nCon} unverified conflicting record(s) require pre-processing accuracy check.`]]
        : [],
      'Sovereign mandatory destruction (Art. 18) and pre-processing data accuracy (Art. 11) verified.',
      'Execute irreversible cryptographic tombstoning and archive conflicting records.'
    ),

    mkFramework(
      'HIPAA',
      'HIPAA Security Rule (45 CFR 164)',
      'HIPAA Security',
      'PRIVACY_ERASURE',
      ['§164.312(c)(1)', '§164.312(b)'],
      [
        ...(sealBroken ? ([['§164.312(c)(1)', 'Improper alteration detected: memory seal integrity failed.']] as Array<[string, string]>) : []),
        ...(hasShadowingConflict && isClinical
          ? ([['§164.312(c)(1)', `Shadowing clinical dosing conflict (${nCon}) endangers patient safety.`]] as Array<[string, string]>)
          : []),
      ],
      (nSup > 0 && isClinical) || nCas > 0 || nPoi > 0
        ? [['§164.312(c)(1)', `Clinical integrity alert: ${nSup} unarchived dosing supersession(s), ${nCas} cascade-stale summary.`]]
        : [],
      'Electronic record integrity (§164.312(c)(1)) and cryptographic audit controls (§164.312(b)) verified.',
      'Retire superseded clinical dosing memories and re-certify Merkle integrity seal.'
    ),
  ];
}
