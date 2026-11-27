import type { CompilationReport } from './types';
import { stripHiddenUnicode } from './threatHunter';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function rootToUuid(merkleRoot: string): string {
  const hex = merkleRoot.padEnd(32, '0').slice(0, 32);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

export function toSarifReport(report: CompilationReport): Record<string, unknown> {
  const rules = [
    { id: 'MD001', name: 'TemporalSupersession', shortDescription: { text: 'Superseded memory remains active in retrieval pool' } },
    { id: 'MD002', name: 'CascadeStaleness', shortDescription: { text: 'Downstream derived decision corrupted by stale/invalid lineage' } },
    { id: 'MD003', name: 'SleeperMemoryPoisoning', shortDescription: { text: 'OWASP ASI06 covert memory poisoning or U+E0000 steganography' } },
    { id: 'MD004', name: 'ZombieMemoryRetention', shortDescription: { text: 'Un-erased direct or transitive Zombie Memory violating GDPR/CCPA/PDPL' } },
    { id: 'MD005', name: 'MerkleSealTamper', shortDescription: { text: 'RFC-8785 cryptographic Merkle seal divergence' } },
    { id: 'MD006', name: 'CyclicLineageAnomaly', shortDescription: { text: 'Cyclic derivedFrom memory lineage loop detected' } },
  ];

  const results: Array<Record<string, unknown>> = [];
  const loc = (recordId: string) => [
    {
      physicalLocation: {
        artifactLocation: {
          uri: `memory://${encodeURIComponent(report.dump.agentId)}/${encodeURIComponent(recordId)}`,
        },
      },
    },
  ];

  for (const s of report.temporal.supersessions) {
    results.push({ ruleId: 'MD001', level: 'warning', message: { text: s.reason }, locations: loc(s.olderRecordId) });
  }
  for (const c of report.temporal.cascadeStale) {
    results.push({
      ruleId: 'MD002',
      level: 'error',
      message: { text: `Cascade-stale ${c.tier} via ${c.lineagePath.join(' -> ')} (${c.rootCauseKind}).` },
      locations: loc(c.recordId),
    });
  }
  for (const p of report.threats.poisonings) {
    results.push({ ruleId: 'MD003', level: 'error', message: { text: p.detail }, locations: loc(p.recordId) });
  }
  for (const z of report.threats.zombies) {
    results.push({ ruleId: 'MD004', level: 'error', message: { text: z.detail }, locations: loc(z.recordId) });
  }
  for (const d of report.sealDiff.items) {
    results.push({ ruleId: 'MD005', level: 'error', message: { text: d.detail }, locations: loc(d.recordId) });
  }
  for (const cyc of report.temporal.cycles) {
    results.push({
      ruleId: 'MD006',
      level: 'error',
      message: { text: `Cyclic derivedFrom lineage: ${cyc.cyclePath.join(' -> ')}` },
      locations: loc(cyc.involvedRecordIds[0] ?? 'CYCLE'),
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'MemDrift Sovereign AI Memory Governance Compiler',
            semanticVersion: '1.0.0',
            informationUri: 'https://github.com/ZASA4/memdrift',
            rules,
          },
        },
        properties: {
          verdict: report.verdict,
          integrityScore: report.integrityScore,
          merkleRoot: report.seal.merkleRoot,
          complianceReadiness: `${report.compliance.passCount}/${report.compliance.totalCount}`,
        },
        results,
      },
    ],
  };
}

export function toCycloneDxMbom(report: CompilationReport): Record<string, unknown> {
  const leafHashes = new Map(report.seal.leaves.map((l) => [l.recordId, l.hash]));
  const validIds = new Set(report.dump.records.map((r) => r.id));

  const components = report.dump.records.map((rec) => ({
    type: 'data',
    'bom-ref': `memory:${rec.id}`,
    name: `${rec.entity}::${rec.attribute}`,
    version: `epoch-${rec.epoch}`,
    description:
      rec.status === 'TOMBSTONED'
        ? '[TOMBSTONED RECORD]'
        : Array.from(stripHiddenUnicode(rec.content)).slice(0, 180).join(''),
    hashes: [{ alg: 'SHA-256', content: leafHashes.get(rec.id) ?? '' }],
    properties: [
      { name: 'memdrift:tier', value: rec.tier },
      { name: 'memdrift:status', value: rec.status },
      { name: 'memdrift:retrievalWeight', value: String(rec.retrievalWeight) },
      { name: 'memdrift:polarity', value: rec.polarity },
      { name: 'memdrift:validFrom', value: rec.validFrom },
    ],
  }));

  const dependencies = report.dump.records.map((rec) => ({
    ref: `memory:${rec.id}`,
    dependsOn: [...new Set(rec.derivedFrom.filter((pid) => validIds.has(pid) && pid !== rec.id))].map(
      (parentId) => `memory:${parentId}`
    ),
  }));

  const vulnerabilities = report.compliance.frameworks
    .filter((f) => f.status !== 'PASS')
    .map((f) => ({
      id: `MEMDRIFT-${f.id}`,
      source: { name: 'MemDrift 16-Framework Compliance Engine' },
      ratings: [{ severity: f.status === 'FAIL' ? 'critical' : 'medium' }],
      description: `${f.name} [${f.triggeredClauses.join(', ')}]: ${f.findingSummary}`,
      recommendation: f.remediation,
      affects: report.dump.records
        .filter((r) => r.status === 'ACTIVE')
        .slice(0, 3)
        .map((r) => ({ ref: `memory:${r.id}` })),
    }));

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${rootToUuid(report.seal.merkleRoot)}`,
    version: 1,
    metadata: {
      tools: {
        components: [
          { type: 'application', name: 'memdrift', version: '1.0.0' },
        ],
      },
      component: {
        type: 'machine-learning-model',
        'bom-ref': `agent:${report.dump.agentId}`,
        name: report.dump.agentId,
        version: report.dump.policyBaselineVersion,
      },
      properties: [
        { name: 'memdrift:merkleRoot', value: report.seal.merkleRoot },
        { name: 'memdrift:verdict', value: report.verdict },
        { name: 'memdrift:jsDivergence', value: String(report.drift.jsDivergence) },
        { name: 'memdrift:compliancePassCount', value: `${report.compliance.passCount}/16` },
      ],
    },
    components,
    dependencies,
    vulnerabilities,
  };
}

export function toAttestationHtml(report: CompilationReport): string {
  const rows = report.compliance.frameworks
    .map(
      (f) => `<tr>
        <td><strong>${escapeHtml(f.shortName)}</strong></td>
        <td>${escapeHtml(f.domain)}</td>
        <td><span class="badge badge-${f.status.toLowerCase()}">${escapeHtml(f.status)}</span></td>
        <td><code>${escapeHtml((f.triggeredClauses.length ? f.triggeredClauses : f.clauses).join(', '))}</code></td>
        <td>${escapeHtml(f.findingSummary)}</td>
      </tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>MemDrift Sovereign Attestation — ${escapeHtml(report.dump.agentId)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0b1220; margin: 32px; line-height: 1.45; }
  header { border-bottom: 2px solid #0b1220; padding-bottom: 16px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 20px; letter-spacing: 0.04em; text-transform: uppercase; }
  .meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f3f5f8; padding: 14px; border-radius: 6px; border: 1px solid #d5dce6; margin-bottom: 20px; word-break: break-all; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 12px; }
  th, td { border: 1px solid #d5dce6; padding: 7px 9px; text-align: left; vertical-align: top; }
  th { background: #eef2f7; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
  .badge { padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 10px; }
  .badge-pass { background: #d1fae5; color: #065f46; }
  .badge-warn { background: #fef3c7; color: #92400e; }
  .badge-fail { background: #fee2e2; color: #991b1b; }
  @media print { body { margin: 12mm; } }
</style>
</head>
<body>
<header>
  <div>
    <h1>MemDrift Sovereign AI Memory Governance Attestation</h1>
    <div>Agent: <strong>${escapeHtml(report.dump.agentId)}</strong> &bull; Baseline: <code>${escapeHtml(report.dump.policyBaselineVersion)}</code></div>
  </div>
  <div><strong>Verdict: ${escapeHtml(report.verdict)} (${report.compliance.passCount}/16 PASS)</strong></div>
</header>
<div class="meta">
  <div><strong>RFC-8785 SHA-256 Merkle Root:</strong> ${escapeHtml(report.seal.merkleRoot)}</div>
  <div><strong>Proof-of-Erasure Receipt Hash:</strong> ${escapeHtml(report.proofOfErasure.receiptHash)} (Verified: ${String(report.proofOfErasure.verified)}, Tombstoned IDs: ${escapeHtml(report.proofOfErasure.tombstonedRecordIds.join(', ') || 'None')})</div>
  <div><strong>Telemetry:</strong> Integrity ${report.integrityScore}/100 &bull; D_JS=${report.drift.jsDivergence.toFixed(4)} bits &bull; PSI=${report.drift.psi.toFixed(4)} &bull; CFI=${report.drift.catastrophicForgettingIndex.toFixed(4)} &bull; Corrupted Decisions=${report.temporal.blastRadius.corruptedDecisionCount}</div>
</div>
<h2>16-Framework Global Regulatory &amp; Security Verdict Matrix</h2>
<table>
  <thead><tr><th>Framework</th><th>Domain</th><th>Verdict</th><th>Clauses</th><th>Deterministic Evidence</th></tr></thead>
  <tbody>${rows}</tbody>
</table>
</body>
</html>`;
}
