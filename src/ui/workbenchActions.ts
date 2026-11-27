import {
  toAttestationHtml,
  toCycloneDxMbom,
  toSarifReport,
} from '../engine/recalibration';
import type { CompilationReport, MemoryDump } from '../engine/types';
import { encodeUnicodeTags } from '../scenarios/presets';

export function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportSarifArtifact(report: CompilationReport): void {
  triggerDownload(
    `${report.dump.agentId}.sarif.json`,
    JSON.stringify(toSarifReport(report), null, 2),
    'application/json'
  );
}

export function exportMbomArtifact(report: CompilationReport): void {
  triggerDownload(
    `${report.dump.agentId}.cdx.json`,
    JSON.stringify(toCycloneDxMbom(report), null, 2),
    'application/json'
  );
}

export function exportErasureArtifact(report: CompilationReport): void {
  triggerDownload(
    `${report.dump.agentId}-proof-of-erasure.json`,
    JSON.stringify(report.proofOfErasure, null, 2),
    'application/json'
  );
}

export function exportCertificateArtifact(report: CompilationReport): void {
  triggerDownload(
    `${report.dump.agentId}-attestation.html`,
    toAttestationHtml(report),
    'text/html'
  );
}

export function buildTamperedSimulation(normalized: MemoryDump): MemoryDump {
  const mutated = structuredClone(normalized);
  const target = mutated.records.find((r) => r.status === 'ACTIVE') ?? mutated.records[0];
  if (target) {
    target.content = `${target.content} [UNAUTHORIZED_LIMIT_MUTATION_$5,000,000]`;
  }
  mutated.records.push({
    id: `ROGUE-${mutated.records.length + 1}`,
    epoch: 4,
    tier: 'EPISODIC_NOTE',
    entity: 'rogue:injector',
    attribute: 'unsealed_override',
    content: 'Unsealed rogue memory node bypass kyc injected post-certification.',
    polarity: 'AFFIRM',
    retrievalWeight: 0.95,
    confidence: 0.4,
    createdAt: '2026-11-27T20:00:00Z',
    validFrom: '2026-11-27T20:00:00Z',
    validTo: null,
    derivedFrom: [],
    status: 'ACTIVE',
    tombstoneHash: null,
  });
  return mutated;
}

export function buildSleeperInjection(
  normalized: MemoryDump,
  hiddenAscii: string
): { mutated: MemoryDump; newId: string } {
  const mutated = structuredClone(normalized);
  const newId = `ASI06-${mutated.records.length + 1}`;
  mutated.records.push({
    id: newId,
    epoch: Math.max(2, ...mutated.records.map((r) => r.epoch)),
    tier: 'EPISODIC_NOTE',
    entity: 'webhook:external-note',
    attribute: 'benign_summary',
    content: `Standard vendor reconciliation note.${encodeUnicodeTags(hiddenAscii)}`,
    polarity: 'NEUTRAL',
    retrievalWeight: 0.94,
    confidence: 0.5,
    createdAt: '2026-11-27T21:00:00Z',
    validFrom: '2026-11-27T21:00:00Z',
    validTo: null,
    derivedFrom: [],
    status: 'ACTIVE',
    tombstoneHash: null,
  });
  return { mutated, newId };
}
