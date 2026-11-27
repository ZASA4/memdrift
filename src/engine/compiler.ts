import type {
  AuditVerdict,
  CompilationReport,
  MemoryDump,
  MemorySeal,
  ParseDiagnostics,
} from './types';
import { normalizeMemoryInput } from './adapters';
import { huntMemoryThreats } from './threatHunter';
import { analyzeTemporalGraph } from './temporalGraph';
import { computeDriftMetrics } from './driftMetrics';
import { buildMemorySeal, buildProofOfErasure, diffMemorySeal } from './merkleSeal';
import { evaluateComplianceMatrix } from './complianceMatrix';

function isCanonicalDump(val: unknown): val is MemoryDump {
  if (typeof val !== 'object' || val === null || Array.isArray(val)) return false;
  const obj = val as Record<string, unknown>;
  if (
    typeof obj.agentId !== 'string' ||
    !Array.isArray(obj.records) ||
    !Array.isArray(obj.erasureRequests) ||
    typeof obj.policyBaselineVersion !== 'string'
  ) {
    return false;
  }
  return obj.records.every(
    (r) =>
      typeof r === 'object' &&
      r !== null &&
      !Array.isArray(r) &&
      typeof (r as Record<string, unknown>).id === 'string' &&
      typeof (r as Record<string, unknown>).tier === 'string' &&
      typeof (r as Record<string, unknown>).status === 'string' &&
      typeof (r as Record<string, unknown>).retrievalWeight === 'number' &&
      typeof (r as Record<string, unknown>).confidence === 'number' &&
      typeof (r as Record<string, unknown>).validFrom === 'string' &&
      'validTo' in (r as Record<string, unknown>) &&
      Array.isArray((r as Record<string, unknown>).derivedFrom)
  );
}

export function compileMemoryGovernance(
  input: unknown,
  baselineSeal?: MemorySeal | string | null
): CompilationReport {
  const start = typeof performance !== 'undefined' ? performance.now() : Date.now();

  let dump: MemoryDump;
  let diagnostics: ParseDiagnostics;

  if (isCanonicalDump(input)) {
    const clockSkewCount = input.records.filter(
      (r) => r.validTo !== null && r.validTo < r.validFrom
    ).length;
    dump = input;
    diagnostics = {
      detectedFormat: 'MEMDRIFT_NATIVE',
      warnings:
        clockSkewCount > 0
          ? [`Detected ${clockSkewCount} record(s) with bitemporal clock skew.`]
          : [],
      errors: [],
      recoveredCount: 0,
      clockSkewCount,
    };
  } else {
    const normalized = normalizeMemoryInput(input);
    dump = normalized.dump;
    diagnostics = normalized.diagnostics;
  }

  const threats = huntMemoryThreats(dump);
  const temporal = analyzeTemporalGraph(dump, threats);
  const drift = computeDriftMetrics(dump);
  const seal = buildMemorySeal(dump);
  const effectiveBaseline = baselineSeal ?? dump.expectedMerkleRoot ?? null;
  const sealDiff = diffMemorySeal(seal, effectiveBaseline);
  const proofOfErasure = buildProofOfErasure(dump, seal, threats.zombies.length);

  const compliance = evaluateComplianceMatrix({
    dump,
    temporal,
    drift,
    threats,
    sealDiff,
    proofOfErasure,
  });

  const penalty =
    threats.poisonings.length * 22 +
    threats.zombies.length * 14 +
    temporal.supersessions.length * 12 +
    temporal.contradictions.length * 10 +
    temporal.cascadeStale.length * 9 +
    temporal.cycles.length * 20 +
    temporal.clockSkewRecordIds.length * 8 +
    Math.round(drift.jsDivergence * 35) +
    Math.round(drift.catastrophicForgettingIndex * 20) +
    (sealDiff.hasBaseline && !sealDiff.intact ? 35 : 0);

  const integrityScore = Math.max(0, Math.min(100, 100 - penalty));

  let verdict: AuditVerdict = 'VERIFIED COMPLIANT';
  if (
    compliance.failCount > 0 ||
    threats.poisonings.length > 0 ||
    threats.zombies.length > 0 ||
    (sealDiff.hasBaseline && !sealDiff.intact) ||
    drift.driftSeverity === 'CRITICAL'
  ) {
    verdict = 'CRITICAL DECAY';
  } else if (
    compliance.warnCount > 0 ||
    temporal.supersessions.length > 0 ||
    temporal.cascadeStale.length > 0 ||
    drift.driftSeverity === 'ELEVATED'
  ) {
    verdict = 'DRIFT WARN';
  }

  const end = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const durationMs = Math.max(0.05, Math.round((end - start) * 100) / 100);

  return {
    dump,
    diagnostics,
    verdict,
    integrityScore,
    durationMs,
    seal,
    sealDiff,
    proofOfErasure,
    temporal,
    drift,
    threats,
    compliance,
  };
}
