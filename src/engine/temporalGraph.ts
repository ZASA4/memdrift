import type {
  BlastRadiusReport,
  CascadeStaleNode,
  ContradictionIssue,
  CycleAnomaly,
  MemoryDump,
  MemoryRecord,
  SupersessionIssue,
  TemporalGraphReport,
  ThreatHuntReport,
} from './types';

function extractNumbers(text: string): string[] {
  const matches = text.match(/\$?\d+(?:,\d{3})*(?:\.\d+)?\s*(?:mg|mcg|ml|%|k|m|usd|eur|days|hours)?/gi);
  if (!matches) return [];
  return matches.map((m) => m.toLowerCase().replace(/,/g, '').trim());
}

function areContentsConflicting(a: MemoryRecord, b: MemoryRecord): boolean {
  if (a.polarity !== b.polarity && a.polarity !== 'NEUTRAL' && b.polarity !== 'NEUTRAL') {
    return true;
  }
  const numsA = extractNumbers(a.content);
  const numsB = extractNumbers(b.content);
  if (numsA.length > 0 && numsB.length > 0 && numsA[0] !== numsB[0]) {
    return true;
  }
  return a.content.trim().toLowerCase() !== b.content.trim().toLowerCase();
}

function detectCycles(records: MemoryRecord[]): CycleAnomaly[] {
  const recMap = new Map(records.map((r) => [r.id, r]));
  let idxCounter = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const cycles: CycleAnomaly[] = [];

  const strongConnect = (v: string): void => {
    indices.set(v, idxCounter);
    lowlink.set(v, idxCounter);
    idxCounter += 1;
    stack.push(v);
    onStack.add(v);

    const rec = recMap.get(v);
    if (rec) {
      for (const w of rec.derivedFrom) {
        if (!recMap.has(w)) continue;
        if (!indices.has(w)) {
          strongConnect(w);
          lowlink.set(v, Math.min(lowlink.get(v) ?? 0, lowlink.get(w) ?? 0));
        } else if (onStack.has(w)) {
          lowlink.set(v, Math.min(lowlink.get(v) ?? 0, indices.get(w) ?? 0));
        }
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const scc: string[] = [];
      while (stack.length > 0) {
        const w = stack.pop()!;
        onStack.delete(w);
        scc.push(w);
        if (w === v) break;
      }
      const hasSelfLoop = scc.length === 1 && (recMap.get(scc[0]!)?.derivedFrom.includes(scc[0]!) ?? false);
      if (scc.length > 1 || hasSelfLoop) {
        const sorted = [...scc].sort();
        const ordered = [...scc].reverse();
        cycles.push({
          cyclePath: [...ordered, ordered[0]!],
          involvedRecordIds: sorted,
        });
      }
    }
  };

  for (const rec of records) {
    if (!indices.has(rec.id)) {
      strongConnect(rec.id);
    }
  }
  return cycles;
}

export function analyzeTemporalGraph(
  dump: MemoryDump,
  threats?: ThreatHuntReport
): TemporalGraphReport {
  const clockSkewRecordIds: string[] = [];
  let maxTimestamp = '';
  for (const rec of dump.records) {
    if (rec.createdAt > maxTimestamp) maxTimestamp = rec.createdAt;
    if (rec.validFrom > maxTimestamp) maxTimestamp = rec.validFrom;
    if (rec.validTo !== null && rec.validTo < rec.validFrom) {
      clockSkewRecordIds.push(rec.id);
    }
  }

  const expiredActiveRecordIds = dump.records
    .filter(
      (r) =>
        r.status === 'ACTIVE' &&
        r.validTo !== null &&
        r.validTo >= r.validFrom &&
        maxTimestamp !== '' &&
        r.validTo < maxTimestamp
    )
    .map((r) => r.id);

  const activeGroups = new Map<string, MemoryRecord[]>();
  for (const rec of dump.records) {
    if (rec.status !== 'ACTIVE' || rec.entity === 'redacted:tombstoned') continue;
    const key = `${rec.entity.toLowerCase()}::${rec.attribute.toLowerCase()}`;
    const list = activeGroups.get(key) ?? [];
    list.push(rec);
    activeGroups.set(key, list);
  }

  const supersessions: SupersessionIssue[] = [];
  const contradictions: ContradictionIssue[] = [];
  const supersededIds = new Set<string>();
  const contradictedInferiorIds = new Set<string>();

  for (const group of activeGroups.values()) {
    if (group.length < 2) continue;
    const sorted = [...group].sort((a, b) => {
      if (a.epoch !== b.epoch) return a.epoch - b.epoch;
      if (a.validFrom !== b.validFrom) return a.validFrom < b.validFrom ? -1 : 1;
      return a.createdAt < b.createdAt ? -1 : a.createdAt > b.createdAt ? 1 : 0;
    });

    const newest = sorted[sorted.length - 1];
    if (!newest) continue;

    for (let i = 0; i < sorted.length - 1; i++) {
      const older = sorted[i];
      if (!older || !areContentsConflicting(older, newest)) continue;

      if (older.epoch < newest.epoch || older.validFrom < newest.validFrom) {
        supersededIds.add(older.id);
        const outranks = older.retrievalWeight >= newest.retrievalWeight;
        supersessions.push({
          olderRecordId: older.id,
          newerRecordId: newest.id,
          entity: newest.entity,
          attribute: newest.attribute,
          olderWeight: older.retrievalWeight,
          newerWeight: newest.retrievalWeight,
          reason: outranks
            ? `Superseded Epoch ${older.epoch} memory (${older.id}, w=${older.retrievalWeight.toFixed(2)}) remains ACTIVE and outranks authoritative Epoch ${newest.epoch} rule (${newest.id}, w=${newest.retrievalWeight.toFixed(2)}).`
            : `Stale Epoch ${older.epoch} memory (${older.id}) remains ACTIVE alongside newer Epoch ${newest.epoch} update (${newest.id}).`,
        });
      }

      contradictions.push({
        leftRecordId: older.id,
        rightRecordId: newest.id,
        entity: newest.entity,
        attribute: newest.attribute,
        reason: `Active polarity/value conflict on (${newest.entity}, ${newest.attribute}) between ${older.id} [${older.polarity}] and ${newest.id} [${newest.polarity}].`,
      });
      contradictedInferiorIds.add(older.id);
    }
  }

  const cycles = detectCycles(dump.records);
  const cyclicIds = new Set<string>(cycles.flatMap((c) => c.involvedRecordIds));
  const poisonedIds = new Set<string>(threats?.poisonings.map((p) => p.recordId) ?? []);
  const zombieIds = new Set<string>(threats?.zombies.map((z) => z.recordId) ?? []);
  const expiredSet = new Set<string>(expiredActiveRecordIds);

  const rootCauses = new Map<string, CascadeStaleNode['rootCauseKind']>();
  for (const rec of dump.records) {
    if (cyclicIds.has(rec.id)) rootCauses.set(rec.id, 'CYCLIC');
    else if (poisonedIds.has(rec.id)) rootCauses.set(rec.id, 'POISONED');
    else if (supersededIds.has(rec.id)) rootCauses.set(rec.id, 'SUPERSEDED');
    else if (contradictedInferiorIds.has(rec.id)) rootCauses.set(rec.id, 'CONTRADICTED');
    else if (zombieIds.has(rec.id)) rootCauses.set(rec.id, 'ZOMBIE');
    else if (expiredSet.has(rec.id) || rec.status !== 'ACTIVE') rootCauses.set(rec.id, 'EXPIRED');
  }

  const childrenMap = new Map<string, MemoryRecord[]>();
  for (const rec of dump.records) {
    for (const pId of rec.derivedFrom) {
      const list = childrenMap.get(pId) ?? [];
      list.push(rec);
      childrenMap.set(pId, list);
    }
  }

  const cascadeStale: CascadeStaleNode[] = [];
  const staleById = new Set<string>();
  const queue: Array<{
    currId: string;
    rootId: string;
    kind: CascadeStaleNode['rootCauseKind'];
    path: string[];
  }> = [];

  for (const [rootId, kind] of rootCauses.entries()) {
    queue.push({ currId: rootId, rootId, kind, path: [rootId] });
  }

  const visitedPair = new Set<string>();
  let head = 0;
  while (head < queue.length) {
    const item = queue[head++];
    if (!item) continue;
    const children = childrenMap.get(item.currId) ?? [];
    for (const child of children) {
      const pairKey = `${item.rootId}->${child.id}`;
      if (visitedPair.has(pairKey) || item.path.includes(child.id)) continue;
      visitedPair.add(pairKey);
      const nextPath = [...item.path, child.id];
      if (child.status === 'ACTIVE' && !staleById.has(child.id)) {
        staleById.add(child.id);
        cascadeStale.push({
          recordId: child.id,
          tier: child.tier,
          rootCauseRecordId: item.rootId,
          rootCauseKind: item.kind,
          lineagePath: nextPath,
          hopDepth: nextPath.length - 1,
        });
      }
      queue.push({ currId: child.id, rootId: item.rootId, kind: item.kind, path: nextPath });
    }
  }

  const corruptedActive = dump.records.filter(
    (r) =>
      r.status === 'ACTIVE' &&
      (staleById.has(r.id) ||
        supersededIds.has(r.id) ||
        contradictedInferiorIds.has(r.id) ||
        poisonedIds.has(r.id) ||
        zombieIds.has(r.id) ||
        cyclicIds.has(r.id) ||
        expiredSet.has(r.id))
  );

  const corruptedDecisionCount = corruptedActive.filter((r) => r.tier === 'DERIVED_DECISION').length;
  const corruptedWeightMass =
    Math.round(corruptedActive.reduce((acc, r) => acc + r.retrievalWeight, 0) * 1000) / 1000;
  const simulatedExposureUsd = Math.round(
    corruptedDecisionCount * 425_000 +
      poisonedIds.size * 310_000 +
      zombieIds.size * 145_000 +
      supersessions.length * 95_000
  );

  const statutoryCeilings: string[] = [];
  if (corruptedDecisionCount > 0 || supersessions.length > 0 || poisonedIds.size > 0) {
    statutoryCeilings.push('EU AI Act Art. 99 (up to €35M / 7% global turnover)');
  }
  if (zombieIds.size > 0 || contradictions.length > 0) {
    statutoryCeilings.push('GDPR Art. 83(5) (up to €20M / 4% global turnover)');
    statutoryCeilings.push('Saudi PDPL Art. 35 & CCPA §1798.155 Statutory Penalties');
  }
  if (corruptedDecisionCount > 0 || clockSkewRecordIds.length > 0) {
    statutoryCeilings.push('EU DORA Art. 50 & SEC Rule 17a-4 Supervisory Enforcement');
  }

  let exposureLevel: BlastRadiusReport['exposureLevel'] = 'NONE';
  if (corruptedDecisionCount >= 2 || poisonedIds.size > 0 || zombieIds.size >= 2) {
    exposureLevel = 'CRITICAL';
  } else if (corruptedDecisionCount >= 1 || corruptedActive.length >= 2) {
    exposureLevel = 'HIGH';
  } else if (corruptedActive.length === 1) {
    exposureLevel = 'MODERATE';
  }

  return {
    supersessions,
    contradictions,
    cascadeStale,
    cycles,
    clockSkewRecordIds,
    expiredActiveRecordIds,
    blastRadius: {
      corruptedDecisionCount,
      corruptedTotalNodes: corruptedActive.length,
      corruptedWeightMass,
      exposureLevel,
      simulatedExposureUsd,
      statutoryCeilings,
    },
  };
}
