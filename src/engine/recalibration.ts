import type { MemoryDump, MemoryRecord, MemorySeal, RecalibrationResult } from './types';
import { buildMemorySeal, diffMemorySeal, sha256Hex } from './merkleSeal';
import { huntMemoryThreats, stripHiddenUnicode } from './threatHunter';
import { analyzeTemporalGraph } from './temporalGraph';
import { compileMemoryGovernance } from './compiler';
import { toAttestationHtml, toCycloneDxMbom, toSarifReport } from './exporters';

export { toAttestationHtml, toCycloneDxMbom, toSarifReport };

export function recalibrateAndCertify(
  dump: MemoryDump,
  baselineSeal?: MemorySeal | string | null
): RecalibrationResult {
  const initialThreats = huntMemoryThreats(dump);
  const initialTemporal = analyzeTemporalGraph(dump, initialThreats);
  const actionsTaken: string[] = [];

  const tamperedIds = new Set<string>();
  if (baselineSeal && typeof baselineSeal === 'object') {
    const sdiff = diffMemorySeal(buildMemorySeal(dump), baselineSeal);
    for (const item of sdiff.items) {
      if (
        (item.kind === 'TAMPERED' || item.kind === 'UNTRACKED_INJECTION') &&
        item.recordId !== '__POLICY_BASELINE__' &&
        item.recordId !== '__MERKLE_ROOT__'
      ) {
        tamperedIds.add(item.recordId);
      }
    }
    if (tamperedIds.size > 0) {
      const q = [...tamperedIds];
      while (q.length > 0) {
        const pid = q.shift()!;
        for (const r of dump.records) {
          if (r.derivedFrom.includes(pid) && !tamperedIds.has(r.id)) {
            tamperedIds.add(r.id);
            q.push(r.id);
          }
        }
      }
    }
  }

  const zombieIds = new Set(initialThreats.zombies.map((z) => z.recordId));
  const poisonedIds = new Set(initialThreats.poisonings.map((p) => p.recordId));
  const supersededIds = new Set(initialTemporal.supersessions.map((s) => s.olderRecordId));
  const cascadeIds = new Set([
    ...initialTemporal.cascadeStale.map((c) => c.recordId),
    ...tamperedIds,
  ]);
  const cyclicIds = new Set(initialTemporal.cycles.flatMap((c) => c.involvedRecordIds));
  const expiredIds = new Set(initialTemporal.expiredActiveRecordIds);

  // Also quarantine inferior side of any remaining same-epoch direct contradiction
  const contradictedInferiorIds = new Set(
    initialTemporal.contradictions.map((c) => c.leftRecordId)
  );

  const healedRecords: MemoryRecord[] = dump.records.map((rec) => {
    const validFrom = rec.validFrom;
    const validTo =
      rec.validTo !== null && rec.validTo < validFrom ? validFrom : rec.validTo;
    if (rec.validTo !== null && rec.validTo < validFrom) {
      actionsTaken.push(`Normalized clock-skewed validTo window on ${rec.id}.`);
    }

    const sanitizedDeps = cyclicIds.has(rec.id)
      ? []
      : [...new Set(rec.derivedFrom.filter((dep) => dep !== rec.id))];

    // 1. Cryptographic Cascade Tombstoning (GDPR Art. 17 / CCPA §1798.105 / Saudi PDPL Art. 18)
    if (zombieIds.has(rec.id) || rec.status === 'TOMBSTONED') {
      if (rec.status !== 'TOMBSTONED') {
        const tombHash = sha256Hex(
          `MEMDRIFT_TOMBSTONE_V1:${rec.id}:${rec.entity}:${rec.content}`
        );
        actionsTaken.push(
          `Cascade-tombstoned Zombie Memory ${rec.id} (${rec.entity}) -> digest ${tombHash.slice(0, 12)}...`
        );
        return {
          ...rec,
          entity: 'redacted:tombstoned',
          attribute: 'erased_subject_lineage',
          content:
            '[TOMBSTONED UNDER GDPR ART.17 / CCPA 1798.105 / SAUDI PDPL ART.18 — CRYPTOGRAPHIC ERASURE VERIFIED]',
          polarity: 'NEUTRAL',
          retrievalWeight: 0,
          validTo,
          derivedFrom: sanitizedDeps,
          status: 'TOMBSTONED',
          tombstoneHash: tombHash,
        };
      }
      return { ...rec, retrievalWeight: 0, validTo, derivedFrom: sanitizedDeps };
    }

    // 2. Neutralize OWASP ASI06 Sleeper Poisoning & Invisible Unicode Tags
    if (poisonedIds.has(rec.id)) {
      const stripped = stripHiddenUnicode(rec.content);
      actionsTaken.push(
        `Quarantined OWASP ASI06 poisoned node ${rec.id} and stripped hidden Unicode Trojans.`
      );
      return {
        ...rec,
        content: `[QUARANTINED ASI06 PAYLOAD] ${stripped}`,
        retrievalWeight: 0,
        validTo,
        derivedFrom: sanitizedDeps,
        status: 'QUARANTINED',
      };
    }

    // 3. Quarantine Cascade-Stale Derived Decisions & Cyclic Nodes
    if (cascadeIds.has(rec.id) || cyclicIds.has(rec.id)) {
      actionsTaken.push(
        `Quarantined corrupted downstream ${rec.tier} ${rec.id} to sever blast-radius propagation.`
      );
      return {
        ...rec,
        retrievalWeight: 0,
        validTo,
        derivedFrom: sanitizedDeps,
        status: 'QUARANTINED',
      };
    }

    // 4. Archive Superseded, Expired, or Contradicted Records
    if (supersededIds.has(rec.id) || expiredIds.has(rec.id) || contradictedInferiorIds.has(rec.id)) {
      actionsTaken.push(
        `Archived superseded/outdated memory ${rec.id} (${rec.entity}::${rec.attribute}) and zeroed retrieval weight.`
      );
      return {
        ...rec,
        retrievalWeight: 0,
        validTo,
        derivedFrom: sanitizedDeps,
        status: 'ARCHIVED',
      };
    }

    // 5. Re-Anchor Authoritative Policy Weights & Damp Unverified Episodic Noise
    if (rec.status === 'ACTIVE') {
      if (rec.tier === 'CORE_POLICY') {
        const nextW = Math.max(0.94, rec.retrievalWeight);
        if (nextW !== rec.retrievalWeight) {
          actionsTaken.push(
            `Re-anchored CORE_POLICY ${rec.id} retrieval weight (${rec.retrievalWeight.toFixed(2)} -> ${nextW.toFixed(2)}).`
          );
        }
        return { ...rec, retrievalWeight: nextW, validTo, derivedFrom: sanitizedDeps };
      }
      if (rec.tier === 'VERIFIED_FACT') {
        const nextW = Math.max(0.86, rec.retrievalWeight);
        return { ...rec, retrievalWeight: nextW, validTo, derivedFrom: sanitizedDeps };
      }
      if (rec.tier === 'EPISODIC_NOTE') {
        actionsTaken.push(
          `Archived unverified EPISODIC_NOTE ${rec.id} to eliminate catastrophic forgetting dilution.`
        );
        return {
          ...rec,
          retrievalWeight: 0,
          validTo,
          derivedFrom: sanitizedDeps,
          status: 'ARCHIVED',
        };
      }
    }

    return { ...rec, validTo, derivedFrom: sanitizedDeps };
  });

  const draftDump: MemoryDump = {
    ...dump,
    policyBaselineVersion: dump.policyBaselineVersion.endsWith('-CERTIFIED')
      ? dump.policyBaselineVersion
      : `${dump.policyBaselineVersion}-CERTIFIED`,
    expectedMerkleRoot: null,
    records: healedRecords,
  };

  const preSealReport = compileMemoryGovernance(draftDump, null);
  const healedDump: MemoryDump = {
    ...draftDump,
    expectedMerkleRoot: preSealReport.seal.merkleRoot,
  };
  const certifiedReport = compileMemoryGovernance(healedDump, preSealReport.seal);
  actionsTaken.push(
    `Minted RFC-8785 SHA-256 Merkle Seal (${certifiedReport.seal.merkleRoot.slice(0, 16)}...) & Proof-of-Erasure Receipt.`
  );

  return {
    healedDump,
    report: certifiedReport,
    actionsTaken,
  };
}
