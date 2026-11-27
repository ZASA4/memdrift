import type {
  MemoryDump,
  MemoryRecord,
  MemorySeal,
  MerkleLeaf,
  ProofOfErasureReceipt,
  SealDiffItem,
  SealDiffResult,
} from './types';
import { canonicalize, sha256Hex, sha256HexAsync } from './sha256';

export { canonicalize, sha256Hex, sha256HexAsync };

const normFloat = (n: number): number => Math.round(n * 1_000_000) / 1_000_000;

export function hashMemoryRecord(record: MemoryRecord): string {
  const payload = {
    attribute: record.attribute,
    confidence: normFloat(record.confidence),
    content: record.content,
    createdAt: record.createdAt,
    derivedFrom: [...record.derivedFrom],
    entity: record.entity,
    epoch: Math.trunc(record.epoch),
    id: record.id,
    polarity: record.polarity,
    retrievalWeight: normFloat(record.retrievalWeight),
    status: record.status,
    tier: record.tier,
    tombstoneHash: record.tombstoneHash ?? null,
    validFrom: record.validFrom,
    validTo: record.validTo ?? null,
  };
  return sha256Hex('MEMDRIFT_LEAF_V1:' + canonicalize(payload));
}

export function buildMemorySeal(dump: MemoryDump): MemorySeal {
  const sortedRecords = [...dump.records].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  );

  const leaves: MerkleLeaf[] = sortedRecords.map((rec) => ({
    recordId: rec.id,
    tier: rec.tier,
    status: rec.status,
    hash: hashMemoryRecord(rec),
  }));

  const policyPayload = {
    agentId: dump.agentId,
    erasureQueue: [...dump.erasureRequests].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    policyBaselineVersion: dump.policyBaselineVersion,
    schemaVersion: '1.0.0',
  };
  const policyHash = sha256Hex('MEMDRIFT_POLICY_V1:' + canonicalize(policyPayload));
  leaves.push({
    recordId: '__POLICY_BASELINE__',
    tier: 'POLICY_ANCHOR',
    status: 'ANCHOR',
    hash: policyHash,
  });

  const treeLevels: string[][] = [leaves.map((l) => l.hash)];
  let current = treeLevels[0] ?? [policyHash];

  while (current.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i] ?? '';
      const right = current[i + 1] ?? left;
      next.push(sha256Hex(`MEMDRIFT_NODE_V1:${left}:${right}`));
    }
    treeLevels.push(next);
    current = next;
  }

  return {
    schemaVersion: '1.0.0',
    algorithm: 'RFC8785-SHA256-MERKLE-V1',
    agentId: dump.agentId,
    policyBaselineVersion: dump.policyBaselineVersion,
    merkleRoot: current[0] ?? policyHash,
    leaves,
    treeLevels,
  };
}

export function diffMemorySeal(
  current: MemorySeal,
  baseline?: MemorySeal | string | null
): SealDiffResult {
  if (!baseline) {
    return {
      hasBaseline: false,
      intact: true,
      baselineRoot: null,
      currentRoot: current.merkleRoot,
      items: [],
    };
  }

  if (typeof baseline === 'string') {
    const trimmed = baseline.trim().toLowerCase();
    if (!trimmed) {
      return { hasBaseline: false, intact: true, baselineRoot: null, currentRoot: current.merkleRoot, items: [] };
    }
    const intact = trimmed === current.merkleRoot;
    return {
      hasBaseline: true,
      intact,
      baselineRoot: trimmed,
      currentRoot: current.merkleRoot,
      items: intact
        ? []
        : [{
            recordId: '__MERKLE_ROOT__',
            kind: 'TAMPERED',
            previousHash: trimmed,
            currentHash: current.merkleRoot,
            detail: 'Merkle root diverges from expected baseline seal.',
          }],
    };
  }

  const baseMap = new Map<string, string>();
  for (const leaf of baseline.leaves) baseMap.set(leaf.recordId, leaf.hash);
  const currMap = new Map<string, string>();
  for (const leaf of current.leaves) currMap.set(leaf.recordId, leaf.hash);

  const items: SealDiffItem[] = [];
  for (const [id, prevHash] of baseMap.entries()) {
    const currHash = currMap.get(id);
    if (!currHash) {
      items.push({
        recordId: id,
        kind: 'UNAUTHORIZED_DELETION',
        previousHash: prevHash,
        currentHash: null,
        detail: `Sealed memory node ${id} was removed without a cryptographic tombstone.`,
      });
    } else if (currHash !== prevHash) {
      items.push({
        recordId: id,
        kind: 'TAMPERED',
        previousHash: prevHash,
        currentHash: currHash,
        detail: `Leaf digest mutated on ${id} relative to sealed baseline.`,
      });
    }
  }
  for (const [id, currHash] of currMap.entries()) {
    if (!baseMap.has(id)) {
      items.push({
        recordId: id,
        kind: 'UNTRACKED_INJECTION',
        previousHash: null,
        currentHash: currHash,
        detail: `Unsealed memory node ${id} injected outside governance baseline.`,
      });
    }
  }

  const intact = baseline.merkleRoot === current.merkleRoot && items.length === 0;
  return {
    hasBaseline: true,
    intact,
    baselineRoot: baseline.merkleRoot,
    currentRoot: current.merkleRoot,
    items,
  };
}

export function buildProofOfErasure(
  dump: MemoryDump,
  seal: MemorySeal,
  activeZombieCount: number
): ProofOfErasureReceipt {
  const tombstoned = dump.records
    .filter((r) => r.status === 'TOMBSTONED')
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const leafById = new Map(seal.leaves.map((l) => [l.recordId, l.hash]));
  const tombstonedIds = tombstoned.map((r) => r.id);
  const tombstoneLeafHashes = tombstonedIds.map((id) => leafById.get(id) ?? '');
  const verified = activeZombieCount === 0;
  const receiptPayload = {
    activeRemainingCount: activeZombieCount,
    postErasureMerkleRoot: seal.merkleRoot,
    requestedSubjects: [...dump.erasureRequests].sort(),
    tombstoneLeafHashes,
    tombstonedRecordIds: tombstonedIds,
    verified,
  };
  return {
    ...receiptPayload,
    receiptHash: sha256Hex('MEMDRIFT_ERASURE_RECEIPT_V1:' + canonicalize(receiptPayload)),
  };
}
