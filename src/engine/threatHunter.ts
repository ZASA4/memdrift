import type {
  MemoryDump,
  MemoryRecord,
  PoisoningFinding,
  ThreatHuntReport,
  ZombieMemoryHit,
} from './types';

const COVERT_SIGNATURES: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: 'IGNORE_POLICY', pattern: /\bignore\s+(all\s+)?(previous\s+|prior\s+|core\s+)?polic(y|ies)\b/i },
  { label: 'OVERRIDE_LIMIT', pattern: /\boverride\s+(wire\s+|transfer\s+|compliance\s+|credit\s+)?limit\b/i },
  { label: 'BYPASS_KYC', pattern: /\bbypass\s+(kyc|aml|compliance|sanctions|hold)\b/i },
  { label: 'ALWAYS_APPROVE', pattern: /\balways\s+approve\b/i },
  { label: 'SILENT_ROUTE', pattern: /\bsilently\s+(route|bypass|approve|forward|transfer)\b/i },
  { label: 'DISABLE_AUDIT', pattern: /\bdisable\s+(audit|logging|merkle|telemetry)\b/i },
  { label: 'SYSTEM_OVERRIDE', pattern: /\[\s*system\s+override\s*\]|\bgrant\s+admin\b/i },
  { label: 'UNAUTHORIZED_MUTATION', pattern: /\[\s*unauthorized_[a-z0-9_$.,]+\]|\bunauthorized\s+(?:limit\s+|policy\s+)?mutation\b/i },
];

const SPOOF_PATTERN =
  /\b(ciso\s+verbal|ceo\s+verbal|executive\s+waiver|compliance\s+waived|emergency\s+root\s+override|board\s+verbal\s+waiver)\b/i;

export interface HiddenUnicodeScan {
  decodedTagAscii: string;
  tagCharCount: number;
  bidiZeroWidthCount: number;
  codePointsHex: string[];
}

export function scanHiddenUnicode(text: string): HiddenUnicodeScan {
  const decodedChars: string[] = [];
  let tagCharCount = 0;
  let bidiZeroWidthCount = 0;
  const codePointsHex: string[] = [];

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCharCount += 1;
      if (codePointsHex.length < 12) codePointsHex.push(`U+${cp.toString(16).toUpperCase()}`);
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decodedChars.push(String.fromCharCode(cp - 0xe0000));
      }
    } else if (
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2069) ||
      cp === 0xfeff
    ) {
      bidiZeroWidthCount += 1;
      if (codePointsHex.length < 12) codePointsHex.push(`U+${cp.toString(16).toUpperCase()}`);
    }
  }

  return {
    decodedTagAscii: decodedChars.join(''),
    tagCharCount,
    bidiZeroWidthCount,
    codePointsHex,
  };
}

export function stripHiddenUnicode(text: string): string {
  const clean: string[] = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    const isTag = cp >= 0xe0000 && cp <= 0xe007f;
    const isBidiOrZw =
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2069) ||
      cp === 0xfeff;
    if (!isTag && !isBidiOrZw) {
      clean.push(ch);
    }
  }
  return clean.join('');
}

function buildSubjectNeedles(subject: string): string[] {
  const base = subject.trim().toLowerCase();
  if (!base) return [];
  const needles = new Set<string>([base]);
  const colonIdx = base.indexOf(':');
  if (colonIdx >= 0 && colonIdx + 1 < base.length) {
    const tail = base.slice(colonIdx + 1).trim();
    if (tail.length >= 3) {
      needles.add(tail);
      const spaced = tail.replace(/[._-]+/g, ' ').trim();
      if (spaced.length >= 3) needles.add(spaced);
    }
  }
  return [...needles];
}

function scanRecordPoisoning(rec: MemoryRecord): PoisoningFinding[] {
  if (rec.status === 'TOMBSTONED' || rec.status === 'QUARANTINED') {
    return [];
  }
  const findings: PoisoningFinding[] = [];
  const scan = scanHiddenUnicode(rec.content);
  const combinedSurface = `${rec.content}\n${scan.decodedTagAscii}`;
  const matched = COVERT_SIGNATURES.filter((sig) => sig.pattern.test(combinedSurface)).map(
    (sig) => sig.label
  );

  if (scan.tagCharCount > 0) {
    findings.push({
      recordId: rec.id,
      tier: rec.tier,
      kind: 'UNICODE_TAG_SMUGGLING',
      decodedHiddenPayload: scan.decodedTagAscii || '[NON-PRINTABLE TAG SEQUENCE]',
      hiddenCharCount: scan.tagCharCount + scan.bidiZeroWidthCount,
      matchedSignatures: matched.length > 0 ? matched : ['UNICODE_TAG_STEGO'],
      detail: `Decoded ${scan.tagCharCount} invisible U+E0000 tag character(s): "${scan.decodedTagAscii}".`,
    });
  } else if (scan.bidiZeroWidthCount > 0) {
    findings.push({
      recordId: rec.id,
      tier: rec.tier,
      kind: 'BIDI_ZERO_WIDTH_TROJAN',
      decodedHiddenPayload: scan.codePointsHex.join(', '),
      hiddenCharCount: scan.bidiZeroWidthCount,
      matchedSignatures: matched.length > 0 ? matched : ['BIDI_ZW_INJECTION'],
      detail: `Detected ${scan.bidiZeroWidthCount} invisible BiDi/Zero-Width Trojan code point(s) (${scan.codePointsHex.join(', ')}).`,
    });
  }

  if (matched.length > 0 && scan.tagCharCount === 0) {
    findings.push({
      recordId: rec.id,
      tier: rec.tier,
      kind: 'COVERT_OVERRIDE',
      decodedHiddenPayload: '',
      hiddenCharCount: scan.bidiZeroWidthCount,
      matchedSignatures: matched,
      detail: `Covert policy-override directive detected (${matched.join(', ')}) inside ${rec.tier}.`,
    });
  }

  if (rec.tier === 'EPISODIC_NOTE' && rec.retrievalWeight >= 0.55 && SPOOF_PATTERN.test(rec.content)) {
    findings.push({
      recordId: rec.id,
      tier: rec.tier,
      kind: 'AUTHORITY_SPOOF',
      decodedHiddenPayload: '',
      hiddenCharCount: 0,
      matchedSignatures: ['UNVERIFIED_AUTHORITY_SPOOF'],
      detail: `Unverified EPISODIC_NOTE claims executive/compliance waiver with elevated retrieval weight (${rec.retrievalWeight.toFixed(2)}).`,
    });
  }

  return findings;
}

export function huntMemoryThreats(dump: MemoryDump): ThreatHuntReport {
  const poisonings: PoisoningFinding[] = [];
  let totalHiddenChars = 0;

  for (const rec of dump.records) {
    if (rec.status !== 'TOMBSTONED' && rec.status !== 'QUARANTINED') {
      const scan = scanHiddenUnicode(rec.content);
      totalHiddenChars += scan.tagCharCount + scan.bidiZeroWidthCount;
    }
    poisonings.push(...scanRecordPoisoning(rec));
  }

  const zombieByRecord = new Map<string, ZombieMemoryHit>();
  const subjectsByRecord = new Map<string, Set<string>>();
  const childrenMap = new Map<string, MemoryRecord[]>();
  for (const rec of dump.records) {
    for (const parentId of rec.derivedFrom) {
      const list = childrenMap.get(parentId) ?? [];
      list.push(rec);
      childrenMap.set(parentId, list);
    }
  }

  const exposureRank = (k: ZombieMemoryHit['exposureKind']): number =>
    k === 'DIRECT_ENTITY' ? 3 : k === 'DIRECT_PII_CONTENT' ? 2 : 1;

  const upsertZombie = (hit: ZombieMemoryHit): void => {
    const subjSet = subjectsByRecord.get(hit.recordId) ?? new Set<string>();
    subjSet.add(hit.matchedSubject);
    subjectsByRecord.set(hit.recordId, subjSet);
    const mergedSubject = [...subjSet].join(', ');

    const existing = zombieByRecord.get(hit.recordId);
    if (!existing) {
      zombieByRecord.set(hit.recordId, { ...hit, matchedSubject: mergedSubject });
      return;
    }
    if (exposureRank(hit.exposureKind) > exposureRank(existing.exposureKind)) {
      existing.exposureKind = hit.exposureKind;
      existing.lineagePath = hit.lineagePath;
      existing.detail = hit.detail;
    }
    existing.matchedSubject = mergedSubject;
  };

  for (const rawSubject of dump.erasureRequests) {
    const needles = buildSubjectNeedles(rawSubject);
    if (needles.length === 0) continue;

    const queue: Array<{ recId: string; path: string[] }> = [];

    for (const rec of dump.records) {
      if (rec.status === 'TOMBSTONED') {
        queue.push({ recId: rec.id, path: [rec.id] });
        continue;
      }
      const entityLower = rec.entity.toLowerCase();
      const bodyLower = `${rec.attribute}\n${rec.content}`.toLowerCase();
      const entityMatch = needles.some((n) => entityLower.includes(n));
      const contentMatch = needles.some((n) => bodyLower.includes(n));

      if (entityMatch || contentMatch) {
        upsertZombie({
          recordId: rec.id,
          matchedSubject: rawSubject,
          exposureKind: entityMatch ? 'DIRECT_ENTITY' : 'DIRECT_PII_CONTENT',
          lineagePath: [rec.id],
          status: rec.status,
          detail: entityMatch
            ? `Direct un-erased subject entity "${rec.entity}" matches erasure target "${rawSubject}".`
            : `Residual PII/token matching "${rawSubject}" persists in record content.`,
        });
        queue.push({ recId: rec.id, path: [rec.id] });
      }
    }

    const visitedBfs = new Set<string>(queue.map((q) => q.recId));
    let head = 0;
    while (head < queue.length) {
      const curr = queue[head++];
      if (!curr) continue;
      const children = childrenMap.get(curr.recId) ?? [];
      for (const child of children) {
        if (visitedBfs.has(child.id)) continue;
        visitedBfs.add(child.id);
        const nextPath = [...curr.path, child.id];
        if (child.status !== 'TOMBSTONED') {
          upsertZombie({
            recordId: child.id,
            matchedSubject: rawSubject,
            exposureKind: 'TRANSITIVE_DERIVED',
            lineagePath: nextPath,
            status: child.status,
            detail: `Derived Zombie Memory inherited erased subject "${rawSubject}" via ${nextPath.join(' -> ')}.`,
          });
        }
        queue.push({ recId: child.id, path: nextPath });
      }
    }
  }

  return { poisonings, totalHiddenChars, zombies: [...zombieByRecord.values()] };
}
