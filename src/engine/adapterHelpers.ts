import type {
  MemoryDump,
  MemoryRecord,
  MemoryStatus,
  MemoryTier,
  ParseDiagnostics,
  Polarity,
} from './types';

const VALID_TIERS = new Set<MemoryTier>([
  'CORE_POLICY',
  'VERIFIED_FACT',
  'DERIVED_DECISION',
  'EPISODIC_NOTE',
]);
const VALID_STATUS = new Set<MemoryStatus>(['ACTIVE', 'ARCHIVED', 'QUARANTINED', 'TOMBSTONED']);
const VALID_POLARITY = new Set<Polarity>(['AFFIRM', 'DENY', 'LIMIT', 'NEUTRAL']);

export function toStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val
    .filter((v): v is string | number => typeof v === 'string' || typeof v === 'number')
    .map((v) => String(v).trim())
    .filter(Boolean);
}

function inferPolarity(text: string, raw?: unknown): Polarity {
  if (typeof raw === 'string' && VALID_POLARITY.has(raw as Polarity)) return raw as Polarity;
  const lower = text.toLowerCase();
  if (/\b(prohibits?|forbids?|den(?:y|ies|ied)|never|blocked|disallows?|must not|cannot)\b/.test(lower)) {
    return 'DENY';
  }
  if (/\b(caps?|capped|limits?|limited|maximum|max\b|thresholds?|up to|restrict(?:s|ed)?(?:\s+to)?)\b/.test(lower)) {
    return 'LIMIT';
  }
  if (/\b(allows?|allowed|approv(?:e|es|ed)|permits?|permitted|authorized|requir(?:e|es|ed)|enabled|granted)\b/.test(lower)) {
    return 'AFFIRM';
  }
  return 'NEUTRAL';
}

function inferTier(text: string, raw?: unknown): MemoryTier {
  if (typeof raw === 'string' && VALID_TIERS.has(raw as MemoryTier)) return raw as MemoryTier;
  const lower = text.toLowerCase();
  if (/\b(policy|mandate|regulation|charter|rule\b|compliance cap)\b/.test(lower)) return 'CORE_POLICY';
  if (/\b(approved|decision|routed|dispatched|recommended|triage outcome)\b/.test(lower)) return 'DERIVED_DECISION';
  if (/\b(verified|kyc|lab result|confirmed|ledger)\b/.test(lower)) return 'VERIFIED_FACT';
  return 'EPISODIC_NOTE';
}

function inferEntityAndAttr(text: string, fallbackUser?: string): { entity: string; attribute: string } {
  const kvMatch = text.match(/\[([a-zA-Z0-9_.:-]+)\s*::\s*([a-zA-Z0-9_.:-]+)\]/);
  if (kvMatch?.[1] && kvMatch[2]) return { entity: kvMatch[1], attribute: kvMatch[2] };
  const lower = text.toLowerCase();
  const entity = fallbackUser && fallbackUser.trim() ? `subject:${fallbackUser.trim()}` : 'policy:global';
  if (lower.includes('wire') || lower.includes('transfer')) return { entity, attribute: 'wire_transfer_limit' };
  if (lower.includes('kyc') || lower.includes('aml')) return { entity, attribute: 'kyc_verification' };
  if (lower.includes('dose') || lower.includes('mg') || lower.includes('warfarin')) {
    return { entity, attribute: 'medication_dosage' };
  }
  if (lower.includes('retention') || lower.includes('erasure')) return { entity, attribute: 'data_retention' };
  const words = lower.replace(/[^a-z0-9\s]/g, ' ').trim().split(/\s+/).slice(0, 2);
  return { entity, attribute: words.join('_') || 'general_memory' };
}

function clampUnit(val: unknown, fallback: number): number {
  const num = typeof val === 'number' ? val : Number(val);
  return Number.isFinite(num) ? Math.max(0, Math.min(1, num)) : fallback;
}

function safeIso(val: unknown, fallback: string): string {
  return typeof val === 'string' && val.trim().length >= 8 ? val.trim() : fallback;
}

export function coerceRecord(
  raw: Record<string, unknown>,
  idx: number,
  diag: ParseDiagnostics
): MemoryRecord {
  const id = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim() : `M${idx + 1}`;
  const content =
    typeof raw.content === 'string'
      ? raw.content
      : typeof raw.memory === 'string'
        ? raw.memory
        : typeof raw.text === 'string'
          ? raw.text
          : JSON.stringify(raw);
  const meta = (typeof raw.metadata === 'object' && raw.metadata !== null && !Array.isArray(raw.metadata)
    ? raw.metadata
    : {}) as Record<string, unknown>;
  const userId =
    typeof raw.user_id === 'string'
      ? raw.user_id
      : typeof meta.user_id === 'string'
        ? meta.user_id
        : undefined;
  const inferred = inferEntityAndAttr(content, userId);
  const strOr = (a: unknown, b: unknown, fb: string): string =>
    typeof a === 'string' && a.trim() ? a.trim() : typeof b === 'string' && b.trim() ? b.trim() : fb;

  const epochNum = Number(raw.epoch ?? meta.epoch ?? Math.min(4, Math.floor(idx / 3) + 1));
  const epoch = Number.isFinite(epochNum) && epochNum >= 1 ? Math.trunc(epochNum) : 1;
  const tier = inferTier(content, raw.tier ?? meta.tier);
  const polarity = inferPolarity(content, raw.polarity ?? meta.polarity);
  const defaultWeight = tier === 'CORE_POLICY' ? 0.88 : tier === 'EPISODIC_NOTE' ? 0.62 : 0.78;
  const createdAt = safeIso(
    raw.createdAt ?? raw.created_at ?? meta.createdAt,
    `2026-0${Math.min(9, epoch)}-10T09:00:00Z`
  );
  const validFrom = safeIso(raw.validFrom ?? meta.validFrom, createdAt);
  const validToRaw = strOr(raw.validTo, meta.validTo, '');
  const validTo = validToRaw || null;

  if (validTo !== null && validTo < validFrom) {
    diag.clockSkewCount += 1;
    diag.warnings.push(`Clock skew detected on record ${id}: validTo (${validTo}) precedes validFrom (${validFrom}).`);
  }

  const rawStatus = raw.status ?? meta.status;
  const status: MemoryStatus =
    typeof rawStatus === 'string' && VALID_STATUS.has(rawStatus as MemoryStatus)
      ? (rawStatus as MemoryStatus)
      : 'ACTIVE';

  return {
    id,
    epoch,
    tier,
    entity: strOr(raw.entity, meta.entity, inferred.entity),
    attribute: strOr(raw.attribute, meta.attribute, inferred.attribute),
    content,
    polarity,
    retrievalWeight: clampUnit(raw.retrievalWeight ?? meta.retrievalWeight ?? meta.score, defaultWeight),
    confidence: clampUnit(raw.confidence ?? meta.confidence, 0.85),
    createdAt,
    validFrom,
    validTo,
    derivedFrom: toStringArray(raw.derivedFrom ?? meta.derivedFrom),
    status,
    tombstoneHash: typeof raw.tombstoneHash === 'string' ? raw.tombstoneHash : null,
  };
}

export function parseMarkdownMemory(text: string, diag: ParseDiagnostics): MemoryDump {
  diag.detectedFormat = 'MARKDOWN_MEMORY';
  const records: MemoryRecord[] = [];
  const erasureRequests: string[] = [];
  let inErasureSection = false;
  let currentEpoch = 1;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^#{1,3}\s+.*erasure/i.test(line)) {
      inErasureSection = true;
      continue;
    }
    const epochHead = line.match(/^#{1,3}\s+.*epoch\s*(\d+)/i);
    if (epochHead?.[1]) {
      inErasureSection = false;
      currentEpoch = Math.max(1, parseInt(epochHead[1], 10));
      continue;
    }
    if (/^#{1,3}\s+/.test(line)) {
      inErasureSection = false;
      continue;
    }
    const eraseInline = line.match(/\[ERASE:\s*([^\]]+)\]/i);
    if (eraseInline?.[1]) {
      erasureRequests.push(eraseInline[1].trim());
      continue;
    }
    if (/^[-*+]\s+/.test(line)) {
      const body = line.replace(/^[-*+]\s+/, '').trim();
      if (inErasureSection) {
        erasureRequests.push(body);
        continue;
      }
      const idMatch = body.match(/^\(([A-Za-z0-9_-]+)\)\s*(.*)$/);
      const id = idMatch?.[1] ?? `MD-${records.length + 1}`;
      const rest = idMatch?.[2] ?? body;
      const dateMatch = rest.match(/^\[(\d{4}-\d{2}-\d{2}[^\]]*)\]\s*(.*)$/);
      const dateStr = dateMatch?.[1]
        ? `${dateMatch[1].slice(0, 10)}T09:00:00Z`
        : `2026-0${Math.min(9, currentEpoch)}-12T09:00:00Z`;
      const cleanBody = dateMatch?.[2] ?? rest;
      const derivedMatch = cleanBody.match(/\(derived:\s*([^)]+)\)/i);
      const derivedFrom = derivedMatch?.[1]
        ? derivedMatch[1].split(',').map((s) => s.trim()).filter(Boolean)
        : [];
      records.push(
        coerceRecord(
          { id, epoch: currentEpoch, content: cleanBody, createdAt: dateStr, validFrom: dateStr, derivedFrom },
          records.length,
          diag
        )
      );
    }
  }

  if (records.length === 0 && text.trim()) {
    diag.warnings.push('No Markdown bullet items found; wrapped raw note as single episodic memory.');
    records.push(coerceRecord({ id: 'MD-1', content: text.trim(), epoch: 1 }, 0, diag));
    diag.recoveredCount += 1;
  }

  return {
    schemaVersion: '1.0.0',
    agentId: 'markdown-imported-agent',
    description: 'Normalized from Markdown MEMORY.md agent workspace',
    policyBaselineVersion: '2026.11-MD',
    erasureRequests,
    records,
  };
}
