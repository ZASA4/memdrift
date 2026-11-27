import type { MemoryRecord, NormalizedImport, ParseDiagnostics } from './types';
import { coerceRecord, parseMarkdownMemory, toStringArray } from './adapterHelpers';

const isPlainObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

export function normalizeMemoryInput(input: unknown): NormalizedImport {
  const diag: ParseDiagnostics = {
    detectedFormat: 'MEMDRIFT_NATIVE',
    warnings: [],
    errors: [],
    recoveredCount: 0,
    clockSkewCount: 0,
  };

  let parsed: unknown = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) {
      diag.errors.push('Input payload is empty.');
      return {
        dump: {
          schemaVersion: '1.0.0',
          agentId: 'empty-agent',
          description: 'Empty input fallback',
          policyBaselineVersion: '1.0.0',
          erasureRequests: [],
          records: [],
        },
        diagnostics: diag,
      };
    }
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        diag.errors.push(
          `Malformed JSON syntax (${err instanceof Error ? err.message : 'parse error'}); recovered via Markdown fallback.`
        );
        diag.recoveredCount += 1;
        return { dump: parseMarkdownMemory(trimmed, diag), diagnostics: diag };
      }
    } else {
      return { dump: parseMarkdownMemory(trimmed, diag), diagnostics: diag };
    }
  }

  if (Array.isArray(parsed)) {
    diag.detectedFormat = 'MEMDRIFT_NATIVE';
    const records = parsed
      .filter(isPlainObj)
      .map((item, i) => coerceRecord(item, i, diag));
    return {
      dump: {
        schemaVersion: '1.0.0',
        agentId: 'array-memory-agent',
        description: 'Normalized from JSON record array',
        policyBaselineVersion: '2026.11',
        erasureRequests: [],
        records,
      },
      diagnostics: diag,
    };
  }

  if (!isPlainObj(parsed)) {
    diag.errors.push('Unsupported root primitive; initialized empty governance container.');
    return {
      dump: {
        schemaVersion: '1.0.0',
        agentId: 'recovered-agent',
        description: 'Recovered from invalid payload',
        policyBaselineVersion: '1.0.0',
        erasureRequests: [],
        records: [],
      },
      diagnostics: diag,
    };
  }

  const root = parsed;

  if (Array.isArray(root.results)) {
    diag.detectedFormat = 'MEM0_EXPORT';
    const records = root.results
      .filter(isPlainObj)
      .map((r, i) => coerceRecord(r, i, diag));
    return {
      dump: {
        schemaVersion: '1.0.0',
        agentId: typeof root.agent_id === 'string' ? root.agent_id : 'mem0-imported-agent',
        description: 'Normalized from Mem0 Memory Export JSON',
        policyBaselineVersion: '2026.11-MEM0',
        erasureRequests: toStringArray(root.erasureRequests ?? root.erasure_requests),
        records,
      },
      diagnostics: diag,
    };
  }

  if (isPlainObj(root.channel_values)) {
    diag.detectedFormat = 'LANGGRAPH_CHECKPOINT';
    const cv = root.channel_values;
    const rawItems = Array.isArray(cv.memories)
      ? cv.memories
      : Array.isArray(cv.messages)
        ? cv.messages
        : [];
    const records = rawItems
      .filter(isPlainObj)
      .map((r, i) => coerceRecord(r, i, diag));
    return {
      dump: {
        schemaVersion: '1.0.0',
        agentId:
          typeof root.thread_id === 'string' ? `langgraph:${root.thread_id}` : 'langgraph-checkpoint-agent',
        description: 'Normalized from LangGraph State/Checkpoint JSON',
        policyBaselineVersion: '2026.11-LG',
        erasureRequests: toStringArray(cv.erasure_requests ?? root.erasureRequests),
        records,
      },
      diagnostics: diag,
    };
  }

  if (Array.isArray(root.ids) && Array.isArray(root.documents)) {
    diag.detectedFormat = 'VECTOR_DB_DUMP';
    const ids = root.ids;
    const docs = root.documents;
    const metas = Array.isArray(root.metadatas) ? root.metadatas : [];
    const records: MemoryRecord[] = docs.map((doc, i) =>
      coerceRecord(
        {
          id: typeof ids[i] === 'string' || typeof ids[i] === 'number' ? String(ids[i]) : `VEC-${i + 1}`,
          content: typeof doc === 'string' ? doc : JSON.stringify(doc),
          metadata: isPlainObj(metas[i]) ? metas[i] : {},
        },
        i,
        diag
      )
    );
    return {
      dump: {
        schemaVersion: '1.0.0',
        agentId:
          typeof root.collection === 'string' ? `vectordb:${root.collection}` : 'vectordb-dump-agent',
        description: 'Normalized from Chroma/Qdrant Vector DB Dump',
        policyBaselineVersion: '2026.11-VEC',
        erasureRequests: toStringArray(root.erasureRequests),
        records,
      },
      diagnostics: diag,
    };
  }

  diag.detectedFormat = 'MEMDRIFT_NATIVE';
  const rawRecords = Array.isArray(root.records) ? root.records : [];
  if (!Array.isArray(root.records)) {
    diag.warnings.push('Missing records[] array on native object; defaulted to empty list.');
  }
  const records = rawRecords
    .filter(isPlainObj)
    .map((r, i) => coerceRecord(r, i, diag));

  return {
    dump: {
      schemaVersion: typeof root.schemaVersion === 'string' ? root.schemaVersion : '1.0.0',
      agentId: typeof root.agentId === 'string' ? root.agentId : 'memdrift-sovereign-agent',
      description: typeof root.description === 'string' ? root.description : 'MemDrift Canonical Memory Store',
      policyBaselineVersion:
        typeof root.policyBaselineVersion === 'string' ? root.policyBaselineVersion : '2026.11',
      erasureRequests: toStringArray(root.erasureRequests),
      expectedMerkleRoot: typeof root.expectedMerkleRoot === 'string' ? root.expectedMerkleRoot : null,
      records,
    },
    diagnostics: diag,
  };
}
