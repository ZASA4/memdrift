import { useId, useRef, useState } from 'react';
import * as tabs from '@zag-js/tabs';
import { normalizeProps, useMachine } from '@zag-js/react';
import type { CompilationReport, SourceFormat } from '../engine/types';

interface AgentSpecPaneProps {
  report: CompilationReport;
  rawText: string;
  selectedRecordId: string | null;
  onSelectRecord: (id: string) => void;
  onRawTextChange: (next: string) => void;
  onAddErasureSubject: (subject: string) => void;
  onRemoveErasureSubject: (subject: string) => void;
  onResetPreset: () => void;
}

const FORMAT_LABELS: Record<SourceFormat, string> = {
  MEMDRIFT_NATIVE: 'Native JSON',
  MEM0_EXPORT: 'Mem0 JSON',
  LANGGRAPH_CHECKPOINT: 'LangGraph',
  VECTOR_DB_DUMP: 'Vector DB',
  MARKDOWN_MEMORY: 'MEMORY.md',
};

export function AgentSpecPane({
  report,
  rawText,
  selectedRecordId,
  onSelectRecord,
  onRawTextChange,
  onAddErasureSubject,
  onRemoveErasureSubject,
  onResetPreset,
}: AgentSpecPaneProps) {
  const [leftTab, setLeftTab] = useState('store');
  const [editorMode, setEditorMode] = useState<'cards' | 'raw'>('cards');
  const [newSubject, setNewSubject] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const service = useMachine(tabs.machine, {
    id: useId(),
    value: leftTab,
    translations: { listLabel: 'Agent Spec Views' },
    onValueChange: (d) => setLeftTab(d.value),
  });
  const api = tabs.connect(service, normalizeProps);

  const poisonedSet = new Set(report.threats.poisonings.map((p) => p.recordId));
  const zombieSet = new Set(report.threats.zombies.map((z) => z.recordId));
  const cascadeSet = new Set(report.temporal.cascadeStale.map((c) => c.recordId));
  const supSet = new Set(report.temporal.supersessions.map((s) => s.olderRecordId));

  const handleUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        onRawTextChange(reader.result);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const submitSubject = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSubject.trim()) return;
    onAddErasureSubject(newSubject.trim());
    setNewSubject('');
  };

  return (
    <aside className="pane-card obsidian-glass" aria-label="Universal Agent Memory Workspace">
      <div className="pane-header">
        <span className="pane-title">Agent Spec Workspace</span>
        <span className="micro-badge cyan">
          {FORMAT_LABELS[report.diagnostics.detectedFormat]}
        </span>
      </div>

      <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
        <input
          ref={fileInputRef}
          type="file"
          accept=".json,.md,.txt"
          style={{ display: 'none' }}
          onChange={handleUpload}
        />
        <button
          type="button"
          className="btn"
          style={{ flex: 1, fontSize: '11.5px' }}
          onClick={() => fileInputRef.current?.click()}
        >
          Upload .json / .md
        </button>
        <button
          type="button"
          className="btn"
          style={{ fontSize: '11.5px' }}
          onClick={() => setEditorMode(editorMode === 'cards' ? 'raw' : 'cards')}
        >
          {editorMode === 'cards' ? 'Edit Raw' : 'Card View'}
        </button>
        <button
          type="button"
          className="btn"
          style={{ fontSize: '11.5px' }}
          onClick={onResetPreset}
        >
          Reset
        </button>
      </div>

      <div {...api.getRootProps()}>
        <div {...api.getListProps()} className="zag-tablist-compact">
          <button {...api.getTriggerProps({ value: 'store' })} className="zag-tab-trigger" style={{ flex: 1 }}>
            Memory Store ({report.dump.records.length})
          </button>
          <button {...api.getTriggerProps({ value: 'erasure' })} className="zag-tab-trigger" style={{ flex: 1 }}>
            Erasure Queue ({report.dump.erasureRequests.length})
          </button>
        </div>

        <div {...api.getContentProps({ value: 'store' })} style={{ marginTop: '9px' }}>
          {editorMode === 'raw' ? (
            <textarea
              className="code-editor inset-well"
              value={rawText}
              onChange={(e) => onRawTextChange(e.target.value)}
              spellCheck={false}
              aria-label="Raw Agent Memory Payload"
            />
          ) : (
            <div className="records-scroll">
              {report.dump.records.map((rec) => {
                const isPoison = poisonedSet.has(rec.id);
                const isZombie = zombieSet.has(rec.id);
                const isStale = cascadeSet.has(rec.id) || supSet.has(rec.id);
                return (
                  <div
                    key={rec.id}
                    role="button"
                    tabIndex={0}
                    className="record-item"
                    data-selected={selectedRecordId === rec.id ? 'true' : 'false'}
                    onClick={() => onSelectRecord(rec.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectRecord(rec.id);
                      }
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '4px' }}>
                      <span className="tabular" style={{ fontWeight: 700, fontSize: '11.5px' }}>
                        {rec.id} &bull; E{rec.epoch}
                      </span>
                      <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                        <span
                          className={`micro-badge ${
                            rec.status === 'TOMBSTONED'
                              ? 'emerald'
                              : rec.status === 'QUARANTINED' || rec.status === 'ARCHIVED'
                                ? ''
                                : isPoison || isZombie
                                  ? 'crimson'
                                  : isStale
                                    ? 'amber'
                                    : 'emerald'
                          }`}
                        >
                          {rec.status === 'ACTIVE' && isPoison
                            ? 'ASI06 POISON'
                            : rec.status === 'ACTIVE' && isZombie
                              ? 'ZOMBIE PII'
                              : rec.status === 'ACTIVE' && isStale
                                ? 'STALE'
                                : rec.status}
                        </span>
                        <span className="micro-badge tabular">w={rec.retrievalWeight.toFixed(2)}</span>
                      </div>
                    </div>
                    <div style={{ fontSize: '10.5px', color: 'var(--ink-muted)' }} className="tabular">
                      {rec.tier} &bull; {rec.entity}::{rec.attribute}
                    </div>
                    <div style={{ fontSize: '11.5px', color: 'var(--ink-secondary)', wordBreak: 'break-word' }}>
                      {rec.content.slice(0, 125)}
                      {rec.content.length > 125 ? '…' : ''}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div {...api.getContentProps({ value: 'erasure' })} style={{ marginTop: '9px' }}>
          <form onSubmit={submitSubject} style={{ display: 'flex', gap: '6px', marginBottom: '9px' }}>
            <input
              type="text"
              className="inset-well"
              style={{ flex: 1, padding: '6px 9px', fontSize: '12px', color: 'var(--ink-primary)' }}
              placeholder="e.g. customer:elena.vance or ACC-8841"
              value={newSubject}
              onChange={(e) => setNewSubject(e.target.value)}
            />
            <button type="submit" className="btn">
              Add
            </button>
          </form>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {report.dump.erasureRequests.length === 0 && (
              <div className="inset-well" style={{ padding: '10px', color: 'var(--ink-muted)', fontSize: '11.5px' }}>
                No pending GDPR Art. 17 / CCPA §1798.105 / Saudi PDPL Art. 18 erasure subjects queued.
              </div>
            )}
            {report.dump.erasureRequests.map((subj) => (
              <div
                key={subj}
                className="inset-well"
                style={{ padding: '7px 10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
              >
                <code style={{ fontSize: '11.5px', color: 'var(--ink-primary)' }}>{subj}</code>
                <button
                  type="button"
                  className="micro-badge crimson"
                  style={{ cursor: 'pointer' }}
                  onClick={() => onRemoveErasureSubject(subj)}
                >
                  REMOVE
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </aside>
  );
}
