import { useId, useMemo, useState } from 'react';
import * as tabs from '@zag-js/tabs';
import { normalizeProps, useMachine } from '@zag-js/react';
import type { CompilationReport } from '../engine/types';
import { toCycloneDxMbom, toSarifReport } from '../engine/recalibration';

interface MerkleArtifactsTabProps {
  report: CompilationReport;
  onExportSarif: () => void;
  onExportMbom: () => void;
  onExportErasure: () => void;
}

const PRE_STYLE: React.CSSProperties = {
  margin: 0,
  padding: '10px',
  background: '#05070b',
  borderRadius: '6px',
  border: '1px solid var(--rim-subtle)',
  maxHeight: '240px',
  overflow: 'auto',
  fontSize: '11px',
  color: '#cbd5e1',
};

export function MerkleArtifactsTab({
  report,
  onExportSarif,
  onExportMbom,
  onExportErasure,
}: MerkleArtifactsTabProps) {
  const [artifactTab, setArtifactTab] = useState('mbom');
  const [copied, setCopied] = useState(false);

  const service = useMachine(tabs.machine, {
    id: useId(),
    value: artifactTab,
    translations: { listLabel: 'Cryptographic Artifacts' },
    onValueChange: (d) => setArtifactTab(d.value),
  });
  const api = tabs.connect(service, normalizeProps);

  const mbomJson = useMemo(() => JSON.stringify(toCycloneDxMbom(report), null, 2), [report]);
  const sarifJson = useMemo(() => JSON.stringify(toSarifReport(report), null, 2), [report]);
  const erasureJson = useMemo(
    () => JSON.stringify(report.proofOfErasure, null, 2),
    [report.proofOfErasure]
  );

  const activeJson =
    artifactTab === 'mbom' ? mbomJson : artifactTab === 'sarif' ? sarifJson : erasureJson;

  const copyArtifact = () => {
    void navigator.clipboard?.writeText(activeJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleDownloadActive = () => {
    if (artifactTab === 'sarif') onExportSarif();
    else if (artifactTab === 'erasure') onExportErasure();
    else onExportMbom();
  };

  const sdiff = report.sealDiff;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div
        className="inset-well"
        style={{
          padding: '10px 12px',
          borderColor:
            sdiff.hasBaseline && !sdiff.intact ? 'var(--rim-crimson)' : 'var(--rim-emerald)',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
          <div>
            <div className="pane-title" style={{ marginBottom: '3px' }}>
              RFC-8785 Binary Merkle Tree Seal ({report.seal.treeLevels.length} Levels &bull; {report.seal.leaves.length} Leaves)
            </div>
            <code style={{ fontSize: '11.5px', color: 'var(--emerald-400)', wordBreak: 'break-all' }}>
              {report.seal.merkleRoot}
            </code>
          </div>
          <span className={`micro-badge ${sdiff.hasBaseline && !sdiff.intact ? 'crimson' : 'emerald'}`}>
            {sdiff.hasBaseline
              ? sdiff.intact
                ? 'SEAL VERIFIED INTACT'
                : `MERKLE TAMPER DETECTED (${sdiff.items.length})`
              : 'LIVE MERKLE ROOT COMPUTED'}
          </span>
        </div>

        {sdiff.items.length > 0 && (
          <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '5px' }}>
            {sdiff.items.map((item) => (
              <div
                key={`${item.recordId}-${item.kind}`}
                style={{
                  padding: '6px 9px',
                  borderRadius: '5px',
                  background: 'rgba(244, 63, 94, 0.12)',
                  border: '1px solid var(--rim-crimson)',
                  fontSize: '11px',
                }}
              >
                <span className="micro-badge crimson">{item.kind}</span>{' '}
                <strong className="tabular">{item.recordId}</strong>: {item.detail}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="inset-well" style={{ padding: '10px', maxHeight: '210px', overflowY: 'auto' }}>
        <div className="pane-title" style={{ marginBottom: '6px' }}>
          Deterministic Leaf Digest Inventory
        </div>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '11px' }} className="tabular">
          <thead>
            <tr style={{ color: 'var(--ink-muted)', textAlign: 'left', borderBottom: '1px solid var(--rim-subtle)' }}>
              <th style={{ padding: '4px 6px' }}>Node ID</th>
              <th style={{ padding: '4px 6px' }}>Tier</th>
              <th style={{ padding: '4px 6px' }}>Status</th>
              <th style={{ padding: '4px 6px' }}>RFC-8785 SHA-256 Digest</th>
            </tr>
          </thead>
          <tbody>
            {report.seal.leaves.map((leaf) => (
              <tr key={leaf.recordId} style={{ borderBottom: '1px solid rgba(148,163,184,0.08)' }}>
                <td style={{ padding: '4px 6px', fontWeight: 700 }}>{leaf.recordId}</td>
                <td style={{ padding: '4px 6px', color: 'var(--ink-secondary)' }}>{leaf.tier}</td>
                <td style={{ padding: '4px 6px' }}>{leaf.status}</td>
                <td style={{ padding: '4px 6px', color: 'var(--cyan-400)', wordBreak: 'break-all' }}>
                  {leaf.hash}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div {...api.getRootProps()} className="inset-well" style={{ padding: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', marginBottom: '8px', flexWrap: 'wrap' }}>
          <div {...api.getListProps()} className="zag-tablist-compact">
            <button {...api.getTriggerProps({ value: 'mbom' })} className="zag-tab-trigger">
              CycloneDX 1.6 MBOM
            </button>
            <button {...api.getTriggerProps({ value: 'sarif' })} className="zag-tab-trigger">
              OASIS SARIF 2.1.0
            </button>
            <button {...api.getTriggerProps({ value: 'erasure' })} className="zag-tab-trigger">
              Proof-of-Erasure Receipt
            </button>
          </div>

          <div style={{ display: 'flex', gap: '6px' }}>
            <button type="button" className="btn" onClick={copyArtifact}>
              {copied ? 'Copied JSON' : 'Copy JSON'}
            </button>
            <button type="button" className="btn" onClick={handleDownloadActive}>
              Download Artifact
            </button>
          </div>
        </div>

        <div {...api.getContentProps({ value: 'mbom' })}>
          <pre style={PRE_STYLE}>{mbomJson}</pre>
        </div>
        <div {...api.getContentProps({ value: 'sarif' })}>
          <pre style={PRE_STYLE}>{sarifJson}</pre>
        </div>
        <div {...api.getContentProps({ value: 'erasure' })}>
          <pre style={PRE_STYLE}>{erasureJson}</pre>
        </div>
      </div>
    </div>
  );
}
