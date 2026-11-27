import type { CompilationReport, MemoryRecord } from '../engine/types';

interface DagTelemetryPanelProps {
  report: CompilationReport;
  selected: MemoryRecord | null;
}

export function DagTelemetryPanel({ report, selected }: DagTelemetryPanelProps) {
  const selectedPoison = report.threats.poisonings.find((p) => p.recordId === selected?.id);
  const selectedZombie = report.threats.zombies.find((z) => z.recordId === selected?.id);

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '1.35fr 1fr', gap: '10px' }}>
      <div className="inset-well" style={{ padding: '10px 12px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '5px' }}>
          <span className="pane-title">
            Selected Node Inspector {selected ? `// ${selected.id}` : ''}
          </span>
          {selected && (
            <span className="micro-badge tabular">
              {selected.tier} &bull; {selected.status}
            </span>
          )}
        </div>
        {selected && (
          <>
            <div style={{ fontSize: '11.5px', color: 'var(--ink-primary)', marginBottom: '6px' }}>
              {selected.content}
            </div>
            {selectedPoison && (
              <div className="micro-badge crimson" style={{ marginBottom: '4px', whiteSpace: 'normal' }}>
                ASI06 ALERT: {selectedPoison.detail}
              </div>
            )}
            {selectedZombie && (
              <div className="micro-badge crimson" style={{ whiteSpace: 'normal' }}>
                ZOMBIE ERASURE HIT: {selectedZombie.detail}
              </div>
            )}
          </>
        )}
      </div>

      <div className="inset-well" style={{ padding: '10px 12px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
          <span className="pane-title">Epoch Drift Sparkline (D_JS &amp; CFI)</span>
          <span className="micro-badge tabular">
            D_JS {report.drift.jsDivergence.toFixed(3)}b
          </span>
        </div>
        <svg viewBox="0 0 280 68" style={{ width: '100%', height: '68px', display: 'block' }}>
          <line x1="0" y1="56" x2="280" y2="56" stroke="rgba(148,163,184,0.2)" />
          {report.drift.epochSeries.length > 1 && (
            <>
              <polyline
                fill="none"
                stroke="#f43f5e"
                strokeWidth="2"
                points={report.drift.epochSeries
                  .map((pt, i, arr) => {
                    const px = 16 + (i / (arr.length - 1)) * 248;
                    const py = 54 - Math.min(1, pt.jsDivergenceFromBaseline) * 44;
                    return `${px},${py}`;
                  })
                  .join(' ')}
              />
              <polyline
                fill="none"
                stroke="#22d3ee"
                strokeWidth="1.8"
                strokeDasharray="4 3"
                points={report.drift.epochSeries
                  .map((pt, i, arr) => {
                    const px = 16 + (i / (arr.length - 1)) * 248;
                    const py = 54 - Math.min(1, pt.forgettingIndex) * 44;
                    return `${px},${py}`;
                  })
                  .join(' ')}
              />
            </>
          )}
          {report.drift.epochSeries.map((pt, i, arr) => {
            const px = arr.length > 1 ? 16 + (i / (arr.length - 1)) * 248 : 140;
            return (
              <text
                key={pt.epoch}
                x={px}
                y={66}
                textAnchor="middle"
                fill="#9fb0c7"
                fontSize="9"
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
              >
                E{pt.epoch} ({pt.jsDivergenceFromBaseline.toFixed(2)})
              </text>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
