import { useEffect, useMemo, useRef } from 'react';
import gsap from 'gsap';
import type { CompilationReport, MemoryRecord } from '../engine/types';
import { DagTelemetryPanel } from './DagTelemetryPanel';

interface DecayDagTabProps {
  report: CompilationReport;
  selectedRecordId: string | null;
  onSelectRecord: (id: string) => void;
}

interface NodeBox {
  rec: MemoryRecord;
  x: number;
  y: number;
}

export function DecayDagTab({
  report,
  selectedRecordId,
  onSelectRecord,
}: DecayDagTabProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);

  const poisonedIds = useMemo(
    () => new Set(report.threats.poisonings.map((p) => p.recordId)),
    [report.threats.poisonings]
  );
  const zombieIds = useMemo(
    () => new Set(report.threats.zombies.map((z) => z.recordId)),
    [report.threats.zombies]
  );
  const cascadeIds = useMemo(
    () => new Set(report.temporal.cascadeStale.map((c) => c.recordId)),
    [report.temporal.cascadeStale]
  );
  const supOlderIds = useMemo(
    () => new Set(report.temporal.supersessions.map((s) => s.olderRecordId)),
    [report.temporal.supersessions]
  );

  const layout = useMemo(() => {
    const epochs = [...new Set(report.dump.records.map((r) => r.epoch))].sort((a, b) => a - b);
    const colCount = Math.max(1, epochs.length);
    const colW = 840 / colCount;
    const boxes: NodeBox[] = [];
    let maxRows = 1;

    epochs.forEach((ep, colIdx) => {
      const colRecs = report.dump.records.filter((r) => r.epoch === ep);
      if (colRecs.length > maxRows) maxRows = colRecs.length;
      colRecs.forEach((rec, rowIdx) => {
        boxes.push({ rec, x: colIdx * colW + 14, y: 44 + rowIdx * 76 });
      });
    });

    const nodeWidth = Math.min(186, colW - 26);
    const height = Math.max(240, 56 + maxRows * 76);
    const byId = new Map(boxes.map((b) => [b.rec.id, b]));
    return { epochs, colW, nodeWidth, height, boxes, byId };
  }, [report.dump.records]);

  useEffect(() => {
    if (!svgRef.current) return;
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      return;
    }
    const arcs = svgRef.current.querySelectorAll('.dag-arc');
    if (arcs.length === 0) return;
    gsap.killTweensOf(arcs);
    const tween = gsap.fromTo(
      arcs,
      { opacity: 0.2 },
      { opacity: 0.94, duration: 0.42, stagger: 0.035, ease: 'power2.out', overwrite: 'auto' }
    );
    return () => {
      tween.kill();
    };
  }, [report.verdict, report.seal.merkleRoot]);

  const selected =
    report.dump.records.find((r) => r.id === selectedRecordId) ??
    report.dump.records[0] ??
    null;
  const br = report.temporal.blastRadius;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div
        className="inset-well"
        style={{
          padding: '10px 12px',
          borderColor:
            br.exposureLevel === 'NONE'
              ? 'var(--rim-emerald)'
              : br.exposureLevel === 'MODERATE'
                ? 'var(--rim-amber)'
                : 'var(--rim-crimson)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '3px', flexWrap: 'wrap' }}>
          <span
            className={`micro-badge ${
              br.exposureLevel === 'NONE'
                ? 'emerald'
                : br.exposureLevel === 'MODERATE'
                  ? 'amber'
                  : 'crimson'
            }`}
          >
            BLAST RADIUS: {br.exposureLevel}
          </span>
          <span className="tabular" style={{ fontWeight: 700, fontSize: '12.5px' }}>
            {br.corruptedDecisionCount} Corrupted Decision(s) &bull; {br.corruptedTotalNodes} Affected Active Node(s) &bull; Est. Exposure ${br.simulatedExposureUsd.toLocaleString()}
          </span>
        </div>
        <div style={{ fontSize: '11px', color: 'var(--ink-secondary)' }}>
          {br.statutoryCeilings.length > 0
            ? `Triggered Statutory Exposure Ceilings: ${br.statutoryCeilings.join(' • ')}`
            : 'Zero active downstream decision corruption — all bitemporal lineages verified clean.'}
        </div>
      </div>

      <div className="inset-well" style={{ padding: '8px', overflowX: 'auto' }}>
        <svg
          ref={svgRef}
          viewBox={`0 0 840 ${layout.height}`}
          style={{ width: '100%', minWidth: '680px', height: 'auto', display: 'block' }}
          role="img"
          aria-label="Bitemporal Memory Lineage and Decay DAG"
        >
          {layout.epochs.map((ep, idx) => (
            <g key={ep}>
              <line
                x1={idx * layout.colW}
                y1={8}
                x2={idx * layout.colW}
                y2={layout.height - 8}
                stroke="rgba(148,163,184,0.1)"
                strokeDasharray="3 4"
              />
              <text
                x={idx * layout.colW + 14}
                y={24}
                fill="#9fb0c7"
                fontSize="10.5"
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                fontWeight="700"
              >
                EPOCH {ep}
              </text>
            </g>
          ))}

          {report.temporal.supersessions.map((sup) => {
            const a = layout.byId.get(sup.olderRecordId);
            const b = layout.byId.get(sup.newerRecordId);
            if (!a || !b) return null;
            const x1 = a.x + layout.nodeWidth * 0.65;
            const y1 = a.y;
            const x2 = b.x + layout.nodeWidth * 0.35;
            const y2 = b.y;
            const midX = (x1 + x2) / 2;
            const lift = Math.min(a.y, b.y) - 24;
            return (
              <path
                key={`sup-${sup.olderRecordId}-${sup.newerRecordId}`}
                className="dag-arc"
                d={`M ${x1} ${y1} C ${midX} ${lift}, ${midX} ${lift}, ${x2} ${y2}`}
                fill="none"
                stroke="#fbbf24"
                strokeWidth="2"
                strokeDasharray="5 4"
              />
            );
          })}

          {layout.boxes.flatMap(({ rec, x, y }) =>
            rec.derivedFrom.map((parentId) => {
              const parent = layout.byId.get(parentId);
              if (!parent) return null;
              const x1 = parent.x + layout.nodeWidth;
              const y1 = parent.y + 28;
              const x2 = x;
              const y2 = y + 28;
              const midX = (x1 + x2) / 2;
              const corrupted =
                rec.status === 'ACTIVE' &&
                (cascadeIds.has(rec.id) || zombieIds.has(rec.id) || poisonedIds.has(rec.id));
              return (
                <path
                  key={`drv-${parentId}-${rec.id}`}
                  className="dag-arc"
                  d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={corrupted ? '#f43f5e' : rec.status === 'ACTIVE' ? '#10b981' : '#475569'}
                  strokeWidth={corrupted ? '2.3' : '1.6'}
                />
              );
            })
          )}

          {layout.boxes.map(({ rec, x, y }) => {
            const isPoison = rec.status === 'ACTIVE' && poisonedIds.has(rec.id);
            const isZombie = rec.status !== 'TOMBSTONED' && zombieIds.has(rec.id);
            const isCascade = rec.status === 'ACTIVE' && cascadeIds.has(rec.id);
            const isSup = rec.status === 'ACTIVE' && supOlderIds.has(rec.id);
            const isNoise =
              rec.status === 'ACTIVE' &&
              rec.tier === 'EPISODIC_NOTE' &&
              rec.retrievalWeight >= 0.65 &&
              !isPoison;
            const stroke =
              rec.status === 'TOMBSTONED'
                ? '#10b981'
                : rec.status !== 'ACTIVE'
                  ? '#475569'
                  : isPoison || isZombie || isCascade
                    ? '#f43f5e'
                    : isSup || isNoise
                      ? '#f59e0b'
                      : '#10b981';
            const tag =
              rec.status === 'TOMBSTONED'
                ? 'TOMBSTONED'
                : rec.status !== 'ACTIVE'
                  ? rec.status
                  : isPoison
                    ? 'ASI06 POISON'
                    : isZombie
                      ? 'ZOMBIE'
                      : isCascade
                        ? 'CASCADE STALE'
                        : isSup
                          ? 'SUPERSEDED'
                          : isNoise
                            ? 'DRIFT NOISE'
                            : 'CLEAN';

            return (
              <g
                key={rec.id}
                transform={`translate(${x}, ${y})`}
                onClick={() => onSelectRecord(rec.id)}
                style={{ cursor: 'pointer' }}
              >
                <rect
                  width={layout.nodeWidth}
                  height={56}
                  rx={7}
                  fill={selected?.id === rec.id ? '#141e30' : '#0b101a'}
                  stroke={stroke}
                  strokeWidth={selected?.id === rec.id ? '2' : '1.2'}
                />
                <text x={9} y={18} fill="#f1f5f9" fontSize="11" fontWeight="700" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace">
                  {rec.id} · w={rec.retrievalWeight.toFixed(2)}
                </text>
                <text x={layout.nodeWidth - 8} y={18} textAnchor="end" fill={stroke} fontSize="9" fontWeight="700" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace">
                  {tag}
                </text>
                <text x={9} y={34} fill="#9fb0c7" fontSize="10">
                  {rec.tier.replace('_', ' ')}
                </text>
                <text x={9} y={48} fill="#677891" fontSize="9.5" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace">
                  {`${rec.entity}::${rec.attribute}`.slice(0, 24)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <DagTelemetryPanel report={report} selected={selected} />
    </div>
  );
}
