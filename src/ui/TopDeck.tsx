import { useState } from 'react';
import type { CompilationReport } from '../engine/types';
import type { PresetScenario } from '../scenarios/presets';
import { DriftFieldCanvas, type HardwareRenderMode } from './DriftFieldCanvas';

interface TopDeckProps {
  report: CompilationReport;
  presets: PresetScenario[];
  activePresetId: string;
  hwMode: HardwareRenderMode;
  onHwModeDetected: (mode: HardwareRenderMode) => void;
  onSelectPreset: (preset: PresetScenario) => void;
  onRecalibrate: () => void;
  onSimulateTamper: () => void;
  onExportSarif: () => void;
  onExportMbom: () => void;
  onExportCertificate: () => void;
}

export function TopDeck({
  report,
  presets,
  activePresetId,
  hwMode,
  onHwModeDetected,
  onSelectPreset,
  onRecalibrate,
  onSimulateTamper,
  onExportSarif,
  onExportMbom,
  onExportCertificate,
}: TopDeckProps) {
  const [copiedRoot, setCopiedRoot] = useState(false);
  const isFileProtocol =
    typeof window !== 'undefined' && window.location.protocol === 'file:';

  const verdictClass =
    report.verdict === 'CRITICAL DECAY'
      ? 'critical'
      : report.verdict === 'DRIFT WARN'
        ? 'warn'
        : 'compliant';

  const copyRoot = () => {
    void navigator.clipboard?.writeText(report.seal.merkleRoot);
    setCopiedRoot(true);
    setTimeout(() => setCopiedRoot(false), 1600);
  };

  return (
    <>
      <header className="top-command-bar obsidian-glass">
        <div className="brand-cluster">
          <div className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#34d399" strokeWidth="2.2">
              <path d="M4 17L9.5 8L14 14.5L20 6" strokeLinecap="round" strokeLinejoin="round" />
              <circle cx="20" cy="6" r="2" fill="#34d399" />
            </svg>
          </div>
          <span className="brand-title">MEMDRIFT // SOVEREIGN AI MEMORY COMPILER</span>
          <span className="micro-badge emerald tabular">
            {report.durationMs < 5 ? `<5ms LOCAL (${report.durationMs.toFixed(1)}ms)` : `${report.durationMs.toFixed(1)}ms LOCAL`}
          </span>
          <span className="micro-badge cyan">{hwMode}</span>
        </div>

        <div className="preset-cluster" role="group" aria-label="Live Memory Scenarios">
          {presets.map((p) => (
            <button
              key={p.id}
              type="button"
              className="preset-pill"
              data-active={p.id === activePresetId ? 'true' : 'false'}
              onClick={() => onSelectPreset(p)}
            >
              {p.pillLabel}
            </button>
          ))}
        </div>

        <div className={`verdict-pill ${verdictClass}`} data-testid="verdict-pill">
          <span className="pulse-dot" />
          <span>{report.verdict}</span>
        </div>
      </header>

      <section className="action-strip obsidian-glass" aria-label="Governance Actions">
        <div className="action-group">
          <button
            type="button"
            className="btn btn-emerald"
            onClick={onRecalibrate}
            data-testid="recalibrate-btn"
          >
            Recalibrate, Tombstone &amp; Certify
          </button>
          <button
            type="button"
            className="btn btn-crimson-ghost"
            onClick={onSimulateTamper}
            data-testid="simulate-tamper-btn"
          >
            Simulate Tamper
          </button>
        </div>

        <div className="action-group">
          <button type="button" className="btn" onClick={onExportSarif}>
            SARIF 2.1.0
          </button>
          <button type="button" className="btn" onClick={onExportMbom}>
            CycloneDX MBOM
          </button>
          <button type="button" className="btn" onClick={onExportCertificate}>
            Audit Certificate
          </button>
          {isFileProtocol ? (
            <span className="micro-badge emerald" style={{ padding: '6px 10px' }}>
              AIR-GAPPED STANDALONE
            </span>
          ) : (
            <a
              href="./memdrift-offline.html"
              download="memdrift-offline.html"
              className="btn"
              style={{ borderColor: 'var(--rim-emerald)', color: 'var(--emerald-400)' }}
            >
              Download Offline App (.html)
            </a>
          )}
        </div>
      </section>

      <section className="telemetry-stage obsidian-glass" aria-label="Live Telemetry">
        <DriftFieldCanvas
          jsDivergence={report.drift.jsDivergence}
          psi={report.drift.psi}
          verdict={report.verdict}
          onModeDetected={onHwModeDetected}
        />

        <div className="telemetry-bento">
          <div className="metric-tile">
            <span className="metric-label">Integrity Score</span>
            <span
              className="metric-value"
              style={{
                color:
                  report.integrityScore >= 85
                    ? 'var(--emerald-400)'
                    : report.integrityScore >= 55
                      ? 'var(--amber-400)'
                      : 'var(--crimson-400)',
              }}
            >
              {report.integrityScore}/100
            </span>
            <span className="metric-sub">
              {report.dump.records.filter((r) => r.status === 'ACTIVE').length} active / {report.dump.records.length} total nodes
            </span>
          </div>

          <div className="metric-tile">
            <span className="metric-label">Global Compliance</span>
            <span
              className="metric-value"
              style={{
                color:
                  report.compliance.passCount === 16
                    ? 'var(--emerald-400)'
                    : report.compliance.failCount > 0
                      ? 'var(--crimson-400)'
                      : 'var(--amber-400)',
              }}
            >
              {report.compliance.passCount}/16 PASS
            </span>
            <span className="metric-sub">
              {report.compliance.readinessPercent}% ready &bull; {report.compliance.failCount} fail, {report.compliance.warnCount} warn
            </span>
          </div>

          <div className="metric-tile">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="metric-label">Drift D_JS / PSI</span>
              <span
                className={`micro-badge ${
                  report.drift.driftSeverity === 'STABLE'
                    ? 'emerald'
                    : report.drift.driftSeverity === 'ELEVATED'
                      ? 'amber'
                      : 'crimson'
                }`}
                style={{ padding: '1px 5px' }}
              >
                {report.drift.driftSeverity}
              </span>
            </div>
            <span className="metric-value">
              {report.drift.jsDivergence.toFixed(3)}b
            </span>
            <span className="metric-sub tabular">
              PSI {report.drift.psi.toFixed(2)} &bull; CFI {report.drift.catastrophicForgettingIndex.toFixed(2)}
            </span>
          </div>

          <div className="metric-tile">
            <span className="metric-label">Cascade &amp; Zombies</span>
            <span
              className="metric-value"
              style={{
                color:
                  report.temporal.cascadeStale.length + report.threats.zombies.length > 0
                    ? 'var(--crimson-400)'
                    : 'var(--emerald-400)',
              }}
            >
              {report.temporal.cascadeStale.length} / {report.threats.zombies.length}
            </span>
            <span className="metric-sub">
              {report.temporal.supersessions.length} supersession &bull; ${Math.round(report.temporal.blastRadius.simulatedExposureUsd / 1000)}k blast
            </span>
          </div>

          <div className="metric-tile">
            <span className="metric-label">Poisoning &amp; Stego</span>
            <span
              className="metric-value"
              style={{
                color: report.threats.poisonings.length > 0 ? 'var(--crimson-400)' : 'var(--emerald-400)',
              }}
            >
              {report.threats.poisonings.length} ({report.threats.totalHiddenChars}B)
            </span>
            <span className="metric-sub">
              {report.threats.totalHiddenChars > 0 ? 'U+E0000 / BiDi covert chars' : '0 hidden Unicode Trojans'}
            </span>
          </div>

          <div className="metric-tile">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="metric-label">RFC-8785 Merkle Root</span>
              <button
                type="button"
                onClick={copyRoot}
                className="micro-badge"
                style={{ cursor: 'pointer', padding: '1px 5px' }}
              >
                {copiedRoot ? 'COPIED' : 'COPY'}
              </button>
            </div>
            <span className="metric-value" style={{ fontSize: '13.5px' }}>
              {report.seal.merkleRoot.slice(0, 14)}&hellip;
            </span>
            <span className="metric-sub">
              {report.sealDiff.hasBaseline
                ? report.sealDiff.intact
                  ? 'Verified against baseline seal'
                  : `TAMPER ALERT (${report.sealDiff.items.length} diff)`
                : `${report.seal.leaves.length} SHA-256 leaves`}
            </span>
          </div>
        </div>
      </section>
    </>
  );
}
