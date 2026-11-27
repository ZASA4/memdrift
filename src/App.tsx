import { useCallback, useId, useMemo, useState } from 'react';
import * as tabs from '@zag-js/tabs';
import { normalizeProps, useMachine } from '@zag-js/react';
import { normalizeMemoryInput } from './engine/adapters';
import { compileMemoryGovernance } from './engine/compiler';
import { buildMemorySeal } from './engine/merkleSeal';
import { recalibrateAndCertify } from './engine/recalibration';
import type { MemoryDump, MemorySeal } from './engine/types';
import {
  FINTECH_DRIFT_DUMP,
  PRESET_SCENARIOS,
  type PresetScenario,
} from './scenarios/presets';
import { AgentSpecPane } from './ui/AgentSpecPane';
import { ComplianceMatrixTab } from './ui/ComplianceMatrixTab';
import { DecayDagTab } from './ui/DecayDagTab';
import type { HardwareRenderMode } from './ui/DriftFieldCanvas';
import { MerkleArtifactsTab } from './ui/MerkleArtifactsTab';
import { RedTeamLabTab } from './ui/RedTeamLabTab';
import { TopDeck } from './ui/TopDeck';
import {
  buildSleeperInjection,
  buildTamperedSimulation,
  exportCertificateArtifact,
  exportErasureArtifact,
  exportMbomArtifact,
  exportSarifArtifact,
} from './ui/workbenchActions';

export function App() {
  const [activePresetId, setActivePresetId] = useState<string>(PRESET_SCENARIOS[0]!.id);
  const [rawInput, setRawInput] = useState<string>(() =>
    JSON.stringify(FINTECH_DRIFT_DUMP, null, 2)
  );
  const [baselineSeal, setBaselineSeal] = useState<MemorySeal | null>(null);
  const [rightTab, setRightTab] = useState<string>('dag');
  const [selectedRecordId, setSelectedRecordId] = useState<string | null>('M10');
  const [hwMode, setHwMode] = useState<HardwareRenderMode>('CANVAS2D HW');
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const report = useMemo(
    () => compileMemoryGovernance(rawInput, baselineSeal),
    [rawInput, baselineSeal]
  );

  const tabService = useMachine(tabs.machine, {
    id: useId(),
    value: rightTab,
    translations: { listLabel: 'Diagnostic Views' },
    onValueChange: (d) => setRightTab(d.value),
  });
  const tabApi = tabs.connect(tabService, normalizeProps);

  const handleHwMode = useCallback((mode: HardwareRenderMode) => {
    setHwMode(mode);
  }, []);

  const updateDump = (nextDump: MemoryDump, nextSeal: MemorySeal | null = baselineSeal) => {
    setBaselineSeal(nextSeal);
    setRawInput(JSON.stringify(nextDump, null, 2));
  };

  const handleSelectPreset = (preset: PresetScenario) => {
    setActivePresetId(preset.id);
    const cloned = structuredClone(preset.dump);
    setBaselineSeal(cloned.expectedMerkleRoot ? buildMemorySeal(cloned) : null);
    setRawInput(JSON.stringify(cloned, null, 2));
    setSelectedRecordId(cloned.records[0]?.id ?? null);
    setStatusNotice(null);
  };

  const handleResetPreset = () => {
    const found = PRESET_SCENARIOS.find((p) => p.id === activePresetId) ?? PRESET_SCENARIOS[0]!;
    handleSelectPreset(found);
  };

  const handleRecalibrate = () => {
    const normalized = normalizeMemoryInput(rawInput).dump;
    const healed = recalibrateAndCertify(normalized, baselineSeal);
    setBaselineSeal(healed.report.seal);
    setRawInput(JSON.stringify(healed.healedDump, null, 2));
    setStatusNotice(
      `Recalibrated & Certified (${healed.actionsTaken.length} deterministic actions) → ${healed.report.compliance.passCount}/16 PASS (${healed.report.verdict}).`
    );
  };

  const handleSimulateTamper = () => {
    const normalized = normalizeMemoryInput(rawInput).dump;
    const referenceSeal = baselineSeal ?? buildMemorySeal(normalized);
    updateDump(buildTamperedSimulation(normalized), referenceSeal);
    setRightTab('merkle');
    setStatusNotice(
      'Simulated post-seal memory mutation & rogue node injection — RFC-8785 Merkle Verifier caught tamper immediately.'
    );
  };

  const handleInjectSleeperPoison = (hiddenAscii: string) => {
    const normalized = normalizeMemoryInput(rawInput).dump;
    const { mutated, newId } = buildSleeperInjection(normalized, hiddenAscii);
    updateDump(mutated, baselineSeal);
    setSelectedRecordId(newId);
    setStatusNotice(`Injected invisible U+E0000 Unicode Tag payload on ${newId} — decoded & flagged under OWASP ASI06.`);
  };

  const handleAddErasure = (subject: string) => {
    const normalized = normalizeMemoryInput(rawInput).dump;
    if (normalized.erasureRequests.includes(subject)) return;
    updateDump({ ...normalized, erasureRequests: [...normalized.erasureRequests, subject] });
  };

  const handleRemoveErasure = (subject: string) => {
    const normalized = normalizeMemoryInput(rawInput).dump;
    updateDump({
      ...normalized,
      erasureRequests: normalized.erasureRequests.filter((s) => s !== subject),
    });
  };

  return (
    <div className="app-shell">
      <TopDeck
        report={report}
        presets={PRESET_SCENARIOS}
        activePresetId={activePresetId}
        hwMode={hwMode}
        onHwModeDetected={handleHwMode}
        onSelectPreset={handleSelectPreset}
        onRecalibrate={handleRecalibrate}
        onSimulateTamper={handleSimulateTamper}
        onExportSarif={() => exportSarifArtifact(report)}
        onExportMbom={() => exportMbomArtifact(report)}
        onExportCertificate={() => exportCertificateArtifact(report)}
      />

      {statusNotice && (
        <div className="toast-banner" role="status">
          <span>{statusNotice}</span>
          <button
            type="button"
            className="micro-badge"
            style={{ cursor: 'pointer' }}
            onClick={() => setStatusNotice(null)}
          >
            DISMISS
          </button>
        </div>
      )}

      <main className="workspace-split">
        <AgentSpecPane
          report={report}
          rawText={rawInput}
          selectedRecordId={selectedRecordId}
          onSelectRecord={setSelectedRecordId}
          onRawTextChange={(txt) => {
            setBaselineSeal(null);
            setRawInput(txt);
          }}
          onAddErasureSubject={handleAddErasure}
          onRemoveErasureSubject={handleRemoveErasure}
          onResetPreset={handleResetPreset}
        />

        <section className="pane-card obsidian-glass" aria-label="Compiler Diagnostic Views">
          <div {...tabApi.getRootProps()}>
            <div {...tabApi.getListProps()} className="zag-tablist-main" data-testid="right-pane-tabs">
              <button {...tabApi.getTriggerProps({ value: 'dag' })} className="zag-tab-trigger">
                Decay &amp; Cascade DAG
              </button>
              <button {...tabApi.getTriggerProps({ value: 'matrix' })} className="zag-tab-trigger">
                16-Framework Matrix
              </button>
              <button {...tabApi.getTriggerProps({ value: 'redteam' })} className="zag-tab-trigger">
                Red-Team &amp; Erasure Lab
              </button>
              <button {...tabApi.getTriggerProps({ value: 'merkle' })} className="zag-tab-trigger">
                Merkle, MBOM &amp; SARIF
              </button>
            </div>

            <div {...tabApi.getContentProps({ value: 'dag' })} style={{ marginTop: '11px' }}>
              <DecayDagTab
                report={report}
                selectedRecordId={selectedRecordId}
                onSelectRecord={setSelectedRecordId}
              />
            </div>

            <div {...tabApi.getContentProps({ value: 'matrix' })} style={{ marginTop: '11px' }}>
              <ComplianceMatrixTab report={report} />
            </div>

            <div {...tabApi.getContentProps({ value: 'redteam' })} style={{ marginTop: '11px' }}>
              <RedTeamLabTab
                report={report}
                onInjectSleeperPoison={handleInjectSleeperPoison}
                onAddErasureSubject={handleAddErasure}
                onLoadFormatSnippet={(snippet, label) => {
                  setActivePresetId('custom');
                  setBaselineSeal(null);
                  setRawInput(snippet);
                  setStatusNotice(`Normalized external ${label} payload into canonical bitemporal schema.`);
                }}
                onRecalibrate={handleRecalibrate}
              />
            </div>

            <div {...tabApi.getContentProps({ value: 'merkle' })} style={{ marginTop: '11px' }}>
              <MerkleArtifactsTab
                report={report}
                onExportSarif={() => exportSarifArtifact(report)}
                onExportMbom={() => exportMbomArtifact(report)}
                onExportErasure={() => exportErasureArtifact(report)}
              />
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
