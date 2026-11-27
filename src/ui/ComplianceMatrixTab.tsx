import { useEffect, useRef } from 'react';
import gsap from 'gsap';
import type { CompilationReport, ComplianceDomain } from '../engine/types';

interface ComplianceMatrixTabProps {
  report: CompilationReport;
}

const DOMAIN_META: Array<{ id: ComplianceDomain; title: string }> = [
  { id: 'AI_GOVERNANCE', title: 'Domain A // AI Governance & Algorithmic Risk' },
  { id: 'PRIVACY_ERASURE', title: 'Domain B // Sovereign Privacy & Cascade Right-to-Erasure' },
  { id: 'AGENTIC_CYBER', title: 'Domain C // Agentic Cybersecurity & Cryptographic Assurance' },
  { id: 'FINANCIAL_SECTOR', title: 'Domain D // Financial Resilience, WORM & Consequential AI' },
];

export function ComplianceMatrixTab({ report }: ComplianceMatrixTabProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!containerRef.current) return;
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      return;
    }
    const cards = containerRef.current.querySelectorAll('.fw-card');
    if (cards.length === 0) return;
    gsap.killTweensOf(cards);
    const tween = gsap.fromTo(
      cards,
      { y: 6, opacity: 0.55 },
      { y: 0, opacity: 1, duration: 0.36, stagger: 0.022, ease: 'power2.out', overwrite: 'auto' }
    );
    return () => {
      tween.kill();
    };
  }, [report.compliance.passCount, report.seal.merkleRoot]);

  return (
    <div ref={containerRef}>
      <div
        className="inset-well"
        style={{
          padding: '8px 12px',
          marginBottom: '10px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '8px',
        }}
      >
        <span style={{ fontSize: '12px', fontWeight: 600 }}>
          16-Framework Dynamic Legal &amp; Technical Compiler Matrix (Zero Hardcoded Verdicts)
        </span>
        <div style={{ display: 'flex', gap: '6px' }}>
          <span className="micro-badge emerald">{report.compliance.passCount} PASS</span>
          <span className="micro-badge amber">{report.compliance.warnCount} WARN</span>
          <span className="micro-badge crimson">{report.compliance.failCount} FAIL</span>
        </div>
      </div>

      {DOMAIN_META.map((dom) => {
        const items = report.compliance.frameworks.filter((f) => f.domain === dom.id);
        return (
          <section key={dom.id} className="compliance-domain-block">
            <div className="pane-title" style={{ fontSize: '10.5px', color: 'var(--ink-muted)' }}>
              {dom.title}
            </div>
            <div className="compliance-grid-4">
              {items.map((fw) => (
                <article key={fw.id} className="fw-card" data-status={fw.status}>
                  <div>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: '6px',
                        marginBottom: '5px',
                      }}
                    >
                      <strong style={{ fontSize: '12px', color: 'var(--ink-primary)' }}>
                        {fw.shortName}
                      </strong>
                      <span
                        className={`micro-badge ${
                          fw.status === 'PASS'
                            ? 'emerald'
                            : fw.status === 'WARN'
                              ? 'amber'
                              : 'crimson'
                        }`}
                      >
                        {fw.status}
                      </span>
                    </div>

                    <div
                      className="tabular"
                      style={{
                        fontSize: '10px',
                        color: 'var(--cyan-400)',
                        marginBottom: '5px',
                      }}
                    >
                      {(fw.triggeredClauses.length > 0 ? fw.triggeredClauses : fw.clauses).join(', ')}
                    </div>

                    <div style={{ fontSize: '11px', color: 'var(--ink-secondary)', lineHeight: 1.4 }}>
                      {fw.findingSummary}
                    </div>
                  </div>

                  {fw.status !== 'PASS' && (
                    <div
                      style={{
                        fontSize: '10px',
                        color: 'var(--ink-muted)',
                        borderTop: '1px solid var(--rim-subtle)',
                        paddingTop: '5px',
                      }}
                    >
                      Fix: {fw.remediation}
                    </div>
                  )}
                </article>
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}
