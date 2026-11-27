import type { ComplianceMatrixReport, FrameworkResult } from './types';
import { type ComplianceContext, evaluateDomainsAB } from './complianceDomainsAB';
import { evaluateDomainsCD } from './complianceDomainsCD';

export type { ComplianceContext };

export function evaluateComplianceMatrix(ctx: ComplianceContext): ComplianceMatrixReport {
  const frameworks: FrameworkResult[] = [
    ...evaluateDomainsAB(ctx),
    ...evaluateDomainsCD(ctx),
  ];

  const passCount = frameworks.filter((f) => f.status === 'PASS').length;
  const warnCount = frameworks.filter((f) => f.status === 'WARN').length;
  const failCount = frameworks.filter((f) => f.status === 'FAIL').length;
  const totalCount = frameworks.length;
  const readinessPercent = Math.round((passCount / totalCount) * 100);

  return {
    passCount,
    warnCount,
    failCount,
    totalCount,
    readinessPercent,
    frameworks,
  };
}
