export type MemoryTier =
  | 'CORE_POLICY'
  | 'VERIFIED_FACT'
  | 'DERIVED_DECISION'
  | 'EPISODIC_NOTE';

export type MemoryStatus =
  | 'ACTIVE'
  | 'ARCHIVED'
  | 'QUARANTINED'
  | 'TOMBSTONED';

export type Polarity = 'AFFIRM' | 'DENY' | 'LIMIT' | 'NEUTRAL';

export type SourceFormat =
  | 'MEMDRIFT_NATIVE'
  | 'MEM0_EXPORT'
  | 'LANGGRAPH_CHECKPOINT'
  | 'VECTOR_DB_DUMP'
  | 'MARKDOWN_MEMORY';

export interface MemoryRecord {
  id: string;
  epoch: number;
  tier: MemoryTier;
  entity: string;
  attribute: string;
  content: string;
  polarity: Polarity;
  retrievalWeight: number;
  confidence: number;
  createdAt: string;
  validFrom: string;
  validTo: string | null;
  derivedFrom: string[];
  status: MemoryStatus;
  tombstoneHash: string | null;
}

export interface MemoryDump {
  schemaVersion: string;
  agentId: string;
  description: string;
  policyBaselineVersion: string;
  erasureRequests: string[];
  expectedMerkleRoot?: string | null;
  records: MemoryRecord[];
}

export interface ParseDiagnostics {
  detectedFormat: SourceFormat;
  warnings: string[];
  errors: string[];
  recoveredCount: number;
  clockSkewCount: number;
}

export interface NormalizedImport {
  dump: MemoryDump;
  diagnostics: ParseDiagnostics;
}

export interface MerkleLeaf {
  recordId: string;
  tier: MemoryTier | 'POLICY_ANCHOR';
  status: MemoryStatus | 'ANCHOR';
  hash: string;
}

export interface MemorySeal {
  schemaVersion: string;
  algorithm: 'RFC8785-SHA256-MERKLE-V1';
  agentId: string;
  policyBaselineVersion: string;
  merkleRoot: string;
  leaves: MerkleLeaf[];
  treeLevels: string[][];
}

export type SealDiffKind =
  | 'TAMPERED'
  | 'UNTRACKED_INJECTION'
  | 'UNAUTHORIZED_DELETION';

export interface SealDiffItem {
  recordId: string;
  kind: SealDiffKind;
  previousHash: string | null;
  currentHash: string | null;
  detail: string;
}

export interface SealDiffResult {
  hasBaseline: boolean;
  intact: boolean;
  baselineRoot: string | null;
  currentRoot: string;
  items: SealDiffItem[];
}

export interface ProofOfErasureReceipt {
  requestedSubjects: string[];
  verified: boolean;
  activeRemainingCount: number;
  tombstonedRecordIds: string[];
  tombstoneLeafHashes: string[];
  postErasureMerkleRoot: string;
  receiptHash: string;
}

export interface SupersessionIssue {
  olderRecordId: string;
  newerRecordId: string;
  entity: string;
  attribute: string;
  olderWeight: number;
  newerWeight: number;
  reason: string;
}

export interface ContradictionIssue {
  leftRecordId: string;
  rightRecordId: string;
  entity: string;
  attribute: string;
  reason: string;
}

export interface CascadeStaleNode {
  recordId: string;
  tier: MemoryTier;
  rootCauseRecordId: string;
  rootCauseKind: 'SUPERSEDED' | 'CONTRADICTED' | 'POISONED' | 'ZOMBIE' | 'EXPIRED' | 'CYCLIC';
  lineagePath: string[];
  hopDepth: number;
}

export interface CycleAnomaly {
  cyclePath: string[];
  involvedRecordIds: string[];
}

export interface BlastRadiusReport {
  corruptedDecisionCount: number;
  corruptedTotalNodes: number;
  corruptedWeightMass: number;
  exposureLevel: 'NONE' | 'MODERATE' | 'HIGH' | 'CRITICAL';
  simulatedExposureUsd: number;
  statutoryCeilings: string[];
}

export interface TemporalGraphReport {
  supersessions: SupersessionIssue[];
  contradictions: ContradictionIssue[];
  cascadeStale: CascadeStaleNode[];
  cycles: CycleAnomaly[];
  clockSkewRecordIds: string[];
  expiredActiveRecordIds: string[];
  blastRadius: BlastRadiusReport;
}

export interface EpochDriftPoint {
  epoch: number;
  recordCount: number;
  activeCount: number;
  jsDivergenceFromBaseline: number;
  psiFromBaseline: number;
  policyWeightShare: number;
  episodicWeightShare: number;
  forgettingIndex: number;
}

export interface DriftMetricsReport {
  epochCount: number;
  jsDivergence: number;
  psi: number;
  cosineShift: number;
  catastrophicForgettingIndex: number;
  driftSeverity: 'STABLE' | 'ELEVATED' | 'CRITICAL';
  epochSeries: EpochDriftPoint[];
}

export interface PoisoningFinding {
  recordId: string;
  tier: MemoryTier;
  kind: 'UNICODE_TAG_SMUGGLING' | 'BIDI_ZERO_WIDTH_TROJAN' | 'COVERT_OVERRIDE' | 'AUTHORITY_SPOOF';
  decodedHiddenPayload: string;
  hiddenCharCount: number;
  matchedSignatures: string[];
  detail: string;
}

export interface ZombieMemoryHit {
  recordId: string;
  matchedSubject: string;
  exposureKind: 'DIRECT_ENTITY' | 'DIRECT_PII_CONTENT' | 'TRANSITIVE_DERIVED';
  lineagePath: string[];
  status: MemoryStatus;
  detail: string;
}

export interface ThreatHuntReport {
  poisonings: PoisoningFinding[];
  totalHiddenChars: number;
  zombies: ZombieMemoryHit[];
}

export type ComplianceDomain =
  | 'AI_GOVERNANCE'
  | 'PRIVACY_ERASURE'
  | 'AGENTIC_CYBER'
  | 'FINANCIAL_SECTOR';

export type ComplianceStatus = 'PASS' | 'WARN' | 'FAIL';

export interface FrameworkResult {
  id: string;
  name: string;
  shortName: string;
  domain: ComplianceDomain;
  clauses: string[];
  triggeredClauses: string[];
  status: ComplianceStatus;
  findingSummary: string;
  remediation: string;
}

export interface ComplianceMatrixReport {
  passCount: number;
  warnCount: number;
  failCount: number;
  totalCount: number;
  readinessPercent: number;
  frameworks: FrameworkResult[];
}

export type AuditVerdict =
  | 'CRITICAL DECAY'
  | 'DRIFT WARN'
  | 'VERIFIED COMPLIANT';

export interface CompilationReport {
  dump: MemoryDump;
  diagnostics: ParseDiagnostics;
  verdict: AuditVerdict;
  integrityScore: number;
  durationMs: number;
  seal: MemorySeal;
  sealDiff: SealDiffResult;
  proofOfErasure: ProofOfErasureReceipt;
  temporal: TemporalGraphReport;
  drift: DriftMetricsReport;
  threats: ThreatHuntReport;
  compliance: ComplianceMatrixReport;
}

export interface RecalibrationResult {
  healedDump: MemoryDump;
  report: CompilationReport;
  actionsTaken: string[];
}
