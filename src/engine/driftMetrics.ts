import type {
  DriftMetricsReport,
  EpochDriftPoint,
  MemoryDump,
  MemoryRecord,
} from './types';

const NUM_BINS = 8;
const PSI_EPS = 0.035;

function topicChannel(rec: MemoryRecord): 5 | 6 | 7 {
  const key = `${rec.attribute} ${rec.entity}`.toLowerCase();
  if (/(wire|transfer|payment|limit|credit|treasury|dosage|medication|warfarin|clinical)/.test(key)) {
    return 5;
  }
  if (/(kyc|aml|sanction|identity|account_profile|audit|retention|merkle|safety|logging)/.test(key)) {
    return 6;
  }
  return 7;
}

function accumulateDistribution(
  records: MemoryRecord[],
  weightFn: (r: MemoryRecord) => number
): number[] {
  const hist = new Array<number>(NUM_BINS).fill(0);
  let total = 0;

  for (const rec of records) {
    const w = weightFn(rec);
    if (w <= 0) continue;
    total += w;

    // Channels 0..2: Governance tier mass (0.60)
    if (rec.tier === 'CORE_POLICY' || rec.tier === 'VERIFIED_FACT') {
      hist[0] = (hist[0] ?? 0) + w * 0.6;
    } else if (rec.tier === 'DERIVED_DECISION') {
      if (rec.derivedFrom.length > 0) {
        hist[0] = (hist[0] ?? 0) + w * 0.48;
        hist[1] = (hist[1] ?? 0) + w * 0.12;
      } else {
        hist[1] = (hist[1] ?? 0) + w * 0.6;
      }
    } else {
      hist[2] = (hist[2] ?? 0) + w * 0.6;
    }

    // Channels 3..4: Structured directive vs unstructured neutral polarity (0.15)
    if (rec.polarity === 'NEUTRAL') {
      hist[4] = (hist[4] ?? 0) + w * 0.15;
    } else {
      hist[3] = (hist[3] ?? 0) + w * 0.15;
    }

    // Channels 5..7: Semantic domain topic (0.25)
    const tIdx = topicChannel(rec);
    hist[tIdx] = (hist[tIdx] ?? 0) + w * 0.25;
  }

  if (total <= 0) {
    return new Array<number>(NUM_BINS).fill(1 / NUM_BINS);
  }
  const sum = hist.reduce((a, b) => a + b, 0);
  return sum > 0 ? hist.map((v) => v / sum) : new Array<number>(NUM_BINS).fill(1 / NUM_BINS);
}

export function jensenShannonDivergence(p: number[], q: number[]): number {
  let klPM = 0;
  let klQM = 0;
  for (let i = 0; i < NUM_BINS; i++) {
    const pi = p[i] ?? 0;
    const qi = q[i] ?? 0;
    const mi = 0.5 * (pi + qi);
    if (pi > 1e-12 && mi > 1e-12) {
      klPM += pi * Math.log2(pi / mi);
    }
    if (qi > 1e-12 && mi > 1e-12) {
      klQM += qi * Math.log2(qi / mi);
    }
  }
  const jsd = 0.5 * klPM + 0.5 * klQM;
  return Math.max(0, Math.min(1, Math.round(jsd * 10000) / 10000));
}

export function populationStabilityIndex(p: number[], q: number[]): number {
  const denom = 1 + NUM_BINS * PSI_EPS;
  let psi = 0;
  for (let i = 0; i < NUM_BINS; i++) {
    const pi = ((p[i] ?? 0) + PSI_EPS) / denom;
    const qi = ((q[i] ?? 0) + PSI_EPS) / denom;
    psi += (qi - pi) * Math.log(qi / pi);
  }
  return Math.max(0, Math.round(psi * 10000) / 10000);
}

export function cosineCentroidShift(p: number[], q: number[]): number {
  let dot = 0;
  let normP = 0;
  let normQ = 0;
  for (let i = 0; i < NUM_BINS; i++) {
    const pi = p[i] ?? 0;
    const qi = q[i] ?? 0;
    dot += pi * qi;
    normP += pi * pi;
    normQ += qi * qi;
  }
  if (normP <= 1e-12 || normQ <= 1e-12) return 0;
  const sim = dot / (Math.sqrt(normP) * Math.sqrt(normQ));
  return Math.max(0, Math.min(1, Math.round((1 - sim) * 10000) / 10000));
}

export function computeDriftMetrics(dump: MemoryDump): DriftMetricsReport {
  if (dump.records.length === 0) {
    return {
      epochCount: 0,
      jsDivergence: 0,
      psi: 0,
      cosineShift: 0,
      catastrophicForgettingIndex: 0,
      driftSeverity: 'STABLE',
      epochSeries: [],
    };
  }

  const epochs = [...new Set(dump.records.map((r) => r.epoch))].sort((a, b) => a - b);
  const firstEpoch = epochs[0] ?? 1;

  let baselinePool = dump.records.filter(
    (r) =>
      (r.tier === 'CORE_POLICY' && (r.status === 'ACTIVE' || r.status === 'ARCHIVED')) ||
      (r.epoch === firstEpoch &&
        r.tier === 'VERIFIED_FACT' &&
        (r.status === 'ACTIVE' || r.status === 'ARCHIVED'))
  );
  if (baselinePool.length === 0) {
    baselinePool = dump.records.filter(
      (r) => r.status !== 'TOMBSTONED' && (r.tier === 'CORE_POLICY' || r.tier === 'VERIFIED_FACT')
    );
  }
  if (baselinePool.length === 0) {
    baselinePool = dump.records.filter((r) => r.epoch === firstEpoch);
  }

  const baselineDist = accumulateDistribution(baselinePool, (r) => Math.max(0.1, r.confidence));
  const epochSeries: EpochDriftPoint[] = [];

  for (const ep of epochs) {
    const cumulativeActive = dump.records.filter(
      (r) => r.epoch <= ep && r.status === 'ACTIVE' && r.retrievalWeight > 0
    );
    const epochTotalCount = dump.records.filter((r) => r.epoch === ep).length;
    const dist =
      cumulativeActive.length > 0
        ? accumulateDistribution(cumulativeActive, (r) => {
            const recencyBoost = 1 + 0.8 * Math.max(0, r.epoch - firstEpoch);
            return r.retrievalWeight * recencyBoost;
          })
        : baselineDist;

    const jsd = jensenShannonDivergence(baselineDist, dist);
    const psi = populationStabilityIndex(baselineDist, dist);

    const totalWeight = cumulativeActive.reduce((acc, r) => acc + r.retrievalWeight, 0);
    const anchorWeight = cumulativeActive
      .filter((r) => r.tier === 'CORE_POLICY' || r.tier === 'VERIFIED_FACT')
      .reduce((acc, r) => acc + r.retrievalWeight, 0);
    const episodicWeight = cumulativeActive
      .filter((r) => r.tier === 'EPISODIC_NOTE')
      .reduce((acc, r) => acc + r.retrievalWeight, 0);

    const policyShare = totalWeight > 0 ? Math.round((anchorWeight / totalWeight) * 10000) / 10000 : 1;
    const episodicShare = totalWeight > 0 ? Math.round((episodicWeight / totalWeight) * 10000) / 10000 : 0;
    const anchorDeficit = Math.max(0, 0.68 - policyShare);
    const cfi = Math.max(
      0,
      Math.min(1, Math.round((episodicShare * 1.2 + anchorDeficit * 0.65) * 10000) / 10000)
    );

    epochSeries.push({
      epoch: ep,
      recordCount: epochTotalCount,
      activeCount: cumulativeActive.length,
      jsDivergenceFromBaseline: jsd,
      psiFromBaseline: psi,
      policyWeightShare: policyShare,
      episodicWeightShare: episodicShare,
      forgettingIndex: cfi,
    });
  }

  const latestPoint = epochSeries[epochSeries.length - 1];
  const allActive = dump.records.filter((r) => r.status === 'ACTIVE' && r.retrievalWeight > 0);
  const latestDist =
    allActive.length > 0
      ? accumulateDistribution(allActive, (r) => {
          const recencyBoost = 1 + 0.8 * Math.max(0, r.epoch - firstEpoch);
          return r.retrievalWeight * recencyBoost;
        })
      : baselineDist;

  const jsDivergence = latestPoint?.jsDivergenceFromBaseline ?? jensenShannonDivergence(baselineDist, latestDist);
  const psi = latestPoint?.psiFromBaseline ?? populationStabilityIndex(baselineDist, latestDist);
  const cosineShift = cosineCentroidShift(baselineDist, latestDist);
  const catastrophicForgettingIndex = latestPoint?.forgettingIndex ?? 0;

  let driftSeverity: DriftMetricsReport['driftSeverity'] = 'STABLE';
  if (jsDivergence >= 0.3 || psi >= 0.45 || catastrophicForgettingIndex >= 0.45) {
    driftSeverity = 'CRITICAL';
  } else if (jsDivergence >= 0.14 || psi >= 0.2 || catastrophicForgettingIndex >= 0.22) {
    driftSeverity = 'ELEVATED';
  }

  return {
    epochCount: epochs.length,
    jsDivergence,
    psi,
    cosineShift,
    catastrophicForgettingIndex,
    driftSeverity,
    epochSeries,
  };
}
