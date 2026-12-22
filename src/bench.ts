// ============================================================================
// Batch timing for the Exhibit 4 benchmark
// ============================================================================
//
// A browser's clock moves in steps. Chrome, for example, rounds
// performance.now() to 0.1 ms on a page that is not cross-origin isolated.
// One ML-KEM-768 operation can finish inside a single step, so timing it once
// mostly measures the clock. Instead we time a batch of many runs that lasts
// at least TARGET_BATCH_MS and divide by the number of runs.
//
// The functions here take their clock (and their pause between batches) as
// arguments, so the unit tests can drive them with a fake clock.
// ============================================================================

export type Clock = () => number;

/** How long one timed batch should last, in ms. */
export const TARGET_BATCH_MS = 50;
/** Timed batches per operation, after the warm-up batches. */
export const TIMED_BATCHES = 7;
/** A ratio is printed only when every batch of both operations spans at least this many timer steps. */
export const MIN_TIMER_STEPS = 20;

const defaultClock: Clock = () => performance.now();

/**
 * The timer resolution: the smallest nonzero difference between two
 * consecutive readings of `now`, in ms. Returns Infinity if the clock never
 * moved within `budgetMs` (or within a fixed number of readings).
 */
export function timerResolutionMs(now: Clock = defaultClock, steps = 50, budgetMs = 250): number {
  const start = now();
  let previous = start;
  let smallest = Infinity;
  let seen = 0;
  for (let reads = 0; seen < steps && reads < 5_000_000; reads += 1) {
    const t = now();
    if (t > previous) {
      smallest = Math.min(smallest, t - previous);
      previous = t;
      seen += 1;
    }
    if (t - start >= budgetMs) break;
  }
  return smallest;
}

export type Spread = { median: number; min: number; max: number };

export type BatchStats = Spread & {
  /** Runs of the operation in each timed batch. */
  opsPerBatch: number;
  /** Number of timed batches behind the median. */
  batches: number;
  /** Whole-batch durations, in ms. */
  batchMs: Spread;
};

export type BatchOptions = {
  targetMs?: number;
  batches?: number;
  /** Upper bound on runs per batch (eFrodoKEM allows fewer than 256 ciphertexts per key). */
  maxOps?: number;
  now?: Clock;
  /** Called between batches; the page uses it to let the browser breathe. */
  pause?: () => Promise<void>;
};

function spread(values: number[]): Spread {
  const xs = [...values].sort((a, b) => a - b);
  return { median: xs[Math.floor(xs.length / 2)], min: xs[0], max: xs[xs.length - 1] };
}

/**
 * Times an operation in batches. `prepare` runs before every batch, untimed,
 * and returns the operation to repeat (so a batch can use a fresh key pair).
 *
 * Warm-up: the batch size starts at 1 and doubles until one batch lasts at
 * least `targetMs` (or reaches `maxOps`). Those growing batches are discarded.
 * Then `batches` batches of that size are timed. The result is the median,
 * fastest and slowest time per operation across the timed batches.
 */
export async function timeBatches(prepare: () => () => void, options: BatchOptions = {}): Promise<BatchStats> {
  const targetMs = options.targetMs ?? TARGET_BATCH_MS;
  const batches = options.batches ?? TIMED_BATCHES;
  const maxOps = Math.max(1, Math.floor(options.maxOps ?? 1_000_000));
  const now = options.now ?? defaultClock;
  const pause = options.pause ?? (() => Promise.resolve());

  const runBatch = (ops: number): number => {
    const op = prepare();
    const start = now();
    for (let i = 0; i < ops; i += 1) op();
    return now() - start;
  };

  let ops = 1;
  for (;;) {
    const elapsed = runBatch(ops);
    await pause();
    if (elapsed >= targetMs || ops >= maxOps) break;
    ops = Math.min(maxOps, ops * 2);
  }

  const durations: number[] = [];
  for (let b = 0; b < batches; b += 1) {
    durations.push(runBatch(ops));
    await pause();
  }
  const batchMs = spread(durations);
  const perOp = spread(durations.map((d) => d / ops));
  return { ...perOp, opsPerBatch: ops, batches, batchMs };
}

/** Every timed batch spans at least MIN_TIMER_STEPS steps of a timer with this resolution. */
export function longEnoughForTimer(stats: BatchStats, resolutionMs: number): boolean {
  if (!Number.isFinite(resolutionMs) || resolutionMs <= 0) return false;
  return stats.batchMs.min >= MIN_TIMER_STEPS * resolutionMs;
}

/** Rounds to `digits` significant figures (118.4 → 120, 8.47 → 8.5). */
export function roundSig(x: number, digits = 2): number {
  if (!Number.isFinite(x) || x === 0) return x;
  const shift = Math.ceil(Math.log10(Math.abs(x))) - digits;
  // Multiply or divide by an exact power of ten so 11 / 0.1 never prints as 110.00000000000001.
  return shift >= 0
    ? Math.round(x / 10 ** shift) * 10 ** shift
    : Math.round(x * 10 ** -shift) / 10 ** -shift;
}

export type RatioVerdict =
  | { kind: 'ratio'; ratio: number; low: number; high: number; minSteps: number }
  | { kind: 'too-fast'; who: 'slow' | 'fast'; shortestBatchMs: number };

/**
 * The slower operation's time divided by the faster one's, rounded to two
 * significant figures, with the range across batches. Printed only when every
 * batch of both operations is long enough for the timer.
 */
export function compareOps(slow: BatchStats, fast: BatchStats, resolutionMs: number): RatioVerdict {
  if (!longEnoughForTimer(fast, resolutionMs)) {
    return { kind: 'too-fast', who: 'fast', shortestBatchMs: fast.batchMs.min };
  }
  if (!longEnoughForTimer(slow, resolutionMs)) {
    return { kind: 'too-fast', who: 'slow', shortestBatchMs: slow.batchMs.min };
  }
  const minSteps = Math.floor(Math.min(slow.batchMs.min, fast.batchMs.min) / resolutionMs);
  return {
    kind: 'ratio',
    ratio: roundSig(slow.median / fast.median),
    low: roundSig(slow.min / fast.max),
    high: roundSig(slow.max / fast.min),
    minSteps,
  };
}

/** A per-operation time with about three significant figures. */
export function formatMs(ms: number): string {
  if (!Number.isFinite(ms)) return '--';
  if (ms >= 100) return ms.toFixed(1);
  if (ms >= 1) return ms.toFixed(2);
  if (ms <= 0) return '0.000';
  return ms < 0.001 ? ms.toFixed(6) : ms.toPrecision(3);
}
