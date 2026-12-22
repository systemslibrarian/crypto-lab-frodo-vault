import { describe, it, expect } from 'vitest';
import {
  MIN_TIMER_STEPS,
  TARGET_BATCH_MS,
  TIMED_BATCHES,
  compareOps,
  formatMs,
  longEnoughForTimer,
  roundSig,
  timeBatches,
  timerResolutionMs,
  type BatchStats,
} from '../src/bench';

/**
 * A fake browser clock. Real time only moves when the code under test does
 * work (`spend`), and every reading is rounded down to `step` ms, the way
 * Chrome rounds performance.now() to 0.1 ms on a page that is not
 * cross-origin isolated.
 */
function coarseClock(step: number, perRead = 0.001) {
  let real = 1000;
  return {
    now: (): number => {
      real += perRead;
      return Math.floor(real / step) * step;
    },
    spend: (ms: number): void => {
      real += ms;
    },
  };
}

describe('timerResolutionMs: the smallest step the clock shows', () => {
  it('finds a 0.1 ms step', () => {
    const clock = coarseClock(0.1);
    expect(timerResolutionMs(clock.now)).toBeCloseTo(0.1, 9);
  });

  it('finds a 1 ms step', () => {
    const clock = coarseClock(1, 0.01);
    expect(timerResolutionMs(clock.now)).toBeCloseTo(1, 9);
  });

  it('reports Infinity for a clock that never moves, instead of looping forever', () => {
    expect(timerResolutionMs(() => 42)).toBe(Infinity);
  });
});

describe('timeBatches: per-operation time from batches of many runs', () => {
  it('times an operation shorter than one timer step', async () => {
    const clock = coarseClock(0.1, 0);
    let prepared = 0;
    const stats = await timeBatches(() => {
      prepared += 1;
      return () => clock.spend(0.03); // 0.03 ms: a third of one timer step
    }, { now: clock.now });

    // Batches double from 1 until one lasts TARGET_BATCH_MS: 2048 × 0.03 = 61.44 ms.
    expect(stats.opsPerBatch).toBe(2048);
    expect(stats.batches).toBe(TIMED_BATCHES);
    expect(stats.batchMs.min).toBeGreaterThanOrEqual(TARGET_BATCH_MS);
    // One timer step over a 61 ms batch is an error of under 0.2 %.
    expect(stats.median).toBeGreaterThan(0.0299);
    expect(stats.median).toBeLessThan(0.0301);
    expect(stats.min).toBeLessThanOrEqual(stats.median);
    expect(stats.median).toBeLessThanOrEqual(stats.max);
    // 12 growing warm-up batches (1, 2, … 2048 runs), then the timed ones.
    expect(prepared).toBe(12 + TIMED_BATCHES);
  });

  it('never runs more than maxOps in one batch, and prepares fresh inputs for every batch', async () => {
    const clock = coarseClock(0.1, 0);
    const usesPerKey: number[] = [];
    const stats = await timeBatches(() => {
      const key = usesPerKey.push(0) - 1;
      return () => {
        usesPerKey[key] += 1;
        clock.spend(1);
      };
    }, { now: clock.now, maxOps: 8 });
    expect(stats.opsPerBatch).toBe(8);
    expect(Math.max(...usesPerKey)).toBe(8);
    expect(stats.median).toBeCloseTo(1, 1);
  });

  it('pauses between batches', async () => {
    const clock = coarseClock(0.1, 0);
    let pauses = 0;
    await timeBatches(() => () => clock.spend(10), {
      now: clock.now,
      pause: async () => {
        pauses += 1;
      },
    });
    // 10, 20, 40, 80 ms warm-up batches, then the timed batches.
    expect(pauses).toBe(4 + TIMED_BATCHES);
  });
});

function stats(perOp: number, opsPerBatch: number, spread = 0.05): BatchStats {
  return {
    median: perOp,
    min: perOp * (1 - spread),
    max: perOp * (1 + spread),
    opsPerBatch,
    batches: TIMED_BATCHES,
    batchMs: { median: perOp * opsPerBatch, min: perOp * (1 - spread) * opsPerBatch, max: perOp * (1 + spread) * opsPerBatch },
  };
}

describe('compareOps: print a ratio only when the timer can support it', () => {
  const frodo = stats(6, 9);
  const mlkem = stats(0.05, 1024);

  it('prints a two-significant-figure ratio with its range when every batch spans enough timer steps', () => {
    const verdict = compareOps(frodo, mlkem, 0.1);
    expect(verdict.kind).toBe('ratio');
    if (verdict.kind !== 'ratio') return;
    expect(verdict.ratio).toBe(120);
    expect(verdict.low).toBeLessThanOrEqual(verdict.ratio);
    expect(verdict.high).toBeGreaterThanOrEqual(verdict.ratio);
    expect(verdict.minSteps).toBeGreaterThanOrEqual(MIN_TIMER_STEPS);
  });

  it('judges the batch, not one run: 0.05 ms per run is half a timer step, yet its shortest batch spans 486 steps', () => {
    expect(mlkem.median).toBeLessThan(0.1);
    expect(longEnoughForTimer(mlkem, 0.1)).toBe(true);
  });

  it('says the faster operation is too fast when its batches are under MIN_TIMER_STEPS steps', () => {
    // Firefox with fingerprinting protection reports time in 16.67 ms steps.
    const verdict = compareOps(frodo, mlkem, 16.67);
    expect(verdict).toEqual({ kind: 'too-fast', who: 'fast', shortestBatchMs: mlkem.batchMs.min });
  });

  it('refuses a ratio when the clock never moved', () => {
    expect(compareOps(frodo, mlkem, Infinity).kind).toBe('too-fast');
  });

  it('also checks the slower operation', () => {
    const shortSlow = stats(6, 1); // a 6 ms batch
    expect(compareOps(shortSlow, mlkem, 1)).toMatchObject({ kind: 'too-fast', who: 'slow' });
  });
});

describe('roundSig and formatMs: no more digits than the measurement supports', () => {
  it('rounds ratios to two significant figures', () => {
    expect(roundSig(118.4)).toBe(120);
    expect(roundSig(8.47)).toBe(8.5);
    expect(roundSig(13.2)).toBe(13);
    expect(roundSig(110.4)).toBe(110); // not 110.00000000000001
    expect(roundSig(99.6)).toBe(100);
    expect(roundSig(0.0849)).toBe(0.085);
  });

  it('prints per-operation times with about three significant figures', () => {
    expect(formatMs(0.0523)).toBe('0.0523');
    expect(formatMs(0.5)).toBe('0.500');
    expect(formatMs(12.3456)).toBe('12.35');
    expect(formatMs(150.26)).toBe('150.3');
    expect(formatMs(Infinity)).toBe('--');
  });
});
