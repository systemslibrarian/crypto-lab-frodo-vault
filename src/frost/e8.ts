/**
 * Integer-only teaching implementation of ePrint 2026/2136, Open Cryptology snapshot 2026-09-24,
 * §4.2 and Appendix A. Original code, not copied from the submitted implementation.
 * Integer arithmetic does not imply JavaScript is constant time.
 */

export function positiveMod(value: number, modulus: number): number {
  const r = value % modulus;
  return r < 0 ? r + modulus : r;
}

function integer(value: number, label: string): void {
  if (!Number.isSafeInteger(value)) throw new RangeError(`${label} must be a safe integer`);
}

function dimensions(q: number, bits: number): { alpha: number; radices: number[] } {
  integer(q, 'q');
  if (q < 16 || q > 65536 || !Number.isInteger(Math.log2(q))) {
    throw new RangeError('Toy q must be a power of two from 16 through 65536');
  }
  if (!Number.isInteger(bits) || bits < 2 || bits > 4) throw new RangeError('Message bits must be 2, 3 or 4');
  const alpha = q / 2 ** bits;
  if (alpha < 2 || !Number.isInteger(alpha)) throw new RangeError('E8 scale must be an even integer');
  return { alpha, radices: [2 ** (bits - 1), ...Array<number>(6).fill(2 ** bits), 2 ** (bits + 1)] };
}

function vector(values: readonly number[]): void {
  if (values.length !== 8) throw new RangeError('An E8 block has exactly eight coordinates');
  values.forEach(value => integer(value, 'Coordinate'));
  if (values.some(value => Math.abs(value) > 4 * 65536)) throw new RangeError('Coordinate exceeds the toy safe arithmetic range');
}

/** Little-endian mixed-radix labels with widths (b−1,b,b,b,b,b,b,b+1). */
export function encodeE8(message: number, q = 65536, bits = 2): number[] {
  const { alpha, radices } = dimensions(q, bits);
  integer(message, 'Message');
  if (message < 0 || message >= 2 ** (8 * bits)) throw new RangeError('Message does not fit this block');
  let remaining = message;
  const z = radices.map(radix => {
    const digit = remaining % radix;
    remaining = Math.floor(remaining / radix);
    return digit;
  });
  const w = z.map((digit, index) => digit * (index === 0 ? 2 * alpha : index === 7 ? alpha / 2 : alpha));
  // Appendix A, equations (45)–(49): B_f = alpha U diag(2,1,...,1,1/2).
  const point = w.map((value, index) => {
    if (index === 7) return value;
    return value + w[7] - (index < 6 ? w[index + 1] : 0);
  });
  return point.map(value => positiveMod(value, q));
}

function delabel(point: readonly number[], q: number, bits: number): number {
  const { alpha, radices } = dimensions(q, bits);
  // Solve U w = point by exact backward substitution, then invert the diagonal.
  const w = Array<number>(8).fill(0);
  w[7] = point[7];
  w[6] = point[6] - w[7];
  for (let i = 5; i >= 0; i--) w[i] = point[i] - w[7] + w[i + 1];
  const z = w.map((value, index) => {
    const divisor = index === 0 ? 2 * alpha : index === 7 ? alpha / 2 : alpha;
    if (value % divisor !== 0) throw new Error('Decoded point is not in the E8 fine lattice');
    return positiveMod(value / divisor, radices[index]);
  });
  let multiplier = 1;
  let message = 0;
  for (let i = 0; i < 8; i++) {
    message += multiplier * z[i];
    multiplier *= radices[i];
  }
  return message;
}

function nearestD8(received: readonly number[], alpha: number, offset: number): number[] {
  const labels = received.map(value => Math.floor((value - offset + alpha / 2) / alpha));
  if (positiveMod(labels.reduce((sum, value) => sum + value, 0), 2) !== 0) {
    // Correct parity at the coordinate with the smallest increase in squared distance.
    // Equal costs choose the first coordinate; an exact-coordinate tie moves downward.
    let bestIndex = 0;
    let bestStep = -1;
    let bestIncrease = Infinity;
    for (let i = 0; i < 8; i++) {
      const residual = received[i] - (labels[i] * alpha + offset);
      const step = residual > 0 ? 1 : -1;
      const increase = alpha * alpha - 2 * alpha * Math.abs(residual);
      if (increase < bestIncrease) {
        bestIncrease = increase;
        bestIndex = i;
        bestStep = step;
      }
    }
    labels[bestIndex] += bestStep;
  }
  return labels.map(value => alpha * value + offset);
}

function squaredDistance(left: readonly number[], right: readonly number[]): number {
  return left.reduce((sum, value, index) => sum + (value - right[index]) ** 2, 0);
}

export interface E8Decoded {
  message: number;
  point: number[];
  liftedPoint: number[];
  coset: 'integer' | 'half-integer';
  distanceSquared: number;
  candidateDistances: [number, number];
}

export function decodeE8(received: readonly number[], q = 65536, bits = 2): E8Decoded {
  vector(received);
  const { alpha } = dimensions(q, bits);
  const integerCandidate = nearestD8(received, alpha, 0);
  const halfCandidate = nearestD8(received, alpha, alpha / 2); // MUTATION_BROKEN_E8_COSET
  const distance0 = squaredDistance(received, integerCandidate);
  const distance1 = squaredDistance(received, halfCandidate);
  // Between equal-distance cosets choose D8. This is a teaching tie convention.
  const useHalf = distance1 < distance0;
  const liftedPoint = useHalf ? halfCandidate : integerCandidate;
  const point = liftedPoint.map(value => positiveMod(value, q));
  return {
    message: delabel(point, q, bits), point, liftedPoint,
    coset: useHalf ? 'half-integer' : 'integer',
    distanceSquared: useHalf ? distance1 : distance0,
    candidateDistances: [distance0, distance1],
  };
}

/** Minimum alpha−|<e,r>| over the 240 E8 roots; zero excludes the tie boundary. */
export function e8Margin(error: readonly number[], alpha: number): number {
  vector(error);
  integer(alpha, 'alpha');
  let maxTwiceProjection = 0;
  // Integer roots: ±e_i ±e_j (112 roots, symmetric signs handled by absolute value).
  for (let i = 0; i < 8; i++) {
    for (let j = i + 1; j < 8; j++) {
      maxTwiceProjection = Math.max(maxTwiceProjection,
        2 * Math.abs(error[i] + error[j]), 2 * Math.abs(error[i] - error[j]));
    }
  }
  // Half roots: (±1/2,...,±1/2) with an even number of minus signs (128 roots).
  for (let mask = 0; mask < 256; mask++) {
    let parity = 0;
    let twiceProjection = 0;
    for (let i = 0; i < 8; i++) {
      const negative = (mask >> i) & 1;
      parity += negative;
      twiceProjection += negative ? -error[i] : error[i];
    }
    if (parity % 2 === 0) maxTwiceProjection = Math.max(maxTwiceProjection, Math.abs(twiceProjection));
  }
  return (2 * alpha - maxTwiceProjection) / 2;
}

export function decodeScalar(received: readonly number[], q = 65536, bits = 2): { message: number; point: number[] } {
  vector(received);
  const { alpha } = dimensions(q, bits);
  const radix = 2 ** bits;
  const labels = received.map(value => positiveMod(Math.floor((value + alpha / 2) / alpha), radix));
  return {
    message: labels.reduce((sum, value, index) => sum + value * radix ** index, 0),
    point: labels.map(value => value * alpha),
  };
}

export function encodeScalar(message: number, q = 65536, bits = 2): number[] {
  const { alpha } = dimensions(q, bits);
  integer(message, 'Message');
  if (message < 0 || message >= 2 ** (8 * bits)) throw new RangeError('Message does not fit this block');
  const radix = 2 ** bits;
  return Array.from({ length: 8 }, (_, i) => Math.floor(message / radix ** i) % radix * alpha);
}

/**
 * Reproducible paired experiment, not a cryptographic RNG or a DFR estimate.
 * Both codebooks carry 16 bits/block and receive the exact same integer noise vector.
 */
export function compareDecoders(noiseAmplitude: number, trials = 512, seed = 1) {
  integer(noiseAmplitude, 'Noise amplitude');
  integer(trials, 'Trials');
  if (noiseAmplitude < 0 || noiseAmplitude > 32768 || trials < 1 || trials > 4096) throw new RangeError('Experiment outside toy limits');
  let state = (seed >>> 0) || 1;
  const draw = () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
  let e8Success = 0;
  let scalarSuccess = 0;
  let example: { message: number; noise: number[]; encodedE8: number[]; encodedScalar: number[]; receivedE8: number[]; receivedScalar: number[]; decodedE8: E8Decoded; decodedScalar: ReturnType<typeof decodeScalar> } | undefined;
  for (let trial = 0; trial < trials; trial++) {
    const message = draw() & 65535;
    // Integer uniform-shaped display noise, generated by a fixed non-cryptographic PRNG.
    // The experiment does not claim cryptographic uniformity or a confidence interval.
    const noise = Array.from({ length: 8 }, () => Math.floor(draw() / 4294967296 * (2 * noiseAmplitude + 1)) - noiseAmplitude);
    const encodedE8 = encodeE8(message);
    const encodedScalar = encodeScalar(message);
    const receivedE8 = encodedE8.map((value, index) => positiveMod(value + noise[index], 65536));
    const receivedScalar = encodedScalar.map((value, index) => positiveMod(value + noise[index], 65536));
    const decodedE8 = decodeE8(receivedE8);
    const decodedScalar = decodeScalar(receivedScalar);
    if (decodedE8.message === message) e8Success++;
    if (decodedScalar.message === message) scalarSuccess++;
    if (!example || (decodedE8.message === message && decodedScalar.message !== message)) {
      example = { message, noise, encodedE8, encodedScalar, receivedE8, receivedScalar, decodedE8, decodedScalar };
    }
  }
  return { e8Success, scalarSuccess, trials, noiseAmplitude, seed, alpha: 16384, q: 65536, bitsPerBlock: 16, example: example! };
}
