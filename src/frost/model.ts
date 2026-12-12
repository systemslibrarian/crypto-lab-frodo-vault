/**
 * Faithful toy model of ePrint 2026/2136 (Open Cryptology preserved PDF version 2026-09-24), not
 * conformance-tested. The matrix and codec equations are real; n=m=4 and the
 * SHA-256 counter expansion are teaching choices. No FO transform is implemented.
 */
import { decodeE8, e8Margin, encodeE8, positiveMod } from './e8';
import type {
  Matrix, ToyCiphertext, ToyDependencies, ToyFixture, ToyKeyPair, ToyMonitor,
  ToyParams, ToyPublicKey, ToyRoundTrip, ToySecretKey, ToyTrace,
} from './types';

export type { Matrix, ToyDependencies, ToyFixture, ToyParams, ToyRoundTrip, ToyTrace } from './types';

export const TOY_PARAMS: Readonly<ToyParams> = Object.freeze({
  n: 4, m: 4, ell: 8, q: 65536, etaS: 3, etaR: 3, tPk: 10, tU: 10, tV: 8, bMsg: 2,
});

export class ToyFailure extends Error {
  readonly name = 'ToyFailure';
  constructor(
    readonly code: 'XOF_FAILURE' | 'EXCESS_NOISE' | 'DECODE_FAILURE' | 'ALGEBRA_FAILURE' | 'INVALID_INPUT',
    message: string,
    readonly trace?: ToyTrace,
  ) { super(message); }
}

function safeInteger(value: number, label: string): void {
  if (!Number.isSafeInteger(value)) throw new RangeError(`${label} must be a safe integer`);
}

export function deriveDelta(q: number, bits: number): number {
  safeInteger(q, 'Modulus');
  if (q < 4 || q > 65536 || !Number.isInteger(Math.log2(q)) ||
      !Number.isInteger(bits) || bits < 1 || bits >= Math.log2(q)) {
    throw new RangeError('Expected power-of-two q and compression width strictly between 0 and log2(q)');
  }
  return q / 2 ** bits; // MUTATION_WRONG_DELTA: parameter derivation only
}

function quantizationParameters(delta: number, q: number): void {
  if (!Number.isSafeInteger(delta) || delta < 2 || delta >= q || !Number.isInteger(Math.log2(delta)) ||
      !Number.isInteger(Math.log2(q)) || q > 65536) throw new RangeError('Invalid power-of-two quantization parameters');
}

export function reconstruct(compact: number, dither: number, delta: number, q = 65536): number {
  quantizationParameters(delta, q);
  if (!Number.isInteger(compact) || compact < 0 || compact >= q / delta ||
      !Number.isInteger(dither) || dither < 0 || dither >= delta) throw new RangeError('Invalid compact coordinate or dither');
  return positiveMod(delta * compact - dither, q); // MUTATION_DROPPED_RECONSTRUCTION_DITHER
}

export function quantize(input: number, dither: number, delta: number, q = 65536) {
  quantizationParameters(delta, q);
  safeInteger(input, 'Quantizer input');
  if (!Number.isInteger(dither) || dither < 0 || dither >= delta) throw new RangeError('Dither must be a complete-residue representative');
  const canonical = positiveMod(input, q);
  const shifted = canonical + dither; // MUTATION_DROP_DITHER
  const rounded = delta * Math.floor((shifted + delta / 2) / delta);
  const compact = positiveMod(rounded / delta, q / delta);
  return {
    input: canonical, dither, shifted, rounded, compact,
    reconstructed: reconstruct(compact, dither, delta, q),
    error: rounded - (canonical + dither),
  };
}

/** Exact enumeration at one fixed hidden input; these are counts, not sampled estimates. */
export function errorLaw(delta: number, input = 0, withDither = true) {
  quantizationParameters(delta, 65536);
  const counts = new Map<number, number>();
  const samples = Array.from({ length: delta }, (_, dither) => quantize(input, withDither ? dither : 0, delta));
  for (const sample of samples) counts.set(sample.error, (counts.get(sample.error) ?? 0) + 1);
  const mean = samples.reduce((sum, sample) => sum + sample.error, 0) / delta;
  const variance = samples.reduce((sum, sample) => sum + (sample.error - mean) ** 2, 0) / delta;
  const secondMoment = samples.reduce((sum, sample) => sum + sample.error ** 2, 0) / delta;
  return { bins: [...counts].sort(([a], [b]) => a - b).map(([error, count]) => ({ error, count })), mean, variance, secondMoment, samples };
}

export function centered(value: number, q: number): number {
  return positiveMod(value + q / 2, q) - q / 2;
}

export function transpose(matrix: Matrix): Matrix {
  return matrix[0].map((_, column) => matrix.map(row => row[column]));
}

export function multiply(left: Matrix, right: Matrix, q?: number): Matrix {
  if (!left.length || !right.length || left[0].length !== right.length) throw new RangeError('Matrix shape mismatch');
  return left.map(row => right[0].map((_, column) => {
    const value = row.reduce((sum, coefficient, k) => sum + coefficient * right[k][column], 0);
    safeInteger(value, 'Matrix product');
    return q === undefined ? value : positiveMod(value, q);
  }));
}

function combine(left: Matrix, right: Matrix, fn: (a: number, b: number) => number): Matrix {
  if (left.length !== right.length || left.some((row, i) => row.length !== right[i].length)) throw new RangeError('Matrix shape mismatch');
  return left.map((row, i) => row.map((value, j) => fn(value, right[i][j])));
}

function add(left: Matrix, right: Matrix): Matrix { return combine(left, right, (a, b) => a + b); }
function subtract(left: Matrix, right: Matrix): Matrix { return combine(left, right, (a, b) => a - b); }
function reduce(matrix: Matrix, q: number): Matrix { return matrix.map(row => row.map(value => positiveMod(value, q))); }
function difference(left: Matrix, right: Matrix, q: number): Matrix { return combine(left, right, (a, b) => centered(a - b, q)); }

function checkedMatrix(matrix: Matrix, rows: number, cols: number, min: number, max: number, label: string): Matrix {
  if (!Array.isArray(matrix) || matrix.length !== rows || matrix.some(row => !Array.isArray(row) || row.length !== cols ||
      row.some(value => !Number.isSafeInteger(value) || value < min || value > max))) throw new ToyFailure('INVALID_INPUT', `${label}: malformed matrix`);
  return matrix.map(row => [...row]);
}

function checkedParams(partial: Partial<ToyParams> = {}): ToyParams {
  const params = { ...TOY_PARAMS, ...partial };
  for (const dimension of [params.n, params.m]) if (!Number.isInteger(dimension) || dimension < 1 || dimension > 16) throw new RangeError('Toy dimensions must be 1 through 16');
  if (params.ell !== 8 || params.bMsg !== 2 || params.q < 16 ||
      ![params.etaS, params.etaR].every(value => Number.isInteger(value) && value >= 1 && value <= 3)) throw new RangeError('Unsupported toy parameters');
  deriveDelta(params.q, params.tPk); deriveDelta(params.q, params.tU); deriveDelta(params.q, params.tV);
  return params;
}

/** Explicitly a toy SHA-256 counter expansion; never advertised as SHAKE or a Frost KAT. */
export const WEBCRYPTO_TOY_DEPENDENCIES: ToyDependencies = {
  randomBytes(length) { return crypto.getRandomValues(new Uint8Array(length)); },
  async expand(label, seed, length) {
    const tag = new TextEncoder().encode(label);
    const output = new Uint8Array(length);
    for (let offset = 0, counter = 0; offset < length; offset += 32, counter++) {
      const input = new Uint8Array(4 + tag.length + 4 + seed.length);
      const view = new DataView(input.buffer);
      view.setUint32(0, tag.length, true);
      input.set(tag, 4);
      view.setUint32(4 + tag.length, counter, true);
      input.set(seed, 8 + tag.length);
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
      output.set(digest.subarray(0, Math.min(32, length - offset)), offset);
    }
    return output;
  },
};

function checkedRandom(dependencies: ToyDependencies, length: number): Uint8Array {
  const bytes = dependencies.randomBytes(length);
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new ToyFailure('XOF_FAILURE', 'Random source failed; no toy key returned.');
  return new Uint8Array(bytes);
}

async function expanded(dependencies: ToyDependencies, label: string, seed: Uint8Array, length: number): Promise<Uint8Array> {
  try {
    const bytes = await dependencies.expand(label, new Uint8Array(seed), length);
    if (!(bytes instanceof Uint8Array) || bytes.length !== length) throw new Error('Expansion returned malformed output');
    return new Uint8Array(bytes);
  } catch {
    throw new ToyFailure('XOF_FAILURE', 'XOF/hash failed or returned malformed output; no toy key returned.');
  }
}

function words(bytes: Uint8Array) {
  let offset = 0;
  return () => {
    if (offset + 1 >= bytes.length) throw new ToyFailure('XOF_FAILURE', 'Expansion exhausted; no toy key returned.');
    const word = bytes[offset] | (bytes[offset + 1] << 8);
    offset += 2;
    return word;
  };
}
function fromWords(rows: number, cols: number, next: () => number, transform: (word: number) => number): Matrix {
  return Array.from({ length: rows }, () => Array.from({ length: cols }, () => transform(next())));
}
function cbd(word: number, eta: number): number {
  let value = 0;
  for (let bit = 0; bit < eta; bit++) value += ((word >> bit) & 1) - ((word >> (bit + eta)) & 1);
  return value;
}

function compressed(input: Matrix, dither: Matrix, delta: number, q: number): Matrix {
  return combine(input, dither, (value, d) => quantize(value, d, delta, q).compact);
}
function reconstructed(compact: Matrix, dither: Matrix, delta: number, q: number): Matrix {
  return combine(compact, dither, (value, d) => reconstruct(value, d, delta, q));
}

function envelope(error: Matrix, delta: number, component: string, trace?: ToyTrace): void {
  if (error.some(row => row.some(value => value < -delta / 2 + 1 || value > delta / 2))) {
    throw new ToyFailure('EXCESS_NOISE', `${component} reconstruction exceeds the declared quantization-error interval; no toy key returned.`, trace);
  }
}

function workingDeltaV(params: ToyParams): number {
  return deriveDelta(params.q, params.tV); // MUTATION_LARGER_DELTA_V
}

export interface ToyOptions {
  params?: Partial<ToyParams>;
  dependencies?: ToyDependencies;
  fixture?: ToyFixture;
  /** Real integer error added to the received first E8 column, visible in the trace. */
  injectedNoise?: number[];
}

export async function toyKeygen(options: ToyOptions = {}): Promise<ToyKeyPair> {
  const params = checkedParams(options.params);
  const dependencies = options.dependencies ?? WEBCRYPTO_TOY_DEPENDENCIES;
  const { m, n, ell, q, etaS } = params;
  const deltaPk = deriveDelta(q, params.tPk);
  const seed = checkedRandom(dependencies, 32);
  const secretSeed = checkedRandom(dependencies, 32);
  const next = words(await expanded(dependencies, 'frost-toy/keygen-public', seed, 2 * (m * n + m * ell)));
  const secretBytes = await expanded(dependencies, 'frost-toy/keygen-secret', secretSeed, 2 * n * ell);
  secretSeed.fill(0);
  const secretNext = words(secretBytes);
  const generatedA = fromWords(m, n, next, word => word & (q - 1));
  const generatedS = fromWords(n, ell, secretNext, word => cbd(word, etaS));
  secretBytes.fill(0);
  const generatedDpk = fromWords(m, ell, next, word => word & (deltaPk - 1));
  const A = checkedMatrix(options.fixture?.A ?? generatedA, m, n, 0, q - 1, 'A');
  const S = checkedMatrix(options.fixture?.S ?? generatedS, n, ell, -etaS, etaS, 'S');
  const Dpk = checkedMatrix(options.fixture?.Dpk ?? generatedDpk, m, ell, 0, deltaPk - 1, 'Dpk');
  const AS = multiply(A, S, q);
  const B = compressed(AS, Dpk, deltaPk, q);
  const Bhat = reconstructed(B, Dpk, deltaPk, q);
  const error = difference(Bhat, AS, q);
  envelope(error, deltaPk, 'Public-key');
  const publicKey = { params, seed, A, Dpk, B };
  return { publicKey, secretKey: { params, S, publicKey }, AS, Bhat, error };
}

function messageMatrix(message: number, params: ToyParams): { messages: number[]; encoded: Matrix } {
  // A 128-bit message matrix: the control changes its first 16-bit block; seven are zero.
  const messages = [message, ...Array<number>(7).fill(0)];
  const columns = messages.map(value => encodeE8(value, params.q, params.bMsg));
  return { messages, encoded: transpose(columns) };
}

function messageBytes(messages: number[]): Uint8Array {
  const bytes = new Uint8Array(16);
  messages.forEach((value, index) => { bytes[2 * index] = value & 255; bytes[2 * index + 1] = value >>> 8; });
  return bytes;
}

function transcriptBytes(ciphertext: ToyCiphertext): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([ciphertext.U, ciphertext.V, ciphertext.Du, ciphertext.Dv]));
}

function keyMaterial(messages: number[], transcriptHash: Uint8Array): Uint8Array {
  const material = new Uint8Array(48);
  material.set(messageBytes(messages));
  material.set(transcriptHash, 16);
  return material;
}

export async function toyEncaps(publicKey: ToyPublicKey, message = 0, options: ToyOptions = {}) {
  const params = checkedParams(publicKey.params);
  const dependencies = options.dependencies ?? WEBCRYPTO_TOY_DEPENDENCIES;
  const { m, n, ell, q, etaR } = params;
  const deltaPk = deriveDelta(q, params.tPk);
  const deltaU = deriveDelta(q, params.tU);
  const deltaV = workingDeltaV(params);
  const A = checkedMatrix(publicKey.A, m, n, 0, q - 1, 'A');
  const Dpk = checkedMatrix(publicKey.Dpk, m, ell, 0, deltaPk - 1, 'Dpk');
  const B = checkedMatrix(publicKey.B, m, ell, 0, q / deltaPk - 1, 'B');
  const seed = checkedRandom(dependencies, 32);
  const secretSeed = checkedRandom(dependencies, 32);
  const next = words(await expanded(dependencies, 'frost-toy/encaps-public', seed, 2 * (n * ell + ell * ell)));
  const secretBytes = await expanded(dependencies, 'frost-toy/encaps-secret', secretSeed, 2 * m * ell);
  secretSeed.fill(0);
  const secretNext = words(secretBytes);
  const generatedR = fromWords(m, ell, secretNext, word => cbd(word, etaR));
  secretBytes.fill(0);
  const generatedDu = fromWords(n, ell, next, word => word & (deltaU - 1));
  const generatedDv = fromWords(ell, ell, next, word => word & (deltaV - 1));
  const R = checkedMatrix(options.fixture?.R ?? generatedR, m, ell, -etaR, etaR, 'R');
  const Du = checkedMatrix(options.fixture?.Du ?? generatedDu, n, ell, 0, deltaU - 1, 'Du');
  const Dv = checkedMatrix(options.fixture?.Dv ?? generatedDv, ell, ell, 0, deltaV - 1, 'Dv');
  const { messages, encoded } = messageMatrix(message, params);
  const Bhat = reconstructed(B, Dpk, deltaPk, q);
  const Atr = multiply(transpose(A), R, q);
  const U = compressed(Atr, Du, deltaU, q);
  const rawV = reduce(add(multiply(transpose(Bhat), R), encoded), q);
  const V = compressed(rawV, Dv, deltaV, q);
  const ciphertext: ToyCiphertext = { seed, U, V, Du, Dv };
  const monitor: ToyMonitor = { expectedMessages: messages, encoded, R };
  // A toy key derived from the message, solely to demonstrate fail-closed dependencies.
  // This does not add the missing Fujisaki–Okamoto transform or ciphertext authentication.
  const transcriptHash = await expanded(dependencies, 'frost-toy/transcript', transcriptBytes(ciphertext), 32);
  const toyKey = await expanded(dependencies, 'frost-toy/message-key', keyMaterial(messages, transcriptHash), 32);
  return { ciphertext, toyKey, monitor, R, Atr, Bhat, encode: encoded };
}

export async function toyDecaps(secretKey: ToySecretKey, ciphertext: ToyCiphertext, monitor: ToyMonitor, options: ToyOptions = {}) {
  const params = checkedParams(secretKey.params);
  const dependencies = options.dependencies ?? WEBCRYPTO_TOY_DEPENDENCIES;
  const { m, n, ell, q } = params;
  const deltaPk = deriveDelta(q, params.tPk);
  const deltaU = deriveDelta(q, params.tU);
  const deltaV = workingDeltaV(params);
  // A failing expansion is observable before any decoded message or toy key is returned.
  // The transcript hash is a toy integrity-of-computation dependency, not an FO check.
  const transcriptHash = await expanded(dependencies, 'frost-toy/transcript', transcriptBytes(ciphertext), 32);
  const A = checkedMatrix(secretKey.publicKey.A, m, n, 0, q - 1, 'A');
  const S = checkedMatrix(secretKey.S, n, ell, -params.etaS, params.etaS, 'S');
  const R = checkedMatrix(monitor.R, m, ell, -params.etaR, params.etaR, 'R');
  const B = checkedMatrix(secretKey.publicKey.B, m, ell, 0, q / deltaPk - 1, 'B');
  const U = checkedMatrix(ciphertext.U, n, ell, 0, q / deltaU - 1, 'U');
  const V = checkedMatrix(ciphertext.V, ell, ell, 0, q / deltaV - 1, 'V');
  const Dpk = checkedMatrix(secretKey.publicKey.Dpk, m, ell, 0, deltaPk - 1, 'Dpk');
  const Du = checkedMatrix(ciphertext.Du, n, ell, 0, deltaU - 1, 'Du');
  const Dv = checkedMatrix(ciphertext.Dv, ell, ell, 0, deltaV - 1, 'Dv');
  const encode = checkedMatrix(monitor.encoded, ell, ell, 0, q - 1, 'Known-message diagnostic');
  if (monitor.expectedMessages.length !== 8 || monitor.expectedMessages.some(value => !Number.isInteger(value) || value < 0 || value > 65535)) throw new ToyFailure('INVALID_INPUT', 'Malformed known-message diagnostic');
  const injectedNoise = options.injectedNoise ? [...options.injectedNoise] : Array<number>(8).fill(0);
  if (injectedNoise.length !== 8 || injectedNoise.some(value => !Number.isSafeInteger(value) || Math.abs(value) > q)) throw new ToyFailure('INVALID_INPUT', 'Injected error must contain eight bounded integers');
  const AS = multiply(A, S, q);
  const Atr = multiply(transpose(A), R, q);
  const Bhat = reconstructed(B, Dpk, deltaPk, q);
  const Uhat = reconstructed(U, Du, deltaU, q);
  const Vhat = reconstructed(V, Dv, deltaV, q);
  const rawV = reduce(add(multiply(transpose(Bhat), R), encode), q);
  const pkError = difference(Bhat, AS, q);
  const uError = difference(Uhat, Atr, q);
  const vError = difference(Vhat, rawV, q);
  const cancellation = multiply(transpose(S), Uhat);
  const W = reduce(subtract(Vhat, cancellation), q); // MUTATION_WRONG_SIGN_W
  const totalError = add(subtract(multiply(transpose(pkError), R), multiply(transpose(S), uError)), vError);
  for (let row = 0; row < 8; row++) {
    W[row][0] = positiveMod(W[row][0] + injectedNoise[row], q);
    totalError[row][0] += injectedNoise[row];
  }
  const actualError = difference(W, encode, q);
  const decodedMessages = transpose(W).map(column => decodeE8(column, q, params.bMsg).message);
  const margin = transpose(actualError).map(column => e8Margin(column, q / 2 ** params.bMsg));
  const trace: ToyTrace = {
    params, A, S, R, Dpk, Du, Dv, AS, Atr, B, U, V, Bhat, Uhat, Vhat, W, encode,
    errors: { pk: pkError, u: uError, v: vError, total: totalError, actual: actualError },
    messages: [...monitor.expectedMessages], decodedMessages,
    message: monitor.expectedMessages[0], decodedMessage: decodedMessages[0],
    margin, minMargin: Math.min(...margin), injectedNoise,
  };
  // This is a known-input lab monitor, not an implementable real-decapsulator oracle.
  envelope(pkError, deltaPk, 'Public-key', trace);
  envelope(uError, deltaU, 'U', trace);
  envelope(vError, deriveDelta(q, params.tV), 'V', trace);
  if (actualError.some((row, i) => row.some((value, j) => value !== centered(totalError[i][j], q)))) {
    throw new ToyFailure('ALGEBRA_FAILURE', 'W does not equal Encode(M) plus the computed total error; no toy key returned.', trace);
  }
  if (decodedMessages.some((value, index) => value !== monitor.expectedMessages[index])) {
    throw new ToyFailure('DECODE_FAILURE', 'Known-message diagnostic detected a decode failure; no toy key returned.', trace);
  }
  if (trace.minMargin <= 0) {
    throw new ToyFailure('EXCESS_NOISE', 'The received error reaches or crosses an E8 decision boundary; no toy key returned.', trace);
  }
  const toyKey = await expanded(dependencies, 'frost-toy/message-key', keyMaterial(decodedMessages, transcriptHash), 32);
  return { message: decodedMessages[0], decodedMessages, toyKey, trace };
}

export async function runToyRoundTrip(message = 0, options: ToyOptions = {}): Promise<ToyRoundTrip> {
  const keypair = await toyKeygen(options);
  const encapsulated = await toyEncaps(keypair.publicKey, message, options);
  const decapsulated = await toyDecaps(keypair.secretKey, encapsulated.ciphertext, encapsulated.monitor, options);
  return { ...decapsulated.trace, keypair, ciphertext: encapsulated.ciphertext,
    senderToyKey: encapsulated.toyKey, recipientToyKey: decapsulated.toyKey };
}
