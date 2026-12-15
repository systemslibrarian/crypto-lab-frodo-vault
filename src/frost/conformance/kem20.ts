/**
 * MAMBA-Frost kem-20: a TypeScript port of the NGCC Round-1 SUBMITTED CODE (document B only),
 * used to evaluate it against reference answers. It follows the code, including where the code
 * departs from the specification, so that its outputs can be compared byte for byte.
 *
 * Ported from MAMBA-Frost.zip (SHA-256 ae363dbefd69d64e99987b64105d60bfa376d97c8b58b055665761559c44c78b):
 *   Frost/src/kem.c, frost_macrify_reference.c, util.c, noise.c, frost_e8.h (reference trees);
 *   the ICCS harness drng.c (SM3 Hash_DRBG), auxfunc.c (pseudoXOF = KDF-SM3) and KAT_KEM.c;
 *   Native_Implementation tests/rng.c (NIST AES-256 CTR DRBG) and common/sha3/fips202.c (SHAKE).
 * The authors' B.1/B.3 statements allow any interested party to "freely use such implementations
 * for evaluation purpose"; this module exists only for that evaluation. No open-source licence
 * is claimed for the original code.
 *
 * Not constant-time, not a key-management system, not for protecting data.
 */

export type Kem20Xof = 'pseudoxof-sm3' | 'shake';
export type Kem20MatrixA = 'aes128' | 'shake128';

/** Compile-time parameters of one submitted instance (frost*.c, api_*.h). */
export interface Kem20Params {
  readonly name: string;
  readonly N: number;
  readonly NR: number;
  readonly NS: number;
  readonly LOGQ: number;
  /** PARAMS_EXTRACTED_BITS (b_msg). */
  readonly EB: number;
  readonly PKLOGP: number;
  readonly ULOGP: number;
  readonly VLOGP: number;
  /** PARAMS_ETA_S. noise.c samples both S and R with PARAMS_ETA = PARAMS_ETA_S. */
  readonly ES: number;
  /** ceil(log2(2 * eta_s + 1)) bits per packed secret coefficient. */
  readonly SBITS: number;
  /** CRYPTO_BYTES: shared-secret and z length. */
  readonly CB: number;
  readonly xof: Kem20Xof;
  readonly matrixA: Kem20MatrixA;
}

export interface Kem20Sizes {
  pk: number; sk: number; ct: number; ss: number; mu: number;
  pkPacked: number; c1: number; c2: number; skPacked: number;
}

export interface Kem20Record {
  count: number;
  seed: Uint8Array;
  pk: Uint8Array;
  sk: Uint8Array;
  ct: Uint8Array;
  ss: Uint8Array;
  /** Shared secret recovered by decapsulating ct with sk. */
  ssDecaps: Uint8Array;
}

type RandomBytes = (length: number) => Uint8Array;

// ---------- byte helpers
export function concat(...parts: ArrayLike<number>[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) { out.set(p, offset); offset += p.length; }
  return out;
}
const be32 = (v: number): Uint8Array => Uint8Array.of(v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
export const toHex = (b: Uint8Array): string => Array.from(b, x => x.toString(16).padStart(2, '0')).join('').toUpperCase();
export const fromHex = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], x => parseInt(x, 16));
const u16le = (b: Uint8Array): Uint16Array => {
  const out = new Uint16Array(b.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = b[2 * i] | (b[2 * i + 1] << 8);
  return out;
};

// ---------- SM3 (GB/T 32905-2016), as used by the ICCS harness
const rotl = (x: number, n: number): number => (x << n) | (x >>> (32 - n));
const SM3_IV = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e];
export function sm3(message: Uint8Array): Uint8Array {
  const length = message.length, blocks = ((length + 9 + 63) >> 6) << 6, m = new Uint8Array(blocks);
  m.set(message); m[length] = 0x80;
  const view = new DataView(m.buffer);
  view.setUint32(blocks - 4, (length * 8) >>> 0);
  view.setUint32(blocks - 8, Math.floor(length / 2 ** 29));
  let [v0, v1, v2, v3, v4, v5, v6, v7] = SM3_IV;
  const W = new Int32Array(68), Wp = new Int32Array(64);
  for (let o = 0; o < blocks; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getInt32(o + 4 * i);
    for (let i = 16; i < 68; i++) {
      const x = W[i - 16] ^ W[i - 9] ^ rotl(W[i - 3], 15);
      W[i] = (x ^ rotl(x, 15) ^ rotl(x, 23)) ^ rotl(W[i - 13], 7) ^ W[i - 6];
    }
    for (let i = 0; i < 64; i++) Wp[i] = W[i] ^ W[i + 4];
    let A = v0, B = v1, C = v2, D = v3, E = v4, F = v5, G = v6, H = v7;
    for (let i = 0; i < 64; i++) {
      const T = i < 16 ? 0x79cc4519 : 0x7a879d8a;
      const SS1 = rotl((rotl(A, 12) + E + rotl(T, i & 31)) | 0, 7), SS2 = SS1 ^ rotl(A, 12);
      const TT1 = ((i < 16 ? A ^ B ^ C : (A & B) | (A & C) | (B & C)) + D + SS2 + Wp[i]) | 0;
      const TT2 = ((i < 16 ? E ^ F ^ G : ((F ^ G) & E) ^ G) + H + SS1 + W[i]) | 0;
      D = C; C = rotl(B, 9); B = A; A = TT1; H = G; G = rotl(F, 19); F = E; E = TT2 ^ rotl(TT2, 9) ^ rotl(TT2, 17);
    }
    v0 ^= A; v1 ^= B; v2 ^= C; v3 ^= D; v4 ^= E; v5 ^= F; v6 ^= G; v7 ^= H;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  [v0, v1, v2, v3, v4, v5, v6, v7].forEach((v, i) => ov.setInt32(4 * i, v));
  return out;
}

// ---------- Keccak-f[1600] and SHAKE128/256 (FIPS 202). Lanes are (lo, hi) 32-bit pairs.
const KECCAK_RC = [1, 0, 0x8082, 0, 0x808a, 0x80000000, 0x80008000, 0x80000000, 0x808b, 0, 0x80000001, 0, 0x80008081, 0x80000000, 0x8009, 0x80000000,
  0x8a, 0, 0x88, 0, 0x80008009, 0, 0x8000000a, 0, 0x8000808b, 0, 0x8b, 0x80000000, 0x8089, 0x80000000, 0x8003, 0x80000000, 0x8002, 0x80000000,
  0x80, 0x80000000, 0x800a, 0, 0x8000000a, 0x80000000, 0x80008081, 0x80000000, 0x8080, 0x80000000, 0x80000001, 0, 0x80008008, 0x80000000];
const KECCAK_ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
function keccakF(st: Int32Array): void {
  const C = new Int32Array(10), Bv = new Int32Array(50);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      C[2 * x] = st[2 * x] ^ st[2 * x + 10] ^ st[2 * x + 20] ^ st[2 * x + 30] ^ st[2 * x + 40];
      C[2 * x + 1] = st[2 * x + 1] ^ st[2 * x + 11] ^ st[2 * x + 21] ^ st[2 * x + 31] ^ st[2 * x + 41];
    }
    for (let x = 0; x < 5; x++) {
      const a = (x + 4) % 5, b = (x + 1) % 5, lo = C[2 * b], hi = C[2 * b + 1];
      const dl = C[2 * a] ^ ((lo << 1) | (hi >>> 31)), dh = C[2 * a + 1] ^ ((hi << 1) | (lo >>> 31));
      for (let y = 0; y < 25; y += 5) { st[2 * (x + y)] ^= dl; st[2 * (x + y) + 1] ^= dh; }
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      const i = x + 5 * y, n = KECCAK_ROT[i], lo = st[2 * i], hi = st[2 * i + 1], j = y + 5 * ((2 * x + 3 * y) % 5);
      let ol: number, oh: number;
      if (n === 0) { ol = lo; oh = hi; }
      else if (n < 32) { ol = (lo << n) | (hi >>> (32 - n)); oh = (hi << n) | (lo >>> (32 - n)); }
      else if (n === 32) { ol = hi; oh = lo; }
      else { const m = n - 32; ol = (hi << m) | (lo >>> (32 - m)); oh = (lo << m) | (hi >>> (32 - m)); }
      Bv[2 * j] = ol; Bv[2 * j + 1] = oh;
    }
    for (let y = 0; y < 25; y += 5) for (let x = 0; x < 5; x++) {
      const i = x + y, b1 = ((x + 1) % 5) + y, b2 = ((x + 2) % 5) + y;
      st[2 * i] = Bv[2 * i] ^ (~Bv[2 * b1] & Bv[2 * b2]);
      st[2 * i + 1] = Bv[2 * i + 1] ^ (~Bv[2 * b1 + 1] & Bv[2 * b2 + 1]);
    }
    st[0] ^= KECCAK_RC[2 * round]; st[1] ^= KECCAK_RC[2 * round + 1];
  }
}
function shake(rate: number, message: Uint8Array, outLength: number): Uint8Array {
  const st = new Int32Array(50), block = new Uint8Array(rate), out = new Uint8Array(outLength);
  const absorb = (b: Uint8Array) => {
    for (let k = 0; k < rate; k += 4) st[k >> 2] ^= b[k] | (b[k + 1] << 8) | (b[k + 2] << 16) | (b[k + 3] << 24);
    keccakF(st);
  };
  let p = 0;
  for (; p + rate <= message.length; p += rate) absorb(message.subarray(p, p + rate));
  block.set(message.subarray(p));
  block[message.length - p] ^= 0x1f; // MUTATION_SHAKE_DOMAIN: FIPS 202 SHAKE padding byte
  block[rate - 1] ^= 0x80;
  absorb(block);
  for (let o = 0; o < outLength;) {
    for (let k = 0; k < rate && o < outLength; k++, o++) out[o] = (st[k >> 2] >>> (8 * (k & 3))) & 255;
    if (o < outLength) keccakF(st);
  }
  return out;
}
export const shake128 = (message: Uint8Array, outLength: number): Uint8Array => shake(168, message, outLength);
export const shake256 = (message: Uint8Array, outLength: number): Uint8Array => shake(136, message, outLength);

// ---------- the build's XOF: the contest pseudoXOF (KDF-SM3, GB/T 32918.4 §5.4.3) or real SHAKE
export function pseudoXof(message: Uint8Array, outLength: number): Uint8Array {
  const out = new Uint8Array(outLength), buffer = new Uint8Array(message.length + 4);
  buffer.set(message);
  for (let counter = 1, p = 0; p < outLength; counter++, p += 32) {
    buffer.set(be32(counter), message.length);
    out.set(sm3(buffer).subarray(0, Math.min(32, outLength - p)), p);
  }
  return out;
}
/** Frost-128 and Frost-CC-128 call shake128; every other instance calls shake256. */
function xof(P: Kem20Params, outLength: number, message: Uint8Array): Uint8Array {
  if (P.xof === 'shake') return P.CB === 16 ? shake128(message, outLength) : shake256(message, outLength);
  return pseudoXof(message, outLength);
}

// ---------- AES (encryption only): AES-128 for matrix A, AES-256 for the NIST DRBG
const SBOX = new Uint8Array(256);
{
  let p = 1, q = 1;
  do {
    p = p ^ ((p << 1) & 255) ^ (p & 128 ? 0x1b : 0);
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 128) q ^= 9;
    const x = q ^ (((q << 1) | (q >> 7)) & 255) ^ (((q << 2) | (q >> 6)) & 255) ^ (((q << 3) | (q >> 5)) & 255) ^ (((q << 4) | (q >> 4)) & 255);
    SBOX[p] = x ^ 0x63;
  } while (p !== 1);
  SBOX[0] = 0x63;
}
const xtime = (b: number): number => ((b << 1) ^ (b & 128 ? 0x1b : 0)) & 255;
export function aesKeySchedule(key: Uint8Array): Uint8Array {
  if (key.length !== 16 && key.length !== 32) throw new RangeError('AES key must be 16 or 32 bytes');
  const nk = key.length, length = nk === 32 ? 240 : 176, w = new Uint8Array(length);
  w.set(key);
  let rcon = 1;
  for (let i = nk; i < length; i += 4) {
    let t = w.slice(i - 4, i);
    if (i % nk === 0) { t = Uint8Array.of(SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]); rcon = xtime(rcon); }
    else if (nk === 32 && i % nk === 16) t = t.map(v => SBOX[v]);
    for (let j = 0; j < 4; j++) w[i + j] = w[i - nk + j] ^ t[j];
  }
  return w;
}
/** Encrypts one 16-byte block in place and returns it. */
export function aesEncryptBlock(schedule: Uint8Array, s: Uint8Array): Uint8Array {
  const rounds = schedule.length === 240 ? 14 : 10;
  for (let i = 0; i < 16; i++) s[i] ^= schedule[i];
  for (let r = 1; r <= rounds; r++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = t;
    if (r < rounds) for (let c = 0; c < 16; c += 4) {
      const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3], x = a0 ^ a1 ^ a2 ^ a3;
      s[c] ^= x ^ xtime(a0 ^ a1); s[c + 1] ^= x ^ xtime(a1 ^ a2); s[c + 2] ^= x ^ xtime(a2 ^ a3); s[c + 3] ^= x ^ xtime(a3 ^ a0);
    }
    for (let i = 0; i < 16; i++) s[i] ^= schedule[16 * r + i];
  }
  return s;
}

/** Matrix A, row-major: AES-128(seed_A[0..16], LE16(i) || LE16(j) || 0^12), or SHAKE128(LE16(i) || seed_A) per row. */
export function generateA(P: Kem20Params, seedA: Uint8Array): Uint16Array {
  const N = P.N, A = new Uint16Array(N * N);
  if (P.matrixA === 'shake128') {
    const input = new Uint8Array(2 + 32);
    input.set(seedA, 2);
    for (let i = 0; i < N; i++) {
      input[0] = i & 255; input[1] = i >> 8;
      const row = shake128(input, 2 * N);
      for (let t = 0; t < N; t++) A[i * N + t] = row[2 * t] | (row[2 * t + 1] << 8);
    }
    return A;
  }
  const schedule = aesKeySchedule(seedA.subarray(0, 16)); // MUTATION_AES_KEY_LENGTH: AES-128 keyed with seed_A[0..16]
  const block = new Uint8Array(16);
  for (let i = 0; i < N; i++) for (let j = 0; j < N; j += 8) {
    block.fill(0); block[0] = i & 255; block[1] = i >> 8; block[2] = j & 255; block[3] = j >> 8;
    aesEncryptBlock(schedule, block);
    for (let t = 0; t < 8; t++) A[i * N + j + t] = block[2 * t] | (block[2 * t + 1] << 8);
  }
  return A;
}

// ---------- packing (util.c): MSB-first bit stream, the low `bits` bits of each value
export function pack(values: ArrayLike<number>, bits: number, outLength: number): Uint8Array {
  const out = new Uint8Array(outLength);
  let position = 0;
  for (let k = 0; k < values.length; k++) for (let b = bits - 1; b >= 0; b--) {
    if (position >> 3 >= outLength) return out;
    if ((values[k] >> b) & 1) out[position >> 3] |= 0x80 >> (position & 7);
    position++;
  }
  return out;
}
export function unpack(bytes: Uint8Array, bits: number, count: number): Uint16Array {
  const out = new Uint16Array(count);
  let position = 0;
  for (let i = 0; i < count; i++) {
    let v = 0;
    for (let b = 0; b < bits; b++) { v = (v << 1) | ((bytes[position >> 3] >> (7 - (position & 7))) & 1); position++; }
    out[i] = v;
  }
  return out;
}

// ---------- dithered quantization (kem.c)
const DITHER_DOMAIN = { pk: 0xa1, u: 0xb1, v: 0xc1 } as const;
function dither(P: Kem20Params, count: number, seed: Uint8Array, component: keyof typeof DITHER_DOMAIN, logp: number): Uint16Array {
  const mask = (1 << (P.LOGQ - logp)) - 1;
  return u16le(xof(P, 2 * count, concat([DITHER_DOMAIN[component]], seed))).map(x => x & mask);
}
export function quantize(P: Kem20Params, x: Uint16Array, d: Uint16Array, logp: number): Uint16Array {
  const shift = P.LOGQ - logp, qMask = (1 << P.LOGQ) - 1, out = new Uint16Array(x.length);
  for (let i = 0; i < x.length; i++) {
    let z = (x[i] & qMask) + (d[i] & ((1 << shift) - 1));
    z = (z + (1 << (shift - 1))) >>> shift;
    out[i] = z & ((1 << logp) - 1);
  }
  return out;
}
export function reconstruct(P: Kem20Params, split: Uint16Array, d: Uint16Array, logp: number): Uint16Array {
  const shift = P.LOGQ - logp, qMask = (1 << P.LOGQ) - 1, out = new Uint16Array(split.length);
  for (let i = 0; i < split.length; i++) out[i] = (((split[i] & ((1 << logp) - 1)) << shift) - d[i]) & qMask;
  return out;
}
function centeredBinomial(words: Uint16Array, eta: number): Uint16Array {
  const out = new Uint16Array(words.length);
  for (let i = 0; i < words.length; i++) {
    let a = 0, b = 0;
    for (let j = 0; j < eta; j++) { a += (words[i] >> j) & 1; b += (words[i] >> (eta + j)) & 1; }
    out[i] = (a - b) & 0xffff;
  }
  return out;
}

// ---------- matrix arithmetic (frost_macrify_reference.c). S, R and U are stored transposed (ℓ × n): kem-20-4.
function mulAS(P: Kem20Params, A: Uint16Array, S: Uint16Array): Uint16Array {
  const { N, NR } = P, out = new Uint16Array(N * NR);
  for (let i = 0; i < N; i++) for (let k = 0; k < NR; k++) {
    let sum = 0;
    for (let j = 0; j < N; j++) sum = (sum + A[i * N + j] * S[k * N + j]) & 0xffff;
    out[i * NR + k] = sum;
  }
  return out;
}
function mulSA(P: Kem20Params, A: Uint16Array, Sp: Uint16Array): Uint16Array {
  const { N, NS } = P, out = new Uint16Array(N * NS);
  for (let j = 0; j < N; j++) for (let k = 0; k < NS; k++) {
    const sp = Sp[k * N + j];
    if (!sp) continue;
    for (let i = 0; i < N; i++) out[k * N + i] = (out[k * N + i] + A[j * N + i] * sp) & 0xffff;
  }
  return out;
}
function mulSB(P: Kem20Params, B: Uint16Array, Sp: Uint16Array): Uint16Array {
  const { N, NR, NS } = P, qMask = (1 << P.LOGQ) - 1, out = new Uint16Array(NR * NS);
  for (let k = 0; k < NS; k++) for (let i = 0; i < NR; i++) {
    let sum = 0;
    for (let j = 0; j < N; j++) sum = (sum + Sp[k * N + j] * B[j * NR + i]) & 0xffff;
    out[k * NR + i] = sum & qMask;
  }
  return out;
}
function mulBS(P: Kem20Params, Bp: Uint16Array, S: Uint16Array): Uint16Array {
  const { N, NR, NS } = P, qMask = (1 << P.LOGQ) - 1, out = new Uint16Array(NR * NS);
  for (let j = 0; j < NS; j++) for (let i = 0; i < NR; i++) {
    let sum = 0;
    for (let k = 0; k < N; k++) { const s = S[i * N + k]; sum = (sum + Bp[j * N + k] * (s & 0x8000 ? s - 0x10000 : s)) & 0xffff; }
    out[j * NR + i] = sum & qMask;
  }
  return out;
}

// ---------- E8 message codec (frost_e8.h), integer arithmetic as in the C
const E8_BASIS_2 = [[4, -2, 0, 0, 0, 0, 0, 1], [0, 2, -2, 0, 0, 0, 0, 1], [0, 0, 2, -2, 0, 0, 0, 1], [0, 0, 0, 2, -2, 0, 0, 1],
  [0, 0, 0, 0, 2, -2, 0, 1], [0, 0, 0, 0, 0, 2, -2, 1], [0, 0, 0, 0, 0, 0, 2, 1], [0, 0, 0, 0, 0, 0, 0, 1]];
/** Frost-CC-384 and CC-512 (ℓs = 8, ℓr ≠ 8) place E8 block b in column b of V. */
const e8Index = (P: Kem20Params, block: number, i: number): number => (P.NS === 8 && P.NR !== 8 ? i * P.NR + block : 8 * block + i);
const e8Widths = (P: Kem20Params): number[] => [P.EB - 1, P.EB, P.EB, P.EB, P.EB, P.EB, P.EB, P.EB + 1];
export function e8Encode(P: Kem20Params, mu: Uint8Array): Uint16Array {
  const qMask = (1 << P.LOGQ) - 1, alphaHalf = 1 << (P.LOGQ - P.EB - 1), widths = e8Widths(P), out = new Uint16Array(P.NR * P.NS);
  let bit = 0;
  for (let block = 0; block < (P.NR * P.NS) / 8; block++) {
    const z = widths.map(n => { let v = 0; for (let b = 0; b < n; b++) { v |= ((mu[bit >> 3] >> (bit & 7)) & 1) << b; bit++; } return v; });
    for (let i = 0; i < 8; i++) {
      let acc = 0;
      for (let j = 0; j < 8; j++) acc += E8_BASIS_2[i][j] * z[j];
      out[e8Index(P, block, i)] = (acc * alphaHalf) & qMask;
    }
  }
  return out;
}
function nearestD8Scaled(P: Kem20Params, y: number[]): number[] {
  const alpha = 1 << (P.LOGQ - P.EB), alphaHalf = alpha >> 1, u: number[] = [], residual: number[] = [];
  let parity = 0, bestAbs = 0, bestIndex = 0;
  for (let i = 0; i < 8; i++) {
    u[i] = Math.floor((y[i] + alphaHalf) / alpha);
    residual[i] = y[i] - alpha * u[i];
    parity ^= u[i] & 1;
    const a = Math.abs(residual[i]);
    if (bestAbs < a) { bestAbs = a; bestIndex = i; }
  }
  return u.map((v, i) => alpha * ((parity & 1) && i === bestIndex ? v + (residual[i] < 0 ? -1 : 1) : v));
}
function nearestE8(P: Kem20Params, x: number[]): number[] {
  const qMask = (1 << P.LOGQ) - 1, alphaHalf = 1 << (P.LOGQ - P.EB - 1), y0 = x.map(v => v & qMask);
  const c0 = nearestD8Scaled(P, y0), c1 = nearestD8Scaled(P, y0.map(v => v - alphaHalf)).map(v => v + alphaHalf);
  let d0 = 0, d1 = 0;
  for (let i = 0; i < 8; i++) { d0 += (y0[i] - c0[i]) ** 2; d1 += (y0[i] - c1[i]) ** 2; }
  return (d1 < d0 ? c1 : c0).map(v => v & qMask);
}
function e8Delabel(P: Kem20Params, x: number[]): number[] {
  const E = P.EB, v = x.map(t => (t >> (P.LOGQ - E - 1)) & ((2 << E) - 1)), reduce = (t: number) => t & ((1 << (E + 1)) - 1), z = new Array<number>(8);
  z[7] = v[7];
  z[6] = reduce(v[6] - z[7]) >> 1;
  for (let i = 5; i >= 1; i--) z[i] = reduce(v[i] + 2 * z[i + 1] - z[7]) >> 1;
  z[0] = reduce(v[0] + 2 * z[1] - z[7]) >> 2;
  z[0] &= (1 << (E - 1)) - 1;
  for (let i = 1; i < 7; i++) z[i] &= (1 << E) - 1;
  z[7] &= (2 << E) - 1;
  return z;
}
export function e8Decode(P: Kem20Params, W: Uint16Array): Uint8Array {
  const widths = e8Widths(P), out = new Uint8Array((P.EB * P.NR * P.NS) / 8);
  let bit = 0;
  for (let block = 0; block < (P.NR * P.NS) / 8; block++) {
    const z = e8Delabel(P, nearestE8(P, [0, 1, 2, 3, 4, 5, 6, 7].map(i => W[e8Index(P, block, i)])));
    z.forEach((v, i) => { for (let b = 0; b < widths[i]; b++) { out[bit >> 3] |= ((v >> b) & 1) << (bit & 7); bit++; } });
  }
  return out;
}

// ---------- the KEM (kem.c). BYTES_SEED_SE = 2 * CRYPTO_BYTES.
export function kem20Sizes(P: Kem20Params): Kem20Sizes {
  const pkPacked = (P.PKLOGP * P.N * P.NR) / 8, c1 = (P.ULOGP * P.N * P.NS) / 8, c2 = (P.VLOGP * P.NR * P.NS) / 8;
  const skPacked = Math.ceil((P.SBITS * P.N * P.NR) / 8);
  return { pk: 32 + pkPacked, ct: c1 + c2 + 32, sk: skPacked + 32 + pkPacked + 32 + P.CB, ss: P.CB, mu: (P.EB * P.NR * P.NS) / 8, pkPacked, c1, c2, skPacked };
}
const seedSeLength = (P: Kem20Params): number => 2 * P.CB; // MUTATION_SEED_SE_LENGTH: BYTES_SEED_SE = 2 * CRYPTO_BYTES

export function keypair(P: Kem20Params, randomBytes: RandomBytes): { pk: Uint8Array; sk: Uint8Array } {
  const Z = kem20Sizes(P), SE = seedSeLength(P), r = randomBytes(P.CB + SE + 32);
  const z = r.slice(0, P.CB), seedSE = r.slice(P.CB, P.CB + SE), seedAInput = r.slice(P.CB + SE);
  const seedA = xof(P, 32, seedAInput);
  const S = centeredBinomial(u16le(xof(P, 2 * P.N * P.NR, concat([0x5f], seedSE))), P.ES);
  const Bsplit = quantize(P, mulAS(P, generateA(P, seedA), S), dither(P, P.N * P.NR, seedA, 'pk', P.PKLOGP), P.PKLOGP);
  const pk = concat(seedA, pack(Bsplit, P.PKLOGP, Z.pkPacked));
  return { pk, sk: concat(pack(S, P.SBITS, Z.skPacked), pk, xof(P, 32, pk), z) };
}
function encryptCore(P: Kem20Params, pk: Uint8Array, mu: Uint8Array, salt: Uint8Array, seedSE: Uint8Array) {
  const Z = kem20Sizes(P), seedA = pk.subarray(0, 32), qMask = (1 << P.LOGQ) - 1;
  const Sp = centeredBinomial(u16le(xof(P, 2 * P.N * P.NS, concat([0x96], seedSE))), P.ES);
  const Bp = mulSA(P, generateA(P, seedA), Sp).map(v => v & qMask);
  const Usplit = quantize(P, Bp, dither(P, P.N * P.NS, salt, 'u', P.ULOGP), P.ULOGP);
  const Bnormal = reconstruct(P, unpack(pk.subarray(32), P.PKLOGP, P.N * P.NR), dither(P, P.N * P.NR, seedA, 'pk', P.PKLOGP), P.PKLOGP);
  const V = mulSB(P, Bnormal, Sp), C = e8Encode(P, mu);
  for (let i = 0; i < V.length; i++) C[i] = (C[i] + V[i]) & qMask;
  const Vsplit = quantize(P, C, dither(P, P.NR * P.NS, salt, 'v', P.VLOGP), P.VLOGP);
  return { ct: concat(pack(Usplit, P.ULOGP, Z.c1), pack(Vsplit, P.VLOGP, Z.c2), salt), Usplit, Vsplit };
}
export function encaps(P: Kem20Params, pk: Uint8Array, randomBytes: RandomBytes): { ct: Uint8Array; ss: Uint8Array } {
  const Z = kem20Sizes(P), SE = seedSeLength(P), pkHash = xof(P, 32, pk);
  const r = randomBytes(Z.mu + 32), mu = r.slice(0, Z.mu), salt = r.slice(Z.mu);
  const g = xof(P, SE + P.CB, concat(pkHash, mu, salt)), k = g.slice(SE);
  const { ct } = encryptCore(P, pk, mu, salt, g.slice(0, SE));
  return { ct, ss: xof(P, P.CB, concat(ct, k)) };
}
export function decaps(P: Kem20Params, sk: Uint8Array, ct: Uint8Array): { ss: Uint8Array; reencryptionMatched: boolean } {
  const Z = kem20Sizes(P), qMask = (1 << P.LOGQ) - 1, signBit = 1 << (P.SBITS - 1), SE = seedSeLength(P);
  const S = unpack(sk.subarray(0, Z.skPacked), P.SBITS, P.N * P.NR).map(v => (v & signBit ? (v | ~((1 << P.SBITS) - 1)) & 0xffff : v));
  const pk = sk.subarray(Z.skPacked, Z.skPacked + Z.pk), pkHash = sk.subarray(Z.skPacked + Z.pk, Z.skPacked + Z.pk + 32), z = sk.subarray(Z.skPacked + Z.pk + 32);
  const Usplit = unpack(ct.subarray(0, Z.c1), P.ULOGP, P.N * P.NS), Vsplit = unpack(ct.subarray(Z.c1, Z.c1 + Z.c2), P.VLOGP, P.NR * P.NS), salt = ct.subarray(Z.c1 + Z.c2);
  const Unormal = reconstruct(P, Usplit, dither(P, P.N * P.NS, salt, 'u', P.ULOGP), P.ULOGP);
  const Vnormal = reconstruct(P, Vsplit, dither(P, P.NR * P.NS, salt, 'v', P.VLOGP), P.VLOGP);
  const BS = mulBS(P, Unormal, S), W = new Uint16Array(Vnormal.length);
  for (let i = 0; i < W.length; i++) W[i] = (Vnormal[i] - BS[i]) & qMask;
  const mu = e8Decode(P, W), g = xof(P, SE + P.CB, concat(pkHash, mu, salt)), again = encryptCore(P, pk, mu, salt, g.slice(0, SE));
  let diff = 0;
  for (let i = 0; i < Usplit.length; i++) diff |= Usplit[i] ^ again.Usplit[i];
  for (let i = 0; i < Vsplit.length; i++) diff |= Vsplit[i] ^ again.Vsplit[i];
  const matched = diff === 0, chosen = g.slice(SE).map((v, i) => (matched ? v : z[i]));
  return { ss: xof(P, P.CB, concat(ct, chosen)), reencryptionMatched: matched };
}

// ---------- deterministic random-number generators used by the two KAT procedures
/** ICCS SM3 Hash_DRBG (drng.c), SEEDLEN = 55 bytes. */
interface SmDrbg { V: Uint8Array; C: Uint8Array; counter: Uint8Array }
const SEEDLEN = 55;
function hashDf(input: Uint8Array): Uint8Array {
  return concat(sm3(concat([1], be32(8 * SEEDLEN), input)), sm3(concat([2], be32(8 * SEEDLEN), input))).slice(0, SEEDLEN);
}
function increment(bytes: Uint8Array): void { for (let i = bytes.length - 1; i >= 0; i--) { bytes[i] = (bytes[i] + 1) & 255; if (bytes[i]) break; } }
function smDrbgInit(seed: Uint8Array): SmDrbg {
  const V = hashDf(seed), counter = new Uint8Array(SEEDLEN);
  counter[SEEDLEN - 1] = 1;
  return { V, C: hashDf(concat([0], V)), counter };
}
function smDrbgGenerate(st: SmDrbg, length: number): Uint8Array {
  const out = new Uint8Array(length), data = st.V.slice();
  for (let p = 0; p < length; p += 32) { out.set(sm3(data).subarray(0, Math.min(32, length - p)), p); increment(data); }
  const H = new Uint8Array(SEEDLEN);
  H.set(sm3(concat([3], st.V)), SEEDLEN - 32);
  let carry = 0;
  for (let i = SEEDLEN - 1; i >= 0; i--) { const s = st.V[i] + H[i] + st.C[i] + st.counter[i] + carry; st.V[i] = s & 255; carry = s >> 8; }
  increment(st.counter);
  return out;
}
/** NIST AES-256 CTR DRBG as in the authors' Native tests/rng.c. */
interface NistDrbg { K: Uint8Array; V: Uint8Array }
function nistUpdate(st: NistDrbg, provided: Uint8Array | null): void {
  const schedule = aesKeySchedule(st.K), t = new Uint8Array(48);
  for (let i = 0; i < 3; i++) { increment(st.V); t.set(aesEncryptBlock(schedule, st.V.slice()), 16 * i); }
  if (provided) for (let i = 0; i < 48; i++) t[i] ^= provided[i];
  st.K = t.slice(0, 32); st.V = t.slice(32);
}
function nistInit(entropy: Uint8Array): NistDrbg { const st = { K: new Uint8Array(32), V: new Uint8Array(16) }; nistUpdate(st, entropy); return st; }
function nistGenerate(st: NistDrbg, length: number): Uint8Array {
  const schedule = aesKeySchedule(st.K), out = new Uint8Array(length);
  for (let p = 0; p < length; p += 16) { increment(st.V); out.set(aesEncryptBlock(schedule, st.V.slice()).subarray(0, Math.min(16, length - p)), p); }
  nistUpdate(st, null);
  return out;
}

function record(P: Kem20Params, count: number, seed: Uint8Array, randomBytes: RandomBytes): Kem20Record {
  const kp = keypair(P, randomBytes), en = encaps(P, kp.pk, randomBytes), de = decaps(P, kp.sk, en.ct);
  return { count, seed, pk: kp.pk, sk: kp.sk, ct: en.ct, ss: en.ss, ssDecaps: de.ss };
}
/** The ten records of the official NGCC KAT procedure (KAT_KEM.c): seeds from an SM3 DRBG keyed with "seed" × 16. */
export function* officialKatRecords(P: Kem20Params): Generator<Kem20Record> {
  const nonce = new Uint8Array(64);
  for (let i = 0; i < 16; i++) nonce.set([0x73, 0x65, 0x65, 0x64], 4 * i);
  const seeds = smDrbgInit(nonce);
  for (let count = 0; count < 10; count++) {
    const seed = smDrbgGenerate(seeds, 64), drbg = smDrbgInit(seed);
    yield record(P, count, seed, n => smDrbgGenerate(drbg, n));
  }
}
/** Ten NIST-style records: AES-256 CTR DRBG seeded with 0..47 draws ten 48-byte seeds, each re-seeding the DRBG. */
export function* nativeKatRecords(P: Kem20Params): Generator<Kem20Record> {
  const first = nistInit(Uint8Array.from({ length: 48 }, (_, i) => i)), seeds: Uint8Array[] = [];
  for (let count = 0; count < 10; count++) seeds.push(nistGenerate(first, 48));
  for (let count = 0; count < 10; count++) {
    const drbg = nistInit(seeds[count]);
    yield record(P, count, seeds[count], n => nistGenerate(drbg, n));
  }
}

// ---------- the ten submitted instances
const instance = (name: string, N: number, NR: number, NS: number, LOGQ: number, EB: number, PKLOGP: number, ULOGP: number, VLOGP: number, ES: number, CB: number): Kem20Params =>
  ({ name, N, NR, NS, LOGQ, EB, PKLOGP, ULOGP, VLOGP, ES, SBITS: Math.ceil(Math.log2(2 * ES + 1)), CB, xof: 'pseudoxof-sm3', matrixA: 'aes128' });
export const KEM20_INSTANCES: readonly Kem20Params[] = [
  instance('MAMBA-Frost-128', 512, 8, 8, 15, 2, 10, 10, 5, 2, 16),
  instance('MAMBA-Frost-192', 880, 8, 8, 16, 3, 11, 11, 6, 1, 24),
  instance('MAMBA-Frost-256', 1288, 8, 8, 16, 4, 13, 12, 8, 1, 32),
  instance('MAMBA-Frost-384', 1928, 8, 12, 16, 4, 13, 13, 9, 1, 48),
  instance('MAMBA-Frost-512', 2600, 8, 16, 16, 4, 14, 14, 7, 1, 64),
  instance('MAMBA-Frost-CC-128', 512, 8, 8, 15, 2, 10, 10, 5, 2, 16),
  instance('MAMBA-Frost-CC-192', 880, 8, 8, 16, 3, 11, 11, 6, 1, 24),
  instance('MAMBA-Frost-CC-256', 1288, 8, 8, 16, 4, 13, 12, 8, 1, 32),
  instance('MAMBA-Frost-CC-384', 1928, 12, 8, 16, 4, 13, 13, 9, 1, 48),
  instance('MAMBA-Frost-CC-512', 2600, 16, 8, 16, 4, 14, 14, 7, 1, 64),
];

/** The three builds the lab can check. */
export type Kem20Build = 'official-sm3' | 'deploy-aes' | 'deploy-shake';
export function withBuild(P: Kem20Params, build: Kem20Build): Kem20Params {
  if (build === 'official-sm3') return { ...P, xof: 'pseudoxof-sm3', matrixA: 'aes128' };
  return { ...P, xof: 'shake', matrixA: build === 'deploy-shake' ? 'shake128' : 'aes128' };
}
export function* kem20Records(P: Kem20Params, build: Kem20Build): Generator<Kem20Record> {
  const configured = withBuild(P, build);
  yield* build === 'official-sm3' ? officialKatRecords(configured) : nativeKatRecords(configured);
}
