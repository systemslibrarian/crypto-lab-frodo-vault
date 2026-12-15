import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  aesEncryptBlock, aesKeySchedule, concat, decaps, encaps, fromHex, kem20Sizes, KEM20_INSTANCES, keypair,
  pseudoXof, shake128, shake256, sm3, toHex, withBuild, type Kem20Build,
} from '../src/frost/conformance/kem20';
import { checkInstance, type Kem20Reference } from '../src/frost/conformance/check';
import referenceJson from '../src/frost/conformance/kem20-reference.json';

/**
 * Document B ONLY: the NGCC kem-20 submission and its submitted code (MAMBA-Frost.zip,
 * SHA-256 ae363dbe…c78b). Primitive vectors come from their standards; KEM answers come from
 * kem20-reference.json (official API_PKC vectors, and records produced by the authors' Native code).
 * These tests evaluate the submitted code under the authors' "free use for evaluation purpose" grant.
 */
const reference = referenceJson as unknown as Kem20Reference;
const instance = (name: string) => KEM20_INSTANCES.find(p => p.name === name)!;
const hex = (s: string) => s.replace(/\s+/g, '').toUpperCase();

describe('[ngcc-kem20-20260630] primitives used by the submitted code', () => {
  it('test_kem20_sm3_known_answer — GB/T 32905 examples', () => {
    expect(toHex(sm3(new TextEncoder().encode('abc')))).toBe(hex('66c7f0f4 62eeedd9 d1f2d46b dc10e4e2 4167c487 5cf2f7a2 297da02b 8f4ba8e0'));
    expect(toHex(sm3(new TextEncoder().encode('abcd'.repeat(16))))).toBe(hex('debe9ff9 2275b8a1 38604889 c18e5a4d 6fdb70e5 387e5765 293dcba3 9c0c5732'));
  });

  it('test_kem20_shake_fips202_vectors — empty-input vectors and multi-block inputs against node:crypto', () => {
    expect(toHex(shake128(new Uint8Array(0), 32))).toBe(hex('7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26'));
    expect(toHex(shake256(new Uint8Array(0), 64))).toBe(hex('46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be'));
    for (const length of [0, 135, 136, 167, 168, 169, 500]) {
      const input = Uint8Array.from({ length }, (_, i) => (i * 31 + 7) & 255);
      expect(toHex(shake128(input, 400))).toBe(createHash('shake128', { outputLength: 400 }).update(input).digest('hex').toUpperCase());
      expect(toHex(shake256(input, 300))).toBe(createHash('shake256', { outputLength: 300 }).update(input).digest('hex').toUpperCase());
    }
  });

  it('test_kem20_aes_fips197_vectors — AES-128 for matrix A and AES-256 for the NIST DRBG', () => {
    const plaintext = () => fromHex('00112233445566778899AABBCCDDEEFF');
    expect(toHex(aesEncryptBlock(aesKeySchedule(fromHex('000102030405060708090A0B0C0D0E0F')), plaintext()))).toBe('69C4E0D86A7B0430D8CDB78070B4C55A');
    expect(toHex(aesEncryptBlock(aesKeySchedule(fromHex('000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F')), plaintext()))).toBe('8EA2B7CA516745BFEAFC49904B496089');
  });

  it('test_kem20_pseudoxof_counter_layout — KDF-SM3 output blocks are SM3(message || counter)', () => {
    const message = new TextEncoder().encode('frost');
    const out = pseudoXof(message, 40);
    expect(toHex(out.subarray(0, 32))).toBe(toHex(sm3(concat(message, [0, 0, 0, 1]))));
    expect(toHex(out.subarray(32))).toBe(toHex(sm3(concat(message, [0, 0, 0, 2])).subarray(0, 8)));
  });
});

describe('[ngcc-kem20-20260630] submitted code against reference answers', () => {
  const allMatched = async (name: string, build: Kem20Build) => {
    const verdicts = await checkInstance(instance(name), build, reference);
    return { matched: verdicts.filter(v => v.matched).length, mismatched: verdicts.filter(v => !v.matched) };
  };

  it('test_kem20_official_kat_frost128 — all ten official NGCC records, byte for byte', async () => {
    expect(await allMatched('MAMBA-Frost-128', 'official-sm3')).toEqual({ matched: 10, mismatched: [] });
  });

  it('test_kem20_official_kat_frost192 — BYTES_SEED_SE = 2·CRYPTO_BYTES matters above Frost-128', async () => {
    expect(await allMatched('MAMBA-Frost-192', 'official-sm3')).toEqual({ matched: 10, mismatched: [] });
  }, 30000);

  it('test_kem20_deployment_kat_frost128 — real SHAKE, matrix A from AES-128 and from SHAKE128', async () => {
    expect(await allMatched('MAMBA-Frost-128', 'deploy-aes')).toEqual({ matched: 10, mismatched: [] });
    expect(await allMatched('MAMBA-Frost-128', 'deploy-shake')).toEqual({ matched: 10, mismatched: [] });
  }, 30000);

  it('test_kem20_implicit_rejection — a changed ciphertext yields XOF(ct ‖ z), never the sender secret', () => {
    const P = withBuild(instance('MAMBA-Frost-128'), 'deploy-aes');
    let counter = 0;
    const randomBytes = (n: number) => Uint8Array.from({ length: n }, () => (counter = (counter * 75 + 74) % 65537) & 255);
    const kp = keypair(P, randomBytes), en = encaps(P, kp.pk, randomBytes);
    expect(decaps(P, kp.sk, en.ct)).toEqual({ ss: en.ss, reencryptionMatched: true });
    const tampered = en.ct.slice();
    tampered[0] ^= 1;
    const rejected = decaps(P, kp.sk, tampered), z = kp.sk.subarray(kp.sk.length - P.CB);
    expect(rejected.reencryptionMatched).toBe(false);
    expect(toHex(rejected.ss)).toBe(toHex(shake128(concat(tampered, z), P.CB)));
    expect(toHex(rejected.ss)).not.toBe(toHex(en.ss));
  });

  it('test_kem20_sizes_match_submission — pk, sk, ct and ss lengths for all ten instances (spec Tables 3–5)', () => {
    const expected: Record<string, [number, number, number, number]> = {
      'MAMBA-Frost-128': [5152, 6736, 5192, 16], 'MAMBA-Frost-192': [9712, 11528, 9760, 24], 'MAMBA-Frost-256': [16776, 19416, 15552, 32],
      'MAMBA-Frost-384': [25096, 29032, 37736, 48], 'MAMBA-Frost-512': [36432, 41728, 72944, 64], 'MAMBA-Frost-CC-128': [5152, 6736, 5192, 16],
      'MAMBA-Frost-CC-192': [9712, 11528, 9760, 24], 'MAMBA-Frost-CC-256': [16776, 19416, 15552, 32], 'MAMBA-Frost-CC-384': [37628, 43492, 25204, 48],
      'MAMBA-Frost-CC-512': [72832, 83328, 36544, 64],
    };
    for (const P of KEM20_INSTANCES) {
      const s = kem20Sizes(P);
      expect([s.pk, s.sk, s.ct, s.ss], P.name).toEqual(expected[P.name]);
    }
  });

  it('test_kem20_reference_file_integrity — three builds × ten instances × ten records', () => {
    for (const build of ['official-sm3', 'deploy-aes', 'deploy-shake'] as const) {
      expect(Object.keys(reference.builds[build]).sort()).toEqual(KEM20_INSTANCES.map(p => p.name).sort());
      for (const set of Object.values(reference.builds[build])) expect(set.records).toHaveLength(10);
    }
    expect(reference.builds['official-sm3']['MAMBA-Frost-128'].fileSha256).toBe('e76d44f4fec3fa8f4d0ee564fbda6af9926d923b8b9f82641dbf740046864bae');
    // The package's CC-128/192/256 vector files are byte-identical to the default instances.
    for (const level of ['128', '192', '256']) {
      expect(reference.builds['official-sm3'][`MAMBA-Frost-CC-${level}`].fileSha256).toBe(reference.builds['official-sm3'][`MAMBA-Frost-${level}`].fileSha256);
    }
  });
});
