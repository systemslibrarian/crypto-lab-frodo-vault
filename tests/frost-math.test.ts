import { describe, expect, it } from 'vitest';
import { compareDecoders, decodeE8, decodeScalar, e8Margin, encodeE8 } from '../src/frost/e8';
import {
  deriveDelta, errorLaw, quantize, reconstruct, runToyRoundTrip, toyDecaps, toyEncaps,
  toyKeygen, ToyFailure, WEBCRYPTO_TOY_DEPENDENCIES,
} from '../src/frost/model';
import type { Matrix, ToyDependencies, ToyFixture } from '../src/frost/types';

/**
 * Independently transcribed constants and hand-derived miniature witnesses, NOT KATs.
 * Every test has exactly one source-document key in its enclosing describe title.
 * EPRINT = ePrint 2026/2136, Open Cryptology preserved PDF version 2026-09-24:
 * https://opencryptology.org/2026/2136/versions/20260924T034601Z.pdf
 * NGCC = submission specification, cover 2026-06-30, pinned dc66c6cb3c06e75bdea0048e21fa4e13c63f00af:
 * https://cdn.jsdelivr.net/gh/ngcc-dev/ngcc-harness@dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf
 * Expected endpoints/moments below were written from Proposition 1 / NGCC §6.2
 * before reading the implementation outputs. Toy matrix fixtures are hand algebra
 * using ePrint Algorithms 1–3, not published production known-answer vectors.
 */

const matrix = (rows: number, cols: number, value = 0): Matrix => Array.from({ length: rows }, () => Array<number>(cols).fill(value));
const deterministicDependencies: ToyDependencies = {
  ...WEBCRYPTO_TOY_DEPENDENCIES,
  randomBytes: length => new Uint8Array(length).fill(17),
};
const zeroFixture = (ditherV = 0): ToyFixture => ({
  A: [[0]], S: matrix(1, 8), R: matrix(1, 8), Dpk: matrix(1, 8), Du: matrix(1, 8), Dv: matrix(8, 8, ditherV),
});

describe('[eprint-2026-2136-20260924] quantization Proposition 1 / Table 2', () => {
  it('test_parameter_derivation_eprint — wrong_delta owns parameter arithmetic, not an error-bound verdict', () => {
    expect([deriveDelta(65536, 10), deriveDelta(65536, 10), deriveDelta(65536, 8)]).toEqual([64, 64, 256]);
  });

  it('test_dither_uniformity_eprint — each fixed input has the exact nonzero-mean law', () => {
    for (const input of [0, 1, 31, 32, 63, 574, 65535]) {
      const law = errorLaw(64, input);
      expect(law.bins.map(bin => bin.error)).toEqual(Array.from({ length: 64 }, (_, i) => i - 31));
      expect(law.bins.map(bin => bin.count)).toEqual(Array(64).fill(1));
      expect(law.mean).toBe(0.5);
      expect(law.variance).toBe(341.25);
      expect(law.secondMoment).toBe(341.5);
    }
  });

  it('test_v_distribution_eprint — delta256 support, mean and variance are independent fixtures', () => {
    const law = errorLaw(256, 917);
    expect(law.bins.map(bin => bin.error)).toEqual(Array.from({ length: 256 }, (_, i) => i - 127));
    expect(law.bins.every(bin => bin.count === 1)).toBe(true);
    expect(law.mean).toBe(0.5);
    expect(law.variance).toBe(5461.25);
    expect(law.secondMoment).toBe(5461.5);
  });

  it('test_removed_dither_is_input_dependent — repeated input fixes the actual quantization residual', () => {
    expect(errorLaw(64, 31, false).bins).toEqual([{ error: -31, count: 64 }]);
    expect(errorLaw(64, 32, false).bins).toEqual([{ error: 32, count: 64 }]);
    expect(errorLaw(64, 63, false).bins).toEqual([{ error: 1, count: 64 }]);
    expect(errorLaw(64, 31, false).variance).toBe(0);
  });

  it('test_half_up_and_modular_reconstruction — includes the positive tie endpoint and wraparound', () => {
    expect(quantize(31, 0, 64)).toMatchObject({ rounded: 0, compact: 0, error: -31 });
    expect(quantize(32, 0, 64)).toMatchObject({ rounded: 64, compact: 1, error: 32 });
    expect(quantize(65535, 0, 64)).toMatchObject({ rounded: 65536, compact: 0, reconstructed: 0, error: 1 });
    expect(quantize(-1, 63, 64)).toMatchObject({ input: 65535, rounded: 65600, compact: 1, reconstructed: 1, error: 2 });
    expect(reconstruct(0, 63, 64)).toBe(65473);
  });

  it('test_quantization_rejects_malformed_parameters_and_coordinates', () => {
    for (const action of [() => deriveDelta(65535, 10), () => deriveDelta(65536, 16),
      () => quantize(NaN, 0, 64), () => quantize(0, 64, 64), () => reconstruct(1024, 0, 64)]) expect(action).toThrow();
  });
});

describe('[ngcc-kem20-20260630] Table 3 and section 6.2, separate from the default ePrint', () => {
  it('test_parameter_derivation_ngcc — delta32 belongs only to pk/U, deltaV is1024', () => {
    expect([deriveDelta(32768, 10), deriveDelta(32768, 10), deriveDelta(32768, 5)]).toEqual([32, 32, 1024]);
  });
  it('test_ngcc_noise_moments — mean remains one-half in this document too', () => {
    const pk = errorLaw(32, 7);
    expect(pk.bins[0].error).toBe(-15);
    expect(pk.bins[31].error).toBe(16);
    expect(pk.mean).toBe(0.5);
    expect(pk.variance).toBe(85.25);
    const v = errorLaw(1024, 117);
    expect(v.bins[0].error).toBe(-511);
    expect(v.bins[1023].error).toBe(512);
    expect(v.mean).toBe(0.5);
    expect(v.variance).toBe(87381.25);
  });
});

describe('[eprint-2026-2136-20260924] E8 section 4.2 / Appendix A', () => {
  it('test_e8_half_coset — dropping the actual D8+half candidate breaks this exact point', () => {
    // q16, alpha4, mixed radix beta=(1,2,2,2,2,2,2,3): z8=1 is message bit13.
    expect(encodeE8(8192, 16, 2)).toEqual([2, 2, 2, 2, 2, 2, 2, 2]);
    const decoded = decodeE8([2, 2, 2, 2, 2, 2, 2, 2], 16, 2);
    expect(decoded.message).toBe(8192);
    expect(decoded.point).toEqual([2, 2, 2, 2, 2, 2, 2, 2]);
    expect(decoded.coset).toBe('half-integer');
    expect(decoded.distanceSquared).toBe(0);
  });

  it('test_e8_integer_coset_and_equal_rate_scalar_witness', () => {
    expect(encodeE8(3, 16, 2)).toEqual([4, 4, 0, 0, 0, 0, 0, 0]);
    expect(decodeE8([4, 4, 0, 0, 0, 0, 0, 0], 16, 2).message).toBe(3);
    const received = [3, 0, 0, 0, 0, 0, 0, 0];
    expect(decodeE8(received, 16, 2).point).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect(decodeScalar(received, 16, 2).point).toEqual([4, 0, 0, 0, 0, 0, 0, 0]);
    expect(e8Margin(received, 4)).toBe(1);
  });

  it('test_e8_coarse_lattice_wrapping_and_root_boundaries', () => {
    expect(decodeE8([-14, -14, -14, -14, -14, -14, -14, -14], 16, 2).message).toBe(8192);
    expect(e8Margin([2, 2, 0, 0, 0, 0, 0, 0], 4)).toBe(0);
    expect(e8Margin([1, 1, 1, 1, 1, 1, 1, 1], 4)).toBe(0);
    expect(e8Margin([0, 0, 0, 0, 0, 0, 0, 0], 4)).toBe(4);
  });

  it('test_e8_label_bijection — all65536 toy labels survive both cosets and modular wrapping', () => {
    const points = new Set<string>();
    for (let message = 0; message < 65536; message++) {
      const point = encodeE8(message, 16, 2);
      points.add(point.join(','));
      expect(decodeE8(point, 16, 2).message).toBe(message);
    }
    expect(points.size).toBe(65536);
  }, 15000);

  it('test_equal_rate_noiseless_experiment — both actual decoders recover every block', () => {
    const experiment = compareDecoders(0, 64, 19);
    expect(experiment.e8Success).toBe(64);
    expect(experiment.scalarSuccess).toBe(64);
    expect(experiment.bitsPerBlock).toBe(16);
    expect(experiment.example.noise).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
  });

  it('test_e8_rejects_nonintegral_or_malformed_blocks', () => {
    expect(() => decodeE8([0, 0, 0, 0, 0, 0, 0, 0.5])).toThrow();
    expect(() => decodeE8([0, 0])).toThrow();
    expect(() => encodeE8(65536)).toThrow();
  });
});

describe('[eprint-2026-2136-20260924] Algorithms1–3 hand-derived toy PKE witnesses', () => {
  it('test_pke_cancellation_sign — W subtracts the secret product, not adds it', async () => {
    // n=m1. A64, S=R=(1,0,...), zero dithers. B=U1, V0, W00=−64 mod65536.
    const fixture = zeroFixture();
    fixture.A = [[64]];
    fixture.S![0][0] = 1;
    fixture.R![0][0] = 1;
    const result = await runToyRoundTrip(0, { params: { n: 1, m: 1 }, fixture, dependencies: deterministicDependencies });
    expect(result.AS[0][0]).toBe(64);
    expect(result.B[0][0]).toBe(1);
    expect(result.U[0][0]).toBe(1);
    expect(result.V[0][0]).toBe(0);
    expect(result.W[0][0]).toBe(65472);
    expect(result.errors.total[0][0]).toBe(-64);
    expect(result.minMargin).toBe(16320);
    expect(result.decodedMessage).toBe(0);
    expect(result.recipientToyKey).toEqual(result.senderToyKey);
  });

  it('test_fail_closed_on_excess_noise — reconstruction subtraction and deltaV share this owning test', async () => {
    // Zero matrices, Dv129. Delta256 rounds129 upward: true compensated error +127.
    // Omit subtraction: +256. Increase deltaV to512: −129. Both exceed −127..128.
    // These are independent handwritten arithmetic witnesses, not a modified verdict flag.
    const options = { params: { n: 1, m: 1 }, fixture: zeroFixture(129), dependencies: deterministicDependencies };
    const valid = await runToyRoundTrip(0, options);
    expect(valid.errors.v).toEqual(matrix(8, 8, 127));
    expect(valid.errors.total).toEqual(matrix(8, 8, 127));
    expect(valid.minMargin).toBe(15876);
    const keypair = await toyKeygen(options);
    const encapsulated = await toyEncaps(keypair.publicKey, 0, options);
    // A real extra transmitted quantization cell increases E_v00 from127 to383.
    encapsulated.ciphertext.V[0][0] += 1;
    await expect(toyDecaps(keypair.secretKey, encapsulated.ciphertext, encapsulated.monitor, options))
      .rejects.toMatchObject({ code: 'EXCESS_NOISE', trace: { errors: { v: expect.arrayContaining([expect.arrayContaining([383])]) } } });
  });

  it('test_fail_closed_on_decode_failure — a different valid E8 point is refused by the known-message monitor', async () => {
    const options = { params: { n: 1, m: 1 }, fixture: zeroFixture(), dependencies: deterministicDependencies,
      injectedNoise: [16384, 16384, 0, 0, 0, 0, 0, 0] };
    // This adds alpha(e1+e2), the integer-root point with label3, to a zero message.
    await expect(runToyRoundTrip(0, options)).rejects.toMatchObject({
      code: 'DECODE_FAILURE', trace: { message: 0, decodedMessage: 3 },
    });
  });

  it('test_nonzero_message_roundtrip — both cosets, noise and key hashes are actually computed', async () => {
    const result = await runToyRoundTrip(8192, { dependencies: deterministicDependencies });
    expect(result.encode.map(row => row[0])).toEqual([8192, 8192, 8192, 8192, 8192, 8192, 8192, 8192]);
    expect(result.decodedMessage).toBe(8192);
    expect(result.minMargin).toBeGreaterThan(0);
    expect(result.senderToyKey).toEqual(result.recipientToyKey);
    expect(result.senderToyKey).toHaveLength(32);
  });

  it('test_public_dither_seeds_do_not_reveal_secret_sampling_coins — S and R use independent private seeds', async () => {
    // Algorithms1–2 independently sample S/R; the public rho/mu must not encode their coins.
    let seedNumber = 0;
    const observed = new Map<string, number[]>();
    const dependencies: ToyDependencies = {
      randomBytes: length => new Uint8Array(length).fill(++seedNumber),
      expand: async (label, seed, length) => {
        observed.set(label, Array.from(seed));
        return WEBCRYPTO_TOY_DEPENDENCIES.expand(label, seed, length);
      },
    };
    const keypair = await toyKeygen({ dependencies });
    const encapsulated = await toyEncaps(keypair.publicKey, 0, { dependencies });
    expect(observed.get('frost-toy/keygen-public')).toEqual(Array.from(keypair.publicKey.seed));
    expect(observed.get('frost-toy/keygen-secret')).not.toEqual(Array.from(keypair.publicKey.seed));
    expect(observed.get('frost-toy/encaps-public')).toEqual(Array.from(encapsulated.ciphertext.seed));
    expect(observed.get('frost-toy/encaps-secret')).not.toEqual(Array.from(encapsulated.ciphertext.seed));
    expect(seedNumber).toBe(4);
  });

  for (const operation of ['keygen', 'encaps', 'decaps'] as const) {
    it(`test_fail_closed_on_xof_failure_${operation} — rejected and malformed dependency results return no key`, async () => {
      const options = { params: { n: 1, m: 1 }, fixture: zeroFixture(), dependencies: deterministicDependencies };
      const keypair = await toyKeygen(options);
      const encapsulated = await toyEncaps(keypair.publicKey, 0, options);
      const failures: ToyDependencies['expand'][] = [
        async () => { throw new Error('Injected hash failure'); },
        async (_label, _seed, length) => new Uint8Array(length - 1),
        async (label, seed, length) => {
          if (label.endsWith('message-key') || label.endsWith('keygen-secret')) throw new Error('Injected late hash failure');
          return WEBCRYPTO_TOY_DEPENDENCIES.expand(label, seed, length);
        },
      ];
      for (const expand of failures) {
        const broken = { ...options, dependencies: { ...deterministicDependencies, expand } };
        const action = operation === 'keygen' ? toyKeygen(broken)
          : operation === 'encaps' ? toyEncaps(keypair.publicKey, 0, broken)
            : toyDecaps(keypair.secretKey, encapsulated.ciphertext, encapsulated.monitor, broken);
        await expect(action).rejects.toBeInstanceOf(ToyFailure);
        await expect(action).rejects.toMatchObject({ code: 'XOF_FAILURE' });
      }
    });
  }
});
