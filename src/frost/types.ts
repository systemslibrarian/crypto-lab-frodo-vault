/** Inspectable teaching data. None of these objects is a serialized Frost KEM key. */
export type Matrix = number[][];

export interface ToyParams {
  n: number;
  m: number;
  ell: 8;
  q: number;
  etaS: number;
  etaR: number;
  tPk: number;
  tU: number;
  tV: number;
  bMsg: 2;
}

/** The expansion deliberately uses SHA-256 counter hashing, not the paper's AES-128 matrix expansion or SHAKE128. */
export interface ToyDependencies {
  randomBytes: (length: number) => Uint8Array;
  expand: (label: string, seed: Uint8Array, length: number) => Promise<Uint8Array>;
}

export interface ToyFixture {
  A?: Matrix;
  S?: Matrix;
  R?: Matrix;
  Dpk?: Matrix;
  Du?: Matrix;
  Dv?: Matrix;
}

export interface ToyPublicKey {
  params: ToyParams;
  seed: Uint8Array;
  A: Matrix;
  Dpk: Matrix;
  B: Matrix;
}
export interface ToySecretKey {
  params: ToyParams;
  S: Matrix;
  publicKey: ToyPublicKey;
}
export interface ToyKeyPair {
  publicKey: ToyPublicKey;
  secretKey: ToySecretKey;
  AS: Matrix;
  Bhat: Matrix;
  error: Matrix;
}
export interface ToyCiphertext {
  seed: Uint8Array;
  U: Matrix;
  V: Matrix;
  /** Public dither arrays are included for the inspectable, unpacked toy. */
  Du: Matrix;
  Dv: Matrix;
}
export interface ToyMonitor {
  /** These values are known only to the experiment, not to a real decryptor. */
  expectedMessages: number[];
  encoded: Matrix;
  R: Matrix;
}
export interface ToyTrace {
  params: ToyParams;
  A: Matrix;
  S: Matrix;
  R: Matrix;
  Dpk: Matrix;
  Du: Matrix;
  Dv: Matrix;
  AS: Matrix;
  Atr: Matrix;
  B: Matrix;
  U: Matrix;
  V: Matrix;
  Bhat: Matrix;
  Uhat: Matrix;
  Vhat: Matrix;
  W: Matrix;
  encode: Matrix;
  errors: { pk: Matrix; u: Matrix; v: Matrix; total: Matrix; actual: Matrix };
  messages: number[];
  decodedMessages: number[];
  message: number;
  decodedMessage: number;
  /** Per-block minimum signed E8 root-facet margin, in coefficient units. */
  margin: number[];
  minMargin: number;
  injectedNoise: number[];
}
export interface ToyRoundTrip extends ToyTrace {
  keypair: ToyKeyPair;
  ciphertext: ToyCiphertext;
  senderToyKey: Uint8Array;
  recipientToyKey: Uint8Array;
}
