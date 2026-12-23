/**
 * Source-owned facts for the Frost teaching panels. Values were transcribed from
 * the pinned PDFs, not calculated by the teaching implementation. Keep the two
 * documents' parameters separate; NGCC fixtures cannot establish ePrint conformance.
 * See docs/accuracy-findings.md for page references and the 2026-12-12 review.
 */
export type FrostDocumentId = 'eprint-2026-2136-20260924' | 'ngcc-kem20-20260630';

export const FROST_REVIEW_DATE = '2026-12-12';
export const FROST_MODEL_LABEL = 'faithful toy model of a 2026 preprint — not conformance-tested';

export const FROST_DOCUMENTS = {
  'eprint-2026-2136-20260924': {
    id: 'eprint-2026-2136-20260924',
    title: 'MAMBA-Frost: A Lattice KEM from Learning With Quantization',
    authors: ['Shanxiang Lyu', 'Ke Ma', 'Junzuo Lai'],
    version: 'ePrint 2026/2136, Open Cryptology preserved PDF version 2026-09-24; no printed revision number or date',
    date: '2026-09-24',
    preservedPdfDate: '2026-09-24',
    submittedDate: '2026-09-21',
    canonical: 'https://eprint.iacr.org/2026/2136',
    pinnedPdfUrl: 'https://opencryptology.org/2026/2136/versions/20260924T034601Z.pdf',
    sha256: 'a68820ff578b0d688387ff9909d94e75fc2d72b7224d22e3ee6ec5135be55892',
    pages: 18,
    doi: null,
  },
  'ngcc-kem20-20260630': {
    id: 'ngcc-kem20-20260630',
    title: 'MAMBA-Frost: Specification for a Key Encapsulation Mechanism from Learning with Quantization',
    authors: ['Shanxiang Lyu', 'Ke Ma', 'Junzuo Lai', 'Zheng Qin', 'Ming Li'],
    version: 'NGCC submission, dated June 30, 2026; no numbered revision',
    date: '2026-06-30',
    canonical: 'https://github.com/ngcc-dev/ngcc-harness/blob/dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf',
    pinnedPdfUrl: 'https://cdn.jsdelivr.net/gh/ngcc-dev/ngcc-harness@dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf',
    sha256: '2dec9ef65180e7fbbaa90315124fe8dc055dffa34b86e45c33c2782bbd7ca020',
    pages: 33,
    doi: null,
  },
} as const;

export type FrostPublishedParameters = {
  document: FrostDocumentId;
  location: string;
  profile: string;
  n: number;
  m: number;
  ellR: number;
  ellS: number;
  q: number;
  bMsg: number;
  etaS: number;
  etaR: number;
  tPk: number;
  tU: number;
  tV: number;
  deltaPk: number;
  deltaU: number;
  deltaV: number;
  pk: number;
  ct: number;
  sk: number;
  coreClassical: number;
  coreQuantum: number;
  log2FailureBound: number;
  matzov?: number;
  ss?: number;
};

/** Default. ePrint Table 2, PDF page 13; deltas from its §3 definitions. */
export const EPRINT_FROST128: Readonly<FrostPublishedParameters> = {
  document: 'eprint-2026-2136-20260924',
  location: 'Table 2, PDF page 13; quantization-step definitions in §3',
  profile: 'Frost-128',
  n: 576, m: 576, ellR: 8, ellS: 8, q: 65536, bMsg: 2,
  etaS: 3, etaR: 3, tPk: 10, tU: 10, tV: 8,
  deltaPk: 64, deltaU: 64, deltaV: 256,
  pk: 5792, ct: 5856, sk: 7584,
  coreClassical: 128.56, coreQuantum: 116.93, log2FailureBound: -143.45,
};

/** Comparison only. NGCC Table 3, printed page 9 / PDF page 10. */
export const NGCC_FROST128: Readonly<FrostPublishedParameters> = {
  document: 'ngcc-kem20-20260630',
  location: 'Table 3, printed page 9 / PDF page 10; delta definitions in §2.1',
  profile: 'Frost-128',
  n: 512, m: 512, ellR: 8, ellS: 8, q: 32768, bMsg: 2,
  etaS: 2, etaR: 2, tPk: 10, tU: 10, tV: 5,
  deltaPk: 32, deltaU: 32, deltaV: 1024,
  pk: 5152, ct: 5192, sk: 6736, ss: 16,
  matzov: 131.85, coreClassical: 107.75, coreQuantum: 98.58, log2FailureBound: -169.44,
};

/** Literal finite-uniform moments, evaluated independently from each PDF's formula. */
export const QUANTIZATION_REFERENCE = {
  'eprint-2026-2136-20260924': [
    { delta: 64, minimum: -31, maximum: 32, mean: 0.5, variance: 341.25, secondMoment: 341.5 },
    { delta: 256, minimum: -127, maximum: 128, mean: 0.5, variance: 5461.25, secondMoment: 5461.5 },
  ],
  'ngcc-kem20-20260630': [
    { delta: 32, minimum: -15, maximum: 16, mean: 0.5, variance: 85.25, secondMoment: 85.5 },
    { delta: 1024, minimum: -511, maximum: 512, mean: 0.5, variance: 87381.25, secondMoment: 87381.5 },
  ],
} as const;

/** All three rows belong to the ePrint comparison, not the NGCC submission. */
export const AUTHOR_REPORTED_SIZES = [
  { document: 'eprint-2026-2136-20260924', profile: 'Frost-128', pk: 5792, ct: 5856, total: 11648 },
  { document: 'eprint-2026-2136-20260924', profile: 'FrodoKEM-640', pk: 9616, ct: 9752, total: 19368 },
  { document: 'eprint-2026-2136-20260924', profile: 'SCloud+-128', pk: 7200, ct: 5456, total: 12656 },
] as const;

export const AUTHOR_REPORTED_REDUCTIONS = {
  document: 'eprint-2026-2136-20260924',
  location: 'Abstract and §6.2; size rows in Tables 1 and 3',
  frodoPercentApprox: 40,
  scloudPercentApprox: 8,
} as const;

export const AUTHOR_REPORTED_SIZE_NOTE = 'Authors’ reported figures from the ePrint tables. The FrodoKEM-640 comparison includes a 9,752-byte ciphertext; the existing live eFrodoKEM-640-AES demo uses the 9,720-byte ephemeral format. These are different variants.';

const reportUrl = 'https://ngcc.dev/reports/kem-20.html';
export const FROST_FINDINGS = [
  {
    id: 'kem-20-1', severity: 'High', status: 'Confirmed', date: '2026-10-04', scope: 'implementation',
    summary: 'Failed matrix allocation lets reference keygen succeed with a public key for S=0, exposing encapsulated secrets.',
    credit: 'Yamin Liu, with AI assistance',
    url: `${reportUrl}#kem-20-1-fail-open-key-generation-creates-publicly-decapsulatable-keys`,
  },
  {
    id: 'kem-20-2', severity: 'Low', status: 'Confirmed', date: '2026-11-15', scope: 'side-channel',
    summary: 'Secret-sign branches permit local observation of coefficient signs; no timing channel or key recovery was demonstrated.',
    credit: 'Markku-Juhani O. Saarinen; lattice-cost estimates by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance',
    url: `${reportUrl}#kem-20-2-decapsulation-branches-on-the-sign-bit-of-every-secret-coefficient`,
  },
  {
    id: 'kem-20-3', severity: 'Medium', status: 'Confirmed', date: '2026-11-16', scope: 'implementation',
    summary: 'XOF allocation failure can return success with a ciphertext-derived or zero secret. Reclassified from High on 2026-11-23.',
    credit: 'LK-PQC-Hunter using LKQ PQC Hunter; recovery witness by Markku-Juhani O. Saarinen, with AI assistance',
    url: `${reportUrl}#kem-20-3-a-failed-xof-makes-the-encapsulated-key-computable-from-the-ciphertext`,
  },
  {
    id: 'kem-20-4', severity: 'Low', status: 'Confirmed', date: '2026-12-05', scope: 'implementation',
    summary: 'Column-major S, R, U and V conflict with specified row-major order, breaking interoperability; no security consequence reported.',
    credit: 'Bhabani Sankar Das, with AI assistance',
    url: `${reportUrl}#kem-20-4-s-r-u-and-v-are-filled-and-serialised-column-by-column-against-the-specified-row-major-order`,
  },
  {
    id: 'kem-20-5', severity: 'Low', status: 'Confirmed', date: '2026-12-06', scope: 'side-channel',
    summary: 'Clang 21.1.8 with -O3 and -flto introduces E8 branches exposing a message bit per block in six optimized sets.',
    credit: 'Bhabani Sankar Das, with AI assistance',
    url: `${reportUrl}#kem-20-5-with-clang-the-e8-decoder-branches-on-one-decrypted-message-bit-per-block`,
  },
  {
    id: 'kem-20-6', severity: 'Low', status: 'Confirmed', date: '2026-12-06', scope: 'implementation',
    summary: 'Invalid pointer aliasing under GCC 15.2 with LTO produces mismatched optimized keys; no disclosure demonstrated.',
    credit: 'Markku-Juhani O. Saarinen, with AI assistance',
    url: `${reportUrl}#kem-20-6-optimized-key-generation-copies-e_zero-through-uint32_t-pointers-and-gcc-builds-with-the-makefile-flags-derive-mismatched-keys`,
  },
  {
    id: 'kem-20-7', severity: 'Low', status: 'Confirmed', date: '2026-12-07', scope: 'implementation',
    summary: 'Shared reference AES state corrupts concurrent operations; honest key agreement fails, without demonstrated key or plaintext disclosure.',
    credit: 'Bhabani Sankar Das, with AI assistance',
    url: `${reportUrl}#kem-20-7-the-reference-aes-expansion-of-a-keeps-its-block-pointer-in-a-file-scope-variable-so-concurrent-calls-use-a-wrong-a`,
  },
] as const;
