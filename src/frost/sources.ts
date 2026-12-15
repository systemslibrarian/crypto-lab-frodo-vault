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

export type FrostReadingSource = {
  id: string;
  label: string;
  authors: readonly string[];
  title: string;
  venue: string;
  year: number;
  pages: string;
  doi: string | null;
  url: string;
  version: string;
  date: string;
  crossrefCheckedAt: string | null;
  catalogPaperId: string | null;
  catalogCheckedAt?: string;
  catalogEditionNote?: string;
  relatedCatalogPaperIds?: readonly string[];
  supportedExhibits: readonly { id: string; whatToLookFor: string }[];
  citation: string;
};

/** Bibliography for rendering, including existing Frodo references. No invented catalog IDs. */
export const FROST_SOURCES: readonly FrostReadingSource[] = [
  {
    id: 'eprint-2026-2136-20260924', label: 'MAMBA-Frost ePrint (default)',
    authors: FROST_DOCUMENTS['eprint-2026-2136-20260924'].authors,
    title: FROST_DOCUMENTS['eprint-2026-2136-20260924'].title,
    venue: 'IACR Cryptology ePrint Archive, Report 2026/2136 (preprint)', year: 2026, pages: 'PDF pp. 1–18',
    doi: null, url: FROST_DOCUMENTS['eprint-2026-2136-20260924'].canonical,
    version: FROST_DOCUMENTS['eprint-2026-2136-20260924'].version, date: '2026-09-24',
    crossrefCheckedAt: null, catalogPaperId: 'CL4671', catalogCheckedAt: '2026-12-15',
    catalogEditionNote: 'Saved 18-page ePrint read. The 609,953-byte Drive download was re-hashed on 2026-12-15 and its SHA-256 matches the pinned PDF.',
    supportedExhibits: [
      { id: 'frost-error-panel', whatToLookFor: 'Proposition 1 fixes the quantization-error endpoints and nonzero mean; Theorem 1 explains public dithering.' },
      { id: 'frost-pke', whatToLookFor: 'Section 4 reconstructs each quantized matrix by subtracting its dither and derives the total decryption error.' },
      { id: 'frost-e8', whatToLookFor: '§4.2 (Eqs. 18–20) supplies the quotient code and two-coset decoder, Appendix B.5 its integer constant-time form, and Appendix A the bit-to-codeword label map.' },
      { id: 'frost-sizes', whatToLookFor: 'Table 2 owns the default Frost-128 profile; Tables 1 and 3 own all displayed comparison sizes.' },
    ],
    citation: 'Shanxiang Lyu, Ke Ma, and Junzuo Lai. MAMBA-Frost: A Lattice KEM from Learning With Quantization. IACR Cryptology ePrint Archive, Report 2026/2136, preprint submitted September 21, 2026; Open Cryptology preserved PDF version September 24, 2026, PDF pp. 1–18. No printed revision number or date. No DOI.',
  },
  {
    id: 'ngcc-kem20-20260630', label: 'MAMBA-Frost NGCC submission (different parameters)',
    authors: FROST_DOCUMENTS['ngcc-kem20-20260630'].authors,
    title: FROST_DOCUMENTS['ngcc-kem20-20260630'].title,
    venue: 'NGCC/NICCS Round-1 KEM submission, candidate kem-20', year: 2026, pages: '33 PDF pages',
    doi: null, url: FROST_DOCUMENTS['ngcc-kem20-20260630'].canonical,
    version: FROST_DOCUMENTS['ngcc-kem20-20260630'].version, date: '2026-06-30',
    crossrefCheckedAt: null, catalogPaperId: null, catalogCheckedAt: '2026-12-12',
    catalogEditionNote: 'Exact title, filename and bounded catalog-title searches verified no matching saved edition. The distinct 33-page public pinned PDF was read; this is not a global absence claim.',
    supportedExhibits: [
      { id: 'frost-error-panel', whatToLookFor: 'Table 3 gives delta_pk = delta_u = 32, but delta_v = 1024; section 6.2 retains the mean of one half.' },
      { id: 'frost-honesty', whatToLookFor: 'Sections 3 and 4 distinguish five default profiles, compact-ciphertext variants, and ten submitted KAT instances.' },
    ],
    citation: 'Shanxiang Lyu, Ke Ma, Junzuo Lai, Zheng Qin, and Ming Li. MAMBA-Frost: Specification for a Key Encapsulation Mechanism from Learning with Quantization. NGCC/NICCS Round-1 KEM submission, candidate kem-20, June 30, 2026, 33 PDF pages; no numbered revision. No DOI.',
  },
  {
    id: 'frodo-proposal-20250929', label: 'FrodoKEM error sampler and variants',
    authors: ['FrodoKEM project'], title: 'FrodoKEM: Learning With Errors Key Encapsulation',
    venue: 'Preliminary Standardization Proposal', year: 2025, pages: '§7.5, §9.6 and Annex A',
    doi: null, url: 'https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf',
    version: 'Revision 2025-09-29; original proposal dated 2023-03-14', date: '2025-09-29',
    crossrefCheckedAt: null, catalogPaperId: null, catalogCheckedAt: '2026-12-12',
    relatedCatalogPaperIds: ['CL197'],
    catalogEditionNote: 'Exact proposal edition not verified in the catalog. CL197 is the separate 2025 CiC construction article, read for sampler and variant context; its ID is not assigned to this proposal.',
    supportedExhibits: [
      { id: 'panel-errors', whatToLookFor: 'Section 7.5 and Table A.4 supply the existing sampled-error histogram’s threshold tables.' },
      { id: 'frost-sizes', whatToLookFor: 'Section 9.6 and Annex A distinguish standard FrodoKEM from the ephemeral variant used by the live demo.' },
    ],
    citation: 'FrodoKEM project. FrodoKEM: Learning With Errors Key Encapsulation. Preliminary Standardization Proposal, revision September 29, 2025 (original March 14, 2023), §7.5, §9.6 and Annex A. No DOI.',
  },
  {
    id: 'frodo-ccs2016', label: 'Original Frodo paper (existing reference)',
    authors: ['Joppe Bos', 'Craig Costello', 'Leo Ducas', 'Ilya Mironov', 'Michael Naehrig', 'Valeria Nikolaenko', 'Ananth Raghunathan', 'Douglas Stebila'],
    title: 'Frodo: Take off the Ring! Practical, Quantum-Secure Key Exchange from LWE',
    venue: 'Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security', year: 2016, pages: '1006–1018',
    doi: '10.1145/2976749.2978425', url: 'https://doi.org/10.1145/2976749.2978425',
    version: 'ACM CCS 2016 publication', date: '2016-10-24',
    crossrefCheckedAt: '2026-12-12', catalogPaperId: 'EP2016-0659', catalogCheckedAt: '2026-12-12',
    catalogEditionNote: 'Saved copy is the 26-page full version dated 2017-02-23, whose first-page notice identifies the 2016 proceedings DOI and updated Tables 1–4. The retained 2016 citation and this saved edition are distinct.',
    supportedExhibits: [
      { id: 'panel-lwe', whatToLookFor: 'The original unstructured-LWE construction supplies the background for comparing sampled errors with quantization errors.' },
    ],
    citation: 'Joppe Bos, Craig Costello, Leo Ducas, Ilya Mironov, Michael Naehrig, Valeria Nikolaenko, Ananth Raghunathan, and Douglas Stebila. Frodo: Take off the Ring! Practical, Quantum-Secure Key Exchange from LWE. Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 1006–1018.',
  },
  {
    id: 'scloud-ssr2024', label: 'Scloud+ and BW32 message coding',
    authors: ['Anyu Wang', 'Zhongxiang Zheng', 'Chunhuan Zhao', 'Zhiyuan Qiu', 'Guang Zeng', 'Ye Yuan', 'Changchun Mu', 'Xiaoyun Wang'],
    title: 'Scloud+: An Efficient LWE-Based KEM Without Ring/Module Structure',
    venue: 'Security Standardisation Research (SSR 2024), LNCS 15559, Springer', year: 2025, pages: '147–174',
    doi: '10.1007/978-3-031-87541-0_7', url: 'https://doi.org/10.1007/978-3-031-87541-0_7',
    version: 'SSR 2024 proceedings; published online 2025-04-10', date: '2025-04-10',
    crossrefCheckedAt: '2026-12-12', catalogPaperId: 'CL9065', catalogCheckedAt: '2026-12-12',
    catalogEditionNote: 'Saved 29-page manuscript, abstract and §3 BW32 coding read. Catalog explicitly associates it with the proceedings DOI; manuscript pagination differs from the 2025 published chapter.',
    supportedExhibits: [
      { id: 'frost-e8', whatToLookFor: 'The authors use BW32 lattice coding for noise control; compare that idea with the E8 block shown here.' },
      { id: 'frost-sizes', whatToLookFor: 'This is the Scloud+ design reference. The comparison sizes and approximately 8% claim belong exclusively to the Frost ePrint tables and abstract.' },
    ],
    citation: 'Anyu Wang, Zhongxiang Zheng, Chunhuan Zhao, Zhiyuan Qiu, Guang Zeng, Ye Yuan, Changchun Mu, and Xiaoyun Wang. Scloud+: An Efficient LWE-Based KEM Without Ring/Module Structure. Security Standardisation Research (SSR 2024), LNCS 15559, Springer, 2025, pp. 147–174. Published online April 10, 2025.',
  },
  {
    id: 'ngcc-report-20261212', label: 'Independent implementation findings',
    authors: ['Contributors credited in each finding; site maintained by Markku-Juhani O. Saarinen'],
    title: 'MAMBA-Frost (kem-20): implementation and side-channel findings',
    venue: 'ngcc.dev independent report', year: 2026, pages: 'Web report, findings kem-20-1 through kem-20-7',
    doi: null, url: reportUrl, version: 'Live page checked 2026-12-14', date: '2026-12-14',
    crossrefCheckedAt: null, catalogPaperId: null,
    supportedExhibits: [
      { id: 'frost-honesty', whatToLookFor: 'Read each finding’s scope, status, date and limits; implementation faults are distinct from a break of the hardness assumption.' },
      { id: 'frost-pke', whatToLookFor: 'Findings kem-20-1 and kem-20-3 motivate throwing on failed dependencies in the toy model.' },
    ],
    citation: 'Contributors credited individually in the findings; site maintained by Markku-Juhani O. Saarinen. MAMBA-Frost (kem-20): implementation and side-channel findings. ngcc.dev, findings kem-20-1 through kem-20-7, live page checked December 14, 2026. No DOI.',
  },
  {
    id: 'ngcc-constant-time-20261212', label: 'Independent compiled-code review',
    authors: ['ngcc.dev contributors'], title: 'Constant-time review: MAMBA-Frost',
    venue: 'ngcc.dev independent review', year: 2026, pages: 'Web review',
    doi: null, url: 'https://ngcc.dev/constant-time/kem-20.html',
    version: 'Live page checked 2026-12-14; E8 compiled-code update 2026-12-06', date: '2026-12-14',
    crossrefCheckedAt: null, catalogPaperId: null,
    supportedExhibits: [
      { id: 'frost-honesty', whatToLookFor: 'The E8 selection can acquire branches after compilation; JavaScript correctness is not a constant-time claim.' },
    ],
    citation: 'ngcc.dev contributors. Constant-time review: MAMBA-Frost. ngcc.dev, compiled-code update December 6, 2026; live page checked December 14, 2026. No DOI.',
  },
  {
    id: 'nike-cryptanalysis-2026-2232', label: 'Sibling candidate MAMBA-NIKE: static-key recovery',
    authors: ['Zhenyu Xiong', 'Mingsheng Wang'], title: 'Cryptanalysis of the ICCS NGCC Round-1 Public-Key Candidates',
    venue: 'IACR Cryptology ePrint Archive, Report 2026/2232 (preprint)', year: 2026, pages: '§6, MAMBA-NIKE: static-key recovery from reconciliation',
    doi: null, url: 'https://eprint.iacr.org/2026/2232',
    version: 'Received 2026-09-27; last of three revisions 2026-10-01', date: '2026-10-01',
    crossrefCheckedAt: null, catalogPaperId: 'CL6033', catalogCheckedAt: '2026-12-15',
    catalogEditionNote: 'Catalog PDF §6 read for the MAMBA-NIKE result: 30/30 MAMBA-NIKE-128 and 5/5 MAMBA-NIKE-384 static keys in about 71 non-adaptive queries using the −DSTATISTICAL_TEST build; the deployed hashed-key API is analysed separately.',
    supportedExhibits: [
      { id: 'frost-honesty', whatToLookFor: 'Section 6 shows a key-reuse reaction attack on the Ring-LWQ sibling MAMBA-NIKE: its passive theorem stands, and the stated remedy is a chosen-ciphertext transform, which Frost’s KEM already applies.' },
    ],
    citation: 'Zhenyu Xiong and Mingsheng Wang. Cryptanalysis of the ICCS NGCC Round-1 Public-Key Candidates. IACR Cryptology ePrint Archive, Report 2026/2232, preprint received September 27, 2026; last revised October 1, 2026; §6. No DOI.',
  },
  {
    id: 'ngcc-round1-report-2026-3132', label: 'NGCC Round 1 independent report',
    authors: ['Markku-Juhani O. Saarinen', 'Jintai Ding'], title: 'NGCC Round 1: Independent Report on The First Two Months of public evaluation in the Next Generation Commercial Cryptographic (NGCC) algorithms program',
    venue: 'IACR Cryptology ePrint Archive, Report 2026/3132 (preprint)', year: 2026, pages: 'Report and per-finding evidence status',
    doi: null, url: 'https://eprint.iacr.org/2026/3132',
    version: 'Received 2026-11-30; last of three revisions 2026-12-04', date: '2026-12-04',
    crossrefCheckedAt: null, catalogPaperId: null,
    supportedExhibits: [
      { id: 'frost-honesty', whatToLookFor: 'The round-wide report collects findings from 21 September to 20 November 2026 and separates design findings from implementation errors.' },
    ],
    citation: 'Markku-Juhani O. Saarinen and Jintai Ding. NGCC Round 1: Independent Report on The First Two Months of public evaluation in the Next Generation Commercial Cryptographic (NGCC) algorithms program. IACR Cryptology ePrint Archive, Report 2026/3132, preprint received November 30, 2026; last revised December 4, 2026. No DOI.',
  },
  {
    id: 'lwq-2026-2613', label: 'Independent LWQ research and its limits',
    authors: ['Ziwei Hong', 'Zhongqiu Fang'], title: 'Learning with Quantization and Worst Case Lattice Problems',
    venue: 'IACR Cryptology ePrint Archive, Report 2026/2613 (preprint)', year: 2026, pages: 'Abstract and stated reduction scope',
    doi: null, url: 'https://eprint.iacr.org/2026/2613',
    version: 'Open Cryptology preserved version 2026-11-11', date: '2026-11-11',
    crossrefCheckedAt: null, catalogPaperId: 'CL5333', catalogCheckedAt: '2026-12-12',
    catalogEditionNote: 'Saved 35-page ePrint abstract and §1.1 read for the existence and stated limits of independent analysis; no complete proof review is claimed.',
    supportedExhibits: [
      { id: 'frost-honesty', whatToLookFor: 'Independent LWQ work exists, but its stated scope does not validate hardness at the concrete MAMBA parameters.' },
    ],
    citation: 'Ziwei Hong and Zhongqiu Fang. Learning with Quantization and Worst Case Lattice Problems. IACR Cryptology ePrint Archive, Report 2026/2613, preprint submitted October 23, 2026; Open Cryptology preserved version November 11, 2026; abstract and stated reduction scope. No DOI.',
  },
];
