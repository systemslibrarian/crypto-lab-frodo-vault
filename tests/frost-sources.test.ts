import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  AUTHOR_REPORTED_REDUCTIONS,
  AUTHOR_REPORTED_SIZES,
  EPRINT_FROST128,
  FROST_DOCUMENTS,
  FROST_FINDINGS,
  NGCC_FROST128,
  QUANTIZATION_REFERENCE,
} from '../src/frost/sources';
import reading from '../src/reading.json';
import doiVerification from '../docs/doi-verification.json';
import { READING_ANCHORS, anchorReadingEntries } from '../src/reading-anchors';

// Independent expected literals, transcribed from the identified PDF and checked
// before implementation. Each test belongs to ONE source document. These are
// source-fact checks, never author KATs or generated answers from the toy model.
describe('source:eprint-2026-2136-20260924', () => {
  it('test_eprint_frost128_table2_parameters', () => {
    expect(EPRINT_FROST128).toMatchObject({
      document: 'eprint-2026-2136-20260924', profile: 'Frost-128',
      n: 576, m: 576, ellR: 8, ellS: 8, q: 65536, bMsg: 2,
      etaS: 3, etaR: 3, tPk: 10, tU: 10, tV: 8,
      deltaPk: 64, deltaU: 64, deltaV: 256,
      pk: 5792, ct: 5856, sk: 7584,
      coreClassical: 128.56, coreQuantum: 116.93, log2FailureBound: -143.45,
    });
  });

  it('test_eprint_proposition1_nonzero_mean_and_exact_moments', () => {
    // Prop. 1: support -delta/2+1 ... delta/2; E[e]=1/2;
    // Var(e)=(delta²-1)/12; E[e²]=(delta²+2)/12. Values evaluated on paper.
    expect(QUANTIZATION_REFERENCE['eprint-2026-2136-20260924']).toEqual([
      { delta: 64, minimum: -31, maximum: 32, mean: 0.5, variance: 341.25, secondMoment: 341.5 },
      { delta: 256, minimum: -127, maximum: 128, mean: 0.5, variance: 5461.25, secondMoment: 5461.5 },
    ]);
  });

  it('test_eprint_tables1_and3_authors_reported_sizes', () => {
    expect(AUTHOR_REPORTED_SIZES).toEqual([
      { document: 'eprint-2026-2136-20260924', profile: 'Frost-128', pk: 5792, ct: 5856, total: 11648 },
      { document: 'eprint-2026-2136-20260924', profile: 'FrodoKEM-640', pk: 9616, ct: 9752, total: 19368 },
      { document: 'eprint-2026-2136-20260924', profile: 'SCloud+-128', pk: 7200, ct: 5456, total: 12656 },
    ]);
  });

  it('test_eprint_abstract_approximate_size_claims', () => {
    expect(AUTHOR_REPORTED_REDUCTIONS).toMatchObject({
      document: 'eprint-2026-2136-20260924', frodoPercentApprox: 40, scloudPercentApprox: 8,
    });
  });

  it('test_eprint_version_and_pdf_identity', () => {
    expect(FROST_DOCUMENTS['eprint-2026-2136-20260924']).toMatchObject({
      date: '2026-09-24', preservedPdfDate: '2026-09-24', submittedDate: '2026-09-21', doi: null, pages: 18,
      sha256: 'a68820ff578b0d688387ff9909d94e75fc2d72b7224d22e3ee6ec5135be55892',
      pinnedPdfUrl: 'https://opencryptology.org/2026/2136/versions/20260924T034601Z.pdf',
    });
  });
});

describe('source:ngcc-kem20-20260630', () => {
  it('test_ngcc_frost128_table3_parameters', () => {
    expect(NGCC_FROST128).toMatchObject({
      document: 'ngcc-kem20-20260630', profile: 'Frost-128',
      n: 512, m: 512, ellR: 8, ellS: 8, q: 32768, bMsg: 2,
      etaS: 2, etaR: 2, tPk: 10, tU: 10, tV: 5,
      deltaPk: 32, deltaU: 32, deltaV: 1024,
      pk: 5152, ct: 5192, sk: 6736, ss: 16,
      matzov: 131.85, coreClassical: 107.75, coreQuantum: 98.58, log2FailureBound: -169.44,
    });
  });

  it('test_ngcc_section62_delta32_is_not_the_v_step', () => {
    // Section 6.2 and Table 3. 85.25 belongs to pk/U, not V.
    expect(QUANTIZATION_REFERENCE['ngcc-kem20-20260630']).toEqual([
      { delta: 32, minimum: -15, maximum: 16, mean: 0.5, variance: 85.25, secondMoment: 85.5 },
      { delta: 1024, minimum: -511, maximum: 512, mean: 0.5, variance: 87381.25, secondMoment: 87381.5 },
    ]);
  });

  it('test_ngcc_cover_date_and_pdf_identity', () => {
    expect(FROST_DOCUMENTS['ngcc-kem20-20260630']).toMatchObject({
      date: '2026-06-30', doi: null, pages: 33,
      sha256: '2dec9ef65180e7fbbaa90315124fe8dc055dffa34b86e45c33c2782bbd7ca020',
      pinnedPdfUrl: 'https://cdn.jsdelivr.net/gh/ngcc-dev/ngcc-harness@dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf',
    });
  });
});

describe('source:scloud-ssr2024', () => {
  it('test_scloud_crossref_publication_metadata', () => {
    const entry = reading.find((source) => source.anchor === 'frost-reading-scloud-ssr2024');
    expect(entry?.doi).toBe('10.1007/978-3-031-87541-0_7');
    expect(doiVerification.records.find((record) => record.doi === entry?.doi)).toMatchObject({
      authors: ['Anyu Wang', 'Zhongxiang Zheng', 'Chunhuan Zhao', 'Zhiyuan Qiu', 'Guang Zeng', 'Ye Yuan', 'Changchun Mu', 'Xiaoyun Wang'],
      title: 'Scloud+: An Efficient LWE-Based KEM Without Ring/Module Structure',
      year: 2025, pages: '147–174', date: '2025-04-10',
      doi: '10.1007/978-3-031-87541-0_7', url: 'https://doi.org/10.1007/978-3-031-87541-0_7',
      crossrefCheckedAt: '2026-12-12',
    });
  });
});

describe('source:ngcc-report-20261212', () => {
  it('test_live_ngcc_finding_snapshot_includes_later_findings_and_updated_severity', () => {
    expect(FROST_FINDINGS.map(({ id, severity, status, date }) => ({ id, severity, status, date }))).toEqual([
      { id: 'kem-20-1', severity: 'High', status: 'Confirmed', date: '2026-10-04' },
      { id: 'kem-20-2', severity: 'Low', status: 'Confirmed', date: '2026-11-15' },
      { id: 'kem-20-3', severity: 'Medium', status: 'Confirmed', date: '2026-11-16' },
      { id: 'kem-20-4', severity: 'Low', status: 'Confirmed', date: '2026-12-05' },
      { id: 'kem-20-5', severity: 'Low', status: 'Confirmed', date: '2026-12-06' },
      { id: 'kem-20-6', severity: 'Low', status: 'Confirmed', date: '2026-12-06' },
      { id: 'kem-20-7', severity: 'Low', status: 'Confirmed', date: '2026-12-07' },
    ]);
  });
});

describe('Further reading anchors', () => {
  it('every #frost-reading link in the exhibits names one entry of src/reading.json', () => {
    expect(new Set(READING_ANCHORS).size).toBe(reading.length);
    const source = ['src/main.ts', 'src/frost/ui.ts', 'src/frost/conformance/ui.ts'].map((path) => readFileSync(path, 'utf8')).join('\n');
    const targets = [...source.matchAll(/href="#(frost-reading-[^"]+)"/g)].map((match) => match[1]);
    expect(targets.length).toBeGreaterThan(0);
    for (const target of targets) expect(READING_ANCHORS).toContain(target);
    // The generated page list is in the same order as the records the anchors come from.
    const list = readFileSync('index.html', 'utf8').split('<section id="further-reading"')[1].split('</section>')[0];
    const labels = [...list.matchAll(/<li><strong>(.*?)\.<\/strong>/g)].map((match) => match[1]);
    expect(labels).toEqual(reading.map((entry) => entry.label));
    const items = labels.map(() => ({ id: '' }));
    anchorReadingEntries(items);
    expect(items[0].id).toBe('frost-reading-eprint');
  });
});
