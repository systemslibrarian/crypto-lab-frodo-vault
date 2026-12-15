import { deriveDelta, errorLaw, quantize, multiply, transpose, runToyRoundTrip, toyKeygen, toyEncaps, toyDecaps, TOY_PARAMS, ToyFailure, WEBCRYPTO_TOY_DEPENDENCIES, type Matrix, type ToyRoundTrip, type ToyTrace } from './model';
import { compareDecoders } from './e8';
import {
  AUTHOR_REPORTED_SIZES, EPRINT_FROST128, NGCC_FROST128,
  FROST_FINDINGS, FROST_SOURCES, type FrostDocumentId,
} from './sources';

const EPRINT: FrostDocumentId = 'eprint-2026-2136-20260924';
const NGCC: FrostDocumentId = 'ngcc-kem20-20260630';
const escape = (value: unknown): string => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
const fmt = (n: number): string => n.toLocaleString('en-US', { maximumFractionDigits: 4 });

const view = {
  document: EPRINT as FrostDocumentId,
  component: 'pk' as 'pk' | 'v',
  matrixEntry: 7,
  dither: 17,
  removeDither: false,
};

function currentQuantizer() {
  const parameters = view.document === EPRINT ? EPRINT_FROST128 : NGCC_FROST128;
  const width = view.component === 'pk' ? parameters.tPk : parameters.tV;
  const delta = deriveDelta(parameters.q, width);
  const x = 2 * view.matrixEntry + 46;
  return { parameters, delta, x };
}

function histogram(bins: Array<{ error: number; count: number }>, delta: number): string {
  const maxCount = Math.max(1, ...bins.map(b => b.count));
  const width = 420 / delta;
  return `<svg id="frost-error-plot" class="frost-chart" viewBox="0 0 480 180" role="img" aria-labelledby="frost-hist-title frost-hist-desc">
    <title id="frost-hist-title">Computed quantization error histogram</title>
    <desc id="frost-hist-desc">${view.removeDither ? 'Without dither, every repeat of this input has the same error.' : `Every one of ${delta} public dither residues is enumerated once. Each error in the stated interval occurs once.`}</desc>
    <path d="M40 12V145H465" class="frost-axis"/>
    ${bins.map(bin => `<rect x="${40 + (bin.error + delta / 2 - 1) * width}" y="${145 - bin.count / maxCount * 120}" width="${Math.max(width * .82, .2)}" height="${bin.count / maxCount * 120}" class="frost-bar"><title>Error ${bin.error}: ${bin.count} of ${delta}</title></rect>`).join('')}
    <text x="40" y="164">${-delta / 2 + 1}</text><text x="245" y="164" text-anchor="middle">error e</text><text x="465" y="164" text-anchor="end">${delta / 2}</text>
    <text x="34" y="23" text-anchor="end">${maxCount}</text>
  </svg>`;
}

function inputErrorPlot(delta: number, q: number): string {
  const pairs: Array<[number, number]> = [];
  if (view.removeDither) {
    for (let x = 0; x <= delta * 2; x++) pairs.push([x, quantize(x, 0, delta, q).error]);
  } else {
    // Computed pairs, never a decorative noise cloud. The histogram above is exhaustive.
    for (let i = 0; i <= 16; i++) {
      const x = Math.floor(i * delta / 8);
      for (let j = 0; j < Math.min(delta, 32); j++) {
        const d = Math.floor(j * delta / Math.min(delta, 32));
        pairs.push([x, quantize(x, d, delta, q).error]);
      }
    }
  }
  return `<svg id="frost-error-scatter" class="frost-chart" viewBox="0 0 480 180" role="img" aria-labelledby="frost-scatter-title frost-scatter-desc">
    <title id="frost-scatter-title">Error versus quantizer input</title>
    <desc id="frost-scatter-desc">${view.removeDither ? 'One deterministic error for each input; the sawtooth repeats every delta inputs.' : 'Several public dithers give different errors at the same input. Shown pairs are a sample of the exact calculation.'}</desc>
    <path d="M40 12V145H465" class="frost-axis"/>
    ${pairs.map(([x, e]) => `<circle cx="${40 + x / (delta * 2) * 420}" cy="${145 - (e + delta / 2) / delta * 130}" r="1.7" class="frost-dot"/>`).join('')}
    <text x="40" y="164">0</text><text x="245" y="164" text-anchor="middle">input x = A·s</text><text x="465" y="164" text-anchor="end">${delta * 2}</text>
    <text x="34" y="20" text-anchor="end">${delta / 2}</text><text x="34" y="144" text-anchor="end">${-delta / 2}</text>
  </svg>`;
}

export function renderFrostNoisePanel(): string {
  const { parameters, delta, x } = currentQuantizer();
  const d = view.removeDither ? 0 : Math.min(view.dither, delta - 1);
  const law = errorLaw(delta, x, !view.removeDither);
  const trace = quantize(x, d, delta, parameters.q);
  const theoreticalVariance = (delta * delta - 1) / 12;
  const docLabel = view.document === EPRINT ? 'ePrint · 2026-09-24' : 'NGCC spec · 2026-06-30';
  return `<div id="frost-error-panel" class="frost-noise">
    <h3>Frost: error produced by public quantization</h3>
    <p>Frodo samples an added error. Frost rounds a shifted value onto a grid, then subtracts the same public shift. The leftover rounding error supplies its noise; the secret matrices S and R still need secret randomness.</p>
    <div class="frost-controls">
      <label for="frost-source">Document / Frost-128 version</label>
      <select id="frost-source"><option value="${EPRINT}" ${view.document === EPRINT ? 'selected' : ''}>ePrint 2026/2136 · 2026-09-24 (default)</option><option value="${NGCC}" ${view.document === NGCC ? 'selected' : ''}>NGCC submission · 2026-06-30</option></select>
      <label for="frost-component">Quantized component</label>
      <select id="frost-component"><option value="pk" ${view.component === 'pk' ? 'selected' : ''}>Public key / U</option><option value="v" ${view.component === 'v' ? 'selected' : ''}>V</option></select>
      <div class="frost-control-pair"><label for="frost-input">A₀ in this illustrative row</label><input id="frost-input" type="number" min="0" max="1024" step="1" value="${view.matrixEntry}"></div>
      <div class="frost-control-pair"><label for="frost-dither">Inspect public dither d</label><input id="frost-dither" type="number" min="0" max="${delta - 1}" step="1" value="${Math.min(view.dither, delta - 1)}" ${view.removeDither ? 'disabled' : ''}></div>
      <label class="frost-toggle" for="frost-remove-dither"><input id="frost-remove-dither" type="checkbox" ${view.removeDither ? 'checked' : ''}> Remove dither — deliberately broken independence</label>
    </div>
    <ol class="frost-steps">
      <li><strong>Multiply.</strong> A = (${view.matrixEntry}, 11, 57), s = (2, −1, 1); <span id="frost-as">A·s = ${x}</span>.</li>
      <li><strong>Shift publicly.</strong> d ∈ {0,…,${delta - 1}}; shown d = ${d}; x + d = ${x + d}.</li>
      <li><strong>Quantize to Δℤ.</strong> Δ = q / 2<sup>t</sup> = ${delta}; Q(x+d) = ${trace.rounded}, using nearest integer with ties upward.</li>
      <li><strong>Compensate.</strong> Q(x+d) − d = ${trace.reconstructed}; <strong>e = Q(x+d) − (x+d) = ${trace.error}</strong>.</li>
    </ol>
    <p>Apply this coordinate by coordinate to A·s and public uniform d ∈ {0,…,Δ−1}<sup>m</sup>. ${view.removeDither ? `In this broken mode, repeat the fixed input ${delta} times with d = 0. No uniform dither is sampled or enumerated.` : `Below, enumerate all ${delta} equally likely dither residues at the fixed input; this is an exact finite histogram, not a Monte Carlo estimate.`}</p>
    ${histogram(law.bins, delta)}
    <div id="frost-error-stats" class="frost-result ${view.removeDither ? 'frost-warning' : ''}" role="status" aria-live="polite" data-source="${view.document}" data-claim="frost-error-law">
      <dl class="frost-metrics">
        <div><dt>Inputs enumerated</dt><dd data-frost-stat="samples">${law.samples.length}</dd></div>
        <div><dt>Computed mean</dt><dd data-frost-stat="mean">${fmt(law.mean)}</dd></div>
        <div><dt>Computed variance</dt><dd data-frost-stat="variance">${fmt(law.variance)}</dd></div>
        <div><dt>Minimum error</dt><dd data-frost-stat="minimum">${Math.min(...law.bins.filter(b => b.count > 0).map(b => b.error))}</dd></div>
        <div><dt>Maximum error</dt><dd data-frost-stat="maximum">${Math.max(...law.bins.filter(b => b.count > 0).map(b => b.error))}</dd></div>
      </dl>
      <p>${view.removeDither ? '⚠ Dither removed: repeated fixed input gives one error. The uniform-error theorem no longer applies.' : `✓ All ${delta} errors occur once. Computed mean = ½; computed variance = (Δ²−1)/12 = ${fmt(theoreticalVariance)}.`}</p>
    </div>
    <details><summary>Variance is not the second moment</summary><p>With independent uniform dither, the support is {−Δ/2+1,…,Δ/2} and the mean is ½, not zero. ${view.removeDither ? `Dither is removed here, so the repeated error has mean ${fmt(law.mean)} and variance 0 instead.` : 'Variance subtracts the nonzero mean before squaring.'} E[e²] = ${fmt(law.secondMoment)} for this computation. <a href="#frost-reading-eprint">ePrint Proposition 1</a>; <a href="#frost-reading-ngcc">NGCC §6.2</a>.</p></details>
    ${inputErrorPlot(delta, parameters.q)}
    <p class="frost-caption">${view.removeDither ? 'Every plotted input has exactly one error: without dither the error is a deterministic function of A·s.' : 'Selected computed input/dither pairs. At any fixed input, uniform public dither covers the same error interval.'}</p>
    <p class="frost-source-note">Active source: <strong>${docLabel}</strong>. ${view.document === NGCC ? 'Its Δ=32 and variance 85.25 apply only to pk/U; V uses Δ=1024 and variance 87,381.25.' : 'Its pk/U use Δ=64 and variance 341.25; V uses Δ=256 and variance 5,461.25.'} <a href="#frost-pke">Continue to the Frost round trip →</a></p>
  </div>`;
}

export function renderFrostStaticPanels(): string {
  const params = [EPRINT_FROST128, NGCC_FROST128];
  const rows: Array<[string, (p: typeof EPRINT_FROST128) => string]> = [
    ['n = m', p => fmt(p.n)], ['ℓᵣ, ℓₛ', p => `${p.ellR}, ${p.ellS}`],
    ['q', p => fmt(p.q)], ['ηₛ, ηᵣ (centered binomial)', p => `${p.etaS}, ${p.etaR}`],
    ['tₚₖ, tᵤ, tᵥ', p => `${p.tPk}, ${p.tU}, ${p.tV}`],
    ['Δₚₖ, Δᵤ, Δᵥ', p => `${p.deltaPk}, ${p.deltaU}, ${fmt(p.deltaV)}`],
    ['Public key (B)', p => fmt(p.pk)], ['Ciphertext (B)', p => fmt(p.ct)], ['Secret key (B)', p => fmt(p.sk)],
    ['MATZOV estimate (NGCC headline)', p => p.matzov === undefined ? 'not reported' : String(p.matzov)],
    ['Core-SVP classical / quantum', p => `${p.coreClassical} / ${p.coreQuantum}`],
    ['log₂ decryption-failure bound', p => String(p.log2FailureBound)],
  ];
  return `<article id="frost-sizes" class="card">
    <h2>Frost-128 sizes: two documents, two parameter sets</h2>
    <p><strong>The parameters differ between the two documents.</strong> This lab defaults to Lyu, Ma and Lai’s <a href="#frost-reading-eprint">ePrint 2026/2136, Open Cryptology preserved PDF version 2026-09-24</a> (submitted 2026-09-21). The earlier <a href="#frost-reading-ngcc">NGCC submission specification, cover date 2026-06-30</a>, has five authors and different parameters. Neither PDF prints a numbered revision.</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Frost-128 parameter versions"><table id="frost-version-table"><caption>Authors’ reported Frost-128 parameters; the toy uses a smaller matrix dimension</caption><thead><tr><th scope="col">Quantity</th><th scope="col">ePrint · 2026-09-24 (default)</th><th scope="col">NGCC · 2026-06-30</th></tr></thead><tbody>${rows.map(([label, value]) => `<tr><th scope="row">${label}</th>${params.map(p => `<td data-source="${p.document}">${value(p)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
    <p>The two documents use different estimator setups: the NGCC specification names MATZOV as its main estimate and Core-SVP as baselines, while the ePrint reports Core-SVP only. Compare each column with its own target rather than across columns.</p>
    <h3>Authors’ reported figures: ePrint Tables 1 and 3</h3>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Author-reported KEM byte comparison"><table id="frost-size-table"><caption>Public key, ciphertext and combined bytes in the Frost ePrint comparison</caption><thead><tr><th scope="col">Scheme</th><th scope="col">pk (B)</th><th scope="col">ct (B)</th><th scope="col">pk + ct (B)</th></tr></thead><tbody>${AUTHOR_REPORTED_SIZES.map(p => `<tr data-source="${p.document}"><th scope="row">${escape(p.profile)}</th><td>${fmt(p.pk)}</td><td>${fmt(p.ct)}</td><td>${fmt(p.total)}</td></tr>`).join('')}</tbody></table></div>
    <div class="frost-size-bars" role="img" aria-label="Combined bytes: Frost 11,648; FrodoKEM 19,368; SCloud plus 12,656">${AUTHOR_REPORTED_SIZES.map(p => `<div><span>${escape(p.profile)}</span><span class="frost-size-track"><span style="--w:${p.total / 19368 * 100}%"></span></span><strong>${fmt(p.total)} B</strong></div>`).join('')}</div>
    <p>The ePrint authors report <strong>about 40%</strong> less combined bandwidth than FrodoKEM-640 and <strong>about 8%</strong> less than SCloud+-128. The SCloud+-128 comparison here is attributed only to that ePrint. The table’s Frodo ciphertext is 9,752 B; this lab’s existing ephemeral eFrodoKEM-640 engine uses 9,720 B.</p>
    <p>No speed is inferred from this toy. Consult the authors’ AVX2 benchmark in ePrint §6.2 and Table 3 for their measured implementation results.</p>
  </article>
  <article id="frost-honesty" class="card">
    <h2>What this preprint and this toy do — and do not — establish</h2>
    <p>MAMBA-Frost is <strong>kem-20, a first-round KEM candidate</strong> in China’s NGCC/NICCS commercial post-quantum call. It is a preprint, <strong>not a standard</strong>. The Core-SVP estimates and LWQ-to-LWE theorem are the authors’ claims. These browser experiments do not validate production security.</p>
    <p>Independent implementation and parameter analysis now exists. Hong and Fang’s <a href="https://eprint.iacr.org/2026/2613">ePrint 2026/2613</a> studies interval-uniform errors but explicitly does not establish hardness at the concrete MAMBA parameters. This review identified no independent break of the LWQ hardness assumption; it does not claim that no independent analysis exists.</p>
    <p>The toy panels are a <strong>faithful toy model of a 2026 preprint — not conformance-tested</strong>: original mathematics at the ePrint parameters, with no KAT, wire-compatibility or constant-time claim. No code or vectors for the ePrint parameters have been published to check them against.</p>
    <p>Separately, the <a href="#frost-conformance">conformance panel</a> evaluates the NGCC submission’s own code (document B). Its port reproduced all 100 official KAT records, and 200 deployment-build records produced by the authors’ Native code. The authors’ signed statements let any interested party “freely use such implementations for evaluation purpose”; that is the use made here. No open-source licence is claimed, and the original vector files are not republished.</p>
    <h3>Live third-party findings, checked 2026-12-14</h3>
    <p>All entries below concern the submitted implementation or its compiled behavior. <strong>They are not breaks of the LWQ hardness assumption.</strong> “Confirmed” is the report’s status, not a claim that a fix has shipped.</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="MAMBA-Frost third-party findings"><table id="frost-findings"><caption><a href="https://ngcc.dev/reports/kem-20.html">ngcc.dev findings</a>, with its <a href="https://ngcc.dev/constant-time/kem-20.html">constant-time review</a></caption><thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Status</th><th scope="col">Date</th><th scope="col">Observed problem</th></tr></thead><tbody>${FROST_FINDINGS.map(f => `<tr><th scope="row"><a href="${escape(f.url)}">${escape(f.id)}</a></th><td>${escape(f.severity)}</td><td>${escape(f.status)}</td><td>${escape(f.date)}</td><td>${escape(f.summary)}<details><summary>Finding credit and scope</summary><p>${escape(f.credit)}. ${escape(f.scope)}</p></details></td></tr>`).join('')}</tbody></table></div>
    <p>Context from a sibling candidate: MAMBA-NIKE (kex-06), a Ring-LWQ key exchange from an overlapping author team, suffered active static-key recovery through its reconciliation step. <a href="#frost-reading-nike-cryptanalysis-2026-2232">Xiong and Wang (ePrint 2026/2232)</a> recovered 30/30 MAMBA-NIKE-128 static keys in about 71 queries, using the reference code’s test build that exposes the raw reconciliation output; ngcc.dev finding kex-06-2 reports full recovery through the deployed API from 213–666 session-key reveals. That is a key-reuse reaction attack, not a break of LWQ. Frost’s KEM uses a Fujisaki–Okamoto transform with implicit rejection, the standard defence against that class. See also the <a href="#frost-reading-ngcc-round1-report-2026-3132">NGCC Round 1 independent report</a>.</p>
    <p>Finding kem-20-3 was reclassified from High to Medium on 2026-11-23. The allocation/XOF cases motivate the toy’s fail-closed dependency checks; the E8 compiler finding also shows why JavaScript correctness is no constant-time guarantee.</p>
  </article>`;
}

export function renderFrostReading(): string {
  return `<section id="further-reading" class="references-section shell frost-reading" aria-labelledby="frost-reading-title"><h2 id="frost-reading-title">Further reading</h2><p>Read the sources behind the new quantization, decoding, size and implementation exhibits; each entry identifies its version and the part it supports.</p><ol class="reference-list">${FROST_SOURCES.map(s => `<li id="${s.id === EPRINT ? 'frost-reading-eprint' : s.id === NGCC ? 'frost-reading-ngcc' : 'frost-reading-' + escape(s.id)}"><p><strong>${escape(s.label)}.</strong> ${escape(s.citation)} ${s.doi ? `<a href="https://doi.org/${escape(s.doi)}">doi:${escape(s.doi)}</a>` : `<a href="${escape(s.url)}">${escape(s.url)}</a> <span>No DOI verified for this source.</span>`}</p><p>${s.supportedExhibits.map(e => `<a href="#${escape(e.id)}">${escape(e.id.replace('frost-', '').replace('-panel', ''))}</a>: ${escape(e.whatToLookFor)}`).join(' ')}</p></li>`).join('')}</ol></section>`;
}

export function attachFrostNoiseControls(root: HTMLElement, repaint: () => void): void {
  const update = (id: string, action: () => void) => {
    action();
    repaint();
    root.querySelector<HTMLElement>('#' + id)?.focus({ preventScroll: true });
  };
  root.querySelector<HTMLSelectElement>('#frost-source')?.addEventListener('change', event => update('frost-source', () => {
    view.document = (event.target as HTMLSelectElement).value === NGCC ? NGCC : EPRINT;
    view.dither = Math.min(view.dither, currentQuantizer().delta - 1);
  }));
  root.querySelector<HTMLSelectElement>('#frost-component')?.addEventListener('change', event => update('frost-component', () => {
    view.component = (event.target as HTMLSelectElement).value === 'v' ? 'v' : 'pk';
    view.dither = Math.min(view.dither, currentQuantizer().delta - 1);
  }));
  for (const id of ['frost-input', 'frost-dither']) root.querySelector<HTMLInputElement>('#' + id)?.addEventListener('change', event => update(id, () => {
    const element = event.target as HTMLInputElement;
    const value = Math.max(0, Math.min(id === 'frost-input' ? 1024 : currentQuantizer().delta - 1, Math.round(Number(element.value) || 0)));
    if (id === 'frost-input') view.matrixEntry = value; else view.dither = value;
  }));
  root.querySelector<HTMLInputElement>('#frost-remove-dither')?.addEventListener('change', event => update('frost-remove-dither', () => { view.removeDither = (event.target as HTMLInputElement).checked; }));
}

type PkeFault = 'none' | 'excess-noise' | 'hash' | 'hash-encaps' | 'hash-decaps';
const experiment = {
  message: 8192,
  fault: 'none' as PkeFault,
  generation: 0,
  verdict: 'idle' as 'idle' | 'pending' | 'pass' | 'fail' | 'retired',
  status: 'Run the toy to see every stage calculated from fresh random matrices.',
  result: null as ToyRoundTrip | null,
  trace: null as ToyTrace | null,
  noise: 10000,
  e8Result: null as ReturnType<typeof compareDecoders> | null,
  e8Status: 'Choose a noise amplitude, then run 512 paired blocks.',
  e8Seed: 0,
};

function matrixTable(label: string, matrix: Matrix, id?: string): string {
  return `<div class="table-wrap frost-matrix" ${id ? `id="${id}"` : ''} tabindex="0" role="region" aria-label="${escape(label)}"><table><caption>${escape(label)} (${matrix.length} × ${matrix[0].length})</caption><thead><tr><th scope="col">Row</th>${matrix[0].map((_, i) => `<th scope="col">${i}</th>`).join('')}</tr></thead><tbody>${matrix.map((row, i) => `<tr><th scope="row">${i}</th>${row.map(value => `<td>${value}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

function pkeTrace(trace: ToyTrace): string {
  const pkR = multiply(transpose(trace.errors.pk), trace.R);
  const sU = multiply(transpose(trace.S), trace.errors.u);
  const injected = trace.injectedNoise.some(value => value !== 0);
  return `<div class="frost-trace">
    <h3>Follow the first 8-dimensional message block</h3>
    <ol class="frost-steps">
      <li><strong>KeyGen.</strong> B = Q<sub>Δpk,Dpk</sub>(AS) / Δ<sub>pk</sub>. Reconstruct B̂ = Δ<sub>pk</sub>B − D<sub>pk</sub>.</li>
      <li><strong>Encrypt.</strong> U = Q<sub>Δu,Du</sub>(AᵀR) / Δ<sub>u</sub>; V = Q<sub>Δv,Dv</sub>(B̂ᵀR + Encode(M)) / Δ<sub>v</sub>.</li>
      <li><strong>Decrypt.</strong> Û = Δ<sub>u</sub>U − D<sub>u</sub>; V̂ = Δ<sub>v</sub>V − D<sub>v</sub>; <strong>W = V̂ − SᵀÛ</strong> (all modulo q). Decode each column of W.</li>
    </ol>
    <p class="frost-equation">E<sub>tot</sub> = E<sub>pk</sub>ᵀR − SᵀE<sub>u</sub> + E<sub>v</sub>${injected ? '; this deliberately broken run also adds the displayed injected noise.' : '.'}</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Toy error decomposition"><table id="frost-error-decomposition"><caption>Independently visible terms for column 0, reduced modulo q when comparing W</caption><thead><tr><th scope="col">Coordinate</th><th scope="col">EₚₖᵀR</th><th scope="col">−SᵀEᵤ</th><th scope="col">Eᵥ</th>${injected ? '<th scope="col">Injected</th>' : ''}<th scope="col">Total</th><th scope="col">W − Encode(M)</th></tr></thead><tbody>${trace.W.map((_, i) => `<tr><th scope="row">${i}</th><td>${pkR[i][0]}</td><td>${-sU[i][0]}</td><td>${trace.errors.v[i][0]}</td>${injected ? `<td>${trace.injectedNoise[i]}</td>` : ''}<td>${trace.errors.total[i][0]}</td><td>${trace.errors.actual[i][0]}</td></tr>`).join('')}</tbody></table></div>
    <div class="frost-margin"><span>Minimum E8 decision margin across all 8 blocks</span><strong id="frost-decode-margin">${fmt(trace.minMargin)}</strong><span>coefficient units; a positive value stays inside every decision facet.</span></div>
    <p id="frost-message-comparison">Sent first block: <strong>${trace.message}</strong>. Decoded first block: <strong>${trace.decodedMessage}</strong>. Each of the other seven message blocks is zero.</p>
    <p id="frost-negative-claim">This toy exposes its secret matrix and does not provide confidentiality.</p>
    ${matrixTable('Secret S — deliberately visible for learning', trace.S, 'frost-secret-matrix')}
    <details><summary>Inspect all computed matrices and public dithers</summary><div class="frost-matrix-grid">${([
      ['A', trace.A], ['AS', trace.AS], ['Dpk', trace.Dpk], ['B (compact)', trace.B], ['B̂ (reconstructed)', trace.Bhat], ['R', trace.R], ['AᵀR', trace.Atr], ['Du', trace.Du], ['Dv', trace.Dv], ['U (compact)', trace.U], ['V (compact)', trace.V], ['Û (reconstructed)', trace.Uhat], ['V̂ (reconstructed)', trace.Vhat], ['Encode(M)', trace.encode], ['W', trace.W],
    ] as Array<[string, Matrix]>).map(([label, matrix]) => matrixTable(label, matrix)).join('')}</div></details>
    <details><summary>What the margin and fail-closed checks mean</summary><p>The margin is min(α − |⟨e,r⟩|) over the E8 root directions, evaluated on this run’s actual error. This teaching monitor knows the sent message and secret matrices. It checks the quantization intervals, cancellation identity, decision margin and recovered message before returning a toy key. A real PKE recipient cannot use that known-message diagnostic; nearest-point decoding alone can return an incorrect valid codeword.</p><p>The seed expander here uses browser SHA-256 counter hashing, not the paper’s AES-128 matrix expansion or SHAKE128, and the toy key is derived from the message and the toy transcript. Failure of a required expansion throws. This does not implement ciphertext authentication or the full KEM.</p></details>
  </div>`;
}

function renderPkePanel(): string {
  return `<article class="card" id="frost-pke"><h2>Toy PKE: watch the main product cancel</h2>
    <p>Use the ePrint’s quantization widths and centered-binomial secret distribution in a small <strong>n = m = ${TOY_PARAMS.n}</strong> calculation, with ℓ = 8 and q = ${fmt(TOY_PARAMS.q)}. The published Frost-128 has n = m = 576; this small case has no production security claim.</p>
    <p>Q<sub>Δ,D</sub>(X) means coordinatewise rounding of X + D onto Δℤ. The ciphertext stores compact values; reconstruction must subtract the public dither.</p>
    <div class="controls frost-pke-controls"><label for="frost-message">First message block (0–65535)</label><input id="frost-message" type="number" required min="0" max="65535" step="1" value="${experiment.message}" ${experiment.verdict === 'pending' ? 'disabled' : ''}>
      <label for="frost-pke-fault">Experiment mode</label><select id="frost-pke-fault" ${experiment.verdict === 'pending' ? 'disabled' : ''}>${([
        ['none', 'Normal round trip'], ['excess-noise', 'Add excessive noise (deliberately broken)'], ['hash', 'Fail XOF/hash during KeyGen'], ['hash-encaps', 'Fail XOF/hash during encryption'], ['hash-decaps', 'Fail XOF/hash during decryption'],
      ] as Array<[PkeFault, string]>).map(([value, label]) => `<option value="${value}" ${experiment.fault === value ? 'selected' : ''}>${label}</option>`).join('')}</select>
      <button id="frost-run-pke" ${experiment.verdict === 'pending' ? 'disabled' : ''}>Run toy round trip</button>
    </div>
    <div id="frost-pke-result" class="frost-result ${experiment.verdict === 'fail' ? 'frost-warning' : ''}" role="status" aria-live="polite" data-verdict="${experiment.verdict}" data-claim="frost-pke-recovery"><strong>${experiment.verdict === 'pass' ? '✓ ' : experiment.verdict === 'fail' ? '⚠ ' : ''}${escape(experiment.status)}</strong></div>
    <p>The real KEM wraps its PKE in a Fujisaki–Okamoto transform with implicit rejection; that transform is not built here.</p>
    ${experiment.trace ? pkeTrace(experiment.trace) : '<p class="frost-placeholder">The run will show A·S → compact B → U and V → reconstructed Û and V̂ → W → Decode, followed by every term of the actual error.</p>'}
    <p class="frost-source-note"><a href="#frost-reading-eprint">ePrint Algorithms 1–3 and §4.3</a>. Small dimensions, visible secrets and a separate known-message monitor are explicit teaching adaptations.</p>
  </article>`;
}

function e8Results(result: ReturnType<typeof compareDecoders>): string {
  const example = result.example;
  const rate = (count: number) => (count / result.trials * 100).toFixed(2);
  return `<div id="frost-e8-result" class="frost-result" role="status" aria-live="polite" data-claim="frost-e8-comparison"><p><strong data-e8-stat="trials">${result.trials}</strong> paired trials; same integer noise vector per pair, amplitude ±${result.noiseAmplitude}.</p><dl class="frost-metrics"><div><dt>αE8 correct blocks</dt><dd><span data-e8-stat="e8">${result.e8Success}</span> / ${result.trials} (${rate(result.e8Success)}%)</dd></div><div><dt>Coordinate rounding correct blocks</dt><dd><span data-e8-stat="scalar">${result.scalarSuccess}</span> / ${result.trials} (${rate(result.scalarSuccess)}%)</dd></div></dl>
    <div class="frost-rate-bars"><div><span>E8</span><span class="frost-size-track"><span style="--w:${rate(result.e8Success)}%"></span></span><span>${rate(result.e8Success)}%</span></div><div><span>ℤ⁸</span><span class="frost-size-track"><span style="--w:${rate(result.scalarSuccess)}%"></span></span><span>${rate(result.scalarSuccess)}%</span></div></div>
    </div>
    <h3>Inspect one measured 8-dimensional block</h3>
    <p>Message ${example.message}; E8 decoded ${example.decodedE8.message}; coordinate rounding decoded ${example.decodedScalar.message}. ${example.decodedE8.message === example.message && example.decodedScalar.message !== example.message ? 'This measured pair is an E8 success and a scalar failure.' : 'This is a measured pair from the run, not a promised outcome.'}</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Eight dimensional block comparison"><table id="frost-e8-block"><caption>Same rate, same noise; each codebook uses its own encoding of the same message</caption><thead><tr><th scope="col">Coordinate</th><th scope="col">Noise</th><th scope="col">E8 sent</th><th scope="col">E8 received</th><th scope="col">E8 nearest</th><th scope="col">Scalar sent</th><th scope="col">Scalar received</th><th scope="col">Scalar nearest</th></tr></thead><tbody>${example.noise.map((value, i) => `<tr><th scope="row">${i}</th><td>${value}</td><td>${example.encodedE8[i]}</td><td>${example.receivedE8[i]}</td><td>${example.decodedE8.point[i]}</td><td>${example.encodedScalar[i]}</td><td>${example.receivedScalar[i]}</td><td>${example.decodedScalar.point[i]}</td></tr>`).join('')}</tbody></table></div>
    <p>Two E8 candidates: integer-coset squared distance ${fmt(example.decodedE8.candidateDistances[0])}; half-integer-coset squared distance ${fmt(example.decodedE8.candidateDistances[1])}. Selected <strong>${example.decodedE8.coset}</strong> coset. All rounding, parity correction and distance comparisons use integer arithmetic.</p>
    <p class="frost-caption">Observed counts for reproducible display-noise seed ${result.seed}. The seeded generator is for repeatable experiments, not cryptography. These finite observations do not estimate Frost’s decryption-failure bound or demonstrate a security level.</p>`;
}

function renderE8Panel(): string {
  return `<article class="card" id="frost-e8"><h2>E8 decoding: eight coordinates cooperate</h2>
    <p>Coordinate rounding makes eight separate choices. E8 couples the coordinates: try the integer D8 coset and its half-integer shift, correct the parity in each, then keep the nearer candidate.</p>
    <p class="frost-equation">Fine lattice: αE8. Coarse lattice: qℤ⁸. Here q = 65,536 and α = 16,384.</p>
    <div class="frost-cosets"><div><h3>Integer coset D8</h3><p>Round all coordinates to integers, then repair an odd coordinate sum using the least extra squared distance.</p></div><div><h3>Shifted coset D8 + ½·1</h3><p>Shift each coordinate by one half, do the same parity repair, and compare the two distances.</p></div></div>
    <p>Both codebooks carry <strong>16 bits per 8-dimensional block</strong>: αE8/qℤ⁸ and αℤ⁸/qℤ⁸ each have 65,536 representatives. E8 has <strong>about 3 dB nominal coding gain over ℤ⁸ at the same rate</strong>, from its greater squared minimum distance at equal fundamental volume. That nominal gain is separate from the measured success percentages below.</p>
    <p>This experiment spreads reproducible integer noise across the selected interval in each coordinate. Such bounded noise can favor coordinate rounding; the nominal 3 dB gain does not guarantee a higher success rate for every noise distribution.</p>
    <div class="frost-slider"><label for="frost-noise">Integer noise amplitude: ±<strong id="frost-noise-value">${experiment.noise}</strong></label><input id="frost-noise" type="range" min="0" max="20000" step="250" value="${experiment.noise}"><button id="frost-run-e8">Run 512 paired blocks</button></div>
    <p id="frost-e8-status" role="status" aria-live="polite">${escape(experiment.e8Status)}</p>
    ${experiment.e8Result ? `<div id="frost-e8-calculation">${e8Results(experiment.e8Result)}</div>` : ''}
    <p><a href="https://systemslibrarian.github.io/crypto-lab-scloud-vault/">Scloud+ Vault’s BW32 coding</a> explores the same message-coding idea with a different lattice. See <a href="https://doi.org/10.1007/978-3-031-87541-0_7">Wang et al., Scloud+, SSR 2024</a>.</p>
    <p class="frost-source-note"><a href="#frost-reading-eprint">ePrint §4.2 (Eqs. 18–20)</a> supplies the quotient code and two-coset decoder, Appendix B.5 its integer constant-time form, and Appendix A the bit-to-codeword label map. This is original teaching code, not the submitted implementation.</p>
  </article>`;
}

export function renderFrostInteractivePanels(): string { return renderPkePanel() + renderE8Panel(); }

export function attachFrostInteractiveControls(root: HTMLElement, repaint: () => void): void {
  const refresh = (id: string) => { repaint(); root.querySelector<HTMLElement>('#' + id)?.focus({ preventScroll: true }); };
  const retire = () => {
    experiment.generation++;
    experiment.result = null;
    experiment.trace = null;
    experiment.verdict = 'retired';
    experiment.status = 'Previous result retired because an input changed. Run the toy again.';
  };
  root.querySelector<HTMLInputElement>('#frost-message')?.addEventListener('input', event => {
    const element = event.target as HTMLInputElement;
    const value = Number(element.value);
    const valid = element.validity.valid && element.value !== '' && Number.isInteger(value);
    if (valid && value === experiment.message) return;
    if (valid) experiment.message = value;
    retire();
    // Retire immediately without replacing the controls during input/blur.
    // Replacing the Run node here would swallow the user's first click after editing.
    const output = root.querySelector<HTMLElement>('#frost-pke-result');
    if (output) { output.dataset.verdict = 'retired'; output.textContent = experiment.status; }
    root.querySelector('#frost-pke .frost-trace')?.remove();
  });
  root.querySelector<HTMLSelectElement>('#frost-pke-fault')?.addEventListener('change', event => {
    const value = (event.target as HTMLSelectElement).value as PkeFault;
    if (value === experiment.fault) return;
    experiment.fault = value; retire(); refresh('frost-pke-fault');
  });
  root.querySelector<HTMLButtonElement>('#frost-run-pke')?.addEventListener('click', async () => {
    if (experiment.verdict === 'pending') return;
    const input = root.querySelector<HTMLInputElement>('#frost-message');
    if (input && (!input.validity.valid || input.value === '' || !Number.isInteger(Number(input.value)))) { input.reportValidity(); return; }
    const run = ++experiment.generation;
    const message = experiment.message;
    const fault = experiment.fault;
    experiment.result = null; experiment.trace = null;
    experiment.verdict = 'pending'; experiment.status = 'Calculating KeyGen → encryption → decryption…'; repaint();
    const failingDependencies = {
      ...WEBCRYPTO_TOY_DEPENDENCIES,
      async expand(): Promise<Uint8Array> {
        throw new Error('Injected failing XOF/hash');
      },
    };
    try {
      let result: ToyRoundTrip;
      if (fault.startsWith('hash')) {
        // Inject an actual failing dependency into exactly the selected operation.
        // No label heuristic and no displayed flag decides whether a failure occurred.
        const keypair = await toyKeygen({ dependencies: fault === 'hash' ? failingDependencies : WEBCRYPTO_TOY_DEPENDENCIES });
        const encapsulated = await toyEncaps(keypair.publicKey, message, { dependencies: fault === 'hash-encaps' ? failingDependencies : WEBCRYPTO_TOY_DEPENDENCIES });
        const decapsulated = await toyDecaps(keypair.secretKey, encapsulated.ciphertext, encapsulated.monitor, { dependencies: fault === 'hash-decaps' ? failingDependencies : WEBCRYPTO_TOY_DEPENDENCIES });
        result = { ...decapsulated.trace, keypair, ciphertext: encapsulated.ciphertext, senderToyKey: encapsulated.toyKey, recipientToyKey: decapsulated.toyKey };
      } else {
        result = await runToyRoundTrip(message, { injectedNoise: fault === 'excess-noise' ? [32768, 0, 0, 0, 0, 0, 0, 0] : undefined });
      }
      if (run !== experiment.generation) return;
      experiment.result = result; experiment.trace = result;
      experiment.verdict = 'pass'; experiment.status = 'Toy round trip passed: all eight message blocks recovered and the known-message checks passed.';
    } catch (error) {
      if (run !== experiment.generation) return;
      experiment.verdict = 'fail';
      experiment.trace = error instanceof ToyFailure ? error.trace ?? null : null;
      experiment.status = `${fault === 'excess-noise' ? 'Excess-noise experiment rejected. ' : ''}${error instanceof Error ? error.message : 'Toy calculation failed; no key returned.'}`;
    }
    refresh('frost-run-pke');
  });
  root.querySelector<HTMLInputElement>('#frost-noise')?.addEventListener('input', event => {
    const value = Number((event.target as HTMLInputElement).value);
    if (value === experiment.noise) return;
    experiment.noise = value; experiment.e8Result = null;
    experiment.e8Status = 'Previous result retired because the noise changed. Run 512 paired blocks again.';
    const label = root.querySelector('#frost-noise-value');
    if (label) label.textContent = String(value);
    const status = root.querySelector('#frost-e8-status');
    if (status) status.textContent = experiment.e8Status;
    root.querySelector('#frost-e8-calculation')?.remove();
  });
  root.querySelector<HTMLButtonElement>('#frost-run-e8')?.addEventListener('click', () => {
    experiment.e8Result = compareDecoders(experiment.noise, 512, ++experiment.e8Seed);
    experiment.e8Status = 'Paired experiment complete. Counts below come from this run.';
    refresh('frost-run-e8');
  });
}
