import { limitedEncapsulation, ciphertextCount, MAX_CIPHERTEXTS, REUSABLE_PARAMETERS } from './key-use';
// ============================================================================
// Frodo Vault — Educational FrodoKEM Demonstration
// ============================================================================
//
// Exhibits 2–4 run REAL, vetted FrodoKEM (and ML-KEM-768 for the hybrid),
// compiled to WebAssembly from liboqs via @oqs/liboqs-js. Key generation,
// encapsulation, decapsulation, tamper-rejection, the timing benchmark, and the
// hybrid derivation are all genuine cryptographic operations — see frodo-kem.ts.
//
// What is REAL:  FrodoKEM keygen/encaps/decaps (liboqs WASM), parameter sizes,
//                LWE math, noise distributions, in-browser timing measurements
// What is TOY:   The first-principles LWE solver (n=3, q=97) and the q=17
//                decryption-failure model in Exhibits 1 and 5 — intentionally
//                small so the math is solvable by hand and fully visualizable
//
// FrodoKEM parameter sets sourced from math.ts are spec-accurate:
//   FrodoKEM-640  (n=640),  FrodoKEM-976  (n=976),  FrodoKEM-1344 (n=1344)
// ============================================================================

import './style.css';
import { renderFrostNoisePanel, renderFrostStaticPanels, renderFrostReading, attachFrostNoiseControls, renderFrostInteractivePanels, attachFrostInteractiveControls } from './frost/ui';
import { renderFrostConformancePanel, attachFrostConformanceControls } from './frost/conformance/ui';
import {
  type LweSample,
  type FrodoId,
  type FrodoParams,
  FRODO,
  mod,
  vecDot,
  solve3x3Mod97,
  buildToyLweSamples,
  sampleErrorWord,
  computeFailureProbabilities,
  formatHex,
  hexPreview,
  concat,
  renderCtDiff,
} from './math';
import { type KemInstance, getFrodoKem, getMlKem768, bytesEqual } from './frodo-kem';
import { type TabId, TABS, tabForHash, hashTarget } from './deep-link';
import {
  type BatchStats,
  TARGET_BATCH_MS,
  TIMED_BATCHES,
  MIN_TIMER_STEPS,
  timerResolutionMs,
  timeBatches,
  longEnoughForTimer,
  compareOps,
  formatMs,
} from './bench';

type BenchOp = 'keygen' | 'encaps' | 'decaps';
type SchemeStats = Record<BenchOp, BatchStats> & { loadMs: number };
type CompareStats = { resolutionMs: number; frodo: SchemeStats; mlkem: SchemeStats };

// Exhibit titles, in tab order (TABS). The tab strip, the narrow-screen exhibit
// bar and its Previous/Next buttons all read from here.
const TAB_TITLES: Record<TabId, string> = {
  lwe: 'LWE Problem',
  keygen: 'Key Generation',
  kem: 'Encap / Decap',
  compare: 'Frodo vs ML-KEM',
  errors: 'Error Distribution',
  frost: 'MAMBA-Frost',
  landscape: 'PQ Landscape',
  divide: 'Research &amp; Standards',
};

// ── Teaching spine ──────────────────────────────────────────────────────────
// Each exhibit answers one learner question (shown at the top) and closes with a
// short "you should now understand" recall summary (shown at the bottom).
const OBJECTIVES: Record<TabId, string> = {
  lwe: 'Why does adding a little error stop exact linear algebra, and what else does LWE need before it is hard?',
  keygen: 'Where do A, S, E, and B show up in a real FrodoKEM keypair — and why is it so big?',
  kem: 'How do two parties derive the same secret without ever sending it?',
  compare: 'What does FrodoKEM actually pay — in bytes and milliseconds — to avoid ring structure?',
  errors: 'Why must the error be small enough to decode yet random enough to hide the secret?',
  frost: 'Can public quantization supply the error, and how does an eight-dimensional decoder help recover a message?',
  landscape: 'If FrodoKEM is so conservative, why is it not the default KEM?',
  divide: 'Where are researchers working on lattices without ring structure, and what have standards bodies actually chosen?',
};

const TAKEAWAYS: Record<TabId, string[]> = {
  lwe: [
    'Without noise, (a, b) pairs are a solvable linear system — Gaussian elimination recovers s exactly.',
    'Add small errors and the equations become mutually inconsistent, so exact solving fails. Noise alone is not hardness: LWE is believed hard only with a large enough dimension and a well-chosen modulus, secret and error. At n = 3 the secret can still be found in other ways.',
  ],
  keygen: [
    'A real keypair is B = A·S + E mod q, published as (seedA, B); A is regenerated from the seed, never stored.',
    'Key size grows directly with n and the matrix shape — that is the price of plain (unstructured) LWE.',
  ],
  kem: [
    'Only the public key and the ciphertext cross the wire; the secret key and the shared secret never do.',
    'Both sides derive the same shared secret from the math — a tampered ciphertext makes decapsulation return an unrelated implicit-rejection secret, so the round-trip fails.',
  ],
  compare: [
    'FrodoKEM trades ~13× larger keys and slower operations for a smaller, structure-free assumption.',
    'The ratio between the two schemes is the durable lesson; the raw millisecond numbers depend on your device.',
  ],
  errors: [
    'Errors must stay well inside ±q/4-ish bounds so the message still decodes — too big and decryption fails.',
    'They must also be drawn from a wide enough distribution to hide s; correctness and security pull in opposite directions.',
  ],
  frost: [
    'Public dither makes quantization error uniform over a precise interval with mean one half; it does not remove the need for secret randomness in S and R.',
    'Dither compensation cancels the main matrix product, leaving a computable total error that an E8 decoder can tolerate.',
    'A toy round trip does not validate a preprint, reference implementation, or production security claim.',
  ],
  landscape: [
    'FrodoKEM is the conservative, structure-free option — valuable for long-horizon secrets, not for bandwidth-constrained defaults.',
    'ML-KEM (FIPS 203) is the standard default; hybrids let you hedge with both.',
  ],
  divide: [
    'Structured lattices (ML-KEM) are fast but carry an extra algebraic attack surface the base LWE proof does not cover.',
    'Research focus is not a national choice. Researchers in China have published designs without ring structure, such as Scloud+, but no Chinese national standard has been selected.',
    'NIST’s backup KEM, HQC, is built on error-correcting codes, not lattices. It adds a second algorithm family in case ML-KEM proves vulnerable; it does not validate any particular Chinese candidate.',
  ],
};

// Prediction checkpoints: predict-before-reveal prompts for active recall.
type Checkpoint = {
  id: string;
  prompt: string;
  options: Array<{ value: string; label: string }>;
  correct: string;
  explain: string;
};
const CHECKPOINTS: Record<string, Checkpoint> = {
  'lwe-clean': {
    id: 'lwe-clean',
    prompt: 'Predict: with no noise (e = 0), will Gaussian elimination recover the secret exactly?',
    options: [
      { value: 'yes', label: 'Yes, exactly' },
      { value: 'no', label: 'No, only approximately' },
    ],
    correct: 'yes',
    explain: 'With e = 0 the samples are an ordinary linear system over Z₉₇, so elimination recovers s exactly. Noise stops this exact solving, but noise alone does not make LWE hard. Hardness also needs a large dimension n (the number of unknowns), a suitable modulus q, and well-chosen distributions (the rules for picking values) for the secret and the errors. Here n = 3 and q = 97, so there are fewer than a million possible secrets; with small noise a computer can simply try them all.',
  },
  'lwe-noisy': {
    id: 'lwe-noisy',
    prompt: 'Predict: with noise added, will the secret you solve from the first 3 equations satisfy the other samples?',
    options: [
      { value: 'yes', label: 'Yes, they will all agree' },
      { value: 'no', label: 'No, they become inconsistent' },
    ],
    correct: 'no',
    explain: 'Each sample carries its own error, so a secret fit to three noisy equations leaves nonzero residuals (leftover differences) on the rest. That inconsistency defeats ordinary exact solving. It does not hide s by itself: at this toy size s can still be found by other means. Only with real-size, well-chosen parameters is the problem believed hard.',
  },
  'kem-tamper': {
    id: 'kem-tamper',
    prompt: 'Predict: after you flip one ciphertext bit, will Alice still recover Bob’s exact shared secret?',
    options: [
      { value: 'yes', label: 'Yes — one bit is harmless' },
      { value: 'no', label: 'No — she gets a different secret' },
    ],
    correct: 'no',
    explain: 'FrodoKEM’s Fujisaki–Okamoto transform re-encapsulates during decapsulation; a single changed bit fails the check, so it returns an unrelated implicit-rejection secret instead of throwing.',
  },
  compare: {
    id: 'compare',
    prompt: 'Predict before benchmarking: which scheme has the larger public key, and which is faster?',
    options: [
      { value: 'frodo-big-mlkem-fast', label: 'FrodoKEM bigger key, ML-KEM faster' },
      { value: 'same', label: 'Roughly the same on both' },
      { value: 'frodo-fast', label: 'FrodoKEM bigger key but also faster' },
    ],
    correct: 'frodo-big-mlkem-fast',
    explain: 'FrodoKEM-976’s public key (~15.6 KB) dwarfs ML-KEM-768’s (~1.2 KB), and its unstructured matrix multiply is markedly slower than ML-KEM’s NTT. Size and speed both pay for avoiding ring structure.',
  },
  'errors-failure': {
    id: 'errors-failure',
    prompt: 'Predict: as the error magnitude approaches q/2, what happens to decryption?',
    options: [
      { value: 'fine', label: 'Stays correct' },
      { value: 'fails', label: 'Failure rate climbs sharply' },
    ],
    correct: 'fails',
    explain: 'Once errors can push an encoded bit past the halfway decision boundary, decoding flips and correctness collapses — the failure curve has a sharp cliff, which is why real parameters keep σ small.',
  },
};

const GLOSSARY: Array<{ term: string; def: string }> = [
  { term: 'KEM', def: 'Key Encapsulation Mechanism — a way for two parties to agree on a shared secret using public-key cryptography.' },
  { term: 'LWE', def: 'Learning With Errors — recovering a secret from noisy linear equations mod q; believed hard even for quantum computers.' },
  { term: 'Plain LWE', def: 'LWE over an unstructured random matrix A (FrodoKEM). No ring/module algebra, so no extra structural attack surface.' },
  { term: 'Ring-/Module-LWE', def: 'LWE over structured polynomial rings (ML-KEM). Faster and smaller, but adds algebraic structure the base proof does not cover.' },
  { term: 'Ciphertext (ct)', def: 'The encapsulation output sent to the key owner; lets them derive the shared secret. The secret itself is never sent.' },
  { term: 'Shared secret (SS)', def: 'The symmetric key both parties end up with. Derived independently on each side — not transmitted.' },
  { term: 'Encapsulation', def: 'Using a public key to produce a ciphertext and a shared secret.' },
  { term: 'Decapsulation', def: 'Using a secret key and a ciphertext to recover the same shared secret.' },
  { term: 'Implicit rejection', def: 'On an invalid ciphertext, FrodoKEM returns a pseudo-random secret instead of an error — leaking nothing about why it failed.' },
  { term: 'CCA security (IND-CCA2)', def: 'Security even against an attacker who can request decapsulations of chosen ciphertexts.' },
  { term: 'KDF', def: 'Key Derivation Function — hashes inputs into a uniform key (here used to combine hybrid secrets).' },
  { term: 'WASM', def: 'WebAssembly — a portable binary format; liboqs is compiled to WASM so real FrodoKEM runs in your browser.' },
];

const MISCONCEPTIONS: Array<{ wrong: string; right: string }> = [
  { wrong: '“FrodoKEM is simply more secure than ML-KEM.”', right: 'It rests on a more conservative assumption (plain LWE), but it is not the NIST default and is not automatically the better choice for a given deployment.' },
  { wrong: '“No ring structure means no mathematical structure at all.”', right: 'It still has lattice/LWE structure — it only avoids the ring/module algebraic structure that NTT-based schemes exploit.' },
  { wrong: '“The shared secret is sent inside the ciphertext.”', right: 'The ciphertext lets the recipient derive the same secret. The secret itself never crosses the wire.' },
  { wrong: '“A browser demo using real crypto is production-safe.”', right: 'Real primitives are not a secure protocol or key-management system. Constant-time guarantees, key storage, and protocol design all still matter.' },
  { wrong: '“A tampered ciphertext failing means FrodoKEM authenticates the sender.”', right: 'KEM validity is not sender authentication. It only means invalid ciphertexts do not reveal useful key material.' },
];

function tabFromHash(): TabId | null {
  return tabForHash(location.hash);
}

/** Land on whatever the hash names (#frost → #panel-frost), below the sticky Crypto Lab bar. */
function scrollToHashTarget(): void {
  hashTarget(location.hash, id => document.getElementById(id))?.scrollIntoView({ block: 'start' });
}

// The shared Crypto Lab bar is sticky, so a target scrolled to the very top sits
// underneath it. Track its height for html { scroll-padding-top }, which governs
// both scrollIntoView and the browser's own fragment jumps (same-tab jump links).
const topbar = document.querySelector<HTMLElement>('.cl-topbar');
function syncTopbarOffset(): void {
  const sticky = topbar && ['sticky', 'fixed'].includes(getComputedStyle(topbar).position);
  document.documentElement.style.setProperty('--cl-topbar-h', sticky ? `${topbar.offsetHeight}px` : '0px');
}
syncTopbarOffset();
if (topbar && 'ResizeObserver' in window) new ResizeObserver(syncTopbarOffset).observe(topbar);

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) throw new Error('App root not found');
const appRoot = app;

const state = {
  activeTab: (tabFromHash() ?? 'lwe') as TabId,
  selectedParam: 'frodo976' as FrodoId,
  lweSecret: [3, 7, 11] as [number, number, number],
  lweSamples: [] as LweSample[],
  lweCleanSamples: [] as LweSample[],
  lweOutcome: 'Generate toy LWE samples, then test solving with and without noise.',
  keygenPreview: '',
  keygenSkSize: 0,
  keygenMs: 0,
  keygenRatio: '',
  keygenBusy: false,
  kemParamId: null as FrodoId | null,
  kemAlicePk: null as Uint8Array | null,
  kemAliceSk: null as Uint8Array | null,
  kemCiphertext: null as Uint8Array | null,
  kemBobSecret: null as Uint8Array | null,
  kemAliceSecret: null as Uint8Array | null,
  kemEncapMs: 0,
  kemDecapMs: 0,
  kemBusy: false,
  kemStatus: 'Generate Alice keypair to begin encapsulation.',
  kemPreTamperCt: null as Uint8Array | null,
  compareBench: '',
  compareBusy: false,
  compareStats: null as CompareStats | null,
  errorHistogram: [] as Array<{ value: number; count: number }>,
  errorSummary: 'Sample 1000 errors from the selected parameter set’s discrete distribution.',
  failureSummary: 'Run the scalar toy decryption-failure demo (q=17) with oversized accumulated error.',
  lweNoiseMag: 1,
  failProbs: [] as Array<{ maxErr: number; rate: number }>,
  matrixAnimHtml: '',
  matrixAnimRunning: false,
  hybridFrodoSS: null as Uint8Array | null,
  hybridMlkemSS: null as Uint8Array | null,
  hybridCombinedSS: null as Uint8Array | null,
  hybridBusy: false,
  hybridStatus: 'Run the hybrid demo to derive a combined shared secret.',
  openCollapsibles: new Set<string>(),
  // Prediction checkpoints: maps a checkpoint id to the learner's chosen answer.
  predictions: {} as Record<string, string>,
};

function randomUint32(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0];
}

function randomInt(maxExclusive: number): number {
  if (maxExclusive <= 0) return 0;
  return randomUint32() % maxExclusive;
}

function randomFromRange(min: number, max: number): number {
  return min + randomInt(max - min + 1);
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digestInput = new Uint8Array(data.byteLength);
  digestInput.set(data);
  const digest = await crypto.subtle.digest('SHA-256', digestInput);
  return new Uint8Array(digest);
}

// Lets the browser paint a pending "Working…" state before we run a burst of
// synchronous WASM work (keygen/encaps/decaps block the main thread for a bit).
function yieldToPaint(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function generateHistogram(param: FrodoParams): Array<{ value: number; count: number }> {
  const map = new Map<number, number>();
  for (let i = -param.maxError; i <= param.maxError; i += 1) {
    map.set(i, 0);
  }
  const words = crypto.getRandomValues(new Uint16Array(1000));
  for (const word of words) {
    const sample = sampleErrorWord(param.id, word);
    map.set(sample, (map.get(sample) ?? 0) + 1);
  }
  return Array.from(map.entries()).map(([value, count]) => ({ value, count }));
}

function runFailureDemo(): string {
  const q = 17;
  const half = Math.floor(q / 2); // 8
  let tries = 0;
  while (tries < 25) {
    tries += 1;
    const m = randomInt(2);
    const accumulatedError = randomFromRange(-6, 6);
    const noisy = mod(m * half + accumulatedError, q);

    const dist0 = Math.min(mod(noisy, q), mod(-noisy, q));
    const dist1 = Math.min(mod(noisy - half, q), mod(half - noisy, q));
    const recovered = dist1 < dist0 ? 1 : 0;

    if (recovered !== m) {
      return `Toy failure observed: message=${m}, encoded=${noisy} mod ${q}, accumulated error=${accumulatedError}, recovered=${recovered}. Oversized errors break correctness.`;
    }
  }
  return 'No failure occurred in 25 tries. Re-run: oversized errors still cause frequent failures at toy scale.';
}

async function runMatrixAnimation(): Promise<void> {
  const container = document.getElementById('matrix-anim-container');
  if (!container) return;
  state.matrixAnimRunning = true;

  const q = 97;
  const s = state.lweSecret;
  const rows = 3;
  const A: number[][] = [];
  const errors: number[] = [];
  const results: number[] = [];

  for (let i = 0; i < rows; i++) {
    A.push([randomFromRange(0, q - 1), randomFromRange(0, q - 1), randomFromRange(0, q - 1)]);
    const e = randomFromRange(-state.lweNoiseMag, state.lweNoiseMag);
    errors.push(e);
    results.push(mod(A[i][0] * s[0] + A[i][1] * s[1] + A[i][2] * s[2] + e, q));
  }

  function renderMatrix(activeRow: number, activeCol: number, computed: number[]): string {
    let html = '<div class="matrix-viz">';
    html += '<div class="matrix-label">A · s + e = b mod 97</div>';
    html += '<div style="display:grid;grid-template-columns:auto auto auto;gap:0.5rem;align-items:center">';
    html += '<div>';
    for (let r = 0; r < rows; r++) {
      html += '<div class="matrix-row">';
      for (let c = 0; c < 3; c++) {
        const cls = r === activeRow && c === activeCol ? 'active' : (r < activeRow ? 'result' : '');
        html += `<div class="matrix-cell ${cls}">${A[r][c]}</div>`;
      }
      html += '</div>';
    }
    html += '</div>';
    html += '<div style="text-align:center">·<br>';
    for (let c = 0; c < 3; c++) {
      const cls = c === activeCol && activeRow >= 0 ? 'active' : '';
      html += `<div class="matrix-cell ${cls}">${s[c]}</div>`;
    }
    html += '</div>';
    html += '<div style="text-align:center">=<br>';
    for (let r = 0; r < rows; r++) {
      if (r < computed.length) {
        html += `<div class="matrix-cell result">${computed[r]}</div>`;
      } else {
        html += '<div class="matrix-cell">?</div>';
      }
    }
    html += '</div></div>';
    if (activeRow >= 0 && activeRow < rows) {
      const terms = A[activeRow].map((a, c) => `${a}·${s[c]}`);
      html += `<div class="matrix-equation">${terms.join(' + ')} + (${errors[activeRow]}) = ${results[activeRow]} mod ${q}</div>`;
    } else if (computed.length === rows) {
      html += '<div class="matrix-equation">Complete! All b values computed.</div>';
    }
    html += '</div>';
    return html;
  }

  const computed: number[] = [];
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < 3; c++) {
      if (!container.isConnected) { state.matrixAnimRunning = false; return; }
      container.innerHTML = renderMatrix(r, c, computed);
      await new Promise(res => setTimeout(res, 300));
    }
    computed.push(results[r]);
    if (!container.isConnected) { state.matrixAnimRunning = false; return; }
    container.innerHTML = renderMatrix(r, -1, computed);
    await new Promise(res => setTimeout(res, 400));
  }
  if (!container.isConnected) { state.matrixAnimRunning = false; return; }
  container.innerHTML = renderMatrix(-1, -1, computed);
  state.matrixAnimHtml = container.innerHTML;
  state.matrixAnimRunning = false;
}

function renderObjective(tab: TabId): string {
  return `<p class="objective"><span class="objective-tag">Goal</span> ${OBJECTIVES[tab]}</p>`;
}

// On a phone the tab strip shrinks to numbered buttons. This bar keeps the
// current exhibit's number and title in view and offers Previous / Next.
// Wider screens hide it (style.css) and keep the full tab strip.
function renderExhibitBar(): string {
  const index = TABS.indexOf(state.activeTab);
  const step = (offset: -1 | 1): string => {
    const target = TABS[index + offset];
    if (!target) return '<span class="exhibit-step-spacer"></span>';
    const word = offset < 0 ? 'Previous' : 'Next';
    const arrowBefore = offset < 0 ? '<span aria-hidden="true">‹ </span>' : '';
    const arrowAfter = offset > 0 ? '<span aria-hidden="true"> ›</span>' : '';
    return `<button type="button" class="exhibit-step" id="exhibit-${word.toLowerCase()}" data-exhibit-step="${target}">${arrowBefore}${word}<span class="sr-only"> exhibit: ${index + offset + 1}. ${TAB_TITLES[target]}</span>${arrowAfter}</button>`;
  };
  return `<div class="exhibit-bar">
      ${step(-1)}
      <p class="exhibit-current"><span class="exhibit-count">Exhibit ${index + 1} of ${TABS.length}</span> <strong class="exhibit-title">${TAB_TITLES[state.activeTab]}</strong></p>
      ${step(1)}
    </div>`;
}

// Bridges the conceptual slice in Exhibit 1 to the real scheme, so learners don't
// mistake the n=3 toy for a miniature of all of FrodoKEM's internals.
function renderToyRealBridge(): string {
  const rows: Array<[string, string]> = [
    ['n = 3 (three unknowns)', 'n = 640, 976, or 1344'],
    ['q = 97', 'q = 2¹⁵ or 2¹⁶'],
    ['one secret vector s', 'secret matrix S with n × n̄ entries'],
    ['a single random row a', 'a huge n × n matrix A, expanded from a 16-byte seed'],
    ['b = ⟨a, s⟩ + e', 'B = A·S + E mod q'],
    ['solvable by hand', 'a full-size LWE instance — believed quantum-hard'],
    ['default e ∈ {−1, 0, 1}; slider can widen it to ±48', 'discrete Gaussian-like errors, table-sampled'],
  ];
  return `<article class="card">
    <h3>From this toy to real FrodoKEM</h3>
    <p>Exhibit 1 is a <em>conceptual slice</em>, not a shrunk-down FrodoKEM. Here is exactly what each toy symbol becomes at full scale (Exhibits 2–4 run the right column for real):</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Toy and full Frodo parameter comparison">
      <table class="bridge-table">
        <caption class="sr-only">Mapping from the toy LWE demo to real FrodoKEM</caption>
        <thead><tr><th scope="col">Toy LWE demo (this exhibit)</th><th scope="col">Real FrodoKEM</th></tr></thead>
        <tbody>${rows.map(([t, r]) => `<tr><td>${t}</td><td>${r}</td></tr>`).join('')}</tbody>
      </table>
    </div>
  </article>`;
}

function renderTakeaway(tab: TabId): string {
  return `<article class="card takeaway">
    <h3>✓ You should now understand</h3>
    <ul>${TAKEAWAYS[tab].map((t) => `<li>${t}</li>`).join('')}</ul>
  </article>`;
}

function renderCheckpoint(id: string): string {
  const cp = CHECKPOINTS[id];
  if (!cp) return '';
  const answered = state.predictions[id];
  const opts = cp.options
    .map((o) => {
      const chosen = answered === o.value;
      const cls = answered ? (o.value === cp.correct ? 'cp-correct' : chosen ? 'cp-wrong' : '') : '';
      return `<button class="cp-option ${cls}" type="button" data-checkpoint="${id}" data-choice="${o.value}" ${answered ? 'disabled' : ''} aria-pressed="${chosen}">${o.label}</button>`;
    })
    .join('');
  const feedback = answered
    ? `<p class="cp-feedback ${answered === cp.correct ? 'ok' : 'off'}" role="status">${answered === cp.correct ? '✓ Correct.' : '↪ Not quite —'} ${cp.explain}</p>`
    : '';
  return `<div class="checkpoint" role="group" aria-label="Prediction checkpoint">
    <p class="cp-prompt"><span class="cp-tag">Predict</span> ${cp.prompt}</p>
    <div class="cp-options">${opts}</div>
    ${feedback}
  </div>`;
}

function fmtOp(op: BenchOp, scheme: 'frodo' | 'mlkem'): string {
  const s = state.compareStats;
  if (!s) return '--';
  const o = s[scheme][op];
  const short = longEnoughForTimer(o, s.resolutionMs) ? '' : ' <span class="op-range">(batches too short for this timer)</span>';
  return `${formatMs(o.median)} ms <span class="op-range">(${formatMs(o.min)}–${formatMs(o.max)})</span>${short}`;
}

/** The timer resolution as students read it, or a plain note that the clock never moved. */
function fmtResolution(ms: number): string {
  return Number.isFinite(ms) ? `${formatMs(ms)} ms` : 'unknown (the clock did not move during the check)';
}

/**
 * Exhibit 4's headline. The key-generation ratio is printed only when every
 * batch of both schemes spans at least MIN_TIMER_STEPS timer steps, and then
 * only to two significant figures, with its range across batches.
 */
function benchHeadline(s: CompareStats): string {
  const verdict = compareOps(s.frodo.keygen, s.mlkem.keygen, s.resolutionMs);
  if (verdict.kind === 'too-fast') {
    const who = verdict.who === 'fast' ? 'ML-KEM-768' : 'FrodoKEM-976';
    const why = Number.isFinite(s.resolutionMs)
      ? `its shortest batch lasted ${formatMs(verdict.shortestBatchMs)} ms, less than ${MIN_TIMER_STEPS} steps of ${fmtResolution(s.resolutionMs)}`
      : 'the clock did not move during the resolution check';
    return `Measured on this device, but ${who} key generation is too fast to compare reliably with this timer: ${why}. No ratio is shown.`;
  }
  const x = (n: number): string => `${n.toLocaleString('en-US')}×`;
  const range = verdict.low === verdict.high ? '' : ` (range across batches: ${x(verdict.low)} to ${x(verdict.high)})`;
  return `Measured on this device. FrodoKEM-976 key generation took about ${x(verdict.ratio)} as long as ML-KEM-768 key generation${range}. Every batch lasted at least ${verdict.minSteps.toLocaleString('en-US')} timer steps, so the timer’s coarseness cannot explain the gap. The ratio is rounded to two significant figures; absolute times vary by machine and browser.`;
}

function renderBenchMethod(): string {
  const s = state.compareStats;
  if (!s) return '';
  const runs = (scheme: SchemeStats): string =>
    (['keygen', 'encaps', 'decaps'] as const).map((op) => scheme[op].opsPerBatch.toLocaleString('en-US')).join(' / ');
  return `<p class="bench-method">Method: this browser's timer moves in steps of ${fmtResolution(s.resolutionMs)}. That step is its resolution: the smallest change we saw in the browser's clock, performance.now(). One ML-KEM-768 operation can take less than a few steps, so timing it once would mostly measure the timer. Instead, each operation runs many times in a batch that lasts at least ${TARGET_BATCH_MS} ms, and the batch time is divided by the number of runs. Warm-up batches grow until one reaches ${TARGET_BATCH_MS} ms; they are not counted. Then ${TIMED_BATCHES} timed batches per operation give the median time per operation, with the fastest and slowest batch in brackets. A ratio is printed only if every batch of both schemes lasted at least ${MIN_TIMER_STEPS} timer steps.</p>
        <p class="bench-method">Runs per batch (key generation / encapsulation / decapsulation): FrodoKEM-976 ${runs(s.frodo)}; ML-KEM-768 ${runs(s.mlkem)}. Each encapsulation batch uses a fresh key pair, so no eFrodoKEM public key received more than ${s.frodo.encaps.opsPerBatch.toLocaleString('en-US')} ciphertexts (the limit is ${MAX_CIPHERTEXTS}). One-time WASM load, not counted: FrodoKEM-976 ${s.frodo.loadMs.toFixed(0)} ms, ML-KEM-768 ${s.mlkem.loadMs.toFixed(0)} ms.</p>`;
}

function renderGlossary(): string {
  const open = state.openCollapsibles.has('glossary');
  return `<article class="card glossary">
    <button class="collapsible-toggle" aria-expanded="${open}" data-collapse="glossary">Glossary — key terms</button>
    <div class="collapsible-body ${open ? 'open' : ''}" id="glossary">
      <dl class="glossary-list">${GLOSSARY.map(
        (g) => `<div class="glossary-item"><dt>${g.term}</dt><dd>${g.def}</dd></div>`,
      ).join('')}</dl>
    </div>
  </article>`;
}

function renderMisconceptions(): string {
  return `<section class="misconceptions-panel" aria-label="Common misconceptions">
    <h2>Common Misconceptions</h2>
    <div class="misconception-grid">${MISCONCEPTIONS.map(
      (m) => `<div class="misconception"><p class="mc-wrong">${m.wrong}</p><p class="mc-right">${m.right}</p></div>`,
    ).join('')}</div>
  </section>`;
}

// Compact stateful data-flow diagram for the KEM exhibit. Highlights the step
// just completed so learners can see what crosses the wire and what stays private.
function renderKemFlow(match: boolean | null): string {
  const hasKeys = state.kemAlicePk !== null;
  const hasCt = state.kemCiphertext !== null;
  const hasAlice = state.kemAliceSecret !== null;
  const tampered = state.kemPreTamperCt !== null;
  const step = (on: boolean) => (on ? 'on' : '');
  const comparison = match === null
    ? (hasCt ? 'Secret comparison pending.' : 'No ciphertext yet.')
    : (match ? 'The shared secrets match.' : 'The shared secrets differ.');
  const wireCls = tampered ? 'wire tampered' : 'wire';
  return `<div class="kem-flow" role="img" aria-label="KEM data flow. Only the public key and ciphertext cross the wire. ${tampered ? "The ciphertext was edited. " : ""}${comparison}">
    <div class="flow-party">
      <div class="flow-role">Alice</div>
      <div class="flow-item ${step(hasKeys)}">holds sk <span class="flow-private">private</span></div>
      <div class="flow-item ${step(hasKeys)}">publishes pk</div>
      <div class="flow-item ${step(hasAlice)}">derives SS<sub>A</sub>${match === null ? '' : match ? ' ✓' : ' ✗'}</div>
    </div>
    <div class="flow-wire">
      <div class="wire"><span>pk →</span></div>
      <div class="${wireCls}"><span>← ct${tampered ? ' (tampered)' : ''}</span></div>
      <div class="flow-note">only pk &amp; ct cross the wire</div>
    </div>
    <div class="flow-party">
      <div class="flow-role">Bob</div>
      <div class="flow-item ${step(hasCt)}">uses pk</div>
      <div class="flow-item ${step(hasCt)}">sends ct</div>
      <div class="flow-item ${step(hasCt)}">derives SS<sub>B</sub> <span class="flow-private">private</span></div>
    </div>
  </div>`;
}

function render(scrollTab = true): void {
  const params = FRODO[state.selectedParam];
  const coefficientBits = Math.ceil(Math.log2(params.q));
  const computedPublicKeyBytes = 16 + (params.n * 8 * coefficientBits) / 8;
  const publicKeyCheck = computedPublicKeyBytes === params.publicKey ? '✓' : '✗';
  const histMax = Math.max(1, ...state.errorHistogram.map((h) => h.count));
  const kemMatch =
    state.kemAliceSecret && state.kemBobSecret
      ? bytesEqual(state.kemAliceSecret, state.kemBobSecret)
      : null;

  appRoot.innerHTML = `
  <main id="main-content" class="shell">
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">Frodo Vault</h1>
        <p class="cl-hero-sub">FrodoKEM · Plain (unstructured) LWE KEM</p>
        <p class="cl-hero-desc">Run real liboqs FrodoKEM in your browser and measure — in bytes and milliseconds — the exact cost of building a KEM on plain LWE with no ring or module structure.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Ring and module lattices give fast, compact keys but rest on extra algebraic structure an attacker might exploit. FrodoKEM drops that structure for a more conservative security bet — the price is far larger keys and slower operations.</p>
      </aside>
    </header>

    <div class="disclaimer-banner" role="note">
      <strong>Educational demo running real FrodoKEM.</strong> Exhibits 2\u20134 perform genuine FrodoKEM (and ML-KEM-768) operations via liboqs compiled to WebAssembly. It is a learning tool, not a key-management system: keys are ephemeral, in-memory, with at most 255 interactive ciphertexts per public key \u2014 don't use it to secure real data. <a href="#references">Sources &amp; references \u2192</a>
    </div>

    <nav class="tabs" role="tablist" aria-label="FrodoKEM exhibits">
      ${TABS.map((id, i) => `<button class="tab ${state.activeTab === id ? 'active' : ''}" data-tab="${id}" role="tab" id="tab-${id}" aria-selected="${state.activeTab === id}" aria-controls="panel-${id}" aria-label="${i + 1}. ${TAB_TITLES[id]}"><span class="tab-num">${i + 1}</span><span class="tab-name">. ${TAB_TITLES[id]}</span></button>`).join('\n      ')}
    </nav>
    ${renderExhibitBar()}
    <p class="kbd-hint" aria-hidden="true">Navigate: <kbd>←</kbd> <kbd>→</kbd> arrow keys</p>

    ${renderGlossary()}

    <section class="panel ${state.activeTab === 'lwe' ? 'visible' : ''}" id="panel-lwe" role="tabpanel" aria-labelledby="tab-lwe" ${state.activeTab !== 'lwe' ? 'hidden' : ''}>
      ${renderObjective('lwe')}
      <article class="card">
        <h2>Learning With Errors (LWE) from first principles <span class="badge badge-real">Real math</span></h2>
        <p>LWE was introduced by Regev (2005)<sup class="cite"><a href="#ref-1">[1]</a></sup>. Given noisy linear equations over Z<sub>q</sub>, recover secret vector s.</p>
        <p>Formal sample: pick random a ∈ Z<sub>q</sub><sup>n</sup>, compute b = ⟨a, s⟩ + e mod q with small error e. Given many (a,b), recover s.</p>
        <p>Without noise this is linear algebra. With noise, the equations become inconsistent and exact solving fails. At real sizes, with well-chosen parameters, recovering s is believed hard.</p>
        <blockquote>Educational LWE — toy parameters, not production. The interactive demo uses n=3 and q=97. Its default error is e ∈ {-1, 0, 1}; the learner-controlled slider can widen that range through ±48 to explore when solving collapses.</blockquote>
        <details class="reality-panel">
          <summary>Reality check — this exhibit</summary>
          <div class="reality-content">
            <div class="reality-row"><span class="reality-badge">✅ Real</span><span>The LWE problem definition and modular arithmetic are mathematically correct<sup class="cite"><a href="#ref-1">[1]</a></sup>. Gaussian elimination over Z<sub>q</sub> is genuine linear algebra.</span></div>
            <div class="reality-row"><span class="reality-badge">⚠️ Simplified</span><span>Toy dimension n=3, modulus q=97 (vs production n≥640, q≥2<sup>15</sup>). Error sampling is uniform, not discrete Gaussian.</span></div>
            <div class="reality-row"><span class="reality-badge">🚫 Not guaranteed</span><span>No cryptographic security at toy scale. A 3×3 system can be solved by hand.</span></div>
          </div>
        </details>
      </article>

      <article class="card grid-two">
        <div>
          <h3>Interactive toy LWE demo</h3>
          <div class="controls">
            <span>s =</span>
            <label class="sr-only" for="s0">Secret s[0]</label>
            <input id="s0" type="number" min="0" max="96" value="${state.lweSecret[0]}" aria-label="Secret s[0]" />
            <label class="sr-only" for="s1">Secret s[1]</label>
            <input id="s1" type="number" min="0" max="96" value="${state.lweSecret[1]}" aria-label="Secret s[1]" />
            <label class="sr-only" for="s2">Secret s[2]</label>
            <input id="s2" type="number" min="0" max="96" value="${state.lweSecret[2]}" aria-label="Secret s[2]" />
          </div>
          <div class="controls">
            <button id="rand-secret">Random secret</button>
            <button id="gen-samples">Generate 5 LWE samples</button>
            <button id="solve-clean">Solve without noise</button>
            <button id="solve-noisy">Solve with noise</button>
          </div>
          <div class="noise-slider-wrap">
            <label for="noise-mag">Error magnitude: <strong>${state.lweNoiseMag}</strong></label>
            <input id="noise-mag" type="range" min="0" max="48" value="${state.lweNoiseMag}" />
            <span>${state.lweNoiseMag === 0 ? 'No noise' : state.lweNoiseMag <= 3 ? 'Small (solvable)' : state.lweNoiseMag <= 12 ? 'Medium (hard)' : 'Large (impossible)'}</span>
          </div>
          <p role="status" aria-live="polite">${state.lweOutcome}</p>
          ${renderCheckpoint('lwe-clean')}
          ${renderCheckpoint('lwe-noisy')}
        </div>
        <div>
          <button class="collapsible-toggle" aria-expanded="${state.openCollapsibles.has('lwe-detail')}" data-collapse="lwe-detail">Ring-LWE vs plain LWE</button>
          <div class="collapsible-body ${state.openCollapsibles.has('lwe-detail') ? 'open' : ''}" id="lwe-detail">
          <ul>
            <li>Plain LWE (FrodoKEM): A is a random n×n matrix, no ring structure.</li>
            <li>Ring/Module-LWE (ML-KEM): structured polynomial algebra gives faster and smaller operations.</li>
            <li>FrodoKEM design choice: keep only the plain LWE assumption.</li>
          </ul>
          <p>Historical context: Regev (2005), Ring-LWE by Lyubashevsky-Peikert-Regev (2010), FrodoKEM (2016) "Take off the ring".</p>
          </div>
        </div>
      </article>

      <article class="card table-wrap" tabindex="0" role="region" aria-label="LWE sample equations">
        <h3>Generated samples (a, b)</h3>
        <table>
          <caption class="sr-only">LWE sample equations</caption>
          <thead><tr><th scope="col">#</th><th scope="col">a</th><th scope="col">b</th><th scope="col">error e</th></tr></thead>
          <tbody>
            ${state.lweSamples
              .map(
                (row, i) => `<tr><td>${i + 1}</td><td>[${row.a.join(', ')}]</td><td>${row.b}</td><td>${row.e}</td></tr>`,
              )
              .join('')}
          </tbody>
        </table>
      </article>

      <article class="card callout">
        <strong>Why this matters:</strong> LWE underlies much of modern post-quantum KEM design. Removing ring structure increases conservatism at significant size cost.
      </article>

      <article class="card">
        <h3>Animated: A·s + e = b mod q</h3>
        <p>Watch each row of A multiplied by secret s, then error e added. This is how each LWE sample is computed.</p>
        <button id="run-matrix-anim" ${state.matrixAnimRunning ? 'disabled' : ''}>Animate A·s + e</button>
        <div id="matrix-anim-container">${state.matrixAnimHtml}</div>
      </article>

      ${renderToyRealBridge()}

      ${renderTakeaway('lwe')}
    </section>

    <section class="panel ${state.activeTab === 'keygen' ? 'visible' : ''}" id="panel-keygen" role="tabpanel" aria-labelledby="tab-keygen" ${state.activeTab !== 'keygen' ? 'hidden' : ''}>
      ${renderObjective('keygen')}
      <article class="card">
        <h2>eFrodoKEM key generation <span class="badge badge-real">Real · liboqs WASM</span></h2>
        <p>This lab runs the few-ciphertext AES variant in liboqs. Each click runs its key generation: seed → expand A (AES/SHAKE), sample S and E from the noise distribution, compute B = A·S + E mod q, publish (seed<sub>A</sub>, B)<sup class="cite"><a href="#ref-4">[4]</a></sup>.</p>
        <p>For FrodoKEM-976, n=976 and n̄=8. A full 976×976 matrix of 16-bit values would be about 1.9MB, so only seed<sub>A</sub> is stored.</p>
        <div class="controls">
          <label for="param-select">Parameter set</label>
          <select id="param-select" ${state.keygenBusy ? 'disabled' : ''}>
            <option value="frodo640" ${state.selectedParam === 'frodo640' ? 'selected' : ''}>eFrodoKEM-640-AES</option>
            <option value="frodo976" ${state.selectedParam === 'frodo976' ? 'selected' : ''}>eFrodoKEM-976-AES</option>
            <option value="frodo1344" ${state.selectedParam === 'frodo1344' ? 'selected' : ''}>eFrodoKEM-1344-AES</option>
          </select>
          <button id="run-keygen" ${state.keygenBusy ? 'disabled' : ''}>${state.keygenBusy ? 'Generating…' : 'Generate keypair'}</button>
        </div>
        <details class="reality-panel">
          <summary>Reality check — this exhibit</summary>
          <div class="reality-content">
            <div class="reality-row"><span class="reality-badge">✅ Real</span><span>The keypair is generated by real FrodoKEM (liboqs, compiled to WebAssembly): A is expanded from seed<sub>A</sub> and B = A·S + E mod q is actually computed<sup class="cite"><a href="#ref-4">[4]</a></sup>. The previewed bytes and the private-key size are real outputs, and they match the spec sizes exactly.</span></div>
            <div class="reality-row"><span class="reality-badge">⚠️ In-browser</span><span>Generation time depends on your device and the WASM JIT, so it is slower than a native build. The first run also downloads the algorithm's WASM module.</span></div>
            <div class="reality-row"><span class="reality-badge">🚫 Not for production</span><span>Keys live only in this page's memory and are never persisted, reused, or exposed to a real peer. This is a teaching UI, not a key-management system.</span></div>
          </div>
        </details>
      </article>

      <article class="card grid-two">
        <div>
          <h3>Real FrodoKEM sizes</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Key generation size calculation">
            <table>
              <caption class="sr-only">FrodoKEM parameter sizes</caption>
              <thead><tr><th scope="col">Set</th><th scope="col">Public key</th><th scope="col">Private key</th><th scope="col">NIST target</th><th scope="col">Core-SVP quantum<sup class="cite">&Dagger;</sup></th></tr></thead>
              <tbody>
                <tr><td>FrodoKEM-640</td><td>9,616 bytes</td><td>19,888 bytes</td><td>Category 1</td><td>~132 bits</td></tr>
                <tr><td>FrodoKEM-976</td><td>15,632 bytes</td><td>31,296 bytes</td><td>Category 3</td><td>~191 bits</td></tr>
                <tr><td>FrodoKEM-1344</td><td>21,520 bytes</td><td>43,088 bytes</td><td>Category 5</td><td>~250 bits</td></tr>
              </tbody>
            </table>
          </div>
          <p class="bench-method">These are the sizes of eFrodoKEM-*-AES, the variant this lab runs. Reusable, salted FrodoKEM has the same public- and private-key sizes; only its ciphertext is larger, by a 32/48/64-byte salt<sup class="cite"><a href="#ref-4">[4]</a></sup> (see the ciphertext table in <a href="#kem">Exhibit 3</a>).</p>
          <p class="bench-method">&Dagger; Two columns, two conventions, kept apart on purpose. The NIST target is the category the parameter set <em>aims at</em>; the core-SVP figure is the FrodoKEM team's own estimate of the cost of the best known lattice attack (specification Table 2<sup class="cite"><a href="#ref-4">[4]</a></sup>, column Q). That table also reports a deliberately pessimistic <em>plausible-attack</em> column — 104, 150 and 197 bits — which prices in speedups nobody has demonstrated. Those are not this column, and because other submissions publish no equivalent they must not be compared across schemes.</p>
          <p class="bench-method">Which sets are standardized: ISO/IEC 18033-2:2006/Amd 2:2026 specifies eight FrodoKEM parameter sets, all at the 976 and 1344 levels (salted and ephemeral, AES and SHAKE)<sup class="cite"><a href="#ref-10">[10]</a></sup><sup class="cite"><a href="#ref-14">[14]</a></sup>. BSI's TR-02102-1 recommends the same two sizes<sup class="cite"><a href="#ref-11">[11]</a></sup>, and so does the EU's Agreed Cryptographic Mechanisms<sup class="cite"><a href="#ref-12">[12]</a></sup>. FrodoKEM-640 (Category 1) comes from the FrodoKEM specification and is not part of the ISO standard; it is shown here for comparison.</p>
          <p>Generated public key preview: <code>${state.keygenPreview || '--'}</code></p>
          <p>Private key size: ${state.keygenSkSize || '--'} bytes</p>
          <p>Generation time: ${state.keygenMs ? `${state.keygenMs.toFixed(3)} ms` : '--'}</p>
          <p>${state.keygenRatio || ''}</p>
        </div>
        <div>
          <h3>Public key size bar chart</h3>
          <div class="bar-group">
            <div class="bar-line">
              <strong>ML-KEM-768: 1,184 bytes</strong>
              <div class="bar-track"><div class="bar-fill" style="--w: ${((1184 / params.publicKey) * 100).toFixed(1)}%;"></div></div>
            </div>
            <div class="bar-line">
              <strong>${params.label}: ${params.publicKey.toLocaleString()} bytes</strong>
              <div class="bar-track"><div class="bar-fill" style="--w: 100%;"></div></div>
            </div>
          </div>
          <p>Ratio: ${params.label} public key is about ${(params.publicKey / 1184).toFixed(1)}× larger than ML-KEM-768.</p>
        </div>
      </article>

      <article class="card">
        <h3>Why are FrodoKEM keys so large?</h3>
        <p>Each key's byte count derives directly from the matrix dimensions<sup class="cite"><a href="#ref-4">[4]</a></sup>:</p>
        <div class="size-calc" tabindex="0" role="region" aria-label="FrodoKEM byte-count calculations"><span class="calc-label">pk</span> = seed_A + B matrix = 16 + n × n̄ × ⌈log₂(q)⌉/8
<span class="calc-label">e${params.label}:</span> 16 + ${params.n} × 8 × ${coefficientBits}/8 = <span class="calc-result">${computedPublicKeyBytes.toLocaleString()} bytes ${publicKeyCheck}</span>

<span class="calc-label">sk</span> = s + pk + S matrix + pkh
<span class="calc-label">e${params.label}:</span> ${params.n <= 640 ? 16 : params.n <= 976 ? 24 : 32} + ${params.publicKey.toLocaleString()} + ${params.n} × 8 × 2 + ${params.n <= 640 ? 16 : params.n <= 976 ? 24 : 32} = <span class="calc-result">${params.privateKey.toLocaleString()} bytes ✓</span>

<span class="calc-label">ct</span> = c1 + c2 = (n̄ × n × D/8) + (n̄ × n̄ × D/8)
<span class="calc-label">e${params.label}:</span> ${(8 * params.n * Math.ceil(Math.log2(params.q)) / 8).toLocaleString()} + ${(8 * 8 * Math.ceil(Math.log2(params.q)) / 8).toLocaleString()} = <span class="calc-result">${params.ciphertext.toLocaleString()} bytes ✓</span></div>
      </article>

      <article class="card callout">
        <strong>Why this matters:</strong> Large keys are the price of avoiding ring/module structure. For high-value long-term secrets, this tradeoff can be acceptable.
      </article>

      ${renderTakeaway('keygen')}
    </section>

    <section class="panel ${state.activeTab === 'kem' ? 'visible' : ''}" id="panel-kem" role="tabpanel" aria-labelledby="tab-kem" ${state.activeTab !== 'kem' ? 'hidden' : ''}>
      ${renderObjective('kem')}
      <article class="card">
        <h2>Encapsulation and decapsulation <span class="badge badge-real">Real · liboqs WASM</span></h2>
        <p><strong>eFrodoKEM-*-AES, few-ciphertext variant.</strong> This action permits at most 255 ciphertexts per public key, then requires a new keypair. Used: ${state.kemAlicePk ? ciphertextCount(state.kemAlicePk) : 0}/255. Re-rendering does not reset usage. The Exhibit 4 benchmark makes a fresh key pair for each timed batch and stays under the limit. Reusable salted FrodoKEM adds ${Object.values(REUSABLE_PARAMETERS).map(p => p.saltBytes).join('/')}-byte salts for 640/976/1344 and doubles seedSE from ${Object.values(REUSABLE_PARAMETERS).map(p => p.ephemeralSeedSEBytes).join('/')} to ${Object.values(REUSABLE_PARAMETERS).map(p => p.seedSEBytes).join('/')} bytes. See the <a href="https://frodokem.org/files/FrodoKEM-annex-20230418.pdf">April 18, 2023 rationale</a> and <a href="https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/03/">June 22, 2026 draft -03</a> (individual Informational Internet-Draft, not a final standard).</p><p>Encapsulation (run for real): sample S′, E′, E″, compute B′ = S′·A + E′ and V = S′·B + E″, encode a random message, output ciphertext (B′, C), derive the shared secret via KDF<sup class="cite"><a href="#ref-4">[4]</a></sup>.</p>
        <p>Decapsulation (run for real): compute W = B′·S, recover the message, re-encapsulate to validate, and derive the same shared secret.</p>
        <div class="controls">
          <button id="kem-gen" ${state.kemBusy ? 'disabled' : ''}>1 · Generate Alice keypair</button>
          <button id="kem-encap" ${state.kemBusy || (state.kemAlicePk !== null && ciphertextCount(state.kemAlicePk) >= MAX_CIPHERTEXTS) ? 'disabled' : ''}>2 · Bob encapsulates</button>
          <button id="kem-decap" ${state.kemBusy ? 'disabled' : ''}>3 · Alice decapsulates</button>
          <button id="kem-tamper" ${state.kemBusy ? 'disabled' : ''}>Tamper with ciphertext</button>
        </div>
        <p role="status" aria-live="polite">${state.kemStatus}</p>
        ${renderKemFlow(kemMatch)}
        ${renderCheckpoint('kem-tamper')}
        <details class="reality-panel">
          <summary>Reality check — this exhibit</summary>
          <div class="reality-content">
            <div class="reality-row"><span class="reality-badge">✅ Real</span><span>Keygen, encapsulation, and decapsulation are real FrodoKEM (liboqs/WASM). Alice's and Bob's secrets match because the LWE math agrees<sup class="cite"><a href="#ref-4">[4]</a></sup> — not because of any hash trick. The ciphertext is genuine LWE-encrypted data of the spec size.</span></div>
            <div class="reality-row"><span class="reality-badge">✅ Real tamper test</span><span>Flipping a ciphertext bit triggers FrodoKEM's IND-CCA2 implicit rejection: decapsulation returns an unrelated secret, so the round-trip genuinely fails — the mismatch is cryptographic, not cosmetic.</span></div>
            <div class="reality-row"><span class="reality-badge">🚫 Not for production</span><span>No constant-time or side-channel guarantees in this in-browser context, and keys/secrets are ephemeral and never leave the page. Use liboqs/PQClean directly to secure real data.</span></div>
          </div>
        </details>
      </article>

      <article class="card grid-two">
        <div>
          <h3>Ciphertext and secret</h3>
          <p>Ciphertext preview: <code>${state.kemCiphertext ? hexPreview(state.kemCiphertext, 64) : '--'}</code></p>
          <p>Bob shared secret${state.kemBobSecret ? ` (${state.kemBobSecret.length} bytes)` : ''}: <code>${state.kemBobSecret ? formatHex(state.kemBobSecret) : '--'}</code></p>
          <p>Alice shared secret${state.kemAliceSecret ? ` (${state.kemAliceSecret.length} bytes)` : ''}: <code>${state.kemAliceSecret ? formatHex(state.kemAliceSecret) : '--'}</code></p>
          <p>Encapsulation time: ${state.kemEncapMs ? `${state.kemEncapMs.toFixed(3)} ms` : '--'}</p>
          <p>Decapsulation time: ${state.kemDecapMs ? `${state.kemDecapMs.toFixed(3)} ms` : '--'}</p>
          ${state.kemPreTamperCt ? `<div class="ct-diff">${renderCtDiff(state.kemPreTamperCt, state.kemCiphertext)}</div>` : ''}
          <p class="${kemMatch === null ? '' : kemMatch ? 'status-ok' : 'status-bad'}">${
            kemMatch === null ? 'Secret comparison pending.' : kemMatch ? '✓ Secrets match' : '✗ Secrets mismatch'
          }</p>
        </div>
        <div>
          <h3>Ciphertext sizes by variant</h3>
          <table>
            <caption class="sr-only">Ciphertext size in bytes, including the salt for the reusable variant</caption>
            <thead><tr><th scope="col">Dimension</th><th scope="col">eFrodoKEM (runs here)</th><th scope="col">FrodoKEM (reusable, salted)</th></tr></thead>
            <tbody>
              ${Object.values(FRODO).map(p => `<tr><th scope="row">${p.n}</th><td>${p.ciphertext.toLocaleString('en-US')} bytes</td><td>${(p.ciphertext + REUSABLE_PARAMETERS[p.id].saltBytes).toLocaleString('en-US')} bytes</td></tr>`).join('')}
            </tbody>
          </table>
          <p>ML-KEM-768 ciphertext: 1,088 bytes.</p>
        </div>
      </article>

      <article class="card callout">
        <strong>Why this matters:</strong> FrodoKEM-976 ciphertext is about 15KB. For infrequent, high-value key exchanges this overhead is often acceptable.
      </article>

      ${renderTakeaway('kem')}
    </section>

    <section class="panel ${state.activeTab === 'compare' ? 'visible' : ''}" id="panel-compare" role="tabpanel" aria-labelledby="tab-compare" ${state.activeTab !== 'compare' ? 'hidden' : ''}>
      ${renderObjective('compare')}
      <article class="card">
        <h2>FrodoKEM vs ML-KEM: conservative choice <span class="badge badge-real">Real · measured here</span></h2>
        <p>Size and security data below are from published specifications<sup class="cite"><a href="#ref-3">[3]</a></sup><sup class="cite"><a href="#ref-4">[4]</a></sup>. The timing rows are <strong>measured on your device</strong>. Each real liboqs WASM operation runs in batches long enough for the browser's timer; the table shows the median time per operation and the range across batches.</p>
        ${renderCheckpoint('compare')}
        <button id="run-compare" ${state.compareBusy ? 'disabled' : ''}>${state.compareBusy ? 'Benchmarking…' : 'Run real benchmark (eFrodoKEM-976-AES vs ML-KEM-768)'}</button>
        <p role="status" aria-live="polite" id="compare-status">${state.compareBench}</p>
        ${renderBenchMethod()}
        <details class="reality-panel">
          <summary>Reality check — this exhibit</summary>
          <div class="reality-content">
            <div class="reality-row"><span class="reality-badge">✅ Real</span><span>Key sizes, ciphertext sizes, security levels, and standards status are from published specifications and standards<sup class="cite"><a href="#ref-3">[3]</a></sup><sup class="cite"><a href="#ref-4">[4]</a></sup><sup class="cite"><a href="#ref-10">[10]</a></sup>. The timing rows are genuine measurements of the real liboqs WASM operations running in your browser.</span></div>
            <div class="reality-row"><span class="reality-badge">⚠️ Device-dependent</span><span>Absolute milliseconds depend on your CPU, browser, and the WASM JIT, and a native build would be faster than this in-browser one. The <em>ratio</em> between the two schemes is the durable takeaway, not the raw numbers.</span></div>
            <div class="reality-row"><span class="reality-badge">🚫 Not a lab benchmark</span><span>For controlled cross-platform numbers, see the liboqs or PQClean benchmark suites.</span></div>
          </div>
        </details>
      </article>

      <article class="card table-wrap" tabindex="0" role="region" aria-label="Frodo and ML-KEM comparison">
        <table>
          <caption class="sr-only">eFrodoKEM-976-AES vs ML-KEM-768 comparison</caption>
          <thead>
            <tr><th scope="col">Property</th><th scope="col">eFrodoKEM-976-AES</th><th scope="col">ML-KEM-768</th></tr>
          </thead>
          <tbody>
            <tr><td>Hardness assumption</td><td>Plain LWE</td><td>Module-LWE (ring)</td></tr>
            <tr><td>Public key</td><td>15,632 bytes</td><td>1,184 bytes</td></tr>
            <tr><td>Ciphertext</td><td>15,744 bytes</td><td>1,088 bytes</td></tr>
            <tr><td>Shared secret</td><td>24 bytes</td><td>32 bytes</td></tr>
            <tr><td>NIST security category</td><td>Category 3 (target: ≥ AES-192 key search)</td><td>Category 3 (target: ≥ AES-192 key search)</td></tr>
            <tr><td>Core-SVP estimate, classical<sup class="cite">&dagger;</sup></td><td>~210 bits</td><td>~183 bits</td></tr>
            <tr><td>Core-SVP estimate, quantum<sup class="cite">&dagger;</sup></td><td>~191 bits</td><td>~166 bits</td></tr>
            <tr><td>Key generation <span class="sim-notice">measured here</span></td><td>${fmtOp('keygen', 'frodo')}</td><td>${fmtOp('keygen', 'mlkem')}</td></tr>
            <tr><td>Encapsulation <span class="sim-notice">measured here</span></td><td>${fmtOp('encaps', 'frodo')}</td><td>${fmtOp('encaps', 'mlkem')}</td></tr>
            <tr><td>Decapsulation <span class="sim-notice">measured here</span></td><td>${fmtOp('decaps', 'frodo')}</td><td>${fmtOp('decaps', 'mlkem')}</td></tr>
            <tr><td>Standards status</td><td>ISO/IEC 18033-2:2006/Amd 2:2026 (published June 2026)<sup class="cite"><a href="#ref-10">[10]</a></sup>; NIST: Round 3 alternate, not advanced to Round 4</td><td>FIPS 203 standard (NIST, 2024)<sup class="cite"><a href="#ref-3">[3]</a></sup>; also in ISO/IEC 18033-2:2006/Amd 2:2026<sup class="cite"><a href="#ref-10">[10]</a></sup></td></tr>
            <tr><td>Ring structure</td><td>None</td><td>Module / ring</td></tr>
            <tr><td>Deployment</td><td>Niche, high-value</td><td>Default PQ KEM</td></tr>
          </tbody>
        </table>
        <p class="bench-method">&dagger; One convention per row. The security-category row is each scheme's <em>target</em>; the core-SVP rows are each submission team's own estimate of the cost of the best known lattice attack on the underlying LWE/Module-LWE problem (FrodoKEM specification Table 2<sup class="cite"><a href="#ref-4">[4]</a></sup>; CRYSTALS-Kyber round-3 specification Table 4). The two teams' cost models are close but not identical, so read the gap as indicative rather than as a precise ranking. FrodoKEM's specification additionally reports a deliberately pessimistic <em>plausible-attack</em> column — 150 bits for FrodoKEM-976 — which prices in speedups nobody has demonstrated; Kyber's specification has no equivalent column, so that 150 must not be compared against the numbers above.</p>
      </article>

      <article class="card decision">
        <button class="collapsible-toggle" aria-expanded="${state.openCollapsibles.has('decision-tree')}" data-collapse="decision-tree">Decision tree</button>
        <div class="collapsible-body ${state.openCollapsibles.has('decision-tree') ? 'open' : ''}" id="decision-tree">
        <p>Post-quantum TLS or general use → <strong>ML-KEM-768</strong>.</p>
        <p>Maximum conservatism and size is acceptable → <strong>FrodoKEM-976</strong>.</p>
        <p>Archive secrecy horizon 20+ years → <strong>FrodoKEM-1344</strong>.</p>
        <p>Need smallest keys and fastest operation → <strong>ML-KEM-512</strong>.</p>
        <p>Maximum assurance → combine <strong>ML-KEM + FrodoKEM</strong> through a specified hybrid combiner, not the bare <code>SS = KDF(SS_mlkem || SS_frodo)</code> shown in the walkthrough below.</p>
        <p>Kyber Vault cross-link: <a href="https://systemslibrarian.github.io/crypto-lab-kyber-vault/" target="_blank" rel="noopener">https://systemslibrarian.github.io/crypto-lab-kyber-vault/</a></p>
        </div>
      </article>

      <article class="card">
        <h3>Hybrid KEM walkthrough <span class="badge badge-real">Real · liboqs WASM</span></h3>
        <p>Run two real encapsulations — ML-KEM-768 and FrodoKEM-976 — and combine their shared secrets with a KDF into one hybrid secret. With a sound, domain-separated combiner the result stays secure if <em>at least one</em> component KEM is secure.</p>
        <button id="run-hybrid" ${state.hybridBusy ? 'disabled' : ''}>${state.hybridBusy ? 'Deriving…' : 'Run hybrid KEM derivation'}</button>
        <p role="status" aria-live="polite">${state.hybridStatus}</p>
        <p class="bench-method">This demo uses <code>SHA-256(SS_mlkem ∥ SS_frodo)</code> for clarity; production deployments should use a specified hybrid combiner (e.g. per the relevant IETF/NIST guidance) rather than a bare concatenation hash.</p>
        ${state.hybridCombinedSS ? `
        <div class="hybrid-box">
          <div class="hybrid-secrets">
            <div>
              <strong>ML-KEM-768 SS:</strong><br>
              <code>${formatHex(state.hybridMlkemSS)}</code>
            </div>
            <div>
              <strong>FrodoKEM-976 SS:</strong><br>
              <code>${formatHex(state.hybridFrodoSS)}</code>
            </div>
          </div>
          <div>
            <strong>Hybrid SS = KDF(SS_mlkem || SS_frodo):</strong><br>
            <span class="hybrid-final">${formatHex(state.hybridCombinedSS)}</span>
          </div>
        </div>` : ''}
      </article>

      <article class="card callout">
        <strong>Why this matters:</strong> Ring-LWE risk remains theoretical, not a known break. FrodoKEM is explicit insurance against future structural breakthroughs.
      </article>

      ${renderTakeaway('compare')}
    </section>

    <section class="panel ${state.activeTab === 'errors' ? 'visible' : ''}" id="panel-errors" role="tabpanel" aria-labelledby="tab-errors" ${state.activeTab !== 'errors' ? 'hidden' : ''}>
      ${renderObjective('errors')}
      <article class="card">
        <h2>Error distribution: where security lives <span class="badge badge-real">Table sampling</span></h2>
        <p>FrodoKEM uses discrete table-sampled errors approximating Gaussian behavior<sup class="cite"><a href="#ref-4">[4]</a></sup>. Errors must be random enough for security and small enough for correctness.</p>
        <div class="controls">
          <button id="sample-errors">Sample 1000 errors</button>
          <button id="run-failure">Run toy decryption failure</button>
          <button id="run-fail-chart">Failure probability chart</button>
        </div>
        ${renderCheckpoint('errors-failure')}
        <p role="status" aria-live="polite">${state.errorSummary}</p>
        <p role="status" aria-live="polite">${state.failureSummary}</p>
        <details class="reality-panel">
          <summary>Reality check — this exhibit</summary>
          <div class="reality-content">
            <div class="reality-row"><span class="reality-badge">✅ Real</span><span>Each sampled error uses a random 16-bit word. Its low bit supplies the sign and its upper 15 bits select the magnitude using the published thresholds. <a href="https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf">FrodoKEM §7.5 and Table A.4</a>.</span></div>
            <div class="reality-row"><span class="reality-badge">⚠️ Simplified</span><span>Toy decryption failure is a scalar encode/noise/decode experiment at q=17 (vs matrix operations with q≥2<sup>15</sup>).</span></div>
            <div class="reality-row"><span class="reality-badge">🚫 Not guaranteed</span><span>Constant-time execution or side-channel resistance.</span></div>
          </div>
        </details>
      </article>

      <article class="card grid-two">
        <div class="hist-column">
          <h3>Histogram (selected: ${params.label})</h3>
          ${state.errorHistogram.length === 0 ? `<div class="hist-empty">
            <p>No errors sampled yet. Sample 1000 errors from the ${params.label} table to compare its sampled error with Frost's quantization error on the right.</p>
            <button id="sample-errors-inline" type="button">Sample 1000 errors</button>
          </div>` : `<div class="histogram" tabindex="-1" role="img" aria-label="Error distribution histogram for ${params.label}, showing sampled counts per error value">
            ${state.errorHistogram
              .map(
                (bin) => `<div class="hist-row"><span>${bin.value}</span><div class="hist-track"><div class="hist-fill" style="--w:${
                  (bin.count / histMax) * 100
                }%;"></div></div><span>${bin.count}</span></div>`,
              )
              .join('')}
          </div>`}
        </div>
        ${renderFrostNoisePanel()}
      </article>
      <article class="card">
        <div>
          <h3>Error comparison table</h3>
          <table>
            <caption class="sr-only">Error distribution comparison by scheme</caption>
            <thead><tr><th scope="col">Scheme</th><th scope="col">Error type</th><th scope="col">σ</th><th scope="col">Max error</th></tr></thead>
            <tbody>
              <tr><td>FrodoKEM-640</td><td>Discrete, table-sampled</td><td>2.8</td><td>±12</td></tr>
              <tr><td>FrodoKEM-976</td><td>Discrete, table-sampled</td><td>2.3</td><td>±10</td></tr>
              <tr><td>ML-KEM-768</td><td>Centered binomial CBD(2) (η₁ = η₂ = 2)</td><td>1.00</td><td>±2</td></tr>
            </tbody>
          </table>
          <p>Decryption failure rates from the FrodoKEM specification<sup class="cite"><a href="#ref-4">[4]</a></sup>: FrodoKEM-640 &asymp; 2<sup>-138.7</sup>, FrodoKEM-976 &asymp; 2<sup>-199.6</sup>, FrodoKEM-1344 &asymp; 2<sup>-252.5</sup> — each set deliberately below its own security level, so decryption-failure attacks buy an adversary nothing.</p>
        </div>
      </article>

      ${state.failProbs.length > 0 ? `
      <article class="card">
        <h3>Failure probability vs error magnitude (toy q=17)</h3>
        <div class="fail-chart">
          ${state.failProbs.map((fp) => {
            const pct = (fp.rate * 100);
            const cls = fp.rate === 0 ? 'safe' : fp.rate < 0.15 ? 'risky' : 'broken';
            return `<div class="fail-row"><span>±${fp.maxErr}</span><div class="fail-track"><div class="fail-fill ${cls}" style="--w:${Math.max(pct, 1)}%;"></div></div><span>${(pct).toFixed(1)}%</span></div>`;
          }).join('')}
        </div>
        <p>Exact toy probabilities: enumerate both equally likely message bits and every equally likely integer error from −maxErr to +maxErr, using circular nearest-message decoding modulo 17 and resolving ties to 0. Green = 0% failure, yellow = occasional, red = frequent. These finite toy probabilities do not estimate FrodoKEM decryption failure.</p>
      </article>` : ''}

      <article class="card callout">
        <strong>Why this matters:</strong> Error distributions are the bridge between LWE proofs and practical implementations. FrodoKEM chooses conservative parameters even at performance cost.
      </article>

      ${renderTakeaway('errors')}
    </section>

    <section class="panel ${state.activeTab === 'frost' ? 'visible' : ''}" id="panel-frost" role="tabpanel" aria-labelledby="tab-frost" ${state.activeTab !== 'frost' ? 'hidden' : ''}>
      ${renderObjective('frost')}
      <article class="card frost-intro">
        <h2>MAMBA-Frost: Learning With Quantization</h2>
        <p>A small rounding error can hide a secret equation while still leaving enough room to recover a message. Explore how public shifts produce that error, then follow the arithmetic through a complete toy encryption and decoding experiment.</p>
        <p class="frost-model-label"><strong>Toy panels: faithful toy model of a 2026 preprint — not conformance-tested.</strong> The separate <a href="#frost-conformance">conformance panel</a> runs the NGCC submission’s own code against reference answers.</p>
        <nav class="frost-jump-links" aria-label="MAMBA-Frost panels"><a href="#frost-error-panel">Error source beside Frodo</a><a href="#frost-pke">Toy round trip</a><a href="#frost-e8">E8 decoding</a><a href="#frost-conformance">Conformance check</a><a href="#frost-sizes">Sizes and versions</a><a href="#frost-honesty">Honesty and findings</a></nav>
      </article>
      ${renderFrostInteractivePanels()}
      ${renderFrostConformancePanel()}
      ${renderFrostStaticPanels()}
      ${renderTakeaway('frost')}
    </section>

    <section class="panel ${state.activeTab === 'landscape' ? 'visible' : ''}" id="panel-landscape" role="tabpanel" aria-labelledby="tab-landscape" ${state.activeTab !== 'landscape' ? 'hidden' : ''}>
      ${renderObjective('landscape')}
      <article class="card">
        <h2>FrodoKEM in the PQ KEM landscape <span class="badge badge-real">Published data</span></h2>
        <p>Quantum computers already exist. Even a fault-tolerant machine can be too small or slow
          for Q-Day, when a quantum computer could break a system like RSA at real key sizes. The post-quantum KEMs below
          run on ordinary computers and aim to protect key exchange even then.</p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Post-quantum family comparison">
          <table>
            <caption class="sr-only">Post-quantum KEM landscape comparison</caption>
            <thead><tr><th scope="col">KEM</th><th scope="col">Basis</th><th scope="col">Standards status</th><th scope="col">Key size</th><th scope="col">Speed</th></tr></thead>
            <tbody>
              <tr><td>ML-KEM</td><td>Module-LWE</td><td>FIPS 203 (2024); ISO/IEC standard, June 2026<sup class="cite"><a href="#ref-10">[10]</a></sup></td><td>~1KB</td><td>Fast</td></tr>
              <tr><td>FrodoKEM</td><td>Plain LWE</td><td>ISO/IEC standard, June 2026<sup class="cite"><a href="#ref-10">[10]</a></sup>; NIST Round 3 alternate, not advanced</td><td>~15KB</td><td>Slower</td></tr>
              <tr><td>BIKE</td><td>Code-based</td><td>Round 4 candidate; not selected (NIST IR 8545, 2025)</td><td>~1.5KB</td><td>Slow</td></tr>
              <tr><td>HQC</td><td>Code-based</td><td>Selected for standardization, March 2025 (NIST IR 8545); FIPS draft pending<sup class="cite"><a href="#ref-5">[5]</a></sup></td><td>4,514 B (HQC-3)</td><td>Slow</td></tr>
              <tr><td>Classic McEliece</td><td>Code-based</td><td>ISO/IEC standard, June 2026<sup class="cite"><a href="#ref-10">[10]</a></sup>; not selected by NIST; BSI advises against it for new developments (October 1, 2026)<sup class="cite"><a href="#ref-13">[13]</a></sup></td><td>~261KB</td><td>Slow</td></tr>
            </tbody>
          </table>
        </div>
      </article>

      <article class="card grid-two">
        <div>
          <h3>Cross-demo links</h3>
          <ul>
            <li><a href="https://systemslibrarian.github.io/crypto-lab-kyber-vault/" target="_blank" rel="noopener">ML-KEM demo</a></li>
            <li><a href="https://systemslibrarian.github.io/crypto-lab-bike-vault/" target="_blank" rel="noopener">BIKE demo</a></li>
            <li><a href="https://systemslibrarian.github.io/crypto-lab-hqc-vault/" target="_blank" rel="noopener">HQC demo</a></li>
            <li><a href="https://systemslibrarian.github.io/crypto-lab-mceliece-gate/" target="_blank" rel="noopener">Classic McEliece demo</a></li>
            <li><a href="https://systemslibrarian.github.io/crypto-compare/" target="_blank" rel="noopener">Crypto Compare dashboard</a></li>
          </ul>
        </div>
        <div>
          <button class="collapsible-toggle" aria-expanded="${state.openCollapsibles.has('belt-suspenders')}" data-collapse="belt-suspenders">Belt-and-suspenders recommendation</button>
          <div class="collapsible-body ${state.openCollapsibles.has('belt-suspenders') ? 'open' : ''}" id="belt-suspenders">
          <p>For most deployments, ML-KEM-768 is enough. For highest assurance, combine ML-KEM-768 + FrodoKEM-976.</p>
          <p>Hybrid secret derivation, as this demo does it: <code>SS = KDF(SS_mlkem || SS_frodo)</code>, which joins the two secrets and hashes them. The goal is a key that stays secure if either KEM survives. That property holds for a properly designed combiner that also binds the ciphertexts and the context (labels saying which protocol and which keys the secret belongs to). This one-line demo does not establish it, so do not deploy the bare construction.</p>
          <p>20-year horizon framing: FrodoKEM is explicit insurance against uncertain long-term structural risk.</p>
          <p>Deployment notes: FrodoKEM was originated at Microsoft Research. It is not part of the mainstream TLS stacks — Amazon's s2n-tls, for instance, documents ML-KEM as the only post-quantum key exchange it supports — so expect to reach for it deliberately rather than find it on by default.</p>
          </div>
        </div>
      </article>

      <article class="card callout">
        <strong>Why this matters:</strong> FrodoKEM is not the default KEM. It is the conservative option for secrets where long-term risk tolerance is near zero. That is the role European guidance gives it: Germany's BSI recommends FrodoKEM-976 and FrodoKEM-1344 for long-term confidentiality<sup class="cite"><a href="#ref-11">[11]</a></sup>, and the EU's Agreed Cryptographic Mechanisms v3.0, published by ENISA, lists FrodoKEM as recommended<sup class="cite"><a href="#ref-12">[12]</a></sup> — in both cases combined with another key-agreement mechanism, not on its own.
      </article>

      ${renderTakeaway('landscape')}
    </section>

    <section class="panel ${state.activeTab === 'divide' ? 'visible' : ''}" id="panel-divide" role="tabpanel" aria-labelledby="tab-divide" ${state.activeTab !== 'divide' ? 'hidden' : ''}>
      ${renderObjective('divide')}

      <article class="card evidence-key">
        <h2 class="divide-title">Research directions and standards context</h2>
        <p>This exhibit keeps two questions apart. Where are researchers working? And what have standards bodies actually chosen? A research focus is not a national decision.</p>
        <h3>How to read this exhibit</h3>
        <p>Fact, decision, and interpretation mix here, so each claim below is tagged:</p>
        <ul class="evidence-legend">
          <li><span class="ev ev-spec">Published spec</span> in a public, peer-reviewable document</li>
          <li><span class="ev ev-decision">Standards decision</span> an official standards-body action</li>
          <li><span class="ev ev-statement">Public statement</span> an attributed quote or announcement</li>
          <li><span class="ev ev-interp">Interpretation</span> strategic analysis, not a sourced fact</li>
          <li><span class="ev ev-unknown">Unknown</span> not yet publicly specified</li>
        </ul>
      </article>

      <article class="card">
        <h2>Structured and unstructured lattices <span class="badge badge-real">Sourced analysis</span></h2>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Standards and algorithm comparison">
          <table class="divide-table">
            <caption class="sr-only">Structured vs unstructured lattice comparison</caption>
            <thead>
              <tr>
                <th scope="col"></th>
                <th scope="col">Structured lattices</th>
                <th scope="col">Unstructured (plain) lattices</th>
              </tr>
            </thead>
            <tbody>
              <tr><td>Math basis</td><td>Ring-LWE / Module-LWE</td><td>Plain LWE (no ring)</td></tr>
              <tr><td>Speed</td><td>Fast — NTT-optimized</td><td>Slower — matrix multiply</td></tr>
              <tr><td>Key sizes</td><td>Compact (~800 B – 1.5 KB)</td><td>Large (~10–20 KB)</td></tr>
              <tr><td>Security assumption</td><td>LWE plus ring or module structure</td><td>Plain LWE, no extra structure</td></tr>
              <tr class="divide-highlight"><td>Polynomial ring structure</td><td>Present</td><td>Absent</td></tr>
              <tr><td>Standards status</td><td>NIST FIPS 203/204 (2024)</td><td>FrodoKEM: ISO/IEC 18033-2:2006/Amd 2:2026<sup class="cite"><a href="#ref-10">[10]</a></sup>. No Chinese national standard selected yet.</td></tr>
              <tr><td>Named algorithms</td><td>ML-KEM, ML-DSA, FALCON</td><td>FrodoKEM; Scloud+ (ePrint 2024/1306, a research design)</td></tr>
            </tbody>
          </table>
        </div>
        <p>Algebraic lattice schemes gain their speed from a mathematical shortcut: polynomial ring arithmetic, accelerated by the Number Theoretic Transform (NTT)<sup class="cite"><a href="#ref-6">[6]</a></sup>. That same structure is an extra attack surface — one that the underlying plain-LWE hardness proof does not cover.</p>
        <h3>What does a second design buy us?</h3>
        <p>Switching from ML-KEM-768 to ML-KEM-1024 changes the parameters but keeps the same polynomial ring. FrodoKEM uses a plain LWE matrix instead. If a new method depends on the ring’s repeated patterns, it may have no direct counterpart in FrodoKEM. A general advance against LWE could still affect both.</p>
        <p>One example is <a href="https://github.com/anthropics/formal-math/blob/main/lattices/PaperDefs/P01/Cases.lean">Anthropic’s quantum result for large-degree families</a>. Its ML-KEM-like key recovery theorem starts at degree 2<sup>29</sup> under additional modulus conditions. Standard ML-KEM uses degree 256. This result establishes neither a practical break nor a security ranking.</p>
        <p><a href="https://systemslibrarian.github.io/crypto-lab-structure-lens/#level-2">Try the matrix reconstruction exercise</a>, then compare the public key and ciphertext sizes here. How much extra bandwidth would you budget to avoid relying on that ring?</p>
      </article>

      <article class="card">
        <h2>Research focus: Scloud+, a design without ring structure</h2>
        <div class="caveat-box" role="note">
          <strong>⚠ A published paper, not yet a standard.</strong> <span class="ev ev-spec">Published spec</span> Scloud+ <em>does</em> have a published cryptographic specification: Wang et al., "Scloud+: a Lightweight LWE-based KEM without Ring/Module Structure", IACR ePrint 2024/1306, published at SSR 2024<sup class="cite"><a href="#ref-9">[9]</a></sup>. It gives three parameter sets, key and ciphertext sizes, core-SVP security estimates and a decryption-failure analysis; the sibling demo <a href="https://systemslibrarian.github.io/crypto-lab-scloud-vault/" target="_blank" rel="noopener">scloud-vault</a> is built on it. <span class="ev ev-unknown">Unknown</span> What is not public is the <em>standard</em>: no Chinese national standard has been issued, and which design or parameters it will name is still open.
        </div>
        <p><span class="ev ev-spec">Published spec</span> Scloud+ comes from researchers in China. Its authors are at Tsinghua University, the Communication University of China, Huawei, the Shandong Institute of Blockchain, and the Digital Currency Institute of the People's Bank of China<sup class="cite"><a href="#ref-9">[9]</a></sup>. Like FrodoKEM, it uses plain (unstructured) LWE, with no ring or module structure. Its abstract calls this "a conservative choice", because it resists "potential attacks exploiting algebraic structures", and names the cost: "limited computational and communication efficiency"<sup class="cite"><a href="#ref-9">[9]</a></sup>.</p>
        <blockquote>
          <span class="ev ev-statement">Public statement</span>
          International standards based on algebraic lattices "have some degree of security degradation," whereas "structureless cryptographic algorithms basically do not have this problem."
          <footer>— Wang Xiaoyun, Tsinghua University, as reported by Reuters from the National People's Congress, Beijing, 19 March 2026<sup class="cite"><a href="#ref-8">[8]</a></sup></footer>
        </blockquote>
        <p>Wang Xiaoyun of Tsinghua University is also listed as an author of the Scloud+ paper<sup class="cite"><a href="#ref-9">[9]</a></sup>. So the quotation is a researcher's view of a research direction. It is not a national standards decision.</p>
        <p><span class="ev ev-unknown">Unknown</span> Scloud+'s parameter sets, key sizes and security estimates are published (ePrint 2024/1306<sup class="cite"><a href="#ref-9">[9]</a></sup>). Whether a Chinese national standard will use Scloud+, or any of its parameter sets, is not settled.</p>
        <p><span class="ev ev-decision">Standards decision</span> On February 5, 2025, China's Institute of Commercial Cryptography Standards (商用密码标准研究院) issued a global call for next-generation commercial cryptographic algorithms — public-key, hash and block-cipher<sup class="cite"><a href="#ref-7">[7]</a></sup>. The call names the threat from quantum computing as its reason. Entries will be evaluated for security, performance and other features, and the winners will go on to standardization. The call welcomes public review and encourages international cooperation in algorithm design. It does not name a preferred design.</p>
        <p><span class="ev ev-statement">Public statement</span> Wang Xiaoyun projected a three-to-five year timeline to domestic standards, with finance and energy sectors first in line for migration.</p>
      </article>

      <article class="card">
        <h2>NIST's backup: a second algorithm family</h2>
        <p><span class="ev ev-decision">Standards decision</span> In March 2025, NIST selected <strong>HQC</strong> — a code-based algorithm using completely different mathematics (error-correcting codes, not lattices) — as the fifth algorithm to be standardized, and a backup KEM alongside ML-KEM<sup class="cite"><a href="#ref-5">[5]</a></sup>. Dustin Moody, NIST's PQC project lead, stated the rationale directly: having a fallback in case ML-KEM proves vulnerable.</p>
        <p><span class="ev ev-statement">Public statement</span> NIST's announcement says HQC "is based on different math than ML-KEM, which could be important if a weakness were discovered in ML-KEM", and that ML-KEM "will remain the recommended choice for general encryption"<sup class="cite"><a href="#ref-5">[5]</a></sup>. That is diversity of algorithm families. The announcement does not mention lattices without ring structure or any Chinese design, so HQC's selection does not validate a particular Chinese candidate.</p>
        <p><span class="ev ev-interp">Interpretation</span> An unstructured lattice design and a code-based backup are two different hedges. Plain LWE avoids relying on ring structure, but a general advance against LWE could still affect it. HQC avoids lattices altogether.</p>
      </article>

      <article class="card">
        <h2>FrodoKEM and Scloud+: the same basic idea</h2>
        <p>FrodoKEM is not Scloud+. Both use plain LWE with no ring or module structure, and both accept larger keys and slower operations to avoid that structure<sup class="cite"><a href="#ref-9">[9]</a></sup>. The Scloud+ specification is already public<sup class="cite"><a href="#ref-9">[9]</a></sup>, and the math you have explored in Exhibits 1–5 of this demo is the math underneath it: plain LWE over an integer matrix, with ternary secrets and Barnes-Wall lattice coding layered on top. FrodoKEM itself was evaluated by NIST up to Round 3 and is now an ISO/IEC standard<sup class="cite"><a href="#ref-10">[10]</a></sup>.</p>
        <div class="timeline">
          <div class="timeline-item"><span class="timeline-year">2016</span><span class="timeline-text">FrodoKEM published (Bos et al., Microsoft Research)</span></div>
          <div class="timeline-item"><span class="timeline-year">2022</span><span class="timeline-text">FrodoKEM not advanced past NIST Round 3 — performance concerns</span></div>
          <div class="timeline-item"><span class="timeline-year">2024</span><span class="timeline-text">NIST finalizes ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)</span></div>
          <div class="timeline-item"><span class="timeline-year">2024</span><span class="timeline-text">Scloud+ specification published (ePrint 2024/1306; SSR 2024)</span></div>
          <div class="timeline-item"><span class="timeline-year">2025</span><span class="timeline-text">NIST selects HQC as backup standard (March)</span></div>
          <div class="timeline-item"><span class="timeline-year">2025</span><span class="timeline-text">China's commercial-cryptography standards institute issues its global call for next-generation algorithms (February)</span></div>
          <div class="timeline-item"><span class="timeline-year">2026</span><span class="timeline-text">Wang Xiaoyun, a Scloud+ author, speaks in favour of structureless designs at the NPC (March)<sup class="cite"><a href="#ref-8">[8]</a></sup></span></div>
          <div class="timeline-item"><span class="timeline-year">2026</span><span class="timeline-text">FrodoKEM published as an ISO/IEC standard (ISO/IEC 18033-2:2006/Amd 2:2026, June)<sup class="cite"><a href="#ref-10">[10]</a></sup></span></div>
          <div class="timeline-item"><span class="timeline-year">2026</span><span class="timeline-text">The call's first-round KEM candidates go out for public evaluation. They include MAMBA-Frost (kem-20), another plain-LWE design, which takes its noise from public quantization instead of sampling it (<a href="#frost">Exhibit 6</a>)</span></div>
          <div class="timeline-item"><span class="timeline-year">~2028</span><span class="timeline-text">China domestic PQC standards expected; no design has been selected yet</span></div>
        </div>
      </article>

      <article class="card">
        <h2>Explore the Full Landscape</h2>
        <ul>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-kyber-vault/" target="_blank" rel="noopener"><strong>kyber-vault</strong></a> — ML-KEM structured lattice KEM (the NIST standard; FrodoKEM and Scloud+ avoid its ring structure)</li>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-dilithium-seal/" target="_blank" rel="noopener"><strong>dilithium-seal</strong></a> — ML-DSA structured lattice signatures (FIPS 204)</li>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-bike-vault/" target="_blank" rel="noopener"><strong>bike-vault</strong></a> — BIKE code-based KEM (same mathematical family as HQC, NIST's backup)</li>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-hqc-vault/" target="_blank" rel="noopener"><strong>hqc-vault</strong></a> — HQC code-based KEM (NIST's actual backup standard)</li>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-scloud-vault/" target="_blank" rel="noopener"><strong>scloud-vault</strong></a> — Scloud+, the unstructured-LWE KEM of ePrint 2024/1306, with ternary secrets and BW₃₂ lattice coding</li>
        </ul>
      </article>

      ${renderTakeaway('divide')}
    </section>

    ${renderMisconceptions()}

    <section class="about-panel" aria-label="About this demo">
      <h2>About This Demo</h2>
      <div class="about-grid">
        <div class="about-col">
          <h3>✓ This demo is</h3>
          <ul>
            <li>A working FrodoKEM playground that runs real keygen, encapsulation, and decapsulation via liboqs (WebAssembly) for all three security levels (640, 976, 1344)</li>
            <li>A demonstration of the LWE problem, noise distributions, and decryption-failure mechanics using genuine modular arithmetic</li>
            <li>An interactive tool for comparing FrodoKEM and ML-KEM by key size, security level, and <em>measured</em> in-browser speed</li>
          </ul>
        </div>
        <div class="about-col">
          <h3>✗ This demo is not</h3>
          <ul>
            <li>A key-management system — keys and shared secrets are ephemeral, kept only in page memory, and never persisted or exchanged with a real peer; the interactive action allows at most 255 ciphertexts per public key</li>
            <li>A replacement for integrating liboqs or PQClean yourself in a real application</li>
            <li>A guarantee of constant-time execution or side-channel resistance in this in-browser context</li>
          </ul>
        </div>
      </div>
    </section>

    <section class="insight-panel">
      <h2>What This Demonstrates</h2>
      <p>Most explanations of FrodoKEM focus on its difference from ML-KEM: no ring structure. This demo shows the concrete cost of that conservatism — a 15,632-byte public key versus 1,184 bytes — and lets you explore why the error distribution is the real engineering bottleneck. The toy LWE exhibit makes visible how adding a single unit of noise to a solvable linear system makes it inconsistent. That defeats exact solving. Only at full scale, with well-chosen parameters, does it become the hardness assumption FrodoKEM relies on.</p>
    </section>

    <section class="synthesis-panel" aria-labelledby="synthesis-title">
      <h2 id="synthesis-title">Put it together: choose a KEM</h2>
      <p>A system has a <strong>bandwidth budget</strong>: a limit on how many bytes each key exchange may send. Its data also needs <strong>long-term confidentiality</strong>: it must stay secret for decades, even if someone records the traffic today and attacks it years later. Would you choose ML-KEM, FrodoKEM, or a hybrid of both? Why? Use the sizes from Exhibits 2–4 and the guidance in Exhibit 7.</p>
      <details class="reality-panel synthesis-answer">
        <summary>Show a model answer</summary>
        <div class="synthesis-body">
          <p>Count the bytes first. One exchange sends a public key one way and a ciphertext back. ML-KEM-768: 1,184 + 1,088 = 2,272 bytes. eFrodoKEM-976, the variant this lab runs: 15,632 + 15,744 = 31,376 bytes. A hybrid sends both: 33,648 bytes.</p>
          <ul>
            <li>If the budget is only a few kilobytes, choose <strong>ML-KEM-768</strong>. It is the only one that fits, and it is the standard default (FIPS 203).</li>
            <li>If the budget allows about 34 KB and the secret must last decades, choose a <strong>hybrid of ML-KEM-768 and FrodoKEM-976</strong>. FrodoKEM does not rely on ring or module structure, so a new attack on that structure may have no direct counterpart against it. Both BSI and the EU guidance recommend FrodoKEM only in combination with another key-agreement mechanism, not on its own<sup class="cite"><a href="#ref-11">[11]</a></sup><sup class="cite"><a href="#ref-12">[12]</a></sup>.</li>
            <li><strong>FrodoKEM alone</strong> is the weakest answer. It costs almost as many bytes as the hybrid, and that guidance recommends it only in combination.</li>
          </ul>
          <p>If you choose the hybrid, join the two secrets with a specified hybrid combiner, not this page's one-line hash.</p>
        </div>
      </details>
    </section>

  </main>
  ${renderFrostReading()}
    <section class="references-section shell" id="references">
      <h2>Sources & References</h2>
      <div class="impl-note">
        <strong>Implementation note:</strong> Exhibits 2–4 run real FrodoKEM and ML-KEM-768 from <a href="https://github.com/open-quantum-safe/liboqs" target="_blank" rel="noopener">liboqs</a> compiled to WebAssembly (via the <code>@oqs/liboqs-js</code> package), using the eFrodoKEM-*-AES variants whose sizes match the tables above. Keygen, encapsulation, decapsulation, the tamper test, the timing benchmark, and the hybrid derivation are genuine cryptographic operations. The first-principles LWE solver (Exhibit 1) and the q=17 decryption-failure experiment (Exhibit 5) are deliberately toy-scale teaching models. Exhibit 5's error sampling uses FrodoKEM's published table, and its MAMBA-Frost panel uses each source document's real quantization steps (Δ = 64 and 256 in the ePrint paper, 32 and 1024 in the NGCC submission), enumerating every dither residue exactly at one illustrative input. Exhibit 6's round trip and E8 panels are toy models; its conformance panel checks a port of the NGCC submission's code against the official known-answer records. To secure real data, integrate liboqs or PQClean directly rather than copying this UI.
      </div>
      <ol class="reference-list">
        <li id="ref-1">Regev, O. (2005). "On Lattices, Learning with Errors, Random Linear Codes, and Cryptography." <em>Proceedings of the 37th ACM Symposium on Theory of Computing (STOC)</em>, pp. 84–93. <a href="https://doi.org/10.1145/1060590.1060603" target="_blank" rel="noopener">doi:10.1145/1060590.1060603</a></li>
        <li id="ref-2">Bos, J. W., Costello, C., Ducas, L., Mironov, I., Naehrig, M., Nikolaenko, V., Raghunathan, A., Stebila, D. (2016). "Frodo: Take off the Ring! Practical, Quantum-Secure Key Exchange from LWE." <em>ACM CCS 2016</em>. <a href="https://doi.org/10.1145/2976749.2978425" target="_blank" rel="noopener">doi:10.1145/2976749.2978425</a></li>
        <li id="ref-3">NIST (2024). "Module-Lattice-Based Key-Encapsulation Mechanism Standard." <em>FIPS 203</em>. <a href="https://doi.org/10.6028/NIST.FIPS.203" target="_blank" rel="noopener">doi:10.6028/NIST.FIPS.203</a></li>
        <li id="ref-4">Naehrig, M. et al. (2017–2023). "FrodoKEM: Learning With Errors Key Encapsulation." NIST PQC Round 3 Submission &amp; Specification. <a href="https://frodokem.org/" target="_blank" rel="noopener">frodokem.org</a></li>
        <li id="ref-5">NIST (2025). "NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption." News release, March 11, 2025. <a href="https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption" target="_blank" rel="noopener">nist.gov</a></li>
        <li id="ref-6">Lyubashevsky, V., Peikert, C., Regev, O. (2010). "On Ideal Lattices and Learning with Errors Over Rings." <em>EUROCRYPT 2010</em>, LNCS 6110, pp. 1–23. <a href="https://doi.org/10.1007/978-3-642-13190-5_1" target="_blank" rel="noopener">doi:10.1007/978-3-642-13190-5_1</a></li>
        <li id="ref-7">Institute of Commercial Cryptography Standards / 商用密码标准研究院 (2025). "关于开展新一代商用密码算法征集活动的公告" ("Announcement on launching the solicitation of next-generation commercial cryptographic algorithms"), February 5, 2025, issued under the work arrangements of the Cryptography Industry Standardization Technical Committee (密码行业标准化技术委员会). <a href="https://www.niccs.org.cn/symmbzyjy/tzgg/pc/content/1937422988373135360/content_1937422988373135360.html" target="_blank" rel="noopener">niccs.org.cn</a></li>
        <li id="ref-8">Chen, L. (2026). "China likely to have standards for post-quantum cryptography in 3 years, expert says." <em>Reuters</em>, Beijing, March 19, 2026 — Wang Xiaoyun's remarks on structureless lattice cryptography, made on the sidelines of the National People's Congress; the quotation above is the wire story's translation. <a href="https://www.yahoo.com/news/articles/china-likely-standards-post-quantum-035603345.html" target="_blank" rel="noopener">Reuters wire story</a></li>
        <li id="ref-9">Wang, A., Zheng, Z., Zhao, C., Qiu, Z., Zeng, G., Yuan, Y., Mu, C., Wang, X. (2025). "Scloud+: An Efficient LWE-Based KEM Without Ring/Module Structure." <em>Security Standardisation Research, SSR 2024</em>, LNCS 15559, pp. 147–174. <a href="https://doi.org/10.1007/978-3-031-87541-0_7" target="_blank" rel="noopener">doi:10.1007/978-3-031-87541-0_7</a>; <a href="https://eprint.iacr.org/2024/1306" target="_blank" rel="noopener">author preprint</a></li>
        <li id="ref-10">ISO/IEC (2026). "Information technology — Security techniques — Encryption algorithms — Part 2: Asymmetric ciphers — Amendment 2." <em>ISO/IEC 18033-2:2006/Amd 2:2026</em>, Edition 1, June 2026 (ISO/IEC JTC 1/SC 27). <a href="https://www.iso.org/standard/86890.html" target="_blank" rel="noopener">iso.org/standard/86890</a></li>
        <li id="ref-11">Bundesamt für Sicherheit in der Informationstechnik (BSI) (2026). "Kryptographische Verfahren: Empfehlungen und Schlüssellängen." <em>Technische Richtlinie TR-02102-1</em>, Version 2026-01, January 23, 2026 — recommends FrodoKEM-976 and FrodoKEM-1344 for long-term protection of confidential information, in combination with a classical key-agreement mechanism. <a href="https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile" target="_blank" rel="noopener">bsi.bund.de (German)</a>; <a href="https://bsi.bund.de/dok/TR-02102-en" target="_blank" rel="noopener">English courtesy translation</a></li>
        <li id="ref-12">European Cybersecurity Certification Group, Sub-group on Cryptography (2026). "Agreed Cryptographic Mechanisms," Version 3.0, December 2026, published by ENISA — Section 5.4 lists FrodoKEM and eFrodoKEM [ISO18033-2-Amd-2] as recommended, with notes that LWE/MLWE KEMs should not be used standalone (note 62) and that FrodoKEM-1344 or FrodoKEM-976 should be used (note 64). <a href="https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en" target="_blank" rel="noopener">certification.enisa.europa.eu</a></li>
        <li id="ref-13">Bundesamt für Sicherheit in der Informationstechnik (BSI) (2026). "Fortschritte in der Kryptoanalyse von Classic McEliece" (Advances in the cryptanalysis of Classic McEliece). Press release, October 1, 2026 — advises that Classic McEliece currently not be used for new developments; ML-KEM and FrodoKEM are not affected and are to be preferred. <a href="https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html" target="_blank" rel="noopener">bsi.bund.de (German)</a></li>
        <li id="ref-14">Legion of the Bouncy Castle (2026). Release notes, Bouncy Castle Java version 1.85 — its implementation of ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14, records that the standard specifies eight FrodoKEM parameter sets at the 976 and 1344 levels (OIDs 1.0.18033.2.2.7.1–.8). Cited because ISO's free preview of the amendment stops before Clause 14. <a href="https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md" target="_blank" rel="noopener">github.com/bcgit/bc-java</a></li>
      </ol>
    </section>
  `;

  attachFrostNoiseControls(appRoot, () => render(false));
  attachFrostInteractiveControls(appRoot, () => render(false));
  attachFrostConformanceControls(appRoot, () => render(false));
  appRoot.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      state.activeTab = button.dataset.tab as TabId;
      history.pushState(null, '', '#' + state.activeTab);
      render();
      appRoot.querySelector<HTMLButtonElement>('#tab-' + state.activeTab)?.focus({ preventScroll: true });
    });
  });

  // Narrow-screen Previous / Next. Focus stays on the same button after the
  // re-render, or moves to the new tab if that button is gone (first or last exhibit).
  appRoot.querySelectorAll<HTMLButtonElement>('[data-exhibit-step]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.id;
      state.activeTab = button.dataset.exhibitStep as TabId;
      history.pushState(null, '', '#' + state.activeTab);
      render();
      (appRoot.querySelector<HTMLButtonElement>('#' + id) ?? appRoot.querySelector<HTMLButtonElement>('#tab-' + state.activeTab))
        ?.focus({ preventScroll: true });
    });
  });

  // Arrow-key navigation for tab list (WCAG tablist pattern)
  const tabButtons = Array.from(appRoot.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  tabButtons.forEach((btn, idx) => {
    btn.setAttribute('tabindex', btn.classList.contains('active') ? '0' : '-1');
    btn.addEventListener('keydown', (e: KeyboardEvent) => {
      let next = -1;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
        next = (idx + 1) % tabButtons.length;
      } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
        next = (idx - 1 + tabButtons.length) % tabButtons.length;
      } else if (e.key === 'Home') {
        next = 0;
      } else if (e.key === 'End') {
        next = tabButtons.length - 1;
      }
      if (next >= 0) {
        e.preventDefault();
        tabButtons[next].focus();
        tabButtons[next].click();
      }
    });
  });

  // Collapsible sections
  appRoot.querySelectorAll<HTMLButtonElement>('.collapsible-toggle').forEach((toggle) => {
    toggle.addEventListener('click', () => {
      const targetId = toggle.dataset.collapse;
      if (!targetId) return;
      const body = appRoot.querySelector(`#${targetId}`);
      if (!body) return;
      const isOpen = state.openCollapsibles.has(targetId);
      if (isOpen) {
        state.openCollapsibles.delete(targetId);
      } else {
        state.openCollapsibles.add(targetId);
      }
      body.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(!isOpen));
    });
  });

  // Prediction checkpoints: record the learner's guess, then reveal feedback.
  appRoot.querySelectorAll<HTMLButtonElement>('[data-checkpoint][data-choice]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.checkpoint;
      const choice = btn.dataset.choice;
      if (!id || !choice || state.predictions[id]) return;
      state.predictions[id] = choice;
      render();
    });
  });

  const randSecret = appRoot.querySelector<HTMLButtonElement>('#rand-secret');
  randSecret?.addEventListener('click', () => {
    state.lweSecret = [randomFromRange(0, 96), randomFromRange(0, 96), randomFromRange(0, 96)];
    state.lweOutcome = `Secret randomized to [${state.lweSecret.join(', ')}].`;
    // Both sample sets belong to the OLD secret, so both must go. Clearing only
    // the noisy set used to leave the noiseless one behind, and "Solve without
    // noise" would then answer with the previous secret — printing "recovers
    // s = [old] exactly" while the inputs above it showed the new one.
    state.lweSamples = [];
    state.lweCleanSamples = [];
    render();
  });

  const genSamples = appRoot.querySelector<HTMLButtonElement>('#gen-samples');
  genSamples?.addEventListener('click', () => {
    const s0 = parseInt(appRoot.querySelector<HTMLInputElement>('#s0')?.value ?? '0', 10) || 0;
    const s1 = parseInt(appRoot.querySelector<HTMLInputElement>('#s1')?.value ?? '0', 10) || 0;
    const s2 = parseInt(appRoot.querySelector<HTMLInputElement>('#s2')?.value ?? '0', 10) || 0;
    state.lweSecret = [mod(s0, 97), mod(s1, 97), mod(s2, 97)];
    state.lweSamples = buildToyLweSamples(state.lweSecret, true, state.lweNoiseMag);
    state.lweCleanSamples = buildToyLweSamples(state.lweSecret, false);
    state.lweOutcome = 'Generated 5 noisy samples and 3 noiseless equations from the selected secret.';
    render();
  });

  const noiseSlider = appRoot.querySelector<HTMLInputElement>('#noise-mag');
  noiseSlider?.addEventListener('input', () => {
    state.lweNoiseMag = parseInt(noiseSlider.value, 10);
    // Update label and hint text without full re-render to keep slider focus
    const label = noiseSlider.closest('.noise-slider-wrap')?.querySelector('label');
    if (label) label.innerHTML = `Error magnitude: <strong>${state.lweNoiseMag}</strong>`;
    const hint = noiseSlider.closest('.noise-slider-wrap')?.querySelector('span:last-child');
    if (hint) hint.textContent = state.lweNoiseMag === 0 ? 'No noise' : state.lweNoiseMag <= 3 ? 'Small (solvable)' : state.lweNoiseMag <= 12 ? 'Medium (hard)' : 'Large (impossible)';
    if (state.lweSamples.length > 0) {
      state.lweSamples = buildToyLweSamples(state.lweSecret, true, state.lweNoiseMag);
      state.lweOutcome = `Regenerated samples with error magnitude ±${state.lweNoiseMag}.`;
      // Update just the samples table and outcome text
      const tbody = appRoot.querySelector('#panel-lwe table tbody');
      if (tbody) {
        tbody.innerHTML = state.lweSamples.map(
          (row, i) => `<tr><td>${i + 1}</td><td>[${row.a.join(', ')}]</td><td>${row.b}</td><td>${row.e}</td></tr>`
        ).join('');
      }
      const outcome = appRoot.querySelector('#panel-lwe [role="status"]');
      if (outcome) outcome.textContent = state.lweOutcome;
    }
  });

  const matrixAnimBtn = appRoot.querySelector<HTMLButtonElement>('#run-matrix-anim');
  matrixAnimBtn?.addEventListener('click', () => {
    runMatrixAnimation();
  });

  const solveClean = appRoot.querySelector<HTMLButtonElement>('#solve-clean');
  solveClean?.addEventListener('click', () => {
    if (state.lweCleanSamples.length < 3) {
      state.lweOutcome = 'Generate samples first.';
      render();
      return;
    }
    const solved = solve3x3Mod97(state.lweCleanSamples);
    state.lweOutcome = solved
      ? `Without noise, Gaussian elimination recovers s = [${solved.join(', ')}] exactly.`
      : 'Noiseless system was singular; generate new samples.';
    render();
  });

  const solveNoisy = appRoot.querySelector<HTMLButtonElement>('#solve-noisy');
  solveNoisy?.addEventListener('click', () => {
    if (state.lweSamples.length < 3) {
      state.lweOutcome = 'Generate noisy samples first.';
      render();
      return;
    }
    const candidate = solve3x3Mod97(state.lweSamples.slice(0, 3));
    if (!candidate) {
      state.lweOutcome = 'Noisy system was singular; regenerate samples.';
      render();
      return;
    }
    const residuals = state.lweSamples.map((row) => mod(vecDot(row.a, candidate, 97) - row.b, 97));
    const inconsistent = residuals.some((r) => r !== 0);
    state.lweOutcome = inconsistent
      ? `With noise, equations become inconsistent. Candidate s = [${candidate.join(', ')}], residuals = [${residuals.join(', ')}].`
      : `This sample happened to fit exactly. Try again; noise usually breaks exact solving.`;
    render();
  });

  const paramSelect = appRoot.querySelector<HTMLSelectElement>('#param-select');
  paramSelect?.addEventListener('change', () => {
    if (state.kemBusy) { render(); return; }
    if (state.selectedParam !== paramSelect.value) {
      state.errorHistogram = [];
      state.errorSummary = 'Parameters changed. Sample 1000 errors for the selected distribution.';
    }
    state.selectedParam = paramSelect.value as FrodoId;
    state.kemParamId = null;
    state.kemAlicePk = null;
    state.kemAliceSk = null;
    state.kemCiphertext = null;
    state.kemBobSecret = null;
    state.kemAliceSecret = null;
    state.kemPreTamperCt = null;
    state.kemEncapMs = 0;
    state.kemDecapMs = 0;
    state.kemStatus = 'Parameters changed: generate a fresh Alice keypair.';
    render();
  });

  const runKeygen = appRoot.querySelector<HTMLButtonElement>('#run-keygen');
  runKeygen?.addEventListener('click', async () => {
    if (state.keygenBusy) return;
    const p = FRODO[state.selectedParam];
    state.keygenBusy = true;
    state.keygenRatio = '';
    state.keygenPreview = '';
    state.keygenSkSize = 0;
    state.keygenMs = 0;
    render();
    try {
      // REAL: liboqs expands seedA via AES/SHAKE, samples S,E, computes B = A·S + E mod q.
      const kem = await getFrodoKem(p.id);
      await yieldToPaint();
      const start = performance.now();
      const { publicKey, secretKey } = kem.generateKeyPair();
      state.keygenMs = performance.now() - start;
      state.keygenPreview = hexPreview(publicKey, 64);
      state.keygenSkSize = secretKey.length;
      state.keygenRatio = `${p.label} public key (${publicKey.length.toLocaleString()} bytes) is ${(publicKey.length / 1184).toFixed(1)}× the size of an ML-KEM-768 public key.`;
    } catch {
      state.keygenRatio = 'Key generation failed — the FrodoKEM WASM module could not load in this browser.';
    } finally {
      state.keygenBusy = false;
      render();
    }
  });

  const kemGen = appRoot.querySelector<HTMLButtonElement>('#kem-gen');
  kemGen?.addEventListener('click', async () => {
    if (state.kemBusy) return;
    const p = FRODO[state.selectedParam];
    state.kemBusy = true;
    state.kemStatus = `Generating Alice's ${p.label} keypair… (first run downloads the WASM module)`;
    render();
    try {
      // REAL FrodoKEM key generation via liboqs.
      const kem = await getFrodoKem(p.id);
      await yieldToPaint();
      const { publicKey, secretKey } = kem.generateKeyPair();
      state.kemParamId = p.id;
      state.kemAlicePk = publicKey;
      state.kemAliceSk = secretKey;
      state.kemCiphertext = null;
      state.kemBobSecret = null;
      state.kemAliceSecret = null;
      state.kemEncapMs = 0;
      state.kemDecapMs = 0;
      state.kemPreTamperCt = null;
      state.kemStatus = `Alice's real ${p.label} keypair is ready (pk ${publicKey.length.toLocaleString()} B, sk ${secretKey.length.toLocaleString()} B). Bob can encapsulate now.`;
    } catch {
      state.kemStatus = 'Key generation failed — the FrodoKEM WASM module could not load in this browser.';
    } finally {
      state.kemBusy = false;
      render();
    }
  });

  const kemEncap = appRoot.querySelector<HTMLButtonElement>('#kem-encap');
  kemEncap?.addEventListener('click', async () => {
    if (state.kemBusy) return;
    if (!state.kemAlicePk || !state.kemParamId) {
      state.kemStatus = 'Generate Alice keypair first.';
      render();
      return;
    }
    const id = state.kemParamId;
    state.kemBusy = true;
    state.kemStatus = `Bob is encapsulating against Alice's ${FRODO[id].label} public key…`;
    render();
    try {
      // REAL encapsulation: sample S',E',E"; B' = S'A + E'; V = S'B + E";
      // encode a random μ; ciphertext = (c1, c2); shared secret = KDF(...).
      const kem = await getFrodoKem(id);
      await yieldToPaint();
      const start = performance.now();
      const { ciphertext, sharedSecret } = limitedEncapsulation(state.kemAlicePk!, () => kem.encapsulate(state.kemAlicePk!));
      state.kemEncapMs = performance.now() - start;
      state.kemCiphertext = ciphertext;
      state.kemBobSecret = sharedSecret;
      state.kemAliceSecret = null;
      state.kemPreTamperCt = null;
      state.kemStatus = `Bob encapsulated with ${FRODO[id].label}: ciphertext ${ciphertext.length.toLocaleString()} B, shared secret ${sharedSecret.length} B. Now let Alice decapsulate.`;
    } catch {
      state.kemStatus = state.kemAlicePk && ciphertextCount(state.kemAlicePk) >= MAX_CIPHERTEXTS ? 'eFrodoKEM key exhausted: generate a new keypair before ciphertext 256.' : 'Encapsulation failed unexpectedly.';
    } finally {
      state.kemBusy = false;
      render();
    }
  });

  const kemDecap = appRoot.querySelector<HTMLButtonElement>('#kem-decap');
  kemDecap?.addEventListener('click', async () => {
    if (state.kemBusy) return;
    if (!state.kemAliceSk || !state.kemCiphertext || !state.kemParamId) {
      state.kemStatus = 'Encapsulate first.';
      render();
      return;
    }
    const id = state.kemParamId;
    state.kemBusy = true;
    state.kemAliceSecret = null;
    state.kemDecapMs = 0;
    state.kemStatus = `Alice is decapsulating with her ${FRODO[id].label} secret key…`;
    render();
    try {
      // REAL decapsulation: W = B'·S; recover μ; re-encapsulate to validate;
      // derive the shared secret (or, on a bad ciphertext, an implicit-reject secret).
      const kem = await getFrodoKem(id);
      await yieldToPaint();
      const start = performance.now();
      state.kemAliceSecret = kem.decapsulate(state.kemCiphertext!, state.kemAliceSk!);
      state.kemDecapMs = performance.now() - start;
      const tampered = state.kemPreTamperCt !== null;
      const match = state.kemBobSecret ? bytesEqual(state.kemAliceSecret, state.kemBobSecret) : false;
      state.kemStatus = match
        ? "Alice decapsulated and recovered the identical shared secret — the KEM round-trip succeeded."
        : tampered
          ? 'Alice decapsulated, but the secret does NOT match: FrodoKEM detected the tampered ciphertext and returned an implicit-rejection secret.'
          : 'Alice decapsulated, but the secrets do not match.';
    } catch {
      state.kemStatus = 'Decapsulation failed unexpectedly.';
    } finally {
      state.kemBusy = false;
      render();
    }
  });

  const kemTamper = appRoot.querySelector<HTMLButtonElement>('#kem-tamper');
  kemTamper?.addEventListener('click', () => {
    if (state.kemBusy) return;
    if (!state.kemCiphertext) {
      state.kemStatus = 'No ciphertext to tamper.';
      render();
      return;
    }
    if (!state.kemPreTamperCt) {
      state.kemPreTamperCt = new Uint8Array(state.kemCiphertext);
    }
    const idx = randomInt(state.kemCiphertext.length);
    state.kemCiphertext[idx] = state.kemCiphertext[idx] ^ 0x01;
    state.kemAliceSecret = null;
    state.kemDecapMs = 0;
    if (bytesEqual(state.kemCiphertext, state.kemPreTamperCt)) {
      state.kemPreTamperCt = null;
      state.kemStatus = 'Restored Bob’s original ciphertext. Decapsulate again to compare the secrets.';
    } else {
      state.kemStatus = `Flipped one bit of the ciphertext at byte ${idx}. Decapsulate again to observe implicit rejection.`;
    }
    render();
  });

  const runCompare = appRoot.querySelector<HTMLButtonElement>('#run-compare');
  runCompare?.addEventListener('click', async () => {
    if (state.compareBusy) return;
    state.compareBusy = true;
    state.compareBench = 'Benchmarking real key generation, encapsulation and decapsulation in your browser…';
    render();
    // Progress goes straight into the status line; a full render per step would
    // rebuild the whole page while the benchmark runs.
    const progress = (text: string): void => {
      state.compareBench = text;
      const line = appRoot.querySelector<HTMLElement>('#compare-status');
      if (line) line.textContent = text;
    };
    try {
      // REAL benchmark of actual liboqs WASM ops on THIS device. The one-time
      // WASM load is measured separately. Each operation is timed in batches of
      // at least TARGET_BATCH_MS (see bench.ts), because a single ML-KEM
      // operation is close to the browser timer's resolution.
      const frodoLoad0 = performance.now();
      const frodo = await getFrodoKem('frodo976');
      const frodoLoadMs = performance.now() - frodoLoad0;
      const mlLoad0 = performance.now();
      const mlkem = await getMlKem768();
      const mlLoadMs = performance.now() - mlLoad0;
      await yieldToPaint();
      const resolutionMs = timerResolutionMs();

      const bench = async (
        kem: KemInstance,
        name: string,
        loadMs: number,
        encapsulate: (publicKey: Uint8Array) => { ciphertext: Uint8Array },
        maxEncapsPerKey?: number,
      ): Promise<SchemeStats> => {
        const pause = yieldToPaint;
        const { publicKey, secretKey } = kem.generateKeyPair();
        const { ciphertext } = encapsulate(publicKey);
        progress(`Timing ${name} key generation…`);
        const keygen = await timeBatches(() => () => void kem.generateKeyPair(), { pause });
        progress(`Timing ${name} encapsulation…`);
        // A fresh key pair for every batch (made outside the timed loop), so an
        // eFrodoKEM key never gets more ciphertexts than one batch holds.
        const encaps = await timeBatches(() => {
          const fresh = kem.generateKeyPair().publicKey;
          return () => void encapsulate(fresh);
        }, { pause, maxOps: maxEncapsPerKey });
        progress(`Timing ${name} decapsulation…`);
        const decaps = await timeBatches(() => () => void kem.decapsulate(ciphertext, secretKey), { pause });
        return { keygen, encaps, decaps, loadMs };
      };

      const frodoStats = await bench(frodo, 'FrodoKEM-976', frodoLoadMs,
        (pk) => limitedEncapsulation(pk, () => frodo.encapsulate(pk)), MAX_CIPHERTEXTS);
      const mlkemStats = await bench(mlkem, 'ML-KEM-768', mlLoadMs, (pk) => mlkem.encapsulate(pk));
      state.compareStats = { resolutionMs, frodo: frodoStats, mlkem: mlkemStats };
      state.compareBench = benchHeadline(state.compareStats);
    } catch {
      state.compareBench = 'Benchmark failed — a WASM module could not load in this browser.';
    } finally {
      state.compareBusy = false;
      render();
    }
  });

  const runHybrid = appRoot.querySelector<HTMLButtonElement>('#run-hybrid');
  runHybrid?.addEventListener('click', async () => {
    if (state.hybridBusy) return;
    state.hybridBusy = true;
    state.hybridStatus = 'Running real ML-KEM-768 + FrodoKEM-976 encapsulations…';
    render();
    try {
      // REAL hybrid: two genuine KEM encapsulations, combined with a KDF.
      const mlkem = await getMlKem768();
      const frodo = await getFrodoKem('frodo976');
      await yieldToPaint();
      const mlAlice = mlkem.generateKeyPair();
      const frAlice = frodo.generateKeyPair();
      state.hybridMlkemSS = mlkem.encapsulate(mlAlice.publicKey).sharedSecret;
      state.hybridFrodoSS = frodo.encapsulate(frAlice.publicKey).sharedSecret;
      state.hybridCombinedSS = await sha256(concat(state.hybridMlkemSS, state.hybridFrodoSS));
      state.hybridStatus = `Hybrid secret derived from two real KEMs: SHA-256(${state.hybridMlkemSS.length}-byte ML-KEM secret ∥ ${state.hybridFrodoSS.length}-byte FrodoKEM secret) → 32 bytes. This demo only joins the two secrets and hashes them. The goal of a hybrid is a key that stays secure if either KEM survives; that holds for a properly designed combiner that also binds the ciphertexts and the context, which this one-line demo does not establish.`;
    } catch {
      state.hybridStatus = 'Hybrid derivation failed — a WASM module could not load in this browser.';
    } finally {
      state.hybridBusy = false;
      render();
    }
  });

  const sampleErrorsNow = (): void => {
    const p = FRODO[state.selectedParam];
    state.errorHistogram = generateHistogram(p);
    state.errorSummary = `Sampled 1000 errors for ${p.label} using its published distribution table.`;
    render();
  };
  appRoot.querySelector<HTMLButtonElement>('#sample-errors')?.addEventListener('click', sampleErrorsNow);
  appRoot.querySelector<HTMLButtonElement>('#sample-errors-inline')?.addEventListener('click', () => {
    sampleErrorsNow();
    appRoot.querySelector<HTMLElement>('.hist-column .histogram')?.focus();
  });

  const runFailure = appRoot.querySelector<HTMLButtonElement>('#run-failure');
  runFailure?.addEventListener('click', () => {
    state.failureSummary = runFailureDemo();
    render();
  });

  const runFailChart = appRoot.querySelector<HTMLButtonElement>('#run-fail-chart');
  runFailChart?.addEventListener('click', () => {
    state.failProbs = computeFailureProbabilities();
    render();
  });

  // Scroll active tab into view in the horizontal tab bar
  const activeTabBtn = appRoot.querySelector<HTMLButtonElement>('.tab.active');
  // Honour prefers-reduced-motion (WCAG 2.3.3): jump instead of animating.
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (scrollTab) activeTabBtn?.scrollIntoView({
    behavior: reduceMotion ? 'auto' : 'smooth',
    block: 'nearest',
    inline: 'nearest',
  });
}

window.addEventListener('popstate', () => {
  // The first history entry has no hash: going Back to it returns to Exhibit 1.
  const t = location.hash ? tabFromHash() : 'lwe';
  if (t && t !== state.activeTab) {
    state.activeTab = t;
    render(false);
    // The browser restores the entry's saved scroll position AFTER popstate
    // (HTML "update document for history step application"), which would undo
    // a jump made here. Jump on the next frame instead, still before paint.
    requestAnimationFrame(scrollToHashTarget);
  }
});

// Theme toggling is owned entirely by the shared Crypto Lab header
// (its #cl-theme-toggle button + inline script in index.html, persisting to the
// same `theme` localStorage key the page reads on first paint).

state.lweSamples = buildToyLweSamples(state.lweSecret, true, state.lweNoiseMag);
state.lweCleanSamples = buildToyLweSamples(state.lweSecret, false);
render();
// The panels did not exist when the browser looked for the fragment, and a tab
// name (#frost) names no element at all, so do the jump ourselves.
if (location.hash) scrollToHashTarget();
