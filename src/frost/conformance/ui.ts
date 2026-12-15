import { KEM20_INSTANCES, type Kem20Build } from './kem20';
import type { ConformanceMessage, ConformanceRequest } from './worker';

const ARCHIVE_SHA256 = 'ae363dbefd69d64e99987b64105d60bfa376d97c8b58b055665761559c44c78b';
const ARCHIVE_URL = 'https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MAMBA-Frost.zip';
const BUILDS: ReadonlyArray<[Kem20Build, string]> = [
  ['official-sm3', 'Official NGCC test build: SM3 pseudoXOF, matrix A from AES-128'],
  ['deploy-aes', 'Deployment build: real SHAKE, matrix A from AES-128 (Native default)'],
  ['deploy-shake', 'Deployment build: real SHAKE, matrix A from SHAKE128'],
];
const buildLabel = (build: Kem20Build): string => BUILDS.find(([b]) => b === build)?.[1] ?? build;
const shortName = (name: string): string => name.replace('MAMBA-', '');
const escape = (value: unknown): string => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

interface CheckRow {
  id: number;
  instance: string;
  build: Kem20Build;
  checked: number;
  matched: number;
  mismatches: string[];
  elapsedMs: number;
  referenceSha256: string;
  state: 'running' | 'done' | 'error';
  message: string;
}

const conformance = {
  instance: 'MAMBA-Frost-128',
  build: 'official-sm3' as Kem20Build,
  running: false,
  rows: [] as CheckRow[],
  nextId: 1,
  status: 'Choose a build and an instance, then check its ten records.',
};

function rowCells(row: CheckRow): string {
  const verdict = row.state === 'error' ? `Not checked: ${escape(row.message)}`
    : `${row.matched} / ${row.checked}${row.state === 'running' ? ' so far' : ''} byte-identical${row.mismatches.length ? ` · first mismatch: ${escape(row.mismatches[0])}` : ''}`;
  return `<th scope="row">${escape(shortName(row.instance))}</th><td>${escape(buildLabel(row.build))}</td><td data-conformance="verdict">${verdict}</td><td>${row.checked ? `${(row.elapsedMs / 1000).toFixed(1)} s` : '—'}</td><td class="frost-hash">${row.referenceSha256 ? `${escape(row.referenceSha256.slice(0, 16))}…` : '—'}</td>`;
}

function resultsTable(): string {
  if (!conformance.rows.length) return '<p class="frost-placeholder">No check run yet in this visit. Frost-128 takes a second or two; Frost-512 and Frost-CC-512 take about half a minute.</p>';
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="Conformance checks run in this visit"><table id="frost-conformance-table"><caption>Checks run in this visit: ten records each</caption><thead><tr><th scope="col">Instance</th><th scope="col">Build</th><th scope="col">Records matched</th><th scope="col">Time</th><th scope="col">Reference file SHA-256</th></tr></thead><tbody>${conformance.rows.map(row => `<tr id="frost-conformance-row-${row.id}" data-state="${row.state}" data-matched="${row.matched}">${rowCells(row)}</tr>`).join('')}</tbody></table></div>`;
}

export function renderFrostConformancePanel(): string {
  const disabled = conformance.running ? 'disabled' : '';
  return `<article class="card" id="frost-conformance"><h2>Conformance: the submitted kem-20 code, byte for byte</h2>
    <p>The panels above are a toy model. This one is different: it runs a TypeScript port of the <a href="#frost-reading-ngcc">NGCC submission’s</a> own reference code, for <strong>document B only</strong>, and compares its output with reference answers record by record. The ePrint parameters have no published code or vectors, so they cannot be checked this way.</p>
    <p>For each record the port regenerates the seed, keys, ciphertext and shared secret from the same deterministic random-number generator. It then compares the seed and shared secrets in full, and SHA-256 of each public key, secret key and ciphertext. It also checks that decapsulation recovers the same shared secret.</p>
    <div class="controls frost-conformance-controls">
      <label for="frost-conformance-build">Build</label><select id="frost-conformance-build" ${disabled}>${BUILDS.map(([value, label]) => `<option value="${value}" ${conformance.build === value ? 'selected' : ''}>${escape(label)}</option>`).join('')}</select>
      <label for="frost-conformance-instance">Submitted instance</label><select id="frost-conformance-instance" ${disabled}>${KEM20_INSTANCES.map(p => `<option value="${p.name}" ${conformance.instance === p.name ? 'selected' : ''}>${escape(shortName(p.name))}</option>`).join('')}</select>
      <button id="frost-run-conformance" ${disabled}>Check ten records</button>
    </div>
    <p id="frost-conformance-status" class="frost-result" role="status" aria-live="polite" data-claim="frost-kem20-conformance">${escape(conformance.status)}</p>
    ${resultsTable()}
    <details><summary>Where the reference answers come from</summary>
      <p><strong>Official test build.</strong> The ten official vector files in <code>MAMBA-Frost.zip</code> (<code>API_PKC/Test_Vectors</code>). The NGCC harness routes every SHAKE call through the contest’s <code>pseudoXOF</code>, KDF-SM3 from GB/T 32918.4, which the harness describes as “only used for correctness verification” and not guaranteeing security; randomness comes from its SM3 Hash_DRBG. In Node, the port matched all 100 of these records across the ten instances.</p>
      <p><strong>Deployment builds.</strong> The archive’s Native implementation uses real FIPS 202 SHAKE and ships KAT generators but no vector files. Its answers here were produced from that Native code, built from the archive with E8 coding and the reference arithmetic (<code>OPT_LEVEL=REFERENCE FROST_USE_E8_CODE=1</code>) and driven by its own NIST AES-256 CTR DRBG seeded with bytes 0…47. They are evaluation fixtures, not official vectors. In Node, the port matched all 200 of these records: ten instances, two matrix-A backends.</p>
      <p>Archive: <a href="${ARCHIVE_URL}">MAMBA-Frost.zip</a>, SHA-256 <code class="frost-hash">${ARCHIVE_SHA256}</code>, matching the hash ngcc.dev publishes. Its specification is byte-identical to <a href="#frost-reading-ngcc">document B</a>. The vector files are not republished here.</p>
    </details>
    <details><summary>What matching does and does not show</summary>
      <p>A match shows that this port computes the same bytes as the authors’ code for these inputs. It does not show that the code or the scheme is secure. The vectors exercise only successful runs: a port that reproduced the submitted adapter’s fail-open XOF behaviour (<a href="#frost-honesty">kem-20-3</a>) would still match every record. JavaScript gives no constant-time guarantee, so this port is not for protecting data.</p>
    </details>
    <details><summary>Where the submitted code departs from the specification</summary>
      <p>The port follows the code, because the vectors do. The ciphertext salt is drawn at random and fed into G, rather than derived from G (specification Algorithm 7). The shared secret is XOF(ct ‖ k), not H<sub>K</sub>(H<sub>ct</sub>(ct) ‖ K′). S, R and U are stored transposed, column by column (<a href="#frost-honesty">kem-20-4</a>). R is sampled with η<sub>s</sub>, which matters only where η<sub>s</sub> ≠ η<sub>r</sub>. In Frost-CC-384 and CC-512 each E8 block occupies a column of V.</p>
    </details>
    <details><summary>Use under the authors’ evaluation grant</summary>
      <p>Each author signed statements in the package saying that “any interested party, including the program organizer, public reviewers, etc., can freely use such implementations for evaluation purpose”. This panel is such an evaluation. No open-source licence is claimed for the original code; broader rights apply only if the algorithm is selected for standardization.</p>
    </details>
  </article>`;
}

export function attachFrostConformanceControls(root: HTMLElement, repaint: () => void): void {
  const refresh = (id: string) => { repaint(); root.querySelector<HTMLElement>('#' + id)?.focus({ preventScroll: true }); };
  root.querySelector<HTMLSelectElement>('#frost-conformance-build')?.addEventListener('change', event => {
    conformance.build = (event.target as HTMLSelectElement).value as Kem20Build;
  });
  root.querySelector<HTMLSelectElement>('#frost-conformance-instance')?.addEventListener('change', event => {
    conformance.instance = (event.target as HTMLSelectElement).value;
  });
  root.querySelector<HTMLButtonElement>('#frost-run-conformance')?.addEventListener('click', () => {
    if (conformance.running) return;
    const row: CheckRow = { id: conformance.nextId++, instance: conformance.instance, build: conformance.build, checked: 0, matched: 0, mismatches: [], elapsedMs: 0, referenceSha256: '', state: 'running', message: '' };
    conformance.rows.push(row);
    conformance.running = true;
    conformance.status = `Checking ${shortName(row.instance)} (${buildLabel(row.build)}): record 1 of 10…`;
    refresh('frost-conformance-status');
    const finish = () => {
      conformance.running = false;
      conformance.status = row.state === 'error' ? `${shortName(row.instance)}: the check could not run. ${row.message}`
        : row.matched === 10 ? `✓ ${shortName(row.instance)}: all 10 records byte-identical (${buildLabel(row.build)}).`
          : `⚠ ${shortName(row.instance)}: ${row.matched} of 10 records byte-identical.`;
      refresh('frost-run-conformance');
    };
    let worker: Worker;
    try {
      worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
    } catch (error) {
      row.state = 'error'; row.message = error instanceof Error ? error.message : 'Web Worker unavailable.';
      finish();
      return;
    }
    worker.onmessage = (event: MessageEvent<ConformanceMessage>) => {
      const message = event.data;
      if (message.type === 'record') {
        row.checked++; if (message.matched) row.matched++; else row.mismatches.push(`record ${message.count}: ${message.mismatched.join('/')}`);
        row.elapsedMs = message.elapsedMs;
        // Update in place: a full repaint here would move focus while the user reads elsewhere.
        const tr = root.querySelector<HTMLElement>(`#frost-conformance-row-${row.id}`);
        if (tr) { tr.innerHTML = rowCells(row); tr.dataset.matched = String(row.matched); }
        const status = root.querySelector<HTMLElement>('#frost-conformance-status');
        if (status && row.checked < 10) status.textContent = `Checking ${shortName(row.instance)}: record ${row.checked + 1} of 10…`;
      } else if (message.type === 'done') {
        row.state = 'done'; row.elapsedMs = message.elapsedMs; row.referenceSha256 = message.referenceSha256;
        worker.terminate(); finish();
      } else {
        row.state = 'error'; row.message = message.message;
        worker.terminate(); finish();
      }
    };
    worker.onerror = event => { row.state = 'error'; row.message = event.message || 'Worker error.'; worker.terminate(); finish(); };
    const request: ConformanceRequest = { instance: row.instance, build: row.build };
    worker.postMessage(request);
  });
}
