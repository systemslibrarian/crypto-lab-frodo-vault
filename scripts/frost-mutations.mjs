/** Replayable source mutations for _MASTER-TEMPLATE §4.1c. Never mutates a verdict flag. */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const output = resolve(root, process.argv.find(a => a.startsWith('--output='))?.slice(9) ?? 'docs/frost-mutation-evidence.json');
const logs = join(root, '.local/frost-mutations');
mkdirSync(logs, { recursive: true });
const patches = [
  {
    id: 'drop_dither', file: 'src/frost/model.ts',
    anchor: 'const shifted = canonical + dither; // MUTATION_DROP_DITHER',
    replacement: 'const shifted = canonical; // MUTATION_DROP_DITHER',
    kind: 'unit', tests: ['test_dither_uniformity_eprint'],
    mechanism: 'Remove the public shift before rounding; keep error computation and verdicts untouched.',
  },
  {
    id: 'broken_e8_coset', file: 'src/frost/e8.ts',
    anchor: 'const halfCandidate = nearestD8(received, alpha, alpha / 2); // MUTATION_BROKEN_E8_COSET',
    replacement: 'const halfCandidate = nearestD8(received, alpha, 0); // MUTATION_BROKEN_E8_COSET',
    kind: 'unit', tests: ['test_e8_half_coset'],
    mechanism: 'Replace the half-integer coset with another integer-coset candidate.',
  },
  {
    id: 'wrong_sign_W', file: 'src/frost/model.ts',
    anchor: 'const W = reduce(subtract(Vhat, cancellation), q); // MUTATION_WRONG_SIGN_W',
    replacement: 'const W = reduce(add(Vhat, cancellation), q); // MUTATION_WRONG_SIGN_W',
    kind: 'unit', tests: ['test_pke_cancellation_sign'],
    mechanism: 'Add the secret product rather than cancel it.',
  },
  {
    id: 'dropped_reconstruction_dither', file: 'src/frost/model.ts',
    anchor: 'return positiveMod(delta * compact - dither, q); // MUTATION_DROPPED_RECONSTRUCTION_DITHER',
    replacement: 'return positiveMod(delta * compact, q); // MUTATION_DROPPED_RECONSTRUCTION_DITHER',
    kind: 'unit', tests: ['test_fail_closed_on_excess_noise'],
    mechanism: 'Omit public dither subtraction. The fixed witness error grows from +127 to +256.',
  },
  {
    id: 'larger_delta_v', file: 'src/frost/model.ts',
    anchor: 'return deriveDelta(params.q, params.tV); // MUTATION_LARGER_DELTA_V',
    replacement: 'return 2 * deriveDelta(params.q, params.tV); // MUTATION_LARGER_DELTA_V',
    kind: 'unit', tests: ['test_fail_closed_on_excess_noise'],
    mechanism: 'Coarsen the V quantizer. Fixed witness magnitude grows from 127 to 129, outside the declared interval.',
  },
  {
    id: 'wrong_delta', file: 'src/frost/model.ts',
    anchor: 'return q / 2 ** bits; // MUTATION_WRONG_DELTA: parameter derivation only',
    replacement: 'return q / 2 ** (bits + 1); // MUTATION_WRONG_DELTA: parameter derivation only',
    kind: 'unit', tests: ['test_parameter_derivation_eprint'],
    mechanism: 'Halve derived delta; only the parameter-derivation test owns this mutation. No excess-error claim.',
  },
  {
    id: 'fail_open_xof', file: 'src/frost/model.ts',
    anchor: "throw new ToyFailure('XOF_FAILURE', 'XOF/hash failed or returned malformed output; no toy key returned.');",
    replacement: 'return new Uint8Array(length); // deliberately ignore failed expansion',
    kind: 'unit', tests: ['test_fail_closed_on_xof_failure_keygen', 'test_fail_closed_on_xof_failure_encaps', 'test_fail_closed_on_xof_failure_decaps'],
    mechanism: 'Return zero bytes after a failed expansion, reproducing a fail-open dependency path.',
  },
  {
    id: 'missing_decode_failure_check', file: 'src/frost/model.ts',
    anchor: 'if (decodedMessages.some((value, index) => value !== monitor.expectedMessages[index])) {',
    replacement: 'if (decodedMessages.some((value, index) => value < 0 && value !== monitor.expectedMessages[index])) {',
    kind: 'unit', tests: ['test_fail_closed_on_decode_failure'],
    mechanism: 'Make the known-message mismatch check unreachable for valid decoded labels.',
  },
  {
    id: 'kem20_aes_key_length', file: 'src/frost/conformance/kem20.ts',
    anchor: 'const schedule = aesKeySchedule(seedA.subarray(0, 16)); // MUTATION_AES_KEY_LENGTH: AES-128 keyed with seed_A[0..16]',
    replacement: 'const schedule = aesKeySchedule(seedA); // MUTATION_AES_KEY_LENGTH: AES-128 keyed with seed_A[0..16]',
    kind: 'unit', testFile: 'tests/frost-conformance.test.ts', tests: ['test_kem20_official_kat_frost128'],
    mechanism: 'Key matrix A with all 32 seed bytes (AES-256) instead of AES-128 on the first 16; every official record must stop matching.',
  },
  {
    id: 'kem20_seed_se_length', file: 'src/frost/conformance/kem20.ts',
    anchor: 'const seedSeLength = (P: Kem20Params): number => 2 * P.CB; // MUTATION_SEED_SE_LENGTH: BYTES_SEED_SE = 2 * CRYPTO_BYTES',
    replacement: 'const seedSeLength = (P: Kem20Params): number => 32 + 0 * P.CB; // MUTATION_SEED_SE_LENGTH: BYTES_SEED_SE = 2 * CRYPTO_BYTES',
    kind: 'unit', testFile: 'tests/frost-conformance.test.ts', tests: ['test_kem20_official_kat_frost192'],
    mechanism: 'Hardcode a 32-byte seed_SE. It coincides with 2·CRYPTO_BYTES only at Frost-128, so the Frost-192 records own it.',
  },
  {
    id: 'kem20_shake_domain', file: 'src/frost/conformance/kem20.ts',
    anchor: 'block[message.length - p] ^= 0x1f; // MUTATION_SHAKE_DOMAIN: FIPS 202 SHAKE padding byte',
    replacement: 'block[message.length - p] ^= 0x06; // MUTATION_SHAKE_DOMAIN: FIPS 202 SHAKE padding byte',
    kind: 'unit', testFile: 'tests/frost-conformance.test.ts', tests: ['test_kem20_shake_fips202_vectors', 'test_kem20_deployment_kat_frost128'],
    mechanism: 'Use the SHA-3 padding byte instead of the SHAKE one; standard vectors and deployment records must both fail.',
  },
  {
    id: 'broken_success_fixture', file: 'src/frost/model.ts',
    anchor: 'const W = reduce(subtract(Vhat, cancellation), q); // MUTATION_WRONG_SIGN_W',
    replacement: 'const W = reduce(add(Vhat, cancellation), q); // MUTATION_WRONG_SIGN_W',
    kind: 'browser', tests: ['test_toy_success_does_not_provide_confidentiality'],
    mechanism: 'Break cancellation inside the successful secret-exposing fixture; its rendered success assertion must fail.',
  },
  {
    id: 'missing_negative_claim', file: 'src/frost/ui.ts',
    anchor: 'This toy exposes its secret matrix and does not provide confidentiality.',
    replacement: 'The secret matrix is displayed below.',
    kind: 'browser', tests: ['test_toy_success_does_not_provide_confidentiality'],
    mechanism: 'Remove the stated limitation from a successful, secret-exposing toy run.',
  },
  {
    id: 'inaccessible_result_text', file: 'src/style.css',
    anchor: '.frost-result { padding: .85rem; margin: 1rem 0; border: 1px solid var(--line-control); border-left: 4px solid var(--accent); border-radius: 9px; background-color: var(--bg1); color: var(--ink0); }',
    replacement: '.frost-result { padding: .85rem; margin: 1rem 0; border: 1px solid var(--line-control); border-left: 4px solid var(--accent); border-radius: 9px; background-color: var(--bg1); color: #131720; }',
    kind: 'browser', tests: ['WCAG frost: reachable states at 1280px'],
    mechanism: 'Degrade the actual result foreground color, leaving all controls and verdict logic intact.',
  },
];

function run(command, args, logName, timeout = 180000) {
  const result = spawnSync(command, args, {
    cwd: root, env: { ...process.env, CI: '1', FORCE_COLOR: '0' },
    encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout,
  });
  writeFileSync(join(logs, logName + '.log'), `${result.stdout ?? ''}\n${result.stderr ?? ''}`);
  if (result.error || result.signal) throw new Error(`${logName}: process did not finish (${result.error ?? result.signal})`);
  return result;
}

function bundleHash() {
  const files = readdirSync(join(root, 'dist/assets')).filter(f => /\.(?:js|css)$/.test(f)).sort();
  if (!files.length) throw new Error('No built JavaScript/CSS assets');
  const hash = createHash('sha256');
  for (const file of files) hash.update(file).update(readFileSync(join(root, 'dist/assets', file)));
  return hash.digest('hex');
}

function build(label) {
  const result = run('npm', ['run', 'build'], label);
  if (result.status !== 0) throw new Error(`${label}: DOES NOT BUILD; this is never a mutation kill`);
  return bundleHash();
}

function readBrowserTests(suites, collected = []) {
  for (const suite of suites ?? []) {
    for (const spec of suite.specs ?? []) {
      for (const test of spec.tests ?? []) collected.push({ name: spec.title, status: test.status });
    }
    readBrowserTests(suite.suites, collected);
  }
  return collected;
}

function executeTests(patch, phase) {
  const label = patch.id + '-' + phase;
  const jsonPath = join(logs, label + '.json');
  // A crashed test runner must not leave an older observation looking current.
  // readFileSync below then also requires that THIS invocation produced a report.
  rmSync(jsonPath, { force: true });
  const pattern = patch.tests.map(name => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  let result;
  let assertions;
  if (patch.kind === 'unit') {
    result = run('npx', ['vitest', 'run', patch.testFile ?? 'tests/frost-math.test.ts', '-t', pattern, '--reporter=json', '--outputFile=' + jsonPath], label);
    const parsed = JSON.parse(readFileSync(jsonPath, 'utf8'));
    assertions = parsed.testResults.flatMap(file => file.assertionResults.map(test => ({ name: test.fullName ?? test.title, status: test.status })));
  } else {
    result = run('npx', ['playwright', 'test', patch.id === 'inaccessible_result_text' ? 'e2e/a11y.spec.ts' : 'e2e/claims.spec.ts', '--grep', pattern, '--reporter=json', '--workers=1'], label, 300000);
    writeFileSync(jsonPath, result.stdout);
    const parsed = JSON.parse(result.stdout);
    assertions = readBrowserTests(parsed.suites);
  }
  const owned = patch.tests.map(test => {
    const found = assertions.filter(a => a.name.includes(test));
    if (!found.length) throw new Error(`${label}: owning test ${test} did not run`);
    return { test, observations: found };
  });
  const validStatus = phase === 'baseline' ? ['passed', 'expected'] : ['failed', 'unexpected'];
  for (const record of owned) {
    if (!record.observations.every(a => validStatus.includes(a.status))) {
      throw new Error(`${label}: owning test did not ${phase === 'baseline' ? 'pass' : 'fail'}: ${JSON.stringify(record)}`);
    }
  }
  if ((phase === 'baseline' && result.status !== 0) || (phase === 'mutated' && result.status === 0)) {
    throw new Error(`${label}: exit status contradicts the owning-test result`);
  }
  if (phase === 'mutated' && /DOES NOT BUILD|Process from config\.webServer was not able to start|ERR_CONNECTION_REFUSED|Executable doesn't exist/.test(result.stdout + result.stderr)) {
    throw new Error(`${label}: infrastructure failure is not a mutation kill`);
  }
  return owned;
}

const dirty = run('git', ['status', '--porcelain', '--untracked-files=all', '--', ...new Set(patches.map(p => p.file))], 'tracked-source-state');
if (dirty.status !== 0 || dirty.stdout.trim()) throw new Error('Commit real source work before running mutations (§4.1c).');
const commit = run('git', ['rev-parse', 'HEAD'], 'implementation-commit').stdout.trim();
const evidence = { schema: 1, generatedBy: 'scripts/frost-mutations.mjs', implementationCommit: commit,
  startedAt: new Date().toISOString(), browserExecutable: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ?? 'Playwright-managed Chromium',
  observations: [], completedAt: null };
writeFileSync(output, JSON.stringify(evidence, null, 2) + '\n');

for (const patch of patches) {
  console.log(`Checking ${patch.id}: baseline → source patch → build → named test → restore`);
  const original = readFileSync(join(root, patch.file), 'utf8');
  if (original.split(patch.anchor).length !== 2) throw new Error(`${patch.id}: anchor must occur exactly once`);
  const beforeHash = build(patch.id + '-baseline-build');
  const baseline = executeTests(patch, 'baseline');
  const modified = original.replace(patch.anchor, patch.replacement);
  if (modified === original) throw new Error(`${patch.id}: patch was a no-op`);
  let mutatedHash;
  let mutated;
  let restoredHash;
  try {
    writeFileSync(join(root, patch.file), modified);
    mutatedHash = build(patch.id + '-mutated-build');
    if (mutatedHash === beforeHash) throw new Error(`${patch.id}: built JavaScript/CSS hash did not change`);
    mutated = executeTests(patch, 'mutated');
  } finally {
    // Restore precisely the bytes this runner saved; never reset unrelated files.
    writeFileSync(join(root, patch.file), original);
    restoredHash = build(patch.id + '-restored-build');
    if (restoredHash !== beforeHash) throw new Error(`${patch.id}: restored bundle hash differs`);
  }
  evidence.observations.push({ ...patch, baselinePassed: true, patchChangedSource: true,
    mutatedBuildSucceeded: true, beforeHash, mutatedHash, restoredHash, baseline, mutated, killed: true });
  writeFileSync(output, JSON.stringify(evidence, null, 2) + '\n');
  console.log(`KILLED ${patch.id}; restored identical bundle ${restoredHash.slice(0, 12)}`);
}
evidence.completedAt = new Date().toISOString();
writeFileSync(output, JSON.stringify(evidence, null, 2) + '\n');
console.log(`${evidence.observations.length}/${patches.length} source mutations killed; all owning tests ran and every restored bundle matched.`);
