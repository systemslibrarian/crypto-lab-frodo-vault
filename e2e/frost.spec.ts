import { expect, test, type Page } from '@playwright/test';
import { boot, openTab } from './gate';

// Expected values are transcribed independently of src/frost. Every numerical
// test below names ONE source document. Local toy-state tests say so explicitly;
// they are not KATs and are not attributed to the NGCC implementation.
const EPRINT = 'eprint-2026-2136-20260924';
const NGCC = 'ngcc-kem20-20260630';

async function stat(page: Page, key: string): Promise<number> {
  const value = await page.locator(`[data-frost-stat="${key}"]`).innerText();
  const match = value.replace(/,/g, '').replace(/−/g, '-').match(/-?\d+(?:\.\d+)?/);
  expect(match, `numeric ${key} on screen`).not.toBeNull();
  return Number(match![0]);
}

async function expectLaw(page: Page, source: string, expected: {
  samples: number; minimum: number; maximum: number; mean: number; variance: number;
}) {
  await expect(page.locator('#frost-error-stats')).toHaveAttribute('data-source', source);
  for (const [key, value] of Object.entries(expected)) {
    expect(await stat(page, key), `${source} ${key}`).toBe(value);
  }
}

test('test_eprint_quantization_law [ePrint 2026/2136, 2026-09-24, Proposition 1/Table 2]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'errors');
  await expect(page.locator('#frost-source')).toHaveValue(EPRINT);
  await expectLaw(page, EPRINT, { samples: 64, minimum: -31, maximum: 32, mean: 0.5, variance: 341.25 });
  await page.locator('#frost-component').selectOption('v');
  await expectLaw(page, EPRINT, { samples: 256, minimum: -127, maximum: 128, mean: 0.5, variance: 5461.25 });
  await expect(page.locator('#frost-error-plot')).toBeVisible();
});

test('test_ngcc_quantization_steps [NGCC kem-20-spec.pdf, 2026-06-30, Table 3 and section 6.2]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'errors');
  await page.locator('#frost-source').selectOption(NGCC);
  await expectLaw(page, NGCC, { samples: 32, minimum: -15, maximum: 16, mean: 0.5, variance: 85.25 });
  await page.locator('#frost-component').selectOption('v');
  // 32768 / 2^5 = 1024. The 85.25 example belongs only to pk/u.
  await expectLaw(page, NGCC, { samples: 1024, minimum: -511, maximum: 512, mean: 0.5, variance: 87381.25 });
});

test('test_drop_dither_changes_the_mechanism [ePrint 2026/2136, 2026-09-24, Eq. 3]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'errors');
  await page.locator('#frost-input').fill('10');
  await page.locator('#frost-input').press('Tab');
  expect(await stat(page, 'mean')).toBe(0.5);
  await page.locator('#frost-remove-dither').check();
  // A=(10,11,57), s=(2,-1,1) gives x=66; without dither Q(x)=64 and e=-2.
  // This checks deterministic error; it never assumes zero-mean dithered error.
  expect(await stat(page, 'mean')).toBe(-2);
  expect(await stat(page, 'variance')).toBe(0);
  await expect(page.locator('#frost-error-scatter')).toBeVisible();
  await page.locator('#frost-input').fill('11');
  await page.locator('#frost-input').press('Tab');
  expect(await stat(page, 'mean')).toBe(-4);
  await page.locator('#frost-remove-dither').uncheck();
  expect(await stat(page, 'mean')).toBe(0.5);
  expect(await stat(page, 'variance')).toBe(341.25);
});

test('test_eprint_size_table [ePrint 2026/2136, 2026-09-24, Table 1]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  const panel = page.locator('#frost-sizes');
  for (const [name, pk, ct, total] of [
    ['Frost-128', '5,792', '5,856', '11,648'],
    ['FrodoKEM-640', '9,616', '9,752', '19,368'],
    ['SCloud+-128', '7,200', '5,456', '12,656'],
  ]) {
    const row = panel.getByRole('row').filter({ hasText: name });
    await expect(row).toHaveCount(1);
    for (const value of [pk, ct, total]) await expect(row).toContainText(value);
  }
  await expect(panel).toContainText(/authors.{0,3} reported figures/i);
});

test('test_toy_pke_result_lifetime [local teaching contract, ePrint Algorithms 1–3 model]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  await page.locator('#frost-message').fill('12345');
  await page.locator('#frost-run-pke').click();
  const result = page.locator('#frost-pke-result');
  await expect(result).toHaveAttribute('data-verdict', 'pass');
  await expect(page.locator('#frost-message-comparison')).toContainText('12345');
  const fresh = await result.innerText();
  // An unchanged input event preserves the completed experiment.
  await page.locator('#frost-message').dispatchEvent('input');
  await expect(result).toHaveAttribute('data-verdict', 'pass');
  await expect(result).toHaveText(fresh);
  await page.locator('#frost-message').fill('12346');
  await page.locator('#frost-message').press('Tab');
  await expect(result).not.toHaveAttribute('data-verdict', 'pass');
  await expect(result).toContainText(/retired|changed|run again/i);
  await page.locator('#frost-run-pke').click();
  await expect(result).toHaveAttribute('data-verdict', 'pass');
  await expect(page.locator('#frost-message-comparison')).toContainText('12346');
});

test('test_fail_closed_on_excess_noise_ui [local teaching contract, ePrint section 4.3 model]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  await page.locator('#frost-pke-fault').selectOption('excess-noise');
  await page.locator('#frost-run-pke').click();
  const result = page.locator('#frost-pke-result');
  await expect(result).toHaveAttribute('data-verdict', 'fail');
  await expect(result).toContainText(/noise|decode|margin/i);
});

for (const phase of ['hash', 'hash-encaps', 'hash-decaps']) test(`test_failing_hash_returns_no_toy_key_ui ${phase} [local fail-closed teaching contract]`, async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  await page.locator('#frost-pke-fault').selectOption(phase);
  await page.locator('#frost-run-pke').click();
  const result = page.locator('#frost-pke-result');
  await expect(result).toHaveAttribute('data-verdict', 'fail');
  await expect(result).toContainText(/hash|XOF/i);
  await expect(result).not.toContainText(/recovered message/i);
});

test('test_e8_zero_noise_round_trip [ePrint 2026/2136, 2026-09-24, E8 construction]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  await page.locator('#frost-noise').fill('0');
  await page.locator('#frost-run-e8').click();
  const trials = Number((await page.locator('[data-e8-stat="trials"]').innerText()).replace(/,/g, ''));
  const e8 = Number((await page.locator('[data-e8-stat="e8"]').innerText()).replace(/,/g, ''));
  const scalar = Number((await page.locator('[data-e8-stat="scalar"]').innerText()).replace(/,/g, ''));
  expect(trials).toBeGreaterThan(0);
  expect(e8).toBe(trials);
  expect(scalar).toBe(trials);
  await expect(page.locator('#frost-e8')).toContainText(/3 dB/);
  await expect(page.locator('#frost-e8')).toContainText('same rate');
});

test('test_e8_result_lifetime [local teaching contract, ePrint E8 model]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  await page.locator('#frost-noise').fill('0');
  await page.locator('#frost-run-e8').click();
  const result = page.locator('#frost-e8-result');
  await expect(result).toBeVisible();
  const original = await result.innerText();
  await page.locator('#frost-noise').dispatchEvent('input');
  await expect(result).toHaveText(original, { useInnerText: true });
  await page.locator('#frost-noise').fill('10000');
  await expect(result).toHaveCount(0);
  await expect(page.locator('#frost-e8-block')).toHaveCount(0);
  await expect(page.locator('#frost-e8-status')).toContainText(/retired|noise changed/i);
  await page.locator('#frost-run-e8').click();
  await expect(result).toBeVisible();
  await expect(result.locator('[data-e8-stat="trials"]')).toHaveText('512');
  await expect(result).toContainText('amplitude ±10000');
});

test('test_live_ngcc_finding_metadata [ngcc.dev kem-20 report, retrieved 2026-12-14]', async ({ page }) => {
  await boot(page);
  await openTab(page, 'frost');
  const report = page.locator('#frost-findings');
  for (const [id, severity, date] of [
    ['kem-20-1', 'High', '2026-10-04'], ['kem-20-2', 'Low', '2026-11-15'],
    ['kem-20-3', 'Medium', '2026-11-16'], ['kem-20-4', 'Low', '2026-12-05'],
    ['kem-20-5', 'Low', '2026-12-06'], ['kem-20-6', 'Low', '2026-12-06'],
    ['kem-20-7', 'Low', '2026-12-07'],
  ]) {
    const row = report.getByRole('row').filter({ hasText: id });
    await expect(row).toHaveCount(1);
    for (const expected of [severity, 'Confirmed', date]) await expect(row).toContainText(expected);
  }
});

test('test_further_reading_visible_without_entering_frost [reading integration contract]', async ({ page }) => {
  await boot(page);
  const section = page.getByRole('heading', { name: 'Further reading', exact: true }).locator('..');
  await expect(section).toBeVisible();
  expect(await section.evaluate((el) => el.closest('main') === null)).toBe(true);
  await expect(section.locator('a[href="https://doi.org/10.1007/978-3-031-87541-0_7"]')).toHaveText('doi:10.1007/978-3-031-87541-0_7');
  await expect(section).toContainText('2026/2136');
  await expect(section).toContainText('kem-20-spec.pdf');
  await expect(section.locator('a[href="https://ngcc.dev/reports/kem-20.html"]')).toHaveCount(1);
});

// These are separately keyed columns, not a fixture made by joining editions.
for (const fixture of [
  {
    name: 'test_eprint_parameter_column [ePrint 2026/2136, 2026-09-24, Table 2]',
    document: EPRINT,
    cells: ['576', '8, 8', '65,536', '3, 3', '10, 10, 8', '64, 64, 256',
      '5,792', '5,856', '7,584', 'not reported', '128.56 / 116.93', '-143.45'],
  },
  {
    name: 'test_ngcc_parameter_column [NGCC kem-20-spec.pdf, 2026-06-30, Table 3]',
    document: NGCC,
    cells: ['512', '8, 8', '32,768', '2, 2', '10, 10, 5', '32, 32, 1,024',
      '5,152', '5,192', '6,736', '131.85', '107.75 / 98.58', '-169.44'],
  },
]) {
  test(fixture.name, async ({ page }) => {
    await boot(page);
    await openTab(page, 'frost');
    await expect(page.locator(`#frost-version-table td[data-source="${fixture.document}"]`)).toHaveText(fixture.cells);
  });
}

// Document B only. Expected answers are the official NGCC Frost-128 vectors and records produced by
// the authors' Native code (src/frost/conformance/kem20-reference.json), not values from the toy model.
for (const fixture of [
  { build: 'official-sm3', name: 'test_kem20_conformance_official_frost128 [NGCC kem-20 submitted code, official API_PKC vectors]' },
  { build: 'deploy-shake', name: 'test_kem20_conformance_deployment_frost128 [NGCC kem-20 Native code, real SHAKE, matrix A from SHAKE128]' },
]) {
  test(fixture.name, async ({ page }) => {
    await boot(page);
    await openTab(page, 'frost');
    await page.locator('#frost-conformance-build').selectOption(fixture.build);
    await page.locator('#frost-run-conformance').click();
    await expect(page.locator('#frost-run-conformance')).toBeEnabled({ timeout: 60_000 });
    const row = page.locator('#frost-conformance-table tbody tr').first();
    await expect(row).toHaveAttribute('data-state', 'done');
    await expect(row).toHaveAttribute('data-matched', '10');
    await expect(page.locator('#frost-conformance-status')).toContainText('all 10 records byte-identical');
  });
}
