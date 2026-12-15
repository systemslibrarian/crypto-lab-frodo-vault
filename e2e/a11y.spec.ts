import { expect, test } from '@playwright/test';
import { boot, NARROW, openDisclosures, openTab, scan, TABS, watchPageErrors } from './gate';

/**
 * Production-build WCAG gate at desktop and phone widths. Every tab is opened
 * through navigation; disclosures through summaries/buttons; computed/error
 * outputs through the controls that produce them. Nothing is force-revealed.
 */
for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
  for (const tab of TABS) {
    test(`WCAG ${tab}: reachable states at ${viewport.width}px`, async ({ page }) => {
      test.setTimeout(180_000);
      await page.setViewportSize(viewport);
      const errors = watchPageErrors(page);
      await boot(page);
      await openTab(page, tab);
      await scan(page, `${tab} closed / ${viewport.width}`);
      await openDisclosures(page, tab);
      await scan(page, `${tab} disclosures / ${viewport.width}`);

      if (tab === 'lwe') {
        await page.locator('#gen-samples').click();
        await expect(page.locator('#panel-lwe table:not(.bridge-table) tbody tr')).toHaveCount(5);
        await scan(page, 'LWE sampled equations');
        await page.locator('#solve-noisy').click();
        await scan(page, 'LWE noisy solve');
        await page.locator('[data-collapse="glossary"]').click();
        await expect(page.locator('#glossary')).toBeVisible();
        await scan(page, 'glossary open');
      } else if (tab === 'keygen') {
        await page.locator('#param-select').selectOption('frodo640');
        await page.locator('#run-keygen').click();
        await expect(page.locator('#run-keygen')).toBeEnabled({ timeout: 60_000 });
        await scan(page, 'real eFrodoKEM keypair');
      } else if (tab === 'kem') {
        await page.locator('#kem-encap').click();
        await scan(page, 'KEM missing key');
        for (const action of ['#kem-gen', '#kem-encap', '#kem-decap']) {
          await page.locator(action).click();
          await expect(page.locator(action)).toBeEnabled({ timeout: 60_000 });
        }
        await scan(page, 'KEM successful round trip');
        await page.locator('#kem-tamper').click();
        await page.locator('#kem-decap').click();
        await expect(page.locator('#kem-decap')).toBeEnabled({ timeout: 60_000 });
        await scan(page, 'KEM implicit rejection');
      } else if (tab === 'compare') {
        await page.locator('#run-hybrid').click();
        await expect(page.locator('#run-hybrid')).toBeEnabled({ timeout: 60_000 });
        await scan(page, 'hybrid output');
      } else if (tab === 'errors') {
        await page.locator('#sample-errors').click();
        await expect(page.locator('.histogram .hist-row')).toHaveCount(21);
        await page.locator('#run-fail-chart').click();
        await expect(page.locator('.fail-chart .fail-row')).toHaveCount(8);
        await scan(page, 'Frodo sampled errors and exact toy failure chart');
        await page.locator('#frost-remove-dither').check();
        await scan(page, 'Frost removed dither');
        await page.locator('#frost-remove-dither').uncheck();
        await page.locator('#frost-component').selectOption('v');
        await scan(page, 'Frost ePrint V quantization');
        await page.locator('#frost-source').selectOption('ngcc-kem20-20260630');
        await scan(page, 'Frost NGCC V quantization');
      } else if (tab === 'frost') {
        await page.locator('#frost-run-pke').click();
        await expect(page.locator('#frost-run-pke')).toBeEnabled();
        await expect(page.locator('#frost-pke-result')).toHaveAttribute('data-verdict', 'pass');
        await scan(page, 'Frost toy PKE success');
        await openDisclosures(page, 'frost');
        await scan(page, 'Frost toy PKE computed matrices and margin disclosures');
        for (const fault of ['excess-noise', 'hash', 'hash-encaps', 'hash-decaps']) {
          await page.locator('#frost-pke-fault').selectOption(fault);
          await page.locator('#frost-run-pke').click();
          await expect(page.locator('#frost-run-pke')).toBeEnabled();
          await expect(page.locator('#frost-pke-result')).toHaveAttribute('data-verdict', 'fail');
          await scan(page, `Frost toy PKE ${fault}`);
          if (fault === 'excess-noise') {
            await openDisclosures(page, 'frost');
            await scan(page, 'Frost excess-noise trace disclosures');
          }
        }
        await page.locator('#frost-run-e8').click();
        await expect(page.locator('#frost-run-e8')).toBeEnabled();
        await scan(page, 'Frost E8 comparison');
        await page.locator('#frost-run-conformance').click();
        await expect(page.locator('#frost-run-conformance')).toBeEnabled({ timeout: 60_000 });
        await expect(page.locator('#frost-conformance-table tbody tr').first()).toHaveAttribute('data-state', 'done');
        await scan(page, 'Frost kem-20 conformance check');
      }
      expect(errors, errors.join('\n')).toEqual([]);
    });
  }
}
