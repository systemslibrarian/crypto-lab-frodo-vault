import { expect, test, type Page } from '@playwright/test';

// Deep links must open the right tab AND land on the named exhibit, just below
// the sticky Crypto Lab bar. Before the fix, #frost and Back/Forward between tabs
// left the reader at the top of the page, and sub-panel jumps hid their heading
// under the bar.

async function open(page: Page, hash: string): Promise<void> {
  page.setDefaultTimeout(20_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./' + hash);
}

async function landsOn(page: Page, tab: string, id: string): Promise<void> {
  await expect(page.locator(`#tab-${tab}`)).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#' + id)).toBeVisible();
  await expect.poll(() => page.evaluate((target) => {
    const bar = document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0;
    const top = document.getElementById(target)!.getBoundingClientRect().top;
    return { belowBar: top >= bar - 1, nearTop: top <= bar + 48, scrolled: scrollY > 0 };
  }, id), `#${id} sits just below the sticky bar`).toEqual({ belowBar: true, nearTop: true, scrolled: true });
}

for (const [hash, tab, id] of [
  ['#frost', 'frost', 'panel-frost'],
  ['#errors', 'errors', 'panel-errors'],
  ['#frost-error-panel', 'errors', 'frost-error-panel'],
  ['#frost-conformance', 'frost', 'frost-conformance'],
] as const) {
  test(`fresh load of ${hash} lands on #${id}`, async ({ page }) => {
    await open(page, hash);
    await landsOn(page, tab, id);
  });
}

test('Back and Forward between tabs land on each panel', async ({ page }) => {
  await open(page, '');
  for (const tab of ['errors', 'frost', 'landscape']) {
    await page.locator(`#tab-${tab}`).click();
    await expect(page).toHaveURL(new RegExp(`#${tab}$`));
  }
  await page.evaluate(() => scrollTo(0, 0));
  await page.goBack();
  await landsOn(page, 'frost', 'panel-frost');
  await page.goBack();
  await landsOn(page, 'errors', 'panel-errors');
  await page.goForward();
  await landsOn(page, 'frost', 'panel-frost');
  await page.goBack();
  await page.goBack();
  await expect(page.locator('#tab-lwe'), 'the hashless first entry is Exhibit 1').toHaveAttribute('aria-selected', 'true');
});

test('Exhibit 5 "Continue to the Frost round trip" opens Exhibit 6 on the round trip', async ({ page }) => {
  await open(page, '#errors');
  await page.locator('.frost-source-note a', { hasText: 'Continue to the Frost round trip' }).click();
  await expect(page).toHaveURL(/#frost-pke$/);
  await landsOn(page, 'frost', 'frost-pke');
});
