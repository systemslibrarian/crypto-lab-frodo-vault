import { expect, test } from '@playwright/test';
import { boot, expectNoHorizontalOverflow, openDisclosures, scan, settle, TABS, watchPageErrors } from './gate';

/**
 * Phone navigation. At 390 px the eight full-width tabs used to form one strip
 * about 3,090 px wide that showed a single button, and the arrow-key hint is
 * no help on a touch screen. The tabs are now the shared exhibit strip: one row
 * on a desktop, a two-column grid on a phone, each with its number and title.
 * The number is hidden from assistive technology, so a tab is named by its title
 * alone. An exhibit bar shows the current number and title with Previous / Next.
 */
const TITLES = [
  'LWE Problem', 'Key Generation', 'Encap / Decap', 'Frodo vs ML-KEM',
  'Error Distribution', 'MAMBA-Frost', 'PQ Landscape', 'Research & Standards',
];

for (const width of [320, 380, 390]) {
  test(`narrow navigation at ${width}px: all tabs in view, current exhibit named, Previous/Next, no sideways scroll`, async ({ page }) => {
    test.setTimeout(240_000);
    await page.setViewportSize({ width, height: 800 });
    const errors = watchPageErrors(page);
    await boot(page);

    // Every tab is on screen at once: the strip does not scroll and no button leaves the viewport.
    expect(await page.locator('[role="tablist"]').evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    for (const [i, id] of TABS.entries()) {
      const tab = page.locator(`#tab-${id}`);
      const box = await tab.boundingBox();
      expect(box, `#tab-${id} is rendered`).not.toBeNull();
      expect(box!.x, `#tab-${id} left edge`).toBeGreaterThanOrEqual(0);
      expect(box!.x + box!.width, `#tab-${id} right edge`).toBeLessThanOrEqual(width);
      await expect(tab).toHaveText(`0${i + 1} ${TITLES[i]}`);
      await expect(tab.locator('.tab-name'), 'the title is drawn on a phone too').toBeVisible();
      await expect(page.getByRole('tab', { name: TITLES[i], exact: true })).toBeVisible();
    }
    await expect(page.locator('.kbd-hint')).toBeHidden();
    await expect(page.locator('#exhibit-previous')).toHaveCount(0);

    // Walk forward with Next. The number and title stay visible at every step.
    for (const [i, id] of TABS.entries()) {
      const current = page.locator('.exhibit-current');
      await expect(current).toBeVisible();
      await expect(current).toContainText(`Exhibit ${i + 1} of ${TABS.length}`);
      await expect(current).toContainText(TITLES[i]);
      await expect(page.locator(`#tab-${id}`)).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator(`#panel-${id}`)).toBeVisible();
      await expect(page.locator('.panel:visible')).toHaveCount(1);
      await settle(page); // the panel's entry animation must finish before measuring, as in scan()
      await expectNoHorizontalOverflow(page, `${id} closed at ${width}px`);
      await openDisclosures(page, id);
      await settle(page);
      await expectNoHorizontalOverflow(page, `${id} disclosures open at ${width}px`);
      if (i < TABS.length - 1) {
        await page.locator('#exhibit-next').click();
        await expect(page).toHaveURL(new RegExp(`#${TABS[i + 1]}$`));
        if (i < TABS.length - 2) await expect(page.locator('#exhibit-next')).toBeFocused();
      }
    }
    await expect(page.locator('#exhibit-next')).toHaveCount(0);
    await expect(page.locator('#tab-divide')).toBeFocused();

    // And back with Previous, which keeps focus.
    await page.locator('#exhibit-previous').click();
    await expect(page.locator('#tab-landscape')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#exhibit-previous')).toBeFocused();
    await expect(page.locator('#exhibit-previous')).toHaveAccessibleName('Previous exhibit: 6. MAMBA-Frost');

    // The tab list keeps its keyboard support at this width.
    await page.locator('#tab-landscape').focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#tab-divide')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#panel-divide')).toBeVisible();

    expect(errors, errors.join('\n')).toEqual([]);
  });
}

test('desktop shows the full exhibit strip and hides the exhibit bar', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await boot(page);
  await expect(page.locator('.exhibit-bar')).toBeHidden();
  await expect(page.locator('.kbd-hint')).toBeVisible();
  for (const [i, id] of TABS.entries()) {
    await expect(page.locator(`#tab-${id} .tab-name`)).toBeVisible();
    await expect(page.locator(`#tab-${id}`)).toHaveText(`0${i + 1} ${TITLES[i]}`);
  }
});

for (const viewport of [{ width: 1280, height: 900 }, { width: 380, height: 800 }]) {
  test(`the synthesis question keeps its model answer closed until asked (${viewport.width}px)`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize(viewport);
    await boot(page);
    const section = page.getByRole('region', { name: 'Put it together: choose a KEM' });
    await expect(section).toBeVisible();
    await expect(section).toContainText('Would you choose ML-KEM, FrodoKEM, or a hybrid of both?');
    const answer = section.locator('details');
    await expect(answer).not.toHaveAttribute('open', '');
    await expect(answer).not.toContainText('33,648 bytes', { useInnerText: true });
    await section.locator('summary').click();
    await expect(answer).toHaveAttribute('open', '');
    // The arithmetic is the page's own published sizes: pk + ct for each scheme.
    await expect(answer).toContainText('1,184 + 1,088 = 2,272 bytes');
    await expect(answer).toContainText('15,632 + 15,744 = 31,376 bytes');
    await expect(answer).toContainText('A hybrid sends both: 33,648 bytes.');
    await scan(page, `synthesis answer open / ${viewport.width}`);
  });
}
