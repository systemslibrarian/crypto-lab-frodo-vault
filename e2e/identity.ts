/**
 * Adapted from the master-template reference gate in crypto-lab-schnorr-forge,
 * fetched 2026-12-12. Frodo Vault uses the same measured oracle, with no
 * exemptions for its generated outputs, SVG charts, or disclosure contents.
 */
import { expect, type Page } from '@playwright/test';

export interface IdentityOptions {

  marker?: string;
}

export async function assertThisLab(page: Page, path = '.', opts: IdentityOptions = {}) {
  const response = await page.goto(path);
  const url = new URL(page.url());
  const status = response?.status() ?? 0;
  const slug = /^\/(crypto-lab-[a-z0-9-]+)\//.exec(url.pathname)?.[1] ?? null;

  const describe = async () => {
    const title = await page.title().catch(() => '');
    const asset = await page
      .locator('script[src], link[href]')
      .first()
      .evaluate((el) => el.getAttribute('src') ?? el.getAttribute('href'))
      .catch(() => null);
    return `HTTP ${status}; title ${JSON.stringify(title)}; first asset ${JSON.stringify(asset)}`;
  };

  if (status >= 400) {
    throw new Error(
      `Expected ${slug ?? 'this lab'} at ${url.href}, and the server refused: ${await describe()}.\n` +
        'Something else is listening on that port, or this lab is not built.',
    );
  }

  if (opts.marker) {
    if ((await page.locator(opts.marker).count()) === 0) {
      throw new Error(
        `Expected this lab at ${url.href}, identified by ${opts.marker}, which is absent: ${await describe()}.\n` +
          'Another app is almost certainly serving that port.',
      );
    }
    return;
  }

  if (!slug) {
    throw new Error(
      `Cannot identify this lab from baseURL ${url.href}: it names no /crypto-lab-<slug>/ path.\n` +
        'Pass a marker selector to assertThisLab for a lab served from the root.',
    );
  }

  const html = await page.content();
  if (!html.includes(slug)) {
    throw new Error(
      `Expected ${slug} at ${url.href}, and the page served is not it: ${await describe()}.\n` +
        `The document never mentions ${slug}, so another lab or project holds that port.`,
    );
  }

  expect(status, 'the lab answered').toBeLessThan(400);
}
