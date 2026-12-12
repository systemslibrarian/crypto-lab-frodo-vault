import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { auditContrast, formatContrastFailures } from './contrast';
import { auditNonText, formatNonTextFailures } from './nontext';
import { auditControlNames, formatControlNameFailures } from './control-names';
import { assertThisLab } from './identity';
import { NONTEXT_BASELINE } from './nontext-baseline';

/**
 * Frodo Vault adaptation of the master-template's Schnorr Forge gate, fetched
 * 2026-12-12. Inspect the production build in states reached through its real
 * controls. No forced tab visibility, injected motion CSS, or baseline capture.
 * The arithmetic contrast helpers judge the color-contrast cases axe cannot
 * decide; every other incomplete result fails. Setup asserts structure only.
 */
export const TABS = ['lwe', 'keygen', 'kem', 'compare', 'errors', 'frost', 'landscape', 'divide'] as const;
export type LabTab = typeof TABS[number];
export const NARROW = { width: 380, height: 800 };
export const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/** Navigate only after setting the reader's actual reduced-motion preference. */
export async function boot(page: Page): Promise<void> {
  page.setDefaultTimeout(20_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await assertThisLab(page, '.');
  expect(await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches)).toBe(true);
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(page.locator('main')).toHaveCount(1);
  await expect(page.locator('#app')).toHaveCount(1);
  await expect(page.locator('[role="tab"]')).toHaveCount(TABS.length);
  await expect(page.locator('#panel-lwe')).toBeVisible();
  await expect(page.locator('.panel:visible')).toHaveCount(1);
  await expect(page.locator('#cl-theme-toggle, [data-theme-toggle]')).toHaveCount(0);
  await expect(page.locator('a.cl-skip-link')).toHaveAttribute('href', '#app');
  await assertSingleBanner(page);
  await assertListSemantics(page);
  await settle(page);
}

/** Real navigation, including a check that hidden panels do not paint. */
export async function openTab(page: Page, tab: LabTab): Promise<void> {
  await page.locator(`#tab-${tab}`).click();
  await expect(page.locator(`#tab-${tab}`)).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator(`#panel-${tab}`)).toBeVisible();
  await expect(page.locator(`#panel-${tab}`)).not.toBeEmpty();
  await expect(page.locator('.panel:visible')).toHaveCount(1);
  for (const other of TABS.filter((id) => id !== tab)) {
    await expect(page.locator(`#panel-${other}`)).toBeHidden();
  }
}

/** Scan the rendered state, not a fabricated all-tabs-visible document. */
export async function scan(page: Page, label: string): Promise<void> {
  await settle(page);
  await expectNotBlank(page, label);
  const wcag = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const landmarks = await new AxeBuilder({ page }).withRules([
    'landmark-no-duplicate-banner', 'landmark-unique', 'landmark-one-main',
    'landmark-complementary-is-top-level',
  ]).analyze();
  const violations = [...wcag.violations, ...landmarks.violations].map((v) => ({
    id: v.id, impact: v.impact, nodes: v.nodes.map((n) => n.target.join(' ')),
  }));
  expect(violations, `axe violations: ${label}`).toEqual([]);
  // Color-contrast is the sole unresolved axe class independently measured
  // below; a different incomplete finding is never silently discarded.
  const unresolved = [...wcag.incomplete, ...landmarks.incomplete]
    .filter((v) => v.id !== 'color-contrast')
    .map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.target.join(' ')) }));
  expect(unresolved, `axe incomplete: ${label}`).toEqual([]);
  expect(formatContrastFailures(await auditContrast(page)), `text contrast: ${label}`).toEqual([]);
  expect(formatContrastFailures(await auditContrast(page, '[aria-hidden="true"], [aria-hidden="true"] *', true)),
    `painted aria-hidden contrast: ${label}`).toEqual([]);
  expect(formatControlNameFailures(await auditControlNames(page)), `control names: ${label}`).toEqual([]);
  expect(Object.keys(NONTEXT_BASELINE), 'no nontext exemptions').toEqual([]);
  expect(formatNonTextFailures(await auditNonText(page)), `control boundaries: ${label}`).toEqual([]);
  await expectScrollersReachable(page, label);
  await expectNoInvisibleFocusTargets(page, label);
  await expectNoHorizontalOverflow(page, label);
}

/** A reader can open every disclosure using its real summary/button. */
export async function openDisclosures(page: Page, tab: LabTab): Promise<void> {
  const summaries = page.locator(`#panel-${tab} details:visible > summary`);
  for (let i = 0; i < await summaries.count(); i++) {
    const summary = summaries.nth(i);
    if (!(await summary.locator('..').getAttribute('open') === '')) {
      await summary.click();
    }
    await expect(summary.locator('..')).toHaveAttribute('open', '');
  }
  const toggles = page.locator(`#panel-${tab} .collapsible-toggle:visible`);
  for (let i = 0; i < await toggles.count(); i++) {
    const button = toggles.nth(i);
    if (await button.getAttribute('aria-expanded') !== 'true') await button.click();
    await expect(button).toHaveAttribute('aria-expanded', 'true');
  }
}
export async function settle(page: Page, budgetMs = 4000): Promise<void> {
  await page.waitForFunction(
    (budget: number) => {
      const w = window as unknown as { __quietFrames?: number; __settleStart?: number };
      if (w.__settleStart === undefined) w.__settleStart = performance.now();
      const done = (): boolean => {
        w.__quietFrames = 0;
        w.__settleStart = undefined;
        return true;
      };
      const running = document.getAnimations().filter((a) => {
        if (a.playState !== 'running') return false;
        const timing = a.effect?.getComputedTiming?.();

        return timing?.iterations !== Infinity;
      });
      w.__quietFrames = running.length === 0 ? (w.__quietFrames ?? 0) + 1 : 0;
      if (w.__quietFrames >= 6) return done();
      if (performance.now() - (w.__settleStart ?? 0) > budget) return done();
      return false;
    },
    budgetMs,
    { timeout: 20_000, polling: 'raf' }
  );
}


async function expectNotBlank(page: Page, label: string): Promise<void> {
  const invisible = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll('body *'))) {
      const own = Array.from(el.childNodes)
        .filter((n) => n.nodeType === Node.TEXT_NODE)
        .map((n) => n.textContent ?? '')
        .join('')
        .trim();
      if (!own) continue;

      if (!(el as HTMLElement).checkVisibility?.({ checkVisibilityCSS: true })) continue;
      if (el.closest('[aria-hidden="true"]')) continue;
      let effective = 1;
      let node: Element | null = el;
      while (node) {
        effective *= parseFloat(getComputedStyle(node).opacity);
        node = node.parentElement;
      }
      if (effective === 0) {
        out.push(`${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}`);
      }
    }
    return Array.from(new Set(out));
  });
  expect(invisible, `no visible text may render at opacity 0 in state: ${label}`).toEqual([]);
}


export function watchPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console.error: ${m.text()}`);
  });
  return errors;
}


export async function assertSingleBanner(page: Page): Promise<void> {
  const banners = await page.evaluate(() => {
    const scoped = new Set(['MAIN', 'ARTICLE', 'ASIDE', 'NAV', 'SECTION']);
    const isBanner = (el: Element): boolean => {
      if (el.getAttribute('role') === 'banner') return true;
      if (el.tagName !== 'HEADER') return false;
      if (el.getAttribute('role')) return false; // explicit non-banner role wins
      for (let p = el.parentElement; p; p = p.parentElement) if (scoped.has(p.tagName)) return false;
      return true;
    };
    return [...document.querySelectorAll('header,[role="banner"]')].filter(isBanner).length;
  });
  expect(banners, 'exactly one banner landmark').toBe(1);
}


export async function assertListSemantics(page: Page): Promise<void> {
  const broken = await page.$$eval('ul[role], ol[role]', (els) =>
    els
      .filter((e) => e.getAttribute('role') !== 'list' || e.children.length === 0)
      .map(
        (e) =>
          `${e.tagName.toLowerCase()}[role=${e.getAttribute('role')}] with ${e.children.length} children`
      )
  );
  expect(
    broken,
    'an explicit non-list role on a list deletes its semantics; an empty role="list" fails aria-required-children'
  ).toEqual([]);
}


export async function expectNoHorizontalOverflow(page: Page, label: string): Promise<void> {
  const overflow = await page.evaluate(() => {
    const doc = document.documentElement;
    if (doc.scrollWidth <= doc.clientWidth) return null;




    const clipped = (el: Element): boolean => {


      const pos = getComputedStyle(el).position;
      if (pos === 'fixed') return false;
      let needPositioned = pos === 'absolute';
      let n = el.parentElement;
      while (n && n !== doc) {
        const style = getComputedStyle(n);
        if (needPositioned) {
          if (
            style.position === 'static' &&
            style.transform === 'none' &&
            style.filter === 'none' &&
            style.perspective === 'none' &&
            !style.contain.includes('paint') &&
            !style.contain.includes('layout')
          ) {
            n = n.parentElement;
            continue;
          }
          needPositioned = false;
        }
        const ox = style.overflowX;
        if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return true;
        n = n.parentElement;
      }
      return false;
    };

    const over = Array.from(document.querySelectorAll('body *'))
      .map((el) => ({ el, r: el.getBoundingClientRect() }))
      .filter((x) => x.r.width > 0 && x.r.right > doc.clientWidth + 1)
      .sort((a, b) => b.r.right - a.r.right);
    const widest = over.filter((x) => !clipped(x.el))[0] ?? over[0];
    return {
      scrollWidth: doc.scrollWidth,
      clientWidth: doc.clientWidth,
      widest: widest
        ? `${clipped(widest.el) ? '[clipped] ' : ''}${widest.el.tagName.toLowerCase()}${widest.el.id ? '#' + widest.el.id : ''}` +
          `${widest.el.getAttribute('class') ? '.' + widest.el.getAttribute('class')!.trim().split(/\s+/).join('.') : ''}` +
          ` @${Math.round(widest.r.width)}px right=${Math.round(widest.r.right)}`
        : '(none identified)',
    };
  });
  expect(overflow, `page must not scroll horizontally in state: ${label}`).toBeNull();
}


export async function expectScrollersReachable(page: Page, label: string): Promise<void> {
  const unreachable = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';
    return Array.from(document.querySelectorAll<HTMLElement>('body *'))
      .filter((el) => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
      .filter((el) => {
        const cs = getComputedStyle(el);
        return ['auto', 'scroll'].includes(cs.overflowX) || ['auto', 'scroll'].includes(cs.overflowY);
      })
      .filter((el) => el.tabIndex < 0 && !el.querySelector(FOCUSABLE))
      .map(
        (el) =>
          `${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}` +
          ` (${el.scrollWidth}x${el.scrollHeight} in ${el.clientWidth}x${el.clientHeight})`
      );
  });
  expect(
    Array.from(new Set(unreachable)),
    `scrolling regions with no keyboard route in state: ${label}`
  ).toEqual([]);
}


export async function expectNoInvisibleFocusTargets(page: Page, label: string): Promise<void> {
  const bad = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll<HTMLElement>(FOCUSABLE))) {
      if (el.tabIndex < 0) continue;

      if (!el.checkVisibility?.({ checkVisibilityCSS: true })) continue;
      let effective = 1;
      for (let n: Element | null = el; n; n = n.parentElement) {
        effective *= parseFloat(getComputedStyle(n).opacity);
      }
      const r = el.getBoundingClientRect();
      if (effective !== 0 && r.width > 0 && r.height > 0) continue;

      const before = document.activeElement;
      el.focus();
      const took = document.activeElement === el;
      (before as HTMLElement | null)?.focus?.();
      if (took) {
        out.push(
          `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}.${(el.getAttribute('class') ?? '').trim()}` +
            ` (opacity ${effective}, ${Math.round(r.width)}x${Math.round(r.height)})`
        );
      }
    }
    return Array.from(new Set(out));
  });
  expect(bad, `focusable elements that paint nothing in state: ${label}`).toEqual([]);
}
