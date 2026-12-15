import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { TABS, SUBPANEL_TABS, tabForHash, hashTarget } from '../src/deep-link';

// A stand-in for document.getElementById over the ids the page actually renders:
// one panel per tab, plus the Frost sub-panels.
const RENDERED = new Set<string>([...TABS.map(t => 'panel-' + t), ...Object.keys(SUBPANEL_TABS), 'references']);
const byId = (id: string): string | null => (RENDERED.has(id) ? id : null);

describe('hashTarget: what a deep link scrolls to', () => {
  it('#frost lands on the Frost panel, not nothing', () => {
    expect(hashTarget('#frost', byId)).toBe('panel-frost');
  });

  for (const tab of TABS) {
    it(`#${tab} falls back to #panel-${tab}`, () => {
      expect(hashTarget('#' + tab, byId)).toBe('panel-' + tab);
    });
  }

  it('an id that exists wins over the panel fallback', () => {
    expect(hashTarget('#frost-conformance', byId)).toBe('frost-conformance');
    expect(hashTarget('#frost-error-panel', byId)).toBe('frost-error-panel');
    expect(hashTarget('#panel-frost', byId)).toBe('panel-frost');
    expect(hashTarget('#references', byId)).toBe('references');
  });

  it('an empty or unknown hash has no target', () => {
    expect(hashTarget('', byId)).toBeNull();
    expect(hashTarget('#', byId)).toBeNull();
    expect(hashTarget('#no-such-panel', byId)).toBeNull();
  });
});

describe('tabForHash: which tab a deep link opens', () => {
  for (const tab of TABS) {
    it(`#${tab} and #panel-${tab} open ${tab}`, () => {
      expect(tabForHash('#' + tab)).toBe(tab);
      expect(tabForHash('#panel-' + tab)).toBe(tab);
    });
  }

  it('the Frost error source opens the Error Distribution tab, beside Frodo’s histogram', () => {
    expect(tabForHash('#frost-error-panel')).toBe('errors');
  });

  it('the other Frost sub-panels open the MAMBA-Frost tab', () => {
    for (const id of ['frost-pke', 'frost-e8', 'frost-conformance', 'frost-sizes', 'frost-honesty']) {
      expect(tabForHash('#' + id)).toBe('frost');
    }
  });

  it('anything else opens no tab', () => {
    for (const h of ['', '#', '#references', '#panel-nope', '#toString', '#__proto__']) {
      expect(tabForHash(h)).toBeNull();
    }
  });
});

describe('sub-panel anchors match the page source', () => {
  const src = ['src/main.ts', 'src/frost/ui.ts', 'src/frost/conformance/ui.ts']
    .map(path => readFileSync(path, 'utf8'))
    .join('\n');

  it('every mapped sub-panel is rendered as a real id', () => {
    for (const id of Object.keys(SUBPANEL_TABS)) {
      expect(src, `id="${id}" is not rendered`).toContain(`id="${id}"`);
    }
  });

  it('every MAMBA-Frost jump link points at a mapped sub-panel', () => {
    const nav = /<nav class="frost-jump-links"[^>]*>([\s\S]*?)<\/nav>/.exec(src)?.[1];
    expect(nav).toBeTruthy();
    const targets = [...nav!.matchAll(/href="#([^"]+)"/g)].map(m => m[1]);
    expect(targets.length).toBeGreaterThan(0);
    for (const id of targets) expect(Object.keys(SUBPANEL_TABS)).toContain(id);
  });
});
