/**
 * Deep links: which exhibit tab a URL hash opens, and which element it lands on.
 *
 * The exhibits are tabs drawn by JavaScript, so the browser's own fragment jump
 * cannot be relied on: a tab name such as #frost names no element (the section is
 * id="panel-frost"), and every panel is rendered after the browser has already
 * looked for its target. Kept free of DOM access so the lookup is unit-testable.
 */

export type TabId = 'lwe' | 'keygen' | 'kem' | 'compare' | 'errors' | 'frost' | 'landscape' | 'divide';

export const TABS: readonly TabId[] = ['lwe', 'keygen', 'kem', 'compare', 'errors', 'frost', 'landscape', 'divide'];

/** Sub-panel anchors that sit inside a tab, mapped to the tab that holds them. */
export const SUBPANEL_TABS: Readonly<Record<string, TabId>> = {
  'frost-error-panel': 'errors',
  'frost-pke': 'frost',
  'frost-e8': 'frost',
  'frost-conformance': 'frost',
  'frost-sizes': 'frost',
  'frost-honesty': 'frost',
};

const isTab = (value: string): value is TabId => (TABS as readonly string[]).includes(value);

/** The fragment without its leading '#'. */
export function hashId(hash: string): string {
  return hash.startsWith('#') ? hash.slice(1) : hash;
}

/** The tab a hash opens: a tab name, its panel id, or a sub-panel inside it. */
export function tabForHash(hash: string): TabId | null {
  const h = hashId(hash);
  if (Object.hasOwn(SUBPANEL_TABS, h)) return SUBPANEL_TABS[h];
  if (h.startsWith('panel-') && isTab(h.slice(6))) return h.slice(6) as TabId;
  return isTab(h) ? h : null;
}

/**
 * The element a hash should scroll to: the element with that id, or else the
 * tab panel it names (#frost resolves to #panel-frost).
 */
export function hashTarget<T>(hash: string, byId: (id: string) => T | null): T | null {
  const h = hashId(hash);
  if (!h) return null;
  return byId(h) ?? byId('panel-' + h);
}
