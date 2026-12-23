/**
 * The exhibits link to single Further reading entries (#frost-reading-eprint and
 * others). The generated list in index.html carries no ids, so each entry takes
 * the anchor that its record in src/reading.json names, in the same order.
 */
import reading from './reading.json';

export const READING_ANCHORS: readonly string[] = reading.map((entry) => entry.anchor);

export function anchorReadingEntries(items: ArrayLike<{ id: string }>): void {
  if (items.length !== READING_ANCHORS.length) throw new Error('Further reading does not match src/reading.json');
  READING_ANCHORS.forEach((anchor, i) => { items[i].id = anchor; });
}
