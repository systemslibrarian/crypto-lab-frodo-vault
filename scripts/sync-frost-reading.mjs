import { readFileSync, writeFileSync } from 'node:fs';
import { FROST_SOURCES } from '../src/frost/sources.ts';

const path = new URL('../README.md', import.meta.url);
const start = '<!-- BEGIN GENERATED FROST READING -->';
const end = '<!-- END GENERATED FROST READING -->';
const source = readFileSync(path, 'utf8');
const generated = [start, ...FROST_SOURCES.map(s => {
  const link = s.doi ? `[doi:${s.doi}](https://doi.org/${s.doi})` : `[Source](${s.url})`;
  return `- **${s.label}.** ${s.citation} ${link}`;
}), end].join('\n');
const a = source.indexOf(start);
const b = source.indexOf(end);
if (a < 0 || b < a) throw new Error('README source markers are missing');
const expected = source.slice(0, a) + generated + source.slice(b + end.length);
if (process.argv.includes('--check')) {
  if (source !== expected) throw new Error('README bibliography differs from src/frost/sources.ts; run npm run sources:sync');
  console.log(`README bibliography matches all ${FROST_SOURCES.length} source records.`);
} else {
  writeFileSync(path, expected);
  console.log(`Generated ${FROST_SOURCES.length} README source entries.`);
}
