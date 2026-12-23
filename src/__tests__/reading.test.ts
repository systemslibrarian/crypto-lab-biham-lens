import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { READING_LIST, withReading } from '../reading';

const expected = [
  '10.1007/3-540-38424-3_1',
  '10.46586/tosc.v2017.i2.203-227',
  '10.46586/tosc.v2025.i3.475-515',
  '10.1080/0161-110291890885',
  '10.1007/978-1-4613-9314-6_5',
  '10.1007/3-540-46416-6_1',
  '10.1007/bf00190801',
  '10.1007/978-3-540-74735-2_31',
];

/** The panel id behind each exhibit that a label or note in src/reading.json names. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Exhibit 1 — differential trace': 'trace',
  'Exhibit 2 — live attack': 'attack',
  'Exhibit 3 — FEAL-4': 'feal',
  'Exhibit 4 — PRESENT': 'present',
  'S-box analysis': 'sbox',
  Challenge: 'challenge',
};

const readText = (file: string): string => readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8');

/** The generated Further reading block of a file, between its two markers. */
function generatedBlock(file: string): string {
  const text = readText(file);
  const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
  const end = text.indexOf('<!-- END GENERATED FURTHER READING -->');
  assert.ok(start >= 0 && end > start, `${file} must hold the generated block`);
  return text.slice(start, end);
}

describe('Further reading data', () => {
  it('pins the eight verified DOIs and renders matching visible links', () => {
    assert.deepEqual(READING_LIST.map((paper) => paper.doi), expected);
    const markup = generatedBlock('index.html');
    const readme = generatedBlock('README.md');
    for (const doi of expected) {
      assert.match(markup, new RegExp(`href="https://doi\\.org/${doi.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`));
      assert.match(markup, new RegExp(`>doi:${doi.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}<`));
      assert.ok(readme.includes(`[doi:${doi}](https://doi.org/${doi})`), `README.md must link ${doi}`);
    }
  });

  it('names real exhibit ids and keeps card-note prose free of decimal fractions', () => {
    const page = readText('index.html');
    const names = Object.keys(EXHIBIT_IDS);
    const named = new Set<string>();
    for (const entry of READING_LIST) {
      // The label lists the exhibits; the note explains each of them, in the same order.
      const exhibits = entry.label.split(', ');
      const explained = [...entry.note.matchAll(new RegExp(`(?:^|\\. )(${names.join('|')}): `, 'g'))].map((match) => match[1]!);
      assert.deepEqual(explained, exhibits, entry.doi);
      for (const name of exhibits) {
        assert.ok(EXHIBIT_IDS[name], `${name} must be a known exhibit`);
        assert.match(page, new RegExp(`id="${EXHIBIT_IDS[name]}"`), `${EXHIBIT_IDS[name]} must exist`);
        named.add(name);
      }
      assert.doesNotMatch(entry.note, /\b\d+\.\d+\b/);
    }
    assert.deepEqual([...named].sort(), [...names].sort());
    // The Challenge card takes its three notes and links from the same records.
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    const cited = READING_LIST.slice(0, 3);
    assert.deepEqual(card.notes, cited.map((entry) => `Read: ${entry.citation} ${entry.note.split('Challenge: ')[1]}`));
    assert.deepEqual(card.links, [
      { href: `https://doi.org/${expected[0]}`, label: 'Biham and Shamir (1991), via its DOI' },
      { href: `https://doi.org/${expected[1]}`, label: 'Canteaut et al. (2017), via its DOI' },
      { href: `https://doi.org/${expected[2]}`, label: 'Peyrin et al. (2025), via its DOI' },
    ]);
  });
});
