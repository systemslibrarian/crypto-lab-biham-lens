import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { READING_DATA, readingSectionMarkup } from '../reading';

const expected = [
  '10.1007/3-540-38424-3_1',
  '10.46586/tosc.v2017.i2.203-227',
  '10.46586/tosc.v2025.i3.475-515',
  '10.1007/bf00190801',
  '10.1007/978-3-540-74735-2_31',
];

describe('Further reading data', () => {
  it('pins the five verified DOIs and renders matching visible links', () => {
    assert.deepEqual(Object.values(READING_DATA.papers).map((paper) => paper.doi), expected);
    const markup = readingSectionMarkup();
    for (const doi of expected) {
      assert.match(markup, new RegExp(`href="https://doi\\.org/${doi.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`));
      assert.match(markup, new RegExp(`>doi:${doi.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}<`));
    }
  });

  it('names real exhibit ids and keeps card-note prose free of decimal fractions', () => {
    const page = readFileSync(new URL('../../index.html', import.meta.url), 'utf8');
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      assert.match(page, new RegExp(`id="${id}"`), `${id} must exist`);
      for (const entry of entries) assert.doesNotMatch(entry.why, /\b\d+\.\d+\b/);
    }
  });
});
