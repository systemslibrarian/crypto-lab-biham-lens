import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

import { NARROW, scan } from './gate';

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./#challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#student-code')).toBeVisible();
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials = 10): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Challenge', () => {
  test.setTimeout(300_000);

  test('standard identity, order, lazy runtime, final tab and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('[role="tablist"] [role="tab"]')).toHaveCount(8);
    await expect(page.locator('[role="tablist"] [role="tab"]').last()).toHaveText('08 Challenge');
    await expect(page.locator('[role="tablist"] [role="tab"]').last()).toHaveAccessibleName('Challenge');
    await expect(page.locator('main .tab-content').last()).toHaveId('challenge');
    expect(pythonRequests).toEqual([]);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#student-code')).toBeVisible();
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual([
      'title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit',
    ]);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'biham-lens-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('worked Python recovers every eligible K4 while a flipped leader loses', async ({ page }) => {
    await enter(page);
    await loadWorked(page);
    expect(await runBatch(page)).toBe(10);
    const solution = await readFile(new URL('../python/solutions/differential_recover.py', import.meta.url), 'utf8');
    const wrong = solution.replace('return bytes([leaders[0]])', 'return bytes([leaders[0] ^ 1])');
    expect(wrong).not.toBe(solution);
    await page.locator('#student-code').fill(wrong);
    expect(await runBatch(page)).toBe(0);
    // The kit reads a list of numbers as bytes too (python/tests/test_kit.py), so both decide alike.
    const list = solution.replace('return bytes([leaders[0]])', 'return [leaders[0]]');
    expect(list).not.toBe(solution);
    await page.locator('#student-code').fill(list);
    expect(await runBatch(page)).toBe(10);
  });

  test('without the S-box step every guess ties, and a 16-bit master-key search finds nothing', async ({ page }) => {
    await enter(page);
    const solution = await readFile(new URL('../python/solutions/differential_recover.py', import.meta.url), 'utf8');
    // The control: the solution with its key idea removed. Without undoing the S-box,
    // (c1 ^ k) ^ (c2 ^ k) = c1 ^ c2 for every guess k, so all 256 guesses get the same count.
    const control = solution.replace(
      '(_invert_byte(pair["c1"] ^ candidate) ^ _invert_byte(pair["c2"] ^ candidate))',
      '((pair["c1"] ^ candidate) ^ (pair["c2"] ^ candidate))',
    );
    expect(control).not.toBe(solution);
    await page.locator('#student-code').fill(control);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('No single guess has the highest count');
    // No differential idea: try all 65,536 master keys of the lab's 16-bit schedule. The game's
    // five round keys are independent bytes, so no master key matches (chance 2^-24 per game).
    await page.locator('#student-code').fill([
      'SB = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)',
      'PERM = (7, 3, 6, 2, 5, 1, 4, 0)',
      'S = [(SB[x >> 4] << 4) | SB[x & 15] for x in range(256)]',
      'SP = [sum(((S[x] >> s) & 1) << d for s, d in enumerate(PERM)) for x in range(256)]',
      '',
      'def recover(oracle) -> bytes:',
      '    rows = oracle.pairs(None)',
      '    known = [(r["p1"], r["c1"]) for r in rows[:4]] + [(r["p2"], r["c2"]) for r in rows[:4]]',
      '    p0, c0 = known[0]',
      '    for mk in range(65536):',
      '        k0 = mk & 255  # the schedule rotates 16 bits by 4 five times, so K4 = K0',
      '        k1 = ((mk << 4) | (mk >> 12)) & 255',
      '        k2 = ((mk << 8) | (mk >> 8)) & 255',
      '        k3 = ((mk << 12) | (mk >> 4)) & 255',
      '        if S[k3 ^ SP[k2 ^ SP[k1 ^ SP[k0 ^ p0]]]] ^ k0 != c0:',
      '            continue',
      '        if all(S[k3 ^ SP[k2 ^ SP[k1 ^ SP[k0 ^ p]]]] ^ k0 == c for p, c in known):',
      '            return bytes([k0])',
      '    raise ValueError("no 16-bit master key matches")',
      '',
    ].join('\n'));
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('no 16-bit master key matches');
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicate submissions are ignored', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes([0])\n');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"changed"\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify schemas, budgets, exceptions, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def recover(oracle) -> bytes:\n    return "not bytes"\n', 'must be a byte array'],
      ['def recover(oracle) -> bytes:\n    oracle.pairs(None)\n    oracle.pairs(None)\n    return bytes([0])\n', 'Over budget'],
      ['def recover(oracle) -> bytes:\n    oracle.info(None)\n    oracle.info(None)\n    return bytes([0])\n', 'at most 1 calls'],
      ['def recover(oracle) -> bytes:\n    oracle.info()\n    return bytes([0])\n', 'Call info(None)'],
      ['def recover(oracle) -> bytes:\n    return bytes([1, 2])\n', 'exactly 1 bytes'],
      ["def recover(oracle) -> bytes:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes([0])\n');
    await runBatch(page);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef recover(oracle) -> bytes:\n    return bytes([0])\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes([0])\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'biham-lens-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await runBatch(page);
  });

  test('Share my solution stores code only in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    const source = 'def recover(oracle) -> bytes:\n    return b"shared"\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`Challenge result and reading pass accessibility at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await enter(page);
      await loadWorked(page);
      await runBatch(page, 10);
      await expect(page.locator('#further-reading')).toBeVisible();
      await scan(page, `Challenge complete and Further reading visible at ${viewport.width}px`);
    });
  }
});
