import { expect, test, type Page } from '@playwright/test';

const expected = [
  ['doi:10.1007/3-540-38424-3_1', 'https://doi.org/10.1007/3-540-38424-3_1'],
  ['doi:10.46586/tosc.v2017.i2.203-227', 'https://doi.org/10.46586/tosc.v2017.i2.203-227'],
  ['doi:10.46586/tosc.v2025.i3.475-515', 'https://doi.org/10.46586/tosc.v2025.i3.475-515'],
  ['doi:10.1080/0161-110291890885', 'https://doi.org/10.1080/0161-110291890885'],
  ['doi:10.1007/978-1-4613-9314-6_5', 'https://doi.org/10.1007/978-1-4613-9314-6_5'],
  ['doi:10.1007/3-540-46416-6_1', 'https://doi.org/10.1007/3-540-46416-6_1'],
  ['doi:10.1007/bf00190801', 'https://doi.org/10.1007/bf00190801'],
  ['doi:10.1007/978-3-540-74735-2_31', 'https://doi.org/10.1007/978-3-540-74735-2_31'],
] as const;

async function verifyReading(page: Page): Promise<void> {
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
  // The page ends with Further reading, Related demos and the verse, in this order.
  await expect(page.locator('main ~ *')).toHaveCount(3);
  await expect(page.locator('main + #further-reading + nav.related-demos + footer.scripture-footer')).toBeVisible();
  await expect(page.locator('.related-demos a')).toHaveText(['Iron Serpent', 'Padding Oracle', 'Collision Vault', 'Vigenère Break', 'Enigma Forge']);
}

test('Further reading is visible outside main in pinned order on initial load and with Challenge selected', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true');
  await verifyReading(page);
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible();
  await verifyReading(page);
});

