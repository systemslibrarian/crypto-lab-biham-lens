import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [380, 1280]) {
  test(`DES separates chosen inputs from computation at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('.');
    await page.locator('#tab-attack').click();

    const table = page.getByRole('region', { name: 'Differential attack complexity comparison' });
    const des = table.getByRole('row').filter({ hasText: 'DES (56-bit)' });
    await expect(table.getByRole('columnheader', { name: 'Differential data and analysis' })).toBeVisible();
    await expect(des.getByRole('cell').nth(1)).toContainText('2⁵⁵ keys on average');
    const dataAndWork = des.getByRole('cell').nth(2);
    await expect(dataAndWork).toContainText('2⁴⁷ chosen plaintexts');
    await expect(dataAndWork).toContainText('2³⁶ retained ciphertexts');
    await expect(dataAndWork).toContainText('2³⁷ time for the analysis phase');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);

    const result = await new AxeBuilder({ page })
      .include('#complexityPanel')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(result.violations).toEqual([]);
  });
}
