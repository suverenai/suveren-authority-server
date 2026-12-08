import { test, expect, ALICE, authenticatedPage } from './fixtures';

test.describe('Activity & Attestation Pages', () => {
  test('/dashboard/activity page loads', async ({ browser }) => {
    const baseURL = 'http://localhost:4100';
    const page = await authenticatedPage(browser, ALICE.apiKey, baseURL);

    await page.goto('/dashboard/activity');
    await expect(page.locator('h1')).toContainText('Activity');
    // Either shows receipts table or empty state
    await expect(page.locator('text=No execution receipts yet').or(page.locator('table'))).toBeVisible({ timeout: 10_000 });

    await page.close();
  });

  test('/dashboard/attestations page loads with Executions column', async ({ browser }) => {
    const baseURL = 'http://localhost:4100';
    const page = await authenticatedPage(browser, ALICE.apiKey, baseURL);

    await page.goto('/dashboard/attestations');
    await expect(page.locator('h1')).toContainText('Attestations');

    // The page should have an Executions column header (if there are any attestations) or "No attestations found"
    await expect(
      page.locator('th:has-text("Executions")').or(page.locator('text=No attestations found'))
    ).toBeVisible({ timeout: 10_000 });

    await page.close();
  });

  test('group Activity tab loads', async ({ browser }) => {
    const baseURL = 'http://localhost:4100';
    const page = await authenticatedPage(browser, ALICE.apiKey, baseURL);

    // Get Alice's first non-personal group (or personal group)
    const res = await page.request.get(`${baseURL}/api/groups`, {
      headers: { 'x-api-key': ALICE.apiKey },
    });
    const { groups } = await res.json();
    expect(groups.length).toBeGreaterThan(0);

    const group = groups[0];
    await page.goto(`/dashboard/groups/${group.id}?tab=activity`);
    await expect(page.locator('text=Recent Executions')).toBeVisible({ timeout: 10_000 });

    await page.close();
  });
});
