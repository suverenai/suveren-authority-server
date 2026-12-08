import { test, expect, ALICE, BOB, authenticatedPage } from './fixtures';

test.describe('Group Journey', () => {
  test('full collaborative flow: create → join → domains → limits → activity', async ({ browser }) => {
    test.setTimeout(60_000);
    const baseURL = 'http://localhost:4100';

    // ─── Step 1: Alice creates a group ───────────────────────────────
    const alice = await authenticatedPage(browser, ALICE.apiKey, baseURL);

    await alice.goto('/dashboard/groups/new');
    await alice.fill('input[name="name"]', 'Test Operations');
    await alice.click('button:has-text("Create Group")');

    // Wait for success — invite code appears
    await expect(alice.locator('.alert-success')).toBeVisible({ timeout: 10_000 });
    const inviteCode = await alice.locator('input[readonly]').inputValue();
    expect(inviteCode).toBeTruthy();

    // Navigate to the group
    await alice.click('text=Go to Group');
    await expect(alice.locator('h1')).toContainText('Test Operations');

    // Extract group ID from URL
    const groupUrl = alice.url();
    const groupId = groupUrl.split('/dashboard/groups/')[1]?.split('?')[0];
    expect(groupId).toBeTruthy();

    // ─── Step 2: Bob joins the group ─────────────────────────────────
    const bob = await authenticatedPage(browser, BOB.apiKey, baseURL);

    await bob.goto('/dashboard/groups/join');
    await expect(bob.locator('h1')).toContainText('Join Group');
    await bob.fill('input[name="inviteCode"]', inviteCode);
    await bob.click('button:has-text("Join Group")');

    // Bob should be redirected to the group detail page
    await bob.waitForURL(new RegExp(`/dashboard/groups/${groupId}`), { timeout: 15_000 });
    await expect(bob.locator('h1')).toContainText('Test Operations');

    // ─── Step 3: Alice adds domains for Bob ──────────────────────────
    // Refresh Alice's page to see Bob in members list
    await alice.goto(`/dashboard/groups/${groupId}`);
    await expect(alice.locator('table')).toBeVisible();

    // Find Bob's row and click Edit
    const bobRow = alice.locator('tr', { has: alice.locator(`text=${BOB.name}`) }).filter({ hasNot: alice.locator('text=admin') });
    await bobRow.locator('button:has-text("Edit")').click();

    // Click "+ Add domain" to open picker
    await alice.locator('button:has-text("Add domain")').click();

    // Pick the first available domain
    const domainOption = alice.locator('.domain-option').first();
    await expect(domainOption).toBeVisible({ timeout: 5_000 });
    const domainName = await domainOption.locator('.domain-option-name').textContent();
    await domainOption.click();

    // Save
    await alice.locator('button:has-text("Save")').click();
    await expect(alice.locator('button:has-text("Edit")')).toBeVisible({ timeout: 5_000 });

    // Verify domain badge appears for Bob
    if (domainName) {
      await expect(alice.locator(`text=${domainName}`)).toBeVisible();
    }

    // ─── Step 4: Alice configures limits ─────────────────────────────
    // Navigate to Limits tab
    await alice.click('a:has-text("Limits")');
    await expect(alice).toHaveURL(new RegExp(`tab=limits`));

    // Add a profile
    await alice.click('button:has-text("Add Profile Limits")');
    await expect(alice.locator('#profile-select')).toBeVisible({ timeout: 5_000 });

    // Select first profile and add
    await alice.click('button:has-text("Add"):not(:has-text("Profile"))');

    // Wait for the LimitCard to appear
    await expect(alice.locator('.card code.mono').first()).toBeVisible({ timeout: 5_000 });

    // Click Edit on the limit card
    await alice.locator('.card button:has-text("Edit")').first().click();

    // Add an action — select "charge" from dropdown and click "+ Add Action"
    await alice.locator('select.form-input').first().selectOption('charge');
    await alice.locator('button:has-text("+ Add Action")').first().click();

    // Verify the action appeared
    await expect(alice.locator('text=charge')).toBeVisible();

    // Fill in limit values for "charge" action — Per Tx amount: 100
    const limitCells = alice.locator('.limit-grid').last();
    const perTxInput = limitCells.locator('.limit-cell').first().locator('input[type="number"]').first();
    await perTxInput.fill('100');

    // Daily amount: 500 (second limit-cell, first input)
    const dailyInput = limitCells.locator('.limit-cell').nth(1).locator('input[type="number"]').first();
    await dailyInput.fill('500');

    // Save limits
    await alice.locator('button:has-text("Save")').click();
    await expect(alice.locator('button:has-text("Edit")')).toBeVisible({ timeout: 5_000 });

    // Verify saved values show in read-only view
    await expect(alice.locator('text=$100')).toBeVisible();
    await expect(alice.locator('text=$500')).toBeVisible();

    // ─── Step 5: Verify via API ──────────────────────────────────────
    // Check limits API with Alice's key
    const limitsRes = await alice.request.get(`${baseURL}/api/groups/${groupId}/limits`, {
      headers: { 'x-api-key': ALICE.apiKey },
    });
    expect(limitsRes.ok()).toBe(true);
    const { limits } = await limitsRes.json();
    expect(Object.keys(limits).length).toBeGreaterThan(0);

    // Both Alice and Bob should see the group in their groups list
    const aliceGroupsRes = await alice.request.get(`${baseURL}/api/groups`, {
      headers: { 'x-api-key': ALICE.apiKey },
    });
    expect(aliceGroupsRes.ok()).toBe(true);
    const aliceGroups = await aliceGroupsRes.json();
    expect(aliceGroups.groups.some((g: { id: string }) => g.id === groupId)).toBe(true);

    const bobGroupsRes = await bob.request.get(`${baseURL}/api/groups`, {
      headers: { 'x-api-key': BOB.apiKey },
    });
    expect(bobGroupsRes.ok()).toBe(true);
    const bobGroups = await bobGroupsRes.json();
    expect(bobGroups.groups.some((g: { id: string }) => g.id === groupId)).toBe(true);

    // ─── Step 6: Activity tab loads ──────────────────────────────────
    await alice.locator('.tabs a:has-text("Activity")').click();
    await expect(alice).toHaveURL(new RegExp(`tab=activity`));
    await expect(alice.locator('text=No execution receipts yet')).toBeVisible({ timeout: 5_000 });

    // Cleanup
    await alice.close();
    await bob.close();
  });
});
