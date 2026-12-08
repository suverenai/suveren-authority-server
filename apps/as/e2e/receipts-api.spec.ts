import { test, expect, ALICE, BOB, PROFILE_IDS } from './fixtures';

test.describe('Limits & Receipts API', () => {
  let groupId: string;

  test.beforeAll(async ({ request }) => {
    // Create a group for API tests
    const res = await request.post('/api/groups', {
      headers: { 'x-api-key': ALICE.apiKey, 'Content-Type': 'application/json' },
      data: { name: 'API Test Group' },
    });
    expect(res.ok()).toBe(true);
    const body = await res.json();
    groupId = body.group.id;

    // Bob joins
    const joinRes = await request.post('/api/groups/join', {
      headers: { 'x-api-key': BOB.apiKey, 'Content-Type': 'application/json' },
      data: { inviteCode: body.inviteCode },
    });
    expect(joinRes.ok()).toBe(true);
  });

  test('PUT and GET /api/groups/:id/limits round-trips', async ({ request }) => {
    const profileId = PROFILE_IDS[0];
    const limits = {
      [profileId]: {
        'deploy/production': {
          deploy: {
            perTransaction: { amount_max: 50 },
            daily: { amount_max: 200, transaction_count_max: 10 },
          },
        },
      },
    };

    const putRes = await request.put(`/api/groups/${groupId}/limits`, {
      headers: { 'x-api-key': ALICE.apiKey, 'Content-Type': 'application/json' },
      data: { limits },
    });
    expect(putRes.ok()).toBe(true);

    const getRes = await request.get(`/api/groups/${groupId}/limits`, {
      headers: { 'x-api-key': ALICE.apiKey },
    });
    expect(getRes.ok()).toBe(true);

    const body = await getRes.json();
    expect(body.limits[profileId]).toBeDefined();
    expect(body.limits[profileId]['deploy/production'].deploy.perTransaction.amount_max).toBe(50);
    expect(body.limits[profileId]['deploy/production'].deploy.daily.amount_max).toBe(200);
    expect(body.limits[profileId]['deploy/production'].deploy.daily.transaction_count_max).toBe(10);
  });

  test('non-admin cannot update limits', async ({ request }) => {
    const putRes = await request.put(`/api/groups/${groupId}/limits`, {
      headers: { 'x-api-key': BOB.apiKey, 'Content-Type': 'application/json' },
      data: { limits: {} },
    });
    expect(putRes.status()).toBe(403);
  });

  test('member can read limits', async ({ request }) => {
    const getRes = await request.get(`/api/groups/${groupId}/limits`, {
      headers: { 'x-api-key': BOB.apiKey },
    });
    expect(getRes.ok()).toBe(true);
    const body = await getRes.json();
    expect(body.limits).toBeDefined();
  });

  test('GET /api/groups/:id/receipts returns empty array initially', async ({ request }) => {
    const res = await request.get(`/api/groups/${groupId}/receipts`, {
      headers: { 'x-api-key': ALICE.apiKey },
    });
    expect(res.ok()).toBe(true);
    const body = await res.json();
    expect(body.receipts).toEqual([]);
  });

  test('GET /api/receipts/mine returns array', async ({ request }) => {
    const res = await request.get('/api/receipts/mine', {
      headers: { 'x-api-key': ALICE.apiKey },
    });
    expect(res.ok()).toBe(true);
    const body = await res.json();
    expect(Array.isArray(body.receipts)).toBe(true);
  });

  test('unauthenticated requests are rejected', async ({ request }) => {
    const limitsRes = await request.get(`/api/groups/${groupId}/limits`);
    expect(limitsRes.status()).toBe(401);

    const receiptsRes = await request.get(`/api/groups/${groupId}/receipts`);
    expect(receiptsRes.status()).toBe(401);
  });
});
