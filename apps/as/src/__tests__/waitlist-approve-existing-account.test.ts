/**
 * POST /api/admin/waitlist/:email/approve for an address that already has an
 * account: the entry is marked approved, nothing is created and no mail goes
 * out. Before, registerUser threw ("Email already registered", a 500), and an
 * account stored in another letter case got a second account.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { NextRequest } from 'next/server';
import { sql } from 'kysely';
import { newActor } from './store-contract/harness';
import { addToWaitlist, getWaitlistEntry } from '../lib/registration-store';
import { registerUser } from '../lib/users';
import { getDb } from '../lib/db';
import { createSession } from '../lib/session';

const route = await import('../app/api/admin/waitlist/[email]/approve/route');

/** The administrator in person: a dashboard session opened with a passkey (lib/admin-in-person.ts `adminChange`). */
async function approve(email: string, adminId: string) {
  return route.POST(
    new NextRequest(`http://localhost/api/admin/waitlist/${encodeURIComponent(email)}/approve`, {
      method: 'POST',
      headers: { cookie: `hap-session=${await createSession(adminId, 'browser', 'passkey')}` },
    }),
    { params: Promise.resolve({ email: encodeURIComponent(email) }) },
  );
}

async function countUsers(email: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from users where lower(email) = ${email.toLowerCase()}`.execute(getDb());
  return Number(rows[0].n);
}

afterEach(() => {
  delete process.env.ADMIN_USER_IDS;
});

describe('waitlist approve for an address that already has an account', () => {
  it('same case: approved, no second account, no error', async () => {
    const admin = await newActor('wl-admin');
    process.env.ADMIN_USER_IDS = admin.user.id;
    const email = `wl-same-${Date.now()}@example.test`;
    await registerUser('Existing', email);
    await addToWaitlist(email, 'Existing');

    const res = await approve(email, admin.user.id);
    expect(res.status).toBe(200);
    expect((await getWaitlistEntry(email))?.status).toBe('approved');
    expect(await countUsers(email)).toBe(1);
  });

  it('account stored in another letter case: approved, still one account', async () => {
    const admin = await newActor('wl-admin2');
    process.env.ADMIN_USER_IDS = admin.user.id;
    const lower = `wl-case-${Date.now()}@example.test`;
    const mixed = lower.replace('wl-case', 'WL-Case');
    await registerUser('Mixed', mixed);
    await addToWaitlist(lower, 'Mixed');

    const res = await approve(lower, admin.user.id);
    expect(res.status).toBe(200);
    expect(await countUsers(lower)).toBe(1);
  });

  it('an address without an account is approved and gets its account as before', async () => {
    const admin = await newActor('wl-admin3');
    process.env.ADMIN_USER_IDS = admin.user.id;
    const email = `wl-new-${Date.now()}@example.test`;
    await addToWaitlist(email, 'New Person');

    const res = await approve(email, admin.user.id);
    expect(res.status).toBe(200);
    expect(await countUsers(email)).toBe(1);
    expect((await getWaitlistEntry(email))?.status).toBe('approved');
  });
});
