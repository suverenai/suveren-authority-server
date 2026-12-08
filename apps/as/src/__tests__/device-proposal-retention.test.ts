/**
 * Retention of proposal content (device-keys plan section 5, DEC-22; build step 17). Real Postgres, real store
 * functions; nothing mocked. The AS never reads the ciphertext, so it is random bytes here.
 *
 * With the switch on: content goes when a proposal ends (ticket issued, refused, rejected, withdrawn, expired);
 * a change-needed note stays until the backstop (30 days, a setting); the decision, the fingerprint and the
 * row stay. With the switch off: nothing is deleted, as before.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { randomBytes, randomUUID } from 'node:crypto';
import { sql } from 'kysely';

const store = await import('../lib/proposal-store');
const retention = await import('../lib/device-keys/proposal-retention');
const { getDb } = await import('../lib/db');

const DAY = 86400;
const b64 = (n: number) => randomBytes(n).toString('base64url');
const wrap = () => ({ ct: b64(48), enc: b64(32) });
const note = () => ({ ciphertext: b64(40), keys: { reader: wrap() } });

async function newProposal(opts: { expiresIn?: number } = {}) {
  const hash = 'sha256:' + randomBytes(32).toString('hex');
  return store.createProposal({
    authorizationId: 'auth-' + randomUUID(),
    profileId: 'p@1',
    path: 'p',
    pendingDomains: ['owner'],
    tool: 'charge',
    toolArgs: null,
    content: { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: b64(64), keys: { reader: wrap() }, hash },
    contentHash: hash,
    contentDeviceKeys: { ['dev-' + b64(8)]: wrap() } as never,
    contentContext: b64(40),
    executionContext: { action_type: 'charge' },
    expiresAt: Math.floor(Date.now() / 1000) + (opts.expiresIn ?? 3600),
    createdBy: 'u-' + randomUUID(),
  } as never);
}

interface Raw {
  content_ciphertext: string | null; content_keys: unknown; content_device_keys: unknown; content_context: string | null;
  content_hash: string | null; content_deleted_at: number | null; status: string;
  rejected_by: Record<string, unknown> | null; approver_rejected_by: Record<string, unknown> | null; withdrawn_by: Record<string, unknown> | null;
  committed_by: Record<string, unknown>;
}
async function raw(id: string): Promise<Raw> {
  const { rows } = await sql<Raw>`select * from proposals where id = ${id}`.execute(getDb());
  return rows[0];
}
function expectContentGone(r: Raw) {
  expect(r.content_ciphertext).toBeNull();
  expect(r.content_keys).toBeNull();
  expect(r.content_device_keys).toBeNull();
  expect(r.content_context).toBeNull();
  expect(r.content_hash).toMatch(/^sha256:[0-9a-f]{64}$/); // the fingerprint stays
  expect(typeof r.content_deleted_at).toBe('number');
}
function expectContentKept(r: Raw) {
  expect(r.content_ciphertext).not.toBeNull();
  expect(r.content_keys).not.toBeNull();
  expect(r.content_device_keys).not.toBeNull();
  expect(r.content_context).not.toBeNull();
  expect(r.content_deleted_at).toBeNull();
}

afterEach(() => {
  vi.useRealTimers();
  delete process.env.SUVEREN_RETENTION_BACKSTOP_DAYS;
  retention.resetRetentionSweepClock();
});

describe('retention, switch on', () => {
  beforeEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

  it('a ticket issued (committed → executed) deletes ciphertext, keys, wraps and card context; decision and fingerprint stay', async () => {
    const p = await newProposal();
    const c = await store.casCommitDomain(p.id, 'owner', 'u-owner');
    expect(c.ok).toBe(true);
    expectContentKept(await raw(p.id)); // decided is not ended: the gateway still has to run it
    const e = await store.executeProposalAtomic(p.id);
    expect(e.ok).toBe(true);
    const r = await raw(p.id);
    expectContentGone(r);
    expect(r.status).toBe('executed');
    expect(Object.keys(r.committed_by)).toEqual(['owner']);
    expect((await store.getProposal(p.id))!.contentHash).toBe(p.contentHash);
  });

  it('a refused ticket (committed → refused) and a dead mandate (pending → refused) delete the content', async () => {
    const a = await newProposal();
    await store.casCommitDomain(a.id, 'owner', 'u-owner');
    expect((await store.refuseProposalAtomic(a.id, { code: 'BOUNDS_EXCEEDED', message: 'x' } as never)).ok).toBe(true);
    expectContentGone(await raw(a.id));
    const b = await newProposal();
    expect((await store.refusePendingProposalAtomic(b.id, { code: 'MANDATE_REVOKED', message: 'x' } as never)).ok).toBe(true);
    expectContentGone(await raw(b.id));
  });

  it('a rejection with "ask for a change" deletes the content but keeps the encrypted note until the backstop', async () => {
    const p = await newProposal();
    const n = note();
    expect((await store.casRejectDomain(p.id, 'owner', 'u-owner', 'change_needed', undefined, n)).ok).toBe(true);
    let r = await raw(p.id);
    expectContentGone(r);
    expect(r.rejected_by!.noteEncrypted).toEqual(n); // the submitting gateway still reads it

    // 29 days later: still there. 30 days and a second: gone, and the decision stays.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 29 * DAY * 1000);
    await retention.applyProposalRetention();
    expect((await raw(p.id)).rejected_by!.noteEncrypted).toEqual(n);
    vi.setSystemTime(Date.now() + (DAY + 1) * 1000);
    await retention.applyProposalRetention();
    r = await raw(p.id);
    expect(r.rejected_by!.noteEncrypted).toBeUndefined();
    expect(r.rejected_by!.outcome).toBe('change_needed');
    expect(r.status).toBe('rejected');
  });

  it('an approver rejection and a withdrawal delete the content; their notes go at the backstop', async () => {
    const a = await newProposal();
    expect((await store.casReject(a.id, 'u-approver', undefined, 'change_needed', undefined, note())).ok).toBe(true);
    expectContentGone(await raw(a.id));
    const b = await newProposal();
    expect((await store.casWithdraw(b.id, 'u-proposer', undefined, note())).ok).toBe(true);
    expectContentGone(await raw(b.id));
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 31 * DAY * 1000);
    await retention.applyProposalRetention();
    expect((await raw(a.id)).approver_rejected_by!.noteEncrypted).toBeUndefined();
    expect((await raw(b.id)).withdrawn_by!.noteEncrypted).toBeUndefined();
    expect((await raw(b.id)).withdrawn_by!.userId).toBe('u-proposer');
  });

  it('an expired proposal loses its content at the sweep; a pending one keeps it; a committed one keeps it until the backstop', async () => {
    const expired = await newProposal({ expiresIn: 60 });
    const pending = await newProposal({ expiresIn: 40 * DAY });
    const committed = await newProposal();
    await store.casCommitDomain(committed.id, 'owner', 'u-owner');
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 120 * 1000);
    await retention.applyProposalRetention();
    expectContentGone(await raw(expired.id));
    expect((await raw(expired.id)).status).toBe('pending'); // the expiry is read, never written
    expectContentKept(await raw(pending.id));
    vi.setSystemTime(Date.now() + 29 * DAY * 1000);
    await retention.applyProposalRetention();
    expectContentKept(await raw(committed.id)); // not ended: the gateway may still run it
    vi.setSystemTime(Date.now() + 2 * DAY * 1000);
    await retention.applyProposalRetention();
    const r = await raw(committed.id);
    expectContentGone(r); // the backstop: a ticket never asked for in 30 days
    expect(r.status).toBe('committed');
  });

  it('the backstop is a setting (SUVEREN_RETENTION_BACKSTOP_DAYS); a bad value falls back to 30 days', async () => {
    process.env.SUVEREN_RETENTION_BACKSTOP_DAYS = '7';
    expect(retention.RETENTION_BACKSTOP_DAYS()).toBe(7);
    const p = await newProposal();
    await store.casRejectDomain(p.id, 'owner', 'u-owner', 'change_needed', undefined, note());
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + (7 * DAY + 1) * 1000);
    await retention.applyProposalRetention();
    expect((await raw(p.id)).rejected_by!.noteEncrypted).toBeUndefined();
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    for (const bad of ['0', '-3', '1.5', 'thirty']) {
      process.env.SUVEREN_RETENTION_BACKSTOP_DAYS = bad;
      expect(retention.RETENTION_BACKSTOP_DAYS()).toBe(30);
    }
    expect(errors).toHaveBeenCalled();
    errors.mockRestore();
  });

  it('the backstop clears ALL content of any non-waiting proposal: a committed one with a note-free row, an executed one, a refused one (M1)', async () => {
    const committed = await newProposal();
    await store.casCommitDomain(committed.id, 'owner', 'u-owner');
    // A row whose content survived its ending (e.g. written before step 17): the backstop still clears it.
    const refused = await newProposal();
    await store.casCommitDomain(refused.id, 'owner', 'u-owner');
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    await store.refuseProposalAtomic(refused.id, { code: 'X', message: 'x' } as never);
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    expectContentKept(await raw(refused.id));
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 31 * DAY * 1000);
    expect((await retention.deleteAllPastBackstop()) >= 2).toBe(true);
    expectContentGone(await raw(committed.id));
    expectContentGone(await raw(refused.id));
  });

  it('a read keeps the same shape after the deletion (the ticket export serialises this object): content null, every key there (M2)', async () => {
    const p = await newProposal();
    const before = (await store.getProposal(p.id))!;
    await store.casCommitDomain(p.id, 'owner', 'u-owner');
    await store.executeProposalAtomic(p.id);
    const after = (await store.getProposal(p.id))!;
    expect(after.content).toBeNull();
    expect(after.contentHash).toBe(before.contentHash);
    for (const k of Object.keys(before)) expect(Object.prototype.hasOwnProperty.call(after, k), k).toBe(true);
  });

  it('each sweep step is bounded (M3): RETENTION_BATCH rows, then the rest; the partial indexes exist', async () => {
    const p = await newProposal({ expiresIn: 1 });
    const n = retention.RETENTION_BATCH + 3;
    await sql`
      insert into proposals (id, authorization_id, profile_id, path, pending_domains, committed_by, tool, tool_args, content_ciphertext, content_keys, content_hash, execution_context, status, created_at, expires_at)
      select 'bulk-' || g || '-' || ${p.id}, authorization_id, profile_id, path, pending_domains, committed_by, tool, tool_args, content_ciphertext, content_keys, content_hash, execution_context, status, created_at, expires_at
      from proposals, generate_series(1, ${n}) g where id = ${p.id}
    `.execute(getDb());
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 5000);
    const first = await retention.deleteEndedContent();
    expect(first).toBe(retention.RETENTION_BATCH);
    let total = first;
    for (let i = 0; i < 5; i++) total += await retention.deleteEndedContent();
    expect(total).toBeGreaterThanOrEqual(n + 1);
    const { rows: left } = await sql<{ n: string }>`select count(*)::text as n from proposals where (id = ${p.id} or id like ${'bulk-%-' + p.id}) and content_ciphertext is not null`.execute(getDb());
    expect(left[0].n).toBe('0');
    const { rows: idx } = await sql<{ indexname: string }>`select indexname from pg_indexes where tablename = 'proposals' and indexname like 'proposals_retention_%' order by indexname`.execute(getDb());
    expect(idx.map((r) => r.indexname)).toEqual(['proposals_retention_backstop', 'proposals_retention_due']);
  });

  it('updateProposal never writes content back from a stale copy (L7), and an ending through it deletes the content (L8)', async () => {
    const p = await newProposal();
    const stale = (await store.getProposal(p.id))!;
    expect(stale.content).not.toBeNull();
    await store.casRejectDomain(p.id, 'owner', 'u-owner');
    expectContentGone(await raw(p.id));
    await store.updateProposal({ ...stale, status: 'rejected' });
    expectContentGone(await raw(p.id)); // the stale copy's ciphertext is not restored

    const q = await newProposal();
    const fresh = (await store.getProposal(q.id))!;
    await store.updateProposal({ ...fresh, status: 'rejected', rejectedBy: { domain: 'owner', userId: 'u', at: 1, outcome: 'rejected' } as never });
    expectContentGone(await raw(q.id));
  });

  it('casApprove refuses an expired proposal (L9)', async () => {
    const p = await newProposal({ expiresIn: 1 });
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 5000);
    const r = await store.casApprove(p.id, 'u-approver', 'rcpt', 1);
    expect(r.ok).toBe(false);
  });

  it('approved dashboard passkey requests are deleted after 30 days; recent ones stay (L10)', async () => {
    const t = Math.floor(Date.now() / 1000);
    const old = 'req-old-' + randomUUID(), recent = 'req-new-' + randomUUID();
    await sql`insert into passkey_registrations (request_id, user_id, challenge, created_at, expires_at, approved_at) values
      (${old}, 'u', 'c', ${t - 40 * DAY}, ${t - 40 * DAY + 600}, ${t - 31 * DAY}),
      (${recent}, 'u', 'c', ${t - DAY}, ${t - DAY + 600}, ${t - DAY})`.execute(getDb());
    await retention.applyProposalRetention();
    const { rows } = await sql<{ request_id: string }>`select request_id from passkey_registrations where request_id in (${old}, ${recent})`.execute(getDb());
    expect(rows.map((r) => r.request_id)).toEqual([recent]);
  });

  it('a second sweep changes nothing (idempotent)', async () => {
    const p = await newProposal();
    await store.casRejectDomain(p.id, 'owner', 'u-owner');
    const before = await raw(p.id);
    expect(await retention.deleteEndedContent([p.id])).toBe(0);
    expect((await raw(p.id)).content_deleted_at).toBe(before.content_deleted_at);
  });

  it('the lazy sweep runs at most once a minute per process', async () => {
    const p = await newProposal({ expiresIn: 1 });
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 5000);
    await retention.maybeApplyProposalRetention();
    expectContentGone(await raw(p.id));
    const q = await newProposal({ expiresIn: 1 });
    vi.setSystemTime(Date.now() + 5000);
    await retention.maybeApplyProposalRetention(); // within the minute: no sweep
    expectContentKept(await raw(q.id));
    vi.setSystemTime(Date.now() + 61 * 1000);
    await retention.maybeApplyProposalRetention();
    expectContentGone(await raw(q.id));
  });
});

describe('retention, switch off: nothing is deleted (today\'s behaviour)', () => {
  beforeEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'off'; });
  afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

  it('every ending keeps the content, and no sweep touches it, even after 31 days', async () => {
    const executed = await newProposal();
    await store.casCommitDomain(executed.id, 'owner', 'u-owner');
    await store.executeProposalAtomic(executed.id);
    const rejected = await newProposal();
    const n = note();
    await store.casRejectDomain(rejected.id, 'owner', 'u-owner', 'change_needed', undefined, n);
    const withdrawn = await newProposal();
    await store.casWithdraw(withdrawn.id, 'u-proposer');
    const expired = await newProposal({ expiresIn: 1 });
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 31 * DAY * 1000);
    expect(await retention.applyProposalRetention()).toEqual({ content: 0, backstop: 0, passkeyRequests: 0 });
    await retention.maybeApplyProposalRetention();
    for (const id of [executed.id, rejected.id, withdrawn.id, expired.id]) expectContentKept(await raw(id));
    expect((await raw(rejected.id)).rejected_by!.noteEncrypted).toEqual(n);
  });
});
