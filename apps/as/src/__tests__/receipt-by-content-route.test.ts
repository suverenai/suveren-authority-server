/**
 * GET /api/as/tickets/by-content/:hash (v0.7; moved from .../receipts/by-content,
 * which now 308s here) — the oracle boundary.
 *
 * This endpoint tells a caller whether content they can name was authorized.
 * That is the whole value for someone holding a released artifact or a
 * footer-less email, and the whole hazard for a binding over a short value.
 *
 * The tests that matter here are the refusals, not the happy path:
 *  - a profile that has not opted in must be UNDISCOVERABLE
 *  - and must be indistinguishable from nothing matching, or the opt-in is
 *    theatre — "found but hidden" is still an oracle
 */
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { GET } from '../app/api/as/tickets/by-content/[hash]/route';
import { signPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';
import * as profilesModule from '../lib/profiles-store';

const OPTED_IN = 'sha256:' + 'a'.repeat(64);
const NOT_OPTED_IN = 'sha256:' + 'b'.repeat(64);

const DEPLOY = 'github.com/humanagencyprotocol/hap-profiles/deploy@0.7';
const CHARGE = 'github.com/humanagencyprotocol/hap-profiles/charge@0.4';

function base(id: string, contentHash: string, profileId: string): Omit<ExecutionReceipt, 'signature'> {
  return {
    id, groupId: 'g', userId: 'u',
    attestationHash: 'sha256:dead',
    profileId, path: profileId,
    action: 'deploy-github__release', actionType: 'release',
    executionContext: { action_type: 'release' },
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_785_000_000,
    contentHash,
    contentBinding: { version: '1', kind: 'text' },
  };
}

const call = async (hash: string) => {
  const res = await GET(
    new NextRequest(`http://localhost/api/as/tickets/by-content/${encodeURIComponent(hash)}`),
    { params: Promise.resolve({ hash: encodeURIComponent(hash) }) },
  );
  return { status: res.status, body: await res.json() };
};

beforeAll(async () => {
  for (const [id, hash, profile] of [
    ['rc-1', OPTED_IN, DEPLOY],
    ['rc-2', OPTED_IN, DEPLOY],       // rollback: same artifact released twice
    ['rc-3', NOT_OPTED_IN, CHARGE],   // a profile that never opted in
  ] as const) {
    const b = base(id, hash, profile);
    await storeReceipt({ ...b, signature: await signPayload(b) });
  }

  vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => {
    if (id === DEPLOY) return { id, version: '0.7', description: 'd', ticket_lookup: true } as never;
    if (id === CHARGE) return { id, version: '0.4', description: 'c' } as never; // flag absent
    return undefined;
  });
});

describe('finds what opted in', () => {
  // This is the first real route call in the file (two prior beforeAll
  // storeReceipt calls only sign, never hit the route) -- first-ever Ed25519
  // keypair + rate-limiter/DB warm-up in this process can exceed the
  // default 15s timeout in this environment, unrelated to the assertions.
  it('returns the receipts binding this content', { timeout: 30_000 }, async () => {
    const { status, body } = await call(OPTED_IN);
    expect(status).toBe(200);
    expect(body.tickets.map((r: { id: string }) => r.id).sort()).toEqual(['rc-1', 'rc-2']);
  });

  it('returns EVERY match — a rollback is a second release, not a duplicate', async () => {
    const { body } = await call(OPTED_IN);
    expect(body.tickets).toHaveLength(2);
  });

  it('returns the public projection, never the raw receipt', async () => {
    const { body } = await call(OPTED_IN);
    const r = body.tickets[0];
    expect(r.signatureValid).toBe(true);
    expect(r).not.toHaveProperty('userId');
    expect(r).not.toHaveProperty('cumulativeState');
    expect(r).not.toHaveProperty('signature');
  });
});

describe('refuses what did not opt in', () => {
  it('does not disclose a ticket whose profile has no ticket_lookup', async () => {
    const { status, body } = await call(NOT_OPTED_IN);
    expect(status).toBe(404);
    expect(JSON.stringify(body)).not.toContain('rc-3');
  });

  it('is INDISTINGUISHABLE from nothing matching — otherwise opt-in is theatre', async () => {
    const hidden = await call(NOT_OPTED_IN);
    const absent = await call('sha256:' + 'c'.repeat(64));
    expect(hidden.status).toBe(absent.status);
    expect(hidden.body).toEqual(absent.body);
  });
});

describe('a 404 does not accuse', () => {
  it('says no receipt was found, and that this is not proof of anything', async () => {
    const { body } = await call('sha256:' + 'c'.repeat(64));
    expect(body.error).toMatch(/No ticket found/i);
    expect(body.note).toMatch(/does not by itself mean the action was unauthorized/i);
    expect(body.note).toMatch(/canonicaliz/i);
  });
});

describe('input handling', () => {
  it.each([
    ['not a hash', 'deadbeef'],
    ['wrong algorithm', 'md5:' + 'a'.repeat(32)],
    ['uppercase hex', 'sha256:' + 'A'.repeat(64)],
    ['too short', 'sha256:' + 'a'.repeat(63)],
    ['the content itself', 'https://hap-abc123.vercel.app'],
  ])('rejects %s with 400', async (_label, input) => {
    const { status, body } = await call(input);
    expect(status).toBe(400);
    expect(body.hint).toMatch(/never send the content itself/i);
  });
});
