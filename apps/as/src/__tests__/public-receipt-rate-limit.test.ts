/**
 * GET /api/as/public-ticket/:id (v0.7; moved from /api/as/public-receipt/:id,
 * which now 308s here) — public and unauthenticated, so throttled per
 * caller. Ticket ids are random UUIDs and cannot be guessed; the limit stops
 * bulk lookups of ids that leaked or were collected.
 *
 * What matters:
 *  - an honest caller is never throttled at normal use
 *  - a caller over the limit gets 429 with Retry-After, before any lookup
 *  - one caller's excess does not throttle another caller
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { GET } from '../app/api/as/public-ticket/[id]/route';
import { signPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';
import { PUBLIC_RECEIPT_LIMIT, PUBLIC_RECEIPT_WINDOW_SECONDS } from '../lib/rate-limit';

const ID = 'rl-receipt-1';

const call = (ip: string) =>
  GET(new NextRequest(`http://localhost/api/as/public-ticket/${ID}`, { headers: { 'x-forwarded-for': ip } }), {
    params: Promise.resolve({ id: ID }),
  });

beforeAll(async () => {
  // The limit counts per fixed window. Hold the clock one second into a window, so all calls
  // land in the same one; with a running clock, calls that cross a window boundary start a
  // new count and the call over the limit is served.
  const windowMs = PUBLIC_RECEIPT_WINDOW_SECONDS * 1000;
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(Math.floor(Date.now() / windowMs) * windowMs + 1000);
  const b: Omit<ExecutionReceipt, 'signature'> = {
    id: ID, groupId: 'g', userId: 'u',
    attestationHash: 'sha256:dead',
    profileId: 'github.com/humanagencyprotocol/hap-profiles/deploy@0.7',
    path: 'github.com/humanagencyprotocol/hap-profiles/deploy@0.7',
    action: 'deploy-github__release', actionType: 'release',
    executionContext: { action_type: 'release' },
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_785_000_000,
  };
  await storeReceipt({ ...b, signature: await signPayload(b) });
});

afterAll(() => {
  vi.useRealTimers();
});

describe('public ticket lookup is throttled per caller', () => {
  it('serves an honest caller up to the limit', async () => {
    for (let i = 0; i < PUBLIC_RECEIPT_LIMIT; i++) {
      const res = await call('203.0.113.7');
      expect(res.status).toBe(200);
    }
  });

  it('refuses the next lookup with 429 and Retry-After', async () => {
    const res = await call('203.0.113.7');
    expect(res.status).toBe(429);
    expect(Number(res.headers.get('Retry-After'))).toBeGreaterThan(0);
  });

  it('does not throttle a different caller', async () => {
    const res = await call('198.51.100.9');
    expect(res.status).toBe(200);
  });
});
