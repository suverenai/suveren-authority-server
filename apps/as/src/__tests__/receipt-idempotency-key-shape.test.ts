/**
 * `idempotencyKey` is a bounded identifier, not free text — it is carried
 * verbatim into the SIGNED ticket payload (G4) and used as a lookup key, so
 * an oversized or arbitrary-charset value is rejected before any store is
 * touched. Every real caller sends a UUID (`randomUUID()`, 36 chars: hex +
 * hyphens), which fits comfortably inside the allowed shape.
 */
import { describe, it, expect } from 'vitest';
import { randomUUID } from 'crypto';
import { newActor, newProfile, grant, ticket, code } from './store-contract/harness';

async function setup() {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
  return { alice, profile, authorizationId };
}

describe('POST /api/as/ticket — idempotencyKey shape', () => {
  it('a real UUID (what the gateway actually sends) is accepted', async () => {
    const { alice, profile, authorizationId } = await setup();
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: randomUUID() });
    expect(r.status).toBe(201);
  });

  it('exactly 128 allowed characters is accepted (the boundary)', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = 'a'.repeat(128);
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(r.status).toBe(201);
  });

  it('REFUSES 129 characters: 400 MALFORMED_TICKET_REQUEST', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = 'a'.repeat(129);
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_TICKET_REQUEST');
  });

  it('REFUSES a key containing a space: 400 MALFORMED_TICKET_REQUEST', async () => {
    const { alice, profile, authorizationId } = await setup();
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: 'has a space' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_TICKET_REQUEST');
  });

  it('REFUSES a key containing "/" (path-shaped injection attempt): 400 MALFORMED_TICKET_REQUEST', async () => {
    const { alice, profile, authorizationId } = await setup();
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: 'a/b/../c' });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('MALFORMED_TICKET_REQUEST');
  });

  it('REFUSES an empty string', async () => {
    const { alice, profile, authorizationId } = await setup();
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: '' });
    // Treated as "no key sent" by the route today (`idempotencyKey.length > 0`
    // gate) — on an automatic-mode grant that means IDEMPOTENCY_KEY_REQUIRED,
    // not MALFORMED_TICKET_REQUEST. Either way it must never be accepted as a
    // real key.
    expect(r.status).toBe(400);
  });

  it('accepts the other allowed punctuation: dots, colons, hyphens, underscores', async () => {
    const { alice, profile, authorizationId } = await setup();
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: 'build-42.step_3:retry-1' });
    expect(r.status).toBe(201);
  });
});
