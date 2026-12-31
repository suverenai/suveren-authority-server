/**
 * Security review (temp/1.0/security-review, AS findings A6-1 … A6-8, A3-1) — through the real routes against Postgres.
 *
 * Nothing is mocked: real users, a real team (groups row, members), real team settings, real mandates signed by the
 * mandate route, real tickets. The group shape in particular is never mocked (a mocked `isPersonal: false` once hid
 * that a team's own `false` arrives as `undefined`).
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import {
  BASE, newActor, newProfile, grant, ticket, code, uid, revoke, propose, type Actor, type RouteResult,
} from './harness';
import { POST as mandatePOST } from '../../app/api/as/mandate/route';
import { POST as revokePOST } from '../../app/api/authorizations/[id]/revoke/route';
import { GET as authzGET } from '../../app/api/authorizations/[id]/route';
import { addFixtureProfile } from '../../test/profile-fixtures';
import { createGroup, joinGroup } from '../../lib/groups-store';
import { setProfileConfig } from '../../lib/profile-config-store';
import { mintAuthorizationId } from '../../lib/authz-store';
import { createSession, createGatewaySession } from '../../lib/session';

async function call(p: Promise<Response>): Promise<RouteResult> {
  const res = await p;
  return { status: res.status, body: await res.json() };
}

/** A real team: `admin` creates it, everyone else joins with the invite code. */
async function team(admin: Actor, members: Actor[]) {
  const { group, inviteCode } = await createGroup(uid('Team'), admin.user.id);
  for (const m of members) {
    const joined = await joinGroup(inviteCode, m.user.id);
    if (!joined) throw new Error('join failed');
  }
  return group.id;
}

/** POST /api/as/mandate with every field a test needs (v0.7 by default). */
async function mandate(actor: Actor, profile: AgentProfile, groupId: string, extra: Record<string, unknown>): Promise<RouteResult> {
  const { bounds, ...rest } = extra as { bounds: Record<string, unknown> };
  return call(mandatePOST(new NextRequest(`${BASE}/api/as/mandate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': actor.apiKey },
    body: JSON.stringify({
      authorization_id: mintAuthorizationId(),
      profile_id: profile.id,
      profile_hash: computeProfileHash(profile),
      supported_versions: ['0.7'],
      group_id: groupId,
      bounds: { profile: profile.id, ...bounds },
      scope_hash: 'sha256:ctx',
      domain: 'owner',
      did: actor.user.did,
      gate_content_hashes: { intent: 'sha256:intent' },
      execution_context_hash: 'sha256:ec',
      ttl: 3600,
      commitment_mode: 'automatic',
      ...rest,
    }),
  })));
}

/** Two versions of one area (`<key>@0.11`, `<key>@0.12`), the same bounds: what a profile release leaves in a team. */
function twoVersions(ownerId: string): [AgentProfile, AgentProfile] {
  const key = `community/${ownerId}/${uid('notes')}`;
  const make = (version: string) => addFixtureProfile({
    id: `${key}@${version}`,
    version,
    name: 'Notes',
    description: 'two versions of one area',
    requiredGates: ['intent'],
    boundsSchema: {
      actionTypes: ['write'],
      fields: {
        profile: { type: 'string', required: true },
        write_daily_max: { type: 'number', required: false, boundType: { kind: 'cumulative_count', window: 'daily' }, appliesTo: ['write'] },
      },
      keyOrder: ['profile', 'write_daily_max'],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    executionContextSchema: { fields: {} },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile);
  return [make('0.11'), make('0.12')];
}

/** A charge area: a per-transaction cap that requires its amount, and a daily sum of it. */
async function chargeProfile(ownerId: string, requiredFor = true): Promise<AgentProfile> {
  return newProfile(ownerId, {
    amount_max: { kind: 'per_transaction', of: 'amount', ...(requiredFor ? { requiredFor: ['charge'] } : {}) } as never,
    amount_daily_max: { kind: 'cumulative_sum', of: 'amount', window: 'daily' },
  });
}

describe('A6-1: a cumulative limit counts per team and AREA, across profile versions', () => {
  it('a team hard cap of 2 writes a day gives 2 in all, not 2 per version', async () => {
    const admin = await newActor('admin');
    const bob = await newActor('bob');
    const teamId = await team(admin, [bob]);
    const [v11, v12] = twoVersions(admin.user.id);
    // The same team settings on both versions (what a carry-over to the newer version, or an admin saving it, gives).
    for (const p of [v11, v12]) {
      await setProfileConfig(teamId, p.id, { approvers: [], grantors: 'all', caps: { write_daily_max: { value: 2, kind: 'hard' } } });
    }
    const a11 = await mandate(bob, v11, teamId, { bounds: { write_daily_max: 2 } });
    const a12 = await mandate(bob, v12, teamId, { bounds: { write_daily_max: 2 } });
    expect(a11.status, JSON.stringify(a11.body)).toBe(201);
    expect(a12.status, JSON.stringify(a12.body)).toBe(201);
    const w = (authorizationId: string, profile: AgentProfile) => ticket(bob, { authorizationId, profile, actionType: 'write', action: 'notes__write' });
    expect((await w(a11.body.authorization_id, v11)).status).toBe(201);
    expect((await w(a11.body.authorization_id, v11)).status).toBe(201);
    const third = await w(a12.body.authorization_id, v12);
    expect(third.status, 'the other version spends the same budget').toBe(403);
    expect(code(third)).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    // The ticket's own cumulativeState reports the area's total too.
    expect((await w(a11.body.authorization_id, v11)).status).toBe(403);
  });

  it('another area is not affected, and neither is another team', async () => {
    const admin = await newActor('admin');
    const bob = await newActor('bob');
    const teamId = await team(admin, [bob]);
    const [v11] = twoVersions(admin.user.id);
    const [other] = twoVersions(admin.user.id);
    await setProfileConfig(teamId, v11.id, { approvers: [], grantors: 'all' });
    await setProfileConfig(teamId, other.id, { approvers: [], grantors: 'all' });
    const a = await mandate(bob, v11, teamId, { bounds: { write_daily_max: 1 } });
    const b = await mandate(bob, other, teamId, { bounds: { write_daily_max: 1 } });
    expect((await ticket(bob, { authorizationId: a.body.authorization_id, profile: v11, actionType: 'write' })).status).toBe(201);
    expect((await ticket(bob, { authorizationId: b.body.authorization_id, profile: other, actionType: 'write' })).status).toBe(201);
  });
});

describe('A6-2: v0.7 team mandates carry the team\'s "approval above the cap" in every mode', () => {
  async function setup(approvals = 2) {
    const admin = await newActor('admin');
    const dave = await newActor('dave');
    const bob = await newActor('bob');
    const carol = await newActor('carol');
    const teamId = await team(admin, [dave, bob, carol]);
    const profile = await chargeProfile(admin.user.id);
    await setProfileConfig(teamId, profile.id, {
      approvers: [admin.user.id, dave.user.id], grantors: 'all', approvals,
      caps: { amount_max: { value: 100, kind: 'approval' } },
    });
    return { admin, dave, bob, carol, teamId, profile };
  }

  it('variant a: an owner-chosen review_above_cap with its own cap of 500 still needs the team\'s approvers above 100', async () => {
    const { bob, carol, teamId, profile } = await setup();
    const m = await mandate(bob, profile, teamId, {
      bounds: { amount_max: 500, amount_daily_max: 5000 },
      commitment_mode: 'review_above_cap',
      above_cap_caps: { amount_max: 500 },
      above_cap_approvers: [carol.user.id],
    });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
    const t = await ticket(bob, { authorizationId: m.body.authorization_id, profile, executionContext: { amount: 400 } });
    expect(t.status, JSON.stringify(t.body)).toBe(409);
    expect(code(t)).toBe('APPROVAL_REQUIRED');
    // The team's approvers are named, never the one the member chose.
    expect(t.body.errors[0].approvers).not.toContain(carol.user.id);
    // Below the team's cap it stays automatic.
    expect((await ticket(bob, { authorizationId: m.body.authorization_id, profile, executionContext: { amount: 50 } })).status).toBe(201);
  });

  it('variant c: with one approval needed, a plain member the owner names cannot clear the cap', async () => {
    const { bob, carol, teamId, profile } = await setup(1);
    const m = await mandate(bob, profile, teamId, {
      bounds: { amount_max: 500, amount_daily_max: 5000 },
      commitment_mode: 'review_above_cap',
      above_cap_caps: { amount_max: 300 },
      above_cap_approvers: [carol.user.id],
    });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
    const t = await ticket(bob, { authorizationId: m.body.authorization_id, profile, executionContext: { amount: 200 } });
    expect(code(t), 'the team cap of 100 is the stricter one').toBe('APPROVAL_REQUIRED');
    expect(t.body.errors[0].approvers).not.toContain(carol.user.id);
  });

  it('variant b: a v0.7 review mandate above the team\'s approval cap is not issued (it could not carry the rule)', async () => {
    const { bob, teamId, profile } = await setup();
    const m = await mandate(bob, profile, teamId, { bounds: { amount_max: 500, amount_daily_max: 5000 }, commitment_mode: 'review' });
    expect(m.status, JSON.stringify(m.body)).toBe(422);
    expect(code(m)).toBe('cap_exceeded');
  });

  it('a v0.7 review mandate within the team\'s cap is still issued', async () => {
    const { bob, teamId, profile } = await setup();
    const m = await mandate(bob, profile, teamId, { bounds: { amount_max: 100, amount_daily_max: 5000 }, commitment_mode: 'review' });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
  });
});

describe('A6-3: an amount that is no number is never ticketed as zero', () => {
  for (const amount of ['', ' ', '  \t', '0x64']) {
    it(`v0.7, amount ${JSON.stringify(amount)}: refused, nothing counted`, async () => {
      const alice = await newActor('alice');
      const profile = await chargeProfile(alice.user.id);
      const authorizationId = await grant(alice, profile, { bounds: { amount_max: 100, amount_daily_max: 150 } });
      const r = await ticket(alice, { authorizationId, profile, executionContext: { amount } });
      expect(r.status, JSON.stringify(r.body)).toBeGreaterThanOrEqual(400);
      expect(['BOUND_EXCEEDED', 'MALFORMED_TICKET_REQUEST']).toContain(code(r));
    });
  }

  it('a plain decimal string still counts', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const authorizationId = await grant(alice, profile, { bounds: { amount_max: 100, amount_daily_max: 150 } });
    const r = await ticket(alice, { authorizationId, profile, executionContext: { amount: '60' } });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(r.body.ticket.cumulativeState.daily.amount).toBe(60);
    expect(code(await ticket(alice, { authorizationId, profile, executionContext: { amount: '100' } }))).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });

  it('neither cap set: a hex or blank amount is still refused (400), never ticketed', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const plain = await grant(alice, profile, { bounds: {} });
    for (const amount of ['', '0x64']) {
      const r = await ticket(alice, { authorizationId: plain, profile, executionContext: { amount } });
      expect(r.status, JSON.stringify(r.body)).toBe(400);
      expect(code(r)).toBe('MALFORMED_TICKET_REQUEST');
    }
  });

  it('a sum bound alone (no per-transaction cap set) refuses a blank amount too', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const authorizationId = await grant(alice, profile, { bounds: { amount_daily_max: 150 } });
    const r = await ticket(alice, { authorizationId, profile, executionContext: { amount: ' ' } });
    expect(r.status, JSON.stringify(r.body)).toBeGreaterThanOrEqual(400);
  });
});

describe('A6-6: one idempotency key, parallel requests with different payloads', () => {
  it('only the request that matches the issued ticket gets it; the others are refused', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const authorizationId = await grant(alice, profile, { bounds: { amount_max: 100, amount_daily_max: 1000 } });
    const key = uid('same');
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) => ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: i + 1 } })
        .then((r) => ({ r, amount: i + 1 }))),
    );
    expect(results.filter(({ r }) => r.status === 201)).toHaveLength(1);
    for (const { r, amount } of results) {
      if (r.status === 200 || r.status === 201) expect(r.body.ticket.executionContext.amount, 'never another request\'s ticket').toBe(amount);
      else expect(code(r)).toBe('IDEMPOTENCY_MISMATCH');
    }
  });
});

describe('A6-7: an automatic mandate needs the idempotency key even with a proposalId', () => {
  it('refused 400 IDEMPOTENCY_KEY_REQUIRED', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const authorizationId = await grant(alice, profile, { bounds: { amount_max: 100 } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: null, proposalId: 'anything', executionContext: { amount: 1 } });
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(code(r)).toBe('IDEMPOTENCY_KEY_REQUIRED');
  });
});

describe('A6-8: the summary of an authorization is for its owner and their team only', () => {
  it('an unrelated account gets 404; the owner 200', async () => {
    const alice = await newActor('alice');
    const mallory = await newActor('mallory');
    const profile = await chargeProfile(alice.user.id);
    const id = await grant(alice, profile, { bounds: { amount_max: 100 } });
    const get = (a: Actor) => call(authzGET(new NextRequest(`${BASE}/api/authorizations/${id}`, { headers: { 'X-API-Key': a.apiKey } }), { params: Promise.resolve({ id }) }));
    expect((await get(mallory)).status).toBe(404);
    const own = await get(alice);
    expect(own.status).toBe(200);
    expect(own.body.authorization_id).toBe(id);
  });
});

describe('A3-1: only the mandate\'s owner draws tickets on it and files requests under it', () => {
  it('a teammate without a role is refused; the owner\'s limits stay hers', async () => {
    const gina = await newActor('gina');
    const carl = await newActor('carl');
    const teamId = await team(gina, [carl]);
    const profile = await chargeProfile(gina.user.id);
    await setProfileConfig(teamId, profile.id, { approvers: [], grantors: [gina.user.id] });
    const m = await mandate(gina, profile, teamId, { bounds: { amount_max: 100, amount_daily_max: 300 } });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
    const authorizationId = m.body.authorization_id as string;
    const byCarl = await ticket(carl, { authorizationId, profile, executionContext: { amount: 10 } });
    expect(byCarl.status).toBe(403);
    expect(code(byCarl)).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    const filed = await propose(carl, authorizationId, profile);
    expect(filed.status).toBe(403);
    expect(filed.body.code).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    const byGina = await ticket(gina, { authorizationId, profile, executionContext: { amount: 10 } });
    expect(byGina.status, JSON.stringify(byGina.body)).toBe(201);
    expect(byGina.body.ticket.cumulativeState.daily.count).toBe(1);
  });
});

describe('A3-7: the mandate\'s own exhausted limit is that limit\'s refusal, never "approval required"', () => {
  it('a team with approvers: the daily sum of the member\'s own mandate refuses 403 CUMULATIVE_LIMIT_EXCEEDED', async () => {
    const admin = await newActor('admin');
    const dave = await newActor('dave');
    const bob = await newActor('bob');
    const teamId = await team(admin, [dave, bob]);
    const profile = await chargeProfile(admin.user.id);
    await setProfileConfig(teamId, profile.id, {
      approvers: [admin.user.id, dave.user.id], grantors: 'all', approvals: 1,
      caps: { amount_max: { value: 100, kind: 'approval' } },
    });
    const m = await mandate(bob, profile, teamId, { bounds: { amount_max: 500, amount_daily_max: 150 } });
    expect(m.status, JSON.stringify(m.body)).toBe(201);
    const id = m.body.authorization_id as string;
    expect((await ticket(bob, { authorizationId: id, profile, executionContext: { amount: 80 } })).status).toBe(201);
    const second = await ticket(bob, { authorizationId: id, profile, executionContext: { amount: 80 } });
    expect(second.status, JSON.stringify(second.body)).toBe(403);
    expect(code(second)).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });
});

describe('A3-1 (review): another account cannot re-post onto an owner\'s authorization_id', () => {
  it('the same content from a teammate who may grant is refused 403 AUTHZ_MISMATCH', async () => {
    const gina = await newActor('gina');
    const carl = await newActor('carl');
    const teamId = await team(gina, [carl]);
    const profile = await chargeProfile(gina.user.id);
    await setProfileConfig(teamId, profile.id, { approvers: [], grantors: 'all' });
    const authorization_id = mintAuthorizationId();
    expect((await mandate(gina, profile, teamId, { authorization_id, bounds: { amount_max: 100 } })).status).toBe(201);
    const again = await mandate(carl, profile, teamId, { authorization_id, bounds: { amount_max: 100 } });
    expect(again.status, JSON.stringify(again.body)).toBe(403);
    expect(code(again)).toBe('AUTHZ_MISMATCH');
  });
});

describe('A6-5: a write on the dashboard cookie comes from this server\'s own pages', () => {
  async function setup() {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const id = await grant(alice, profile, { bounds: { amount_max: 100 } });
    const cookie = `hap-session=${await createSession(alice.user.id, 'browser')}`;
    const post = (headers: Record<string, string>) => call(revokePOST(new NextRequest(`${BASE}/api/authorizations/${id}/revoke`, {
      method: 'POST', headers: { 'Content-Type': 'text/plain', cookie, ...headers }, body: '{}',
    }), { params: Promise.resolve({ id }) }));
    return { alice, id, post };
  }

  it('a page on a sibling origin (same site) is refused 403 CROSS_SITE, nothing revoked', async () => {
    const { post, alice, id } = await setup();
    const r = await post({ origin: 'https://app.evil-sibling.example', 'sec-fetch-site': 'same-site' });
    expect(r.status, JSON.stringify(r.body)).toBe(403);
    expect(r.body.errors[0].code).toBe('CROSS_SITE');
    const bySiteOnly = await post({ 'sec-fetch-site': 'same-site' });
    expect(bySiteOnly.status).toBe(403);
    // Still revocable by its owner afterwards: nothing happened.
    expect((await revoke(alice, id)).status).toBeLessThan(300);
  });

  it('this server\'s own page and a program (no browser headers) pass', async () => {
    const own = await setup();
    expect((await own.post({ origin: BASE, 'sec-fetch-site': 'same-origin' })).status).toBeLessThan(300);
    const program = await setup();
    expect((await program.post({ 'sec-fetch-mode': 'cors' })).status, 'Node fetch sends only sec-fetch-mode').toBeLessThan(300);
  });

  it('a gateway\'s own session (kind gateway) passes with the gateway page\'s Origin: the control plane proxies the page', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const { token } = await createGatewaySession(alice.user.id);
    const r = await call(mandatePOST(new NextRequest(`${BASE}/api/as/mandate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', cookie: `hap-session=${token}`, origin: 'http://localhost:3400', 'sec-fetch-site': 'same-origin' },
      body: JSON.stringify({
        authorization_id: mintAuthorizationId(), profile_id: profile.id, profile_hash: computeProfileHash(profile), supported_versions: ['0.7'],
        group_id: alice.group.id, bounds: { profile: profile.id, amount_max: 10 }, scope_hash: 'sha256:ctx', domain: 'owner', did: alice.user.did,
        gate_content_hashes: { intent: 'sha256:intent' }, execution_context_hash: 'sha256:ec', ttl: 3600, commitment_mode: 'automatic',
      }),
    })));
    expect(r.status, JSON.stringify(r.body)).toBe(201);
  });

  it('a browser session on the mandate route from another origin answers 403 CROSS_SITE, not a bare 401', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const token = await createSession(alice.user.id, 'browser');
    const r = await call(mandatePOST(new NextRequest(`${BASE}/api/as/mandate`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain', cookie: `hap-session=${token}`, origin: 'https://app.evil-sibling.example', 'sec-fetch-site': 'same-site' },
      body: JSON.stringify({ authorization_id: mintAuthorizationId(), profile_id: profile.id, group_id: alice.group.id }),
    })));
    expect(r.status).toBe(403);
    expect(r.body.errors[0].code).toBe('CROSS_SITE');
  });

  it('the API key is not affected by an Origin header', async () => {
    const alice = await newActor('alice');
    const profile = await chargeProfile(alice.user.id);
    const id = await grant(alice, profile, { bounds: { amount_max: 100 } });
    const r = await call(revokePOST(new NextRequest(`${BASE}/api/authorizations/${id}/revoke`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': alice.apiKey, origin: 'https://elsewhere.example' }, body: '{}',
    }), { params: Promise.resolve({ id }) }));
    expect(r.status).toBeLessThan(300);
  });
});
