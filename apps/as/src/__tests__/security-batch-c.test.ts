/**
 * Security fixes, batch C (Authority Server): one named test per item, through the real route handlers and a real
 * Postgres. Auth, group membership and profile loading are stubbed the way review-above-cap-bypass.test.ts does it.
 *
 * Everything runs on a MADE-UP profile and action types (`bk@0.1`: book / remove / hold), so a name written into
 * the code instead of read from the profile fails here.
 *
 *   C0  an action type no bound governs is refused            C5  deleting a team revokes its mandates
 *   C1  deciders come from the signed mandate, not the body   C7  a teammate neither lists nor draws a proposal
 *   C2  the profile is the one the mandate names, by hash    C8  a negative or non-numeric amount is refused
 *   C3  a carried above-cap cap applies in `review` mode     C10 an edited published file does not change a mandate
 *   C4  /api/tickets/:id is scoped
 * (C6 has its own file: security-batch-c-team-config.test.ts.)
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { POST as proposalsPOST } from '../app/api/proposals/route';
import { GET as ticketGET } from '../app/api/tickets/[id]/route';
import { resetStore } from '../lib/store';
import { resetProfileConfigStore } from '../lib/profile-config-store';
import {
  mintAuthorizationId, resetAuthzStore, createAuthorization, addAttestedDomain, publishAuthzAttestation, getAuthzRevocation, addDeferredCommitmentDomain,
} from '../lib/authz-store';
import { resetReceiptsStore } from '../lib/receipts-store';
import { createProposal, casCommitDomain, casApprove, getProposal, getProposalsByDomainForMember, refusePendingProposalAtomic } from '../lib/proposal-store';
import { setProfileConfig, deleteProfileConfig, getProfileConfigsForGroup } from '../lib/profile-config-store';
import { switchOffArea } from '../lib/member-side-effects';
import { findInvalidAmount, findSwitchedOff } from '../lib/ticket-governance';
import { POST as approvePOST } from '../app/api/proposals/[id]/approve/route';
import { PUT as limitsPUT } from '../app/api/groups/[id]/limits/route';
import { computeBoundsHash, computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';
import { newActor } from './store-contract/harness';
import { createGroup, joinGroup, deleteGroup, TEAM_DELETED_REASON } from '../lib/groups-store';
import { getDb } from '../lib/db';
import { sql } from 'kysely';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';

process.env.SUVEREN_PROFILE_SOURCE = 'bundled'; // no revision history to fetch: nothing here may touch the network

const GROUP_ID = 'grp-sec-c';
const PROFILE_ID = 'bk@0.1';
const BASE_PROFILE = {
  id: PROFILE_ID,
  version: '0.1',
  name: 'Booking',
  description: 'A made-up profile',
  requiredGates: ['intent'],
  boundsSchema: {
    actionTypes: ['book', 'remove', 'hold'],
    fields: {
      profile: { type: 'string', required: true },
      book_daily_max: { type: 'number', required: true, boundType: { kind: 'cumulative_count', window: 'daily' }, appliesTo: ['book'] },
      spend_daily_max: { type: 'number', required: true, boundType: { kind: 'cumulative_sum', window: 'daily', of: 'spend' }, appliesTo: ['book'] },
      span_max: { type: 'number', required: true, boundType: { kind: 'per_transaction', of: 'span' } },
      hold_access: { type: 'string', required: true, boundType: { kind: 'enum', values: ['allowed', 'none'] } },
    },
    keyOrder: ['profile', 'book_daily_max', 'spend_daily_max', 'span_max', 'hold_access'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;
const BOUNDS = { profile: PROFILE_ID, book_daily_max: 5, spend_daily_max: 100, span_max: 60, hold_access: 'none' };

let liveProfile: AgentProfile = BASE_PROFILE;

function makeRequest(url: string, body?: unknown, method = 'POST'): NextRequest {
  return new NextRequest(url, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

function mockAuth(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
}

function mockTeam(userId: string, members: string[] = ['alice', 'bob', 'carol', 'dave']) {
  mockAuth(userId);
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: GROUP_ID, name: 'Team', createdBy: 'alice', createdAt: 0, inviteCode: 'inv', inviteExpiresAt: null, isPersonal: false, allowLazyEnable: false,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockImplementation(async (_g: string, uid: string) =>
    members.includes(uid) ? { groupId: GROUP_ID, userId: uid, domains: [uid], joinedAt: 0, status: 'active' } : null);
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => (id === 'bk@0.0' ? undefined : liveProfile));
}

/** A grant stored as the mandate route would: record + attested domain + a really signed blob. */
async function seed(opts: {
  mode?: 'automatic' | 'review' | 'review_above_cap';
  version?: '0.7' | '0.8';
  caps?: Record<string, number>;
  approvers?: string[];
  approvals?: number;
  deferred?: string[];
  aboveCapFlag?: boolean;
  profile?: AgentProfile;
  bounds?: Record<string, string | number>;
} = {}): Promise<string> {
  const id = mintAuthorizationId();
  const now = Math.floor(Date.now() / 1000);
  const profile = opts.profile ?? BASE_PROFILE;
  const bounds = opts.bounds ?? BOUNDS;
  const boundsHash = computeBoundsHash(bounds, profile);
  await createAuthorization({
    authorizationId: id, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' },
    profileId: profile.id, bounds, requiredDomains: ['alice'], deferredCommitmentDomains: opts.deferred ?? [],
    createdAt: now, createdBy: 'alice', groupId: GROUP_ID, commitmentMode: opts.mode === 'automatic' ? 'automatic' : 'review',
    ...(opts.aboveCapFlag ? { aboveCap: true } : {}), version: 1,
  });
  await addAttestedDomain(id, 'alice');
  for (const d of opts.deferred ?? []) await addDeferredCommitmentDomain(id, d);
  await publishAuthzAttestation({
    authorizationId: id, domain: 'alice',
    blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', now + 3600, {
      commitmentMode: opts.mode ?? 'automatic', version: opts.version ?? '0.7',
      ...(opts.caps ? { aboveCapCaps: opts.caps } : {}), ...(opts.approvers ? { aboveCapApprovers: opts.approvers } : {}),
      ...(opts.approvals ? { aboveCapApprovals: opts.approvals } : {}),
    }),
    expiresAt: now + 3600, publishedAt: now,
  });
  return id;
}

let n = 0;
const ticketBody = (authorizationId: string, over: Record<string, unknown> = {}) => ({
  authorizationId, profileId: PROFILE_ID, action: 'bk__do', actionType: 'book',
  executionContext: { spend: 1, span: 10 }, idempotencyKey: `idem-${Date.now()}-${n++}`, ...over,
});
const errCode = async (res: Response) => (await res.json()).errors?.[0]?.code;

beforeEach(async () => {
  await resetStore(); await resetAuthzStore(); await resetProfileConfigStore(); await resetReceiptsStore();
  vi.restoreAllMocks();
  liveProfile = BASE_PROFILE;
  // A team that issues tickets has enabled the area (an area without team settings gets none); tests that need other settings overwrite this.
  await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: [], grantors: 'all', approvals: 1 });
});

describe('C0 — an action type that no bound or capability switch governs', () => {
  it('C0: `remove` (no bound, no switch names it) is refused; `book` and `hold` (a switch is named for it) are ticketed', async () => {
    mockTeam('alice');
    // The switch is ON here: C0 asks only whether something governs `hold`. A switch set to "none" is C0b (below).
    const id = await seed({ bounds: { ...BOUNDS, hold_access: 'allowed' } });
    const refused = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { actionType: 'remove' })));
    expect(refused.status).toBe(403);
    expect(await errCode(refused)).toBe('BOUND_EXCEEDED');
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).status).toBe(201);
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { actionType: 'hold', executionContext: {} })))).status).toBe(201);
  });
});

describe('C0b — a capability switch set to its most restrictive value turns the action off (security review 1a)', () => {
  const holdTicket = (id: string, over: Record<string, unknown> = {}) => ticketBody(id, { actionType: 'hold', executionContext: {}, ...over });

  it('C0b: `hold` under `hold_access: "none"` gets no ticket (BOUND_EXCEEDED naming the switch); other action types still do', async () => {
    mockTeam('alice');
    const id = await seed();   // BOUNDS: hold_access "none"
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', holdTicket(id)));
    expect(res.status).toBe(403);
    const err = (await res.json()).errors?.[0];
    expect(err).toMatchObject({ code: 'BOUND_EXCEEDED', field: 'hold_access', actual: 'none', expected: ['allowed'], message: 'This mandate does not allow hold.' });
    const n = (await sql<{ n: number }>`select count(*)::int as n from receipts where authorization_id = ${id}`.execute(getDb())).rows[0].n;
    expect(n, 'no ticket was issued').toBe(0);
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).status, '`book` is not governed by the switch').toBe(201);
  });

  it('C0b: a teammate asking on the owner\'s mandate gets no ticket (refused as not the owner, A3-1)', async () => {
    mockTeam('bob');
    const id = await seed();
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', holdTicket(id)));
    expect(res.status).toBe(404);
    // Security review A3-1: a teammate is refused earlier, as not the mandate's owner; still no ticket.
    expect(await errCode(res)).toBe('MANDATE_NOT_FOUND');
  });

  it('C0b: a proposal for a switched-off action is refused when it is filed, nothing is stored', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review', deferred: ['alice'] });
    const filed = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: id, profile_id: PROFILE_ID, tool: 'bk__hold', tool_args: {}, execution_context: {}, actionType: 'hold',
    }));
    expect(filed.status).toBe(403);
    expect((await filed.json()).errors?.[0]).toMatchObject({ code: 'BOUND_EXCEEDED', field: 'hold_access', actual: 'none' });
    const stored = (await sql<{ n: number }>`select count(*)::int as n from proposals where authorization_id = ${id}`.execute(getDb())).rows[0].n;
    expect(stored).toBe(0);
  });

  it('C0b: a committed proposal for a switched-off action (filed by an older caller) is closed as refused at ticket time', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review', deferred: ['alice'] });
    const p = await createProposal({
      authorizationId: id, profileId: PROFILE_ID, path: PROFILE_ID, pendingDomains: ['alice'], tool: 'bk__hold', toolArgs: {},
      executionContext: {}, expiresAt: Math.floor(Date.now() / 1000) + 3600, createdBy: 'alice', submittedBy: 'alice',
    });
    expect((await casCommitDomain(p.id, 'alice', 'alice', undefined)).ok).toBe(true);
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: id, profileId: PROFILE_ID, action: 'bk__hold', actionType: 'hold', executionContext: {},
      proposalId: p.id, proposalContentHash: p.contentHash,
    }));
    expect(res.status).toBe(403);
    const after = await getProposal(p.id);
    expect(after?.status).toBe('refused');
    expect(after?.refusal).toMatchObject({ code: 'BOUND_EXCEEDED', field: 'hold_access' });
  });

  it('C0b: read from the profile only: a switch declared by `appliesTo`, the LAST value as "off", a middle value is not off', async () => {
    mockTeam('alice');
    // A made-up switch with three values that names `book` in appliesTo; its last value turns `book` off, the middle one does not.
    liveProfile = {
      ...BASE_PROFILE,
      boundsSchema: {
        ...BASE_PROFILE.boundsSchema!,
        fields: { ...BASE_PROFILE.boundsSchema!.fields, mode_gate: { type: 'string', required: true, boundType: { kind: 'enum', values: ['open', 'narrow', 'shut'] }, appliesTo: ['book'] } },
        keyOrder: [...(BASE_PROFILE.boundsSchema!.keyOrder ?? []), 'mode_gate'],
      },
    } as unknown as AgentProfile;
    const shut = await seed({ profile: liveProfile, bounds: { ...BOUNDS, mode_gate: 'shut' } });
    const r1 = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(shut)));
    expect(r1.status).toBe(403);
    expect((await r1.json()).errors?.[0]).toMatchObject({ code: 'BOUND_EXCEEDED', field: 'mode_gate', actual: 'shut', expected: ['open', 'narrow'] });
    const narrow = await seed({ profile: liveProfile, bounds: { ...BOUNDS, mode_gate: 'narrow' } });
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(narrow)))).status).toBe(201);
  });

  it('C0b: findSwitchedOff skips a switch with one value (it has no "off") and one that governs another action type', () => {
    const profile = {
      ...BASE_PROFILE,
      boundsSchema: {
        ...BASE_PROFILE.boundsSchema!,
        fields: { ...BASE_PROFILE.boundsSchema!.fields, hold_only: { type: 'string', required: true, boundType: { kind: 'enum', values: ['x'] } } },
      },
    } as unknown as AgentProfile;
    expect(findSwitchedOff(profile, { hold_access: 'allowed', hold_only: 'x' }, 'hold')).toBeNull();
    expect(findSwitchedOff(profile, { hold_access: 'none' }, 'book')).toBeNull();
    expect(findSwitchedOff(profile, { hold_access: 'none' }, 'hold')).toEqual({ field: 'hold_access', value: 'none', values: ['allowed', 'none'] });
  });
});

describe('C1 — deciders come from the signed mandate, never from the request body', () => {
  it('C1: a v0.7 proposal names the signed approvers whatever the body says, and a domain the caller names is not stored', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review_above_cap', caps: { book_daily_max: 0 }, approvers: ['bob', 'carol'], aboveCapFlag: true });
    const res = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: id, profile_id: PROFILE_ID, tool: 'bk__do', tool_args: {}, execution_context: { spend: 1 },
      pending_approvers: ['alice'], pending_domains: ['alice'],
    }));
    expect(res.status).toBe(201);
    const { proposal } = await res.json();
    expect(proposal.pendingApprovers).toEqual(['bob', 'carol']);
    expect(proposal.pendingDomains).toEqual([]);
  });

  it('C1: a mandate that signs no approvers and is not above-cap gets none, even when the body names some', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review', deferred: ['alice'] });
    const res = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: id, profile_id: PROFILE_ID, tool: 'bk__do', tool_args: {}, execution_context: {},
      pending_approvers: ['alice'], pending_domains: ['dave'],
    }));
    expect(res.status).toBe(201);
    const { proposal } = await res.json();
    expect(proposal.pendingApprovers).toBeUndefined();
    expect(proposal.pendingDomains).toEqual(['alice']);
  });
});

describe('C2 + C10 — the profile is the one the mandate names, by its hash', () => {
  it('C2: a request naming another profile id than the mandate is refused', async () => {
    mockTeam('alice');
    const id = await seed();
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { profileId: 'other@0.1' })));
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('MALFORMED_TICKET_REQUEST');
  });

  it('C10: once the published file is edited in place, an older mandate is still checked against its own bytes', async () => {
    mockTeam('alice');
    const id = await seed();
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).status).toBe(201); // pins the bytes
    // The publisher edits the file in place: `book` is gone from the registry. Read live, every ticket would now be refused.
    liveProfile = { ...BASE_PROFILE, boundsSchema: { ...(BASE_PROFILE.boundsSchema as object), actionTypes: ['remove', 'hold'] } } as unknown as AgentProfile;
    expect(computeProfileHash(liveProfile)).not.toBe(computeProfileHash(BASE_PROFILE));
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).status).toBe(201);
  });

  it('C2: when the published file no longer matches and the bytes cannot be found, the answer is PROFILE_HASH_MISMATCH', async () => {
    mockTeam('alice');
    const edited = { ...BASE_PROFILE, description: 'edited in place later' } as unknown as AgentProfile;
    const id = await seed({ profile: BASE_PROFILE });
    liveProfile = edited; // never served this mandate's bytes while a ticket was drawn: no snapshot
    await sql`delete from profile_snapshots`.execute(getDb());
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)));
    // 403, never 409: a released gateway reads every 409 from the ticket route as "approval required".
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('PROFILE_HASH_MISMATCH');
  });
});

describe('C3 — a carried above-cap cap applies whatever the mode', () => {
  it('C3: a v0.8 `review` mandate that carries a cap cannot clear it by the owner committing the domain', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review', version: '0.8', caps: { book_daily_max: 0 }, approvers: ['did:key:zbob'], approvals: 1, deferred: ['alice'] });
    const p = await createProposal({
      authorizationId: id, profileId: PROFILE_ID, path: PROFILE_ID, pendingDomains: ['alice'], tool: 'bk__do', toolArgs: {},
      executionContext: { spend: 1 }, expiresAt: Math.floor(Date.now() / 1000) + 3600, createdBy: 'alice', submittedBy: 'alice',
    });
    expect((await casCommitDomain(p.id, 'alice', 'alice', undefined)).ok).toBe(true);
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: id, profileId: PROFILE_ID, action: 'bk__do', actionType: 'book', executionContext: { spend: 1 },
      proposalId: p.id, proposalContentHash: p.contentHash,
    }));
    expect(res.status).not.toBe(201);
    expect(['APPROVAL_REQUIRED', 'APPROVAL_IMPOSSIBLE']).toContain(await errCode(res));
  });
});

describe('C4 — /api/tickets/:id is scoped', () => {
  it('C4: the issued-to account reads it; an unrelated account gets the answer for an unknown id', async () => {
    mockTeam('alice');
    const id = await seed();
    const issued = await (await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).json();
    const ticketId = issued.ticket.id as string;
    const read = (uid: string) => { mockTeam(uid); return ticketGET(makeRequest(`http://localhost/api/tickets/${ticketId}`, undefined, 'GET'), { params: { id: ticketId } }); };
    expect((await read('alice')).status).toBe(200);
    expect((await read('dave')).status).toBe(200); // an active member of the ticket's group
    mockTeam('mallory', ['alice', 'bob', 'carol', 'dave']);
    expect((await ticketGET(makeRequest(`http://localhost/api/tickets/${ticketId}`, undefined, 'GET'), { params: { id: ticketId } })).status).toBe(404);
  });
});

describe('C5 — deleting a team revokes its mandates in the same step', () => {
  it('C5: every mandate granted in the team is revoked, with the cause named', async () => {
    vi.restoreAllMocks();
    const admin = await newActor('c5-admin');
    const member = await newActor('c5-member');
    const { group, inviteCode } = await createGroup('C5 Team', admin.user.id);
    await joinGroup(inviteCode, member.user.id);
    const now = Math.floor(Date.now() / 1000);
    const ids: string[] = [];
    for (const owner of [admin.user.id, member.user.id]) {
      const id = mintAuthorizationId();
      ids.push(id);
      await createAuthorization({
        authorizationId: id, boundsHash: `sha256:${id}`, contextHash: 'sha256:ctx', gateContentHashes: {}, profileId: PROFILE_ID, bounds: BOUNDS,
        requiredDomains: [], deferredCommitmentDomains: [], createdAt: now, createdBy: owner, groupId: group.id, version: 1,
      });
    }
    expect(await deleteGroup(group.id, admin.user.id)).toBe(true);
    for (const id of ids) {
      const r = await getAuthzRevocation(id);
      expect(r?.reason).toBe(TEAM_DELETED_REASON);
      expect(r?.revokedBy).toBe(admin.user.id);
    }
  });
});

describe('C7 — proposals are for the proposer and the people who decide them', () => {
  it('C7: a teammate neither lists another member\'s proposal by domain nor draws a ticket on it', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review', deferred: ['alice'] });
    const res = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: id, profile_id: PROFILE_ID, tool: 'bk__do', tool_args: {}, execution_context: {},
    }));
    const { proposal } = await res.json();

    // listing (store level, real rows): asking for another member's domain returns nothing
    for (const uid of ['alice', 'dave']) {
      await sql`insert into group_members (group_id, user_id, domains, joined_at) values (${GROUP_ID}, ${uid}, ${JSON.stringify([uid])}::jsonb, 0) on conflict do nothing`.execute(getDb());
    }
    expect((await getProposalsByDomainForMember('alice', 'alice')).map((p) => p.id)).toContain(proposal.id);
    expect((await getProposalsByDomainForMember('alice', 'dave')).map((p) => p.id)).not.toContain(proposal.id);

    // drawing: dave is a group member (the check above passes) but neither filed it, owns the mandate, nor decides it
    mockTeam('dave');
    const draw = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: id, profileId: PROFILE_ID, action: 'bk__do', actionType: 'book', executionContext: {}, proposalId: proposal.id, toolArgs: {},
    }));
    expect(draw.status).toBe(404);
    // Security review A3-1: refused already as not the mandate's owner (C7's own check stays behind it).
    expect(await errCode(draw)).toBe('MANDATE_NOT_FOUND');
  });
});

describe('C8 — an amount a bound reads is a finite, non-negative number', () => {
  it('C8: negative and non-numeric amounts are refused on a v0.7 mandate; a plain number passes', async () => {
    mockTeam('alice');
    const id = await seed();
    for (const bad of [-5, 'abc', '-1', { x: 1 }]) {
      const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { executionContext: { spend: bad, span: 10 } })));
      expect(res.status, JSON.stringify(bad)).toBe(400);
      expect(await errCode(res)).toBe('MALFORMED_TICKET_REQUEST');
    }
    const badSpan = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { executionContext: { spend: 1, span: 'abc' } })));
    expect(badSpan.status).toBe(400);
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { executionContext: { spend: 1, span: 10 } })))).status).toBe(201);
  });
});


// ── Review round (independent review of sec/server) ─────────────────────────────

describe('review round', () => {
  it('R2: only the above-cap path (empty pending_domains) takes the team approvers; an ordinary review proposal of the same mandate keeps none', async () => {
    mockTeam('alice');
    await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob', 'carol'], approvals: 1 });
    const id = await seed({ mode: 'review', deferred: ['alice'], aboveCapFlag: true });
    const file = (pending_domains: string[]) => proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: id, profile_id: PROFILE_ID, tool: 'bk__do', tool_args: {}, execution_context: {}, pending_domains,
    }));
    const ordinary = (await (await file(['alice'])).json()).proposal;
    expect(ordinary.pendingApprovers).toBeUndefined();
    expect(ordinary.pendingDomains).toEqual(['alice']);
    const aboveCap = (await (await file([])).json()).proposal;
    expect(aboveCap.pendingApprovers).toEqual(['bob', 'carol']);
  });

  it('R3: arrays and booleans are refused on a bound-read field, including where a requiredFor bound answers for strings', async () => {
    mockTeam('alice');
    const id = await seed();
    for (const bad of [[1], true]) {
      const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id, { executionContext: { spend: 1, span: bad } })));
      expect(res.status, JSON.stringify(bad)).toBe(400);
    }
    const withRequired = { boundsSchema: { fields: { m: { boundType: { kind: 'per_transaction', of: 'amt', requiredFor: ['book'] } } } } } as unknown as AgentProfile;
    expect(findInvalidAmount({ amt: [1] }, withRequired, 'book')).toBe('amt');
    expect(findInvalidAmount({ amt: false }, withRequired, 'book')).toBe('amt');
    expect(findInvalidAmount({ amt: 'abc' }, withRequired, 'book')).toBeNull(); // the bound's own BOUND_EXCEEDED answers
  });

  it('R4: an ungoverned action type is refused when the proposal is filed, and closes a committed proposal at ticket time', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review', deferred: ['alice'] });
    const filed = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: id, profile_id: PROFILE_ID, tool: 'bk__do', tool_args: {}, execution_context: {}, actionType: 'remove',
    }));
    expect(filed.status).toBe(403);
    expect(await errCode(filed)).toBe('BOUND_EXCEEDED');

    // a proposal that exists anyway (filed by an older caller that sent no actionType): the ticket closes it as refused
    const p = await createProposal({
      authorizationId: id, profileId: PROFILE_ID, path: PROFILE_ID, pendingDomains: ['alice'], tool: 'bk__do', toolArgs: {},
      executionContext: {}, expiresAt: Math.floor(Date.now() / 1000) + 3600, createdBy: 'alice', submittedBy: 'alice',
    });
    expect((await casCommitDomain(p.id, 'alice', 'alice', undefined)).ok).toBe(true);
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: id, profileId: PROFILE_ID, action: 'bk__do', actionType: 'remove', executionContext: {},
      proposalId: p.id, proposalContentHash: p.contentHash,
    }));
    expect(res.status).toBe(403);
    expect((await getProposal(p.id))?.status).toBe('refused');
  });

  it('R6: the account that filed a proposal in a team is refused as its approver, and its approval does not count', async () => {
    mockTeam('alice');
    const id = await seed({ mode: 'review_above_cap', caps: { book_daily_max: 0 }, approvers: ['bob', 'carol'] });
    const p = await createProposal({
      authorizationId: id, profileId: PROFILE_ID, path: PROFILE_ID, pendingDomains: [], tool: 'bk__do', toolArgs: {},
      executionContext: {}, expiresAt: Math.floor(Date.now() / 1000) + 3600, createdBy: 'alice', submittedBy: 'carol', pendingApprovers: ['bob', 'carol'],
    });
    mockTeam('carol');
    const refused = await approvePOST(makeRequest(`http://localhost/api/proposals/${p.id}/approve`, {}), { params: { id: p.id } });
    expect(refused.status).toBe(403);
    // had her approval been recorded (a row from before this rule), the ticket route still does not count it
    expect((await casApprove(p.id, 'carol', 'rcpt', 1)).ok).toBe(true);
    mockTeam('alice');
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: id, profileId: PROFILE_ID, action: 'bk__do', actionType: 'book', executionContext: {},
      proposalId: p.id, proposalContentHash: p.contentHash,
    }));
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('APPROVAL_REQUIRED');
  });

  it('R7: a snapshot is stored as text and re-hashed on read; a row that no longer matches its hash is not used', async () => {
    mockTeam('alice');
    const id = await seed();
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).status).toBe(201);
    const { rows } = await sql<{ t: string }>`select pg_typeof(profile)::text as t from profile_snapshots limit 1`.execute(getDb());
    expect(rows[0].t).toBe('text');
    await sql`update profile_snapshots set profile = ${JSON.stringify({ ...BASE_PROFILE, description: 'tampered' })}`.execute(getDb());
    liveProfile = { ...BASE_PROFILE, description: 'edited in place later' } as unknown as AgentProfile;
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)));
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('PROFILE_HASH_MISMATCH');
  });

  it('R8: the deprecated limits route writes nothing, with or without the switch', async () => {
    mockTeam('alice');
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    process.env.SUVEREN_TEAM_CONFIG_SIGNED = 'on';
    try {
      const res = await limitsPUT(makeRequest(`http://localhost/api/groups/${GROUP_ID}/limits`, { limits: {} }, 'PUT'), { params: { id: GROUP_ID } });
      expect(res.status).toBe(410);
    } finally {
      delete process.env.SUVEREN_DEVICE_KEYS;
      delete process.env.SUVEREN_TEAM_CONFIG_SIGNED;
    }
  });
});

describe('area switched off for the team', () => {
  it('a team area without settings gets no ticket; the same code a new mandate for it gets', async () => {
    mockTeam('alice');
    const id = await seed();
    await deleteProfileConfig(GROUP_ID, PROFILE_ID);
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)));
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
  });

  it('a mandate in use under a version without own settings goes on under the older ones, and needs no comparison of the versions', async () => {
    mockTeam('alice');
    const id = await seed();
    await deleteProfileConfig(GROUP_ID, PROFILE_ID);
    await setProfileConfig(GROUP_ID, 'bk@0.0', { approvers: [], grantors: 'all', approvals: 1 });   // bk@0.0 is in no profile source
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)));
    expect(res.status).toBe(201);
  });

  it('the nearest older settings name nobody: that is "off", no ticket, and the ones below them do not come back', async () => {
    mockTeam('alice');
    const id = await seed();
    await deleteProfileConfig(GROUP_ID, PROFILE_ID);
    await setProfileConfig(GROUP_ID, 'bk@0.0.1', { approvers: ['alice'] });
    await setProfileConfig(GROUP_ID, 'bk@0.0.2', { approvers: [], grantors: [] });
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)));
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
  });

  it('a later change of who may give does not stop a mandate in use, neither in its own version nor in a newer one', async () => {
    mockTeam('alice');
    const id = await seed();
    await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: [], grantors: ['bob'] });
    await setProfileConfig(GROUP_ID, 'bk@99.0', { approvers: [], grantors: ['bob'] });
    expect((await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)))).status).toBe(201);
  });

  it('settings that name no grantor are the same as no settings: no ticket', async () => {
    mockTeam('alice');
    const id = await seed();
    await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: [], grantors: [], approvals: 1 });
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(id)));
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
  });

  it('switching an area off ends its mandates in every version and removes every version\'s settings; other areas stay', async () => {
    mockTeam('alice');
    const mine = await seed();
    const other = await seed({ profile: { ...BASE_PROFILE, id: 'other@0.1' } as AgentProfile });
    await setProfileConfig(GROUP_ID, 'bk@0.0', { approvers: [], grantors: 'all', approvals: 1 });
    await setProfileConfig(GROUP_ID, 'other@0.1', { approvers: [], grantors: 'all', approvals: 1 });
    const counts = await switchOffArea(GROUP_ID, 'bk@0.0', 'alice');
    expect(counts.mandatesRevoked).toBe(1);
    expect(await getAuthzRevocation(mine)).not.toBeNull();
    expect(await getAuthzRevocation(other)).toBeNull();
    const left = Object.keys(await getProfileConfigsForGroup(GROUP_ID));
    expect(left).toEqual(['other@0.1']);
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(mine)));
    expect(await errCode(res)).toBe('MANDATE_REVOKED');
  });
});

/**
 * AS 0.6.1. The filer check reads the team from its REAL row: getGroup is not mocked here, because a team's stored
 * `is_personal = false` comes back as `isPersonal: undefined`, and a mock with `isPersonal: false` hid that the check never fired.
 * Membership and auth stay stubbed as above; they are not what this asks.
 */
describe('a team read from its real row (filer check, late decision)', () => {
  async function realTeamRow() {
    await sql`insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
      values (${GROUP_ID}, 'Team', 'alice', ${`inv-${GROUP_ID}`}, null, 0, false, null, false)
      on conflict (id) do update set is_personal = false`.execute(getDb());
  }
  function mockTeamMembersOnly(userId: string, members: string[] = ['alice', 'bob', 'carol', 'dave']) {
    mockAuth(userId);
    vi.spyOn(groupsModule, 'getGroupMember').mockImplementation(async (_g: string, uid: string) =>
      members.includes(uid) ? { groupId: GROUP_ID, userId: uid, domains: [uid], joinedAt: 0, status: 'active' } : null);
    vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
    vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
    vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
    vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => (id === 'bk@0.0' ? undefined : liveProfile));
  }

  it('the real row is a team, and isTeamGroup says so although isPersonal reads undefined', async () => {
    await realTeamRow();
    const g = await groupsModule.getGroup(GROUP_ID);
    expect(g?.isPersonal).toBeUndefined();
    expect(groupsModule.isTeamGroup(g)).toBe(true);
    expect(groupsModule.isTeamGroup(null)).toBe(false);
    expect(groupsModule.isTeamGroup({ ...g!, isPersonal: true })).toBe(false);
  });

  it('R6 (real row): the teammate who filed is refused as its approver, and an approval of theirs does not count at the ticket', async () => {
    await realTeamRow();
    mockTeamMembersOnly('alice');
    const id = await seed({ mode: 'review_above_cap', caps: { book_daily_max: 0 }, approvers: ['bob', 'carol'] });
    const p = await createProposal({
      authorizationId: id, profileId: PROFILE_ID, path: PROFILE_ID, pendingDomains: [], tool: 'bk__do', toolArgs: {},
      executionContext: {}, expiresAt: Math.floor(Date.now() / 1000) + 3600, createdBy: 'alice', submittedBy: 'carol', pendingApprovers: ['bob', 'carol'],
    });
    mockTeamMembersOnly('carol');
    const refused = await approvePOST(makeRequest(`http://localhost/api/proposals/${p.id}/approve`, {}), { params: { id: p.id } });
    expect(refused.status).toBe(403);
    expect(await errCode(refused)).toBe('APPROVER_IS_PROPOSER');
    expect((await getProposal(p.id))?.approvedBy ?? {}).toEqual({});
    // A row from before this rule that holds her approval: the ticket route does not count it.
    expect((await casApprove(p.id, 'carol', 'rcpt', 1)).ok).toBe(true);
    mockTeamMembersOnly('alice');
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: id, profileId: PROFILE_ID, action: 'bk__do', actionType: 'book', executionContext: {},
      proposalId: p.id, proposalContentHash: p.contentHash,
    }));
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('APPROVAL_REQUIRED');
    const n = (await sql<{ n: number }>`select count(*)::int as n from receipts where authorization_id = ${id}`.execute(getDb())).rows[0].n;
    expect(n, 'no ticket was issued').toBe(0);
  });

  it('a late decision on a closed proposal whose approvers were emptied is PROPOSAL_ALREADY_DECIDED (v0.8), not DECIDER_INVALID', async () => {
    await realTeamRow();
    mockTeamMembersOnly('alice');
    const id = await seed({ mode: 'review_above_cap', version: '0.8', caps: { book_daily_max: 0 }, approvers: ['bob', 'carol'] });
    const p = await createProposal({
      authorizationId: id, profileId: PROFILE_ID, path: PROFILE_ID, pendingDomains: [], tool: 'bk__do', toolArgs: {},
      executionContext: {}, expiresAt: Math.floor(Date.now() / 1000) + 3600, createdBy: 'alice', submittedBy: 'alice', pendingApprovers: ['bob', 'carol'],
    });
    // As a departure closes it (member-side-effects): refused, nobody left on pending_approvers.
    await refusePendingProposalAtomic(p.id, { code: 'APPROVAL_IMPOSSIBLE', message: 'closed', field: 'pending_approvers' });
    await sql`update proposals set pending_approvers = '[]'::jsonb where id = ${p.id}`.execute(getDb());
    expect((await getProposal(p.id))?.pendingApprovers ?? []).toEqual([]);
    mockTeamMembersOnly('carol');
    const late = await approvePOST(makeRequest(`http://localhost/api/proposals/${p.id}/approve`, { proposalContentHash: p.contentHash }), { params: { id: p.id } });
    expect(late.status).toBe(409);
    expect(await errCode(late)).toBe('PROPOSAL_ALREADY_DECIDED');
  });
});
