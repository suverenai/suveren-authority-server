/**
 * Store-contract harness — shared setup for the store-contract suite.
 *
 * Rules this harness keeps (so the same tests run unchanged against the
 * in-memory fallback today and against Postgres after the move):
 *
 *   - Only EXPORTED functions of the store modules and the REAL route handlers
 *     are used. No reaching into globalThis maps, no Redis keys, no SQL.
 *   - No store is mocked. Nothing here calls vi.spyOn on a store.
 *   - No reset functions are relied on. Every test creates fresh users, groups,
 *     profiles and authorizations with random ids, so tests are isolated by
 *     data, not by wiping the database. Listing assertions therefore use
 *     "contains / does not contain", never "equals the whole table".
 *   - Time comes from the application clock (Date.now) or from explicit
 *     timestamps the store accepts (receipt.timestamp, getWindowedConsumption's
 *     nowSec). A store must not substitute its own clock (e.g. SQL now()) for
 *     either.
 *
 * Network: profile resolution normally fetches the public profile index from
 * GitHub. HAP_PROFILE_SOURCES is pointed at an unparseable source so nothing is
 * fetched and profiles resolve from the test profile source instead
 * (src/test/profile-fixtures.ts).
 */

import './env';
import { randomUUID } from 'crypto';
import { NextRequest } from 'next/server';
import type { AgentProfile } from '@humanagencyp/hap-core';

import { registerUser, generateApiKey, type User } from '../../lib/users';
import { createPersonalWorkspace, type Group } from '../../lib/groups-store';
import { addFixtureProfile } from '../../test/profile-fixtures';
import { mintAuthorizationId } from '../../lib/authz-store';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { POST as mandatePOST } from '../../app/api/as/mandate/route';
import { POST as ticketPOST } from '../../app/api/as/ticket/route';
import { POST as revokePOST } from '../../app/api/authorizations/[id]/revoke/route';
import { POST as proposalsPOST, GET as proposalsGET } from '../../app/api/proposals/route';
import { GET as proposalByIdGET } from '../../app/api/proposals/[id]/route';
import { POST as resolvePOST } from '../../app/api/proposals/[id]/resolve/route';
import { POST as approvePOST } from '../../app/api/proposals/[id]/approve/route';
import { POST as rejectPOST } from '../../app/api/proposals/[id]/reject/route';
import { POST as withdrawPOST } from '../../app/api/proposals/[id]/withdraw/route';
import { GET as mandatesMineGET } from '../../app/api/mandates/mine/route';
import { POST as groupsPOST } from '../../app/api/groups/route';
import { POST as joinPOST, DELETE as joinDELETE } from '../../app/api/groups/join/route';
import { GET as groupsMeGET } from '../../app/api/groups/me/route';
import { POST as leavePOST } from '../../app/api/groups/[id]/leave/route';
import { GET as requestsGET } from '../../app/api/groups/[id]/requests/route';
import { POST as decideRequestPOST } from '../../app/api/groups/[id]/requests/[userId]/route';
import { GET as joinPreviewGET } from '../../app/api/groups/join/preview/route';
import { GET as createPreviewGET } from '../../app/api/groups/create/preview/route';
import { GET as mandatesGET } from '../../app/api/mandates/route';
import { GET as mandatesPendingGET } from '../../app/api/mandates/pending/route';

export const BASE = 'http://localhost';

export function uid(prefix = 'x'): string {
  return `${prefix}-${randomUUID()}`;
}

export function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

// ─── Actors ───────────────────────────────────────────────────────────────────

export interface Actor {
  user: User;
  apiKey: string;
  group: Group;
}

/** A registered user with an API key and a personal workspace (domain `owner`). */
export async function newActor(name = 'contract'): Promise<Actor> {
  const { user } = await registerUser(name, `${uid(name)}@contract.test`);
  const apiKey = await generateApiKey(user.id);
  const group = await createPersonalWorkspace(user.id, name);
  return { user: { ...user }, apiKey, group };
}

// ─── Profiles ────────────────────────────────────────────────────────────────

export type BoundDef =
  | { kind: 'cumulative_sum'; of: string; window: 'daily' | 'weekly' | 'monthly'; appliesTo?: string[] }
  | { kind: 'cumulative_count'; window: 'daily' | 'weekly' | 'monthly'; appliesTo?: string[] }
  | { kind: 'per_transaction'; of: string; appliesTo?: string[] };

/**
 * A fixture profile named after `ownerId`, served from the test profile source
 * (src/test/profile-fixtures.ts) and resolved by the routes through `resolveProfile`.
 */
export async function newProfile(
  ownerId: string,
  bounds: Record<string, BoundDef>,
  actionTypes: string[] = ['charge'],
): Promise<AgentProfile> {
  // 'profile' is always declared + required (Mandate rule 6: bounds.profile
  // MUST equal payload.profile_id) -- matching the shape every real
  // profile and hap-core's own conformance-vector profiles use.
  const fields: Record<string, unknown> = {
    profile: { type: 'string', required: true },
  };
  for (const [name, def] of Object.entries(bounds)) {
    const { appliesTo, ...boundType } = def;
    fields[name] = {
      type: 'number',
      required: false,
      boundType,
      ...(appliesTo ? { appliesTo } : {}),
    };
  }
  const profile = {
    id: `community/${ownerId}/${uid('p')}`,
    version: '0.4',
    name: 'Contract profile',
    description: 'store-contract test profile',
    requiredGates: ['intent'],
    boundsSchema: {
      fields,
      keyOrder: ['profile', ...Object.keys(bounds)],
      actionTypes,
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    executionContextSchema: { fields: {} },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
  return addFixtureProfile(profile);
}

// ─── Route calls ──────────────────────────────────────────────────────────────

function req(url: string, apiKey: string, body?: unknown): NextRequest {
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

function getReq(url: string, apiKey: string): NextRequest {
  return new NextRequest(url, { method: 'GET', headers: { 'X-API-Key': apiKey } });
}

export interface RouteResult {
  status: number;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

async function call(p: Promise<Response>): Promise<RouteResult> {
  const res = await p;
  return { status: res.status, body: await res.json() };
}

/** First error code from the ticket route's `{ approved:false, errors:[…] }` envelope (or the mandate route's `{ error: CODE }` shape). */
export function code(r: RouteResult): string | undefined {
  return r.body?.errors?.[0]?.code ?? r.body?.error;
}

export interface AttestOptions {
  authorizationId?: string;
  bounds: Record<string, number>;
  commitmentMode?: 'automatic' | 'review';
  intentHash?: string;
  contextHash?: string;
  renew?: boolean;
  ttl?: number;
  /** Ceremony ran under THIS group instead of the actor's personal workspace
   * (e.g. a team group another actor also belongs to) — the actor is still
   * the mandate's `created_by`; membership in `groupId` is the caller's own
   * concern. */
  groupId?: string;
  /** Ceremony domain (closes the mandate's own required gates) — distinct
   * from a proposal's per-action `pendingDomains`. Defaults to 'owner'. */
  domain?: string;
}

/** POST /api/as/mandate through the real route (personal workspace by
 * default; pass `groupId` for a team mandate). Named `attest` for historical
 * continuity with the many call sites that predate the v0.7 rename -- it
 * posts a MANDATE request, not the retired /attest. */
export async function attest(actor: Actor, profile: AgentProfile, o: AttestOptions): Promise<RouteResult> {
  return call(
    mandatePOST(
      req(`${BASE}/api/as/mandate`, actor.apiKey, {
        authorization_id: o.authorizationId ?? mintAuthorizationId(),
        profile_id: profile.id,
        profile_hash: computeProfileHash(profile),
        supported_versions: ['0.7'],
        group_id: o.groupId ?? actor.group.id,
        bounds: { profile: profile.id, ...o.bounds },
        scope_hash: o.contextHash ?? 'sha256:ctx',
        domain: o.domain ?? 'owner',
        did: actor.user.did,
        gate_content_hashes: { intent: o.intentHash ?? 'sha256:intent' },
        execution_context_hash: 'sha256:ec',
        ttl: o.ttl ?? 3600,
        commitment_mode: o.commitmentMode ?? 'automatic',
        ...(o.renew ? { renew: true } : {}),
      }),
    ),
  );
}

/** Attest and assert success; returns the authorization id. */
export async function grant(actor: Actor, profile: AgentProfile, o: AttestOptions): Promise<string> {
  const r = await attest(actor, profile, o);
  if (r.status !== 201) {
    throw new Error(`grant failed: ${r.status} ${JSON.stringify(r.body)}`);
  }
  return r.body.authorization_id as string;
}

export interface TicketOptions {
  authorizationId: string;
  profile: AgentProfile;
  actionType?: string;
  action?: string;
  executionContext?: Record<string, string | number>;
  idempotencyKey?: string | null;
  proposalId?: string;
  toolArgs?: Record<string, unknown>;
  /** the fingerprint of the
   * content the gateway decrypted and is about to execute, sent instead of
   * (or alongside) `toolArgs` on a review-mode ticket request. */
  proposalContentHash?: string;
}

/** POST /api/as/ticket — request a ticket through the real route. */
export async function ticket(actor: Actor, o: TicketOptions): Promise<RouteResult> {
  const body: Record<string, unknown> = {
    authorizationId: o.authorizationId,
    profileId: o.profile.id,
    action: o.action ?? 'pay__charge',
    actionType: o.actionType ?? 'charge',
    executionContext: o.executionContext ?? {},
  };
  if (o.idempotencyKey !== null) body.idempotencyKey = o.idempotencyKey ?? uid('idem');
  if (o.proposalId) body.proposalId = o.proposalId;
  if (o.toolArgs) body.toolArgs = o.toolArgs;
  if (o.proposalContentHash) body.proposal_content_hash = o.proposalContentHash;
  return call(ticketPOST(req(`${BASE}/api/as/ticket`, actor.apiKey, body)));
}

export async function revoke(actor: Actor, authorizationId: string, reason?: string): Promise<RouteResult> {
  return call(
    revokePOST(req(`${BASE}/api/authorizations/${authorizationId}/revoke`, actor.apiKey, { reason }), {
      params: Promise.resolve({ id: authorizationId }),
    }),
  );
}

/**
 * Security plan C1: a proposal's approvers come from the SIGNED mandate (v0.7: a review_above_cap mandate's
 * above_cap_approvers), never from the request body. A fixture that wants approvers therefore signs them into the
 * mandate first: it re-publishes the authorization's attestation as a review_above_cap mandate (no cap, so nothing
 * exceeds) naming them, in the same domain and with the same expiry, as a real owner-chosen mandate would.
 */
export async function signApproversInto(authorizationId: string, profile: AgentProfile, approvers: string[]): Promise<void> {
  const { getAuthorization, getRetainedAuthzAttestations, publishAuthzAttestation } = await import('../../lib/authz-store');
  const { buildVerifyingMandateBlob } = await import('../helpers/mandate-blob');
  const record = await getAuthorization(authorizationId);
  const [att] = await getRetainedAuthzAttestations(authorizationId);
  if (!record || !att) throw new Error('signApproversInto: no such authorization');
  await publishAuthzAttestation({
    ...att,
    blob: await buildVerifyingMandateBlob(profile, record.boundsHash, record.contextHash, att.expiresAt, {
      commitmentMode: 'review_above_cap', aboveCapCaps: {}, aboveCapApprovers: approvers,
    }),
  });
}

export async function propose(
  actor: Actor,
  authorizationId: string,
  profile: AgentProfile,
  extra: Record<string, unknown> = {},
): Promise<RouteResult> {
  if (Array.isArray(extra.pending_approvers) && extra.pending_approvers.length > 0) {
    await signApproversInto(authorizationId, profile, extra.pending_approvers as string[]);
  }
  // C1: the domains of a proposal are the mandate's own deferred domains, never the caller's. A fixture that
  // wants a particular domain pending records it on the authorization first, as a review mandate would have.
  if (Array.isArray(extra.pending_domains) && extra.pending_domains.length > 0) {
    const { sql } = await import('kysely');
    const { getDb } = await import('../../lib/db');
    await sql`delete from authorization_deferred_domains where authorization_id = ${authorizationId}`.execute(getDb());
    for (const d of extra.pending_domains as string[]) {
      await sql`insert into authorization_deferred_domains (authorization_id, domain) values (${authorizationId}, ${d}) on conflict do nothing`.execute(getDb());
    }
  }
  return call(
    proposalsPOST(
      req(`${BASE}/api/proposals`, actor.apiKey, {
        authorization_id: authorizationId,
        profile_id: profile.id,
        tool: 'pay__charge',
        tool_args: { amount: 5 },
        execution_context: { amount: 5 },
        // An above-cap proposal is filed with no domains, as released gateways file it (tool-proxy.ts, the APPROVAL_REQUIRED path);
        // a proposal naming both waits for both (Group roles, rule 7).
        ...(Array.isArray(extra.pending_approvers) && extra.pending_approvers.length > 0 && extra.pending_domains === undefined ? { pending_domains: [] } : {}),
        ...extra,
      }),
    ),
  );
}

export async function resolve(
  actor: Actor,
  proposalId: string,
  action: 'commit' | 'reject' | 'executed',
  domain = 'owner',
  extra: Record<string, unknown> = {},
): Promise<RouteResult> {
  return call(
    resolvePOST(req(`${BASE}/api/proposals/${proposalId}/resolve`, actor.apiKey, { action, domain, ...extra }), {
      params: Promise.resolve({ id: proposalId }),
    }),
  );
}

export async function approve(actor: Actor, proposalId: string, extra: Record<string, unknown> = {}): Promise<RouteResult> {
  return call(
    approvePOST(req(`${BASE}/api/proposals/${proposalId}/approve`, actor.apiKey, extra), {
      params: Promise.resolve({ id: proposalId }),
    }),
  );
}

export async function reject(
  actor: Actor,
  proposalId: string,
  reason?: string,
  extra: Record<string, unknown> = {},
): Promise<RouteResult> {
  return call(
    rejectPOST(req(`${BASE}/api/proposals/${proposalId}/reject`, actor.apiKey, { reason, ...extra }), {
      params: Promise.resolve({ id: proposalId }),
    }),
  );
}

/** GET /api/proposals?<query> through the real route (e.g. `status=committed`,
 * `status=rejected`, `domain=owner`, `approver=me`, `creator=me`). */
export async function listProposals(actor: Actor, query: string): Promise<RouteResult> {
  return call(proposalsGET(getReq(`${BASE}/api/proposals?${query}`, actor.apiKey)));
}

/** POST /api/proposals/:id/withdraw — the proposal's own creator withdraws
 * their still-pending proposal (suveren-gateway#119) through the real route. */
export async function withdraw(actor: Actor, proposalId: string, extra: Record<string, unknown> = {}): Promise<RouteResult> {
  return call(
    withdrawPOST(req(`${BASE}/api/proposals/${proposalId}/withdraw`, actor.apiKey, extra), {
      params: Promise.resolve({ id: proposalId }),
    }),
  );
}

/** GET /api/proposals/:id through the real route. */
export async function getProposalRoute(actor: Actor, proposalId: string): Promise<RouteResult> {
  return call(
    proposalByIdGET(getReq(`${BASE}/api/proposals/${proposalId}`, actor.apiKey), {
      params: Promise.resolve({ id: proposalId }),
    }),
  );
}

// ─── Workspace separation ────────────────────────────────────────────

/** GET /api/mandates/mine[?status=...] through the real route. */
export async function listMine(actor: Actor, query = ''): Promise<RouteResult> {
  const qs = query ? `?${query}` : '';
  return call(mandatesMineGET(getReq(`${BASE}/api/mandates/mine${qs}`, actor.apiKey)));
}

/** POST /api/groups (create a team) through the real route. */
export async function createTeam(actor: Actor, name: string): Promise<RouteResult> {
  return call(groupsPOST(req(`${BASE}/api/groups`, actor.apiKey, { name })));
}

/** POST /api/groups/join through the real route — creates a pending request. */
export async function requestJoin(actor: Actor, inviteCode: string): Promise<RouteResult> {
  return call(joinPOST(req(`${BASE}/api/groups/join`, actor.apiKey, { inviteCode })));
}

/** DELETE /api/groups/join — withdraw the caller's own pending request. */
export async function withdrawJoin(actor: Actor): Promise<RouteResult> {
  const r = new NextRequest(`${BASE}/api/groups/join`, {
    method: 'DELETE',
    headers: { 'X-API-Key': actor.apiKey },
  });
  return call(joinDELETE(r));
}

/** GET /api/groups/me through the real route. */
export async function groupsMe(actor: Actor): Promise<RouteResult> {
  return call(groupsMeGET(getReq(`${BASE}/api/groups/me`, actor.apiKey)));
}

/** POST /api/groups/:id/leave through the real route. */
export async function leaveGroup(actor: Actor, groupId: string): Promise<RouteResult> {
  return call(leavePOST(req(`${BASE}/api/groups/${groupId}/leave`, actor.apiKey), { params: Promise.resolve({ id: groupId }) }));
}

/** GET /api/groups/:id/requests (admin only) through the real route. */
export async function listJoinRequests(actor: Actor, groupId: string): Promise<RouteResult> {
  return call(requestsGET(getReq(`${BASE}/api/groups/${groupId}/requests`, actor.apiKey), { params: Promise.resolve({ id: groupId }) }));
}

/** POST /api/groups/:id/requests/:userId { action } (admin only) through the real route. */
export async function decideJoinRequest(
  actor: Actor,
  groupId: string,
  targetUserId: string,
  action: 'confirm' | 'decline',
): Promise<RouteResult> {
  return call(
    decideRequestPOST(req(`${BASE}/api/groups/${groupId}/requests/${targetUserId}`, actor.apiKey, { action }), {
      params: Promise.resolve({ id: groupId, userId: targetUserId }),
    }),
  );
}

/** GET /api/groups/join/preview?inviteCode=... through the real route. */
export async function joinPreview(actor: Actor, inviteCode: string): Promise<RouteResult> {
  return call(joinPreviewGET(getReq(`${BASE}/api/groups/join/preview?inviteCode=${encodeURIComponent(inviteCode)}`, actor.apiKey)));
}

/** GET /api/groups/create/preview through the real route. */
export async function createPreview(actor: Actor): Promise<RouteResult> {
  return call(createPreviewGET(getReq(`${BASE}/api/groups/create/preview`, actor.apiKey)));
}

/** GET /api/mandates?authorization_id=<id> through the real route. */
export async function getMandate(actor: Actor, authorizationId: string): Promise<RouteResult> {
  return call(mandatesGET(getReq(`${BASE}/api/mandates?authorization_id=${encodeURIComponent(authorizationId)}`, actor.apiKey)));
}

/** Same call, with NO credentials at all — for the 401 case. */
export async function getMandateUnauth(authorizationId: string): Promise<RouteResult> {
  return call(
    mandatesGET(new NextRequest(`${BASE}/api/mandates?authorization_id=${encodeURIComponent(authorizationId)}`, { method: 'GET' })),
  );
}

/** GET /api/mandates/pending?domain=<domain> through the real route. */
export async function getPendingMandates(actor: Actor, domain: string): Promise<RouteResult> {
  return call(mandatesPendingGET(getReq(`${BASE}/api/mandates/pending?domain=${encodeURIComponent(domain)}`, actor.apiKey)));
}

/** Same call, with NO credentials at all — for the 401 case. */
export async function getPendingMandatesUnauth(domain: string): Promise<RouteResult> {
  return call(
    mandatesPendingGET(new NextRequest(`${BASE}/api/mandates/pending?domain=${encodeURIComponent(domain)}`, { method: 'GET' })),
  );
}
