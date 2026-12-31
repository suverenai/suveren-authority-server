/**
 * Device keys: a cookie or API-key caller gets the bodies of the
 * existing proposal and ticket routes exactly as before, with the flag off and on.
 *
 * The scenario runs every proposal and ticket route with real data (a personal mandate, a team
 * mandate with an above-cap approver, and a v0.8 mandate) as an API-key caller
 * and as a cookie caller. Ids are replaced by NAMES the scenario gave them (so
 * the order a list comes back in does not matter: the elements of a `proposals`
 * list are sorted after naming), times and signatures by placeholders; key order
 * and every other byte are compared as text.
 *
 * The fixture was recorded from the AS BEFORE the device-keys change
 * (suveren-as origin/main 3446681) with RECORD_LEGACY_BODIES=1. This file uses
 * only the store-contract harness and the routes, so it runs on both trees.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import {
  newActor, newProfile, grant, BASE, type Actor,
} from './store-contract/harness';
import { createGroup, addMemberDirect } from '../lib/groups-store';
import { setProfileConfig } from '../lib/profile-config-store';
import { createSession } from '../lib/session';
import { createProposal } from '../lib/proposal-store';
import { mintAuthorizationId } from '../lib/authz-store';
import { computeProfileHash, computeExecutionContextHash, computeProposalContentHash } from '@humanagencyp/hap-core';

const proposalsRoute = await import('../app/api/proposals/route');
const proposalRoute = await import('../app/api/proposals/[id]/route');
const approveRoute = await import('../app/api/proposals/[id]/approve/route');
const rejectRoute = await import('../app/api/proposals/[id]/reject/route');
const resolveRoute = await import('../app/api/proposals/[id]/resolve/route');
const withdrawRoute = await import('../app/api/proposals/[id]/withdraw/route');
const ticketRoute = await import('../app/api/as/ticket/route');
const mandateRoute = await import('../app/api/as/mandate/route');

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;
const GOLDEN = new URL('./fixtures/device-decisions-legacy-bodies.json', import.meta.url);

function req(url: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): NextRequest {
  return new NextRequest(`${BASE}${url}`, {
    method: init.method ?? 'POST',
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
}

class Names {
  private byId = new Map<string, string>();
  set(id: string, name: string) { this.byId.set(id, name); }
  string(s: string): string {
    let out = s;
    for (const [id, name] of [...this.byId].sort((a, b) => b[0].length - a[0].length)) out = out.split(id).join(`<${name}>`);
    return out
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '<id>')
      .replace(/\b[0-9a-f]{12}\b/g, '<id>')
      .replace(/did:key:z[1-9A-HJ-NP-Za-km-z]{20,}/g, '<did>');
  }
  value(v: unknown, key?: string): unknown {
    if (typeof v === 'number') return v > 1_500_000_000 && v < 4_000_000_000 ? '<time>' : v;
    // A bounds hash depends on the (random) profile id it is computed over.
    if (typeof v === 'string' && key && /^(boundsHash|bounds_hash)$/.test(key)) return '<hash>';
    if (typeof v === 'string') {
      if (/^[A-Za-z0-9_-]{60,}$/.test(v) || /^[0-9a-f]{64,}$/.test(v)) return '<sig>';
      return this.string(v);
    }
    if (Array.isArray(v)) {
      const items = v.map((x) => this.value(x));
      return key === 'proposals' ? items.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))) : items;
    }
    if (v && typeof v === 'object') {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [this.string(k), this.value(x, k)]));
    }
    return v;
  }
}

async function scenario(): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  const names = new Names();
  const rec = async (name: string, res: Response) => {
    const text = await res.text();
    let body: unknown;
    try { body = JSON.parse(text); } catch { body = text; }
    out[name] = { status: res.status, body: names.value(body) };
  };
  const mk = (url: string, headers: Record<string, string>, body?: unknown) => req(url, { method: body === undefined ? 'GET' : 'POST', headers, body });
  const idp = (id: string) => ({ params: Promise.resolve({ id }) });
  const idpP = (id: string) => ({ params: Promise.resolve({ id }) });
  const asKey = (a: Actor) => ({ 'x-api-key': a.apiKey });
  const asCookie = async (a: Actor) => ({ cookie: `hap-session=${await createSession(a.user.id)}` });
  const actors = async (a: Actor, label: string) => { names.set(a.user.id, label); names.set(a.group.id, `${label}-group`); };

  // ── personal mandate (v0.7) ───────────────────────────────────────────────
  const owner = await newActor('legacy-owner');
  await actors(owner, 'owner');
  const profile = await newProfile(owner.user.id, BOUNDS);
  names.set(profile.id, 'profile');
  const authId = await grant(owner, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
  names.set(authId, 'authz');
  const sub = (extra: Record<string, unknown> = {}) => ({
    authorization_id: authId, profile_id: profile.id, tool: 'pay__charge', tool_args: { amount: 5 },
    execution_context: { amount: 5 }, pending_domains: ['owner'], ...extra,
  });

  for (const [who, headers] of [['apikey', asKey(owner)], ['cookie', await asCookie(owner)]] as const) {
    const create = await proposalsRoute.POST(mk('/api/proposals', headers, sub({ actionType: 'charge' })));
    const p1 = ((await create.clone().json()).proposal.id) as string;
    names.set(p1, `${who}-p1`);
    await rec(`${who} POST /api/proposals`, create);
    await rec(`${who} GET ?domain`, await proposalsRoute.GET(mk('/api/proposals?domain=owner', headers)));
    await rec(`${who} GET ?domain&status=all`, await proposalsRoute.GET(mk('/api/proposals?domain=owner&status=all', headers)));
    await rec(`${who} GET /:id`, await proposalRoute.GET(mk(`/api/proposals/${p1}`, headers), idpP(p1)));
    await rec(`${who} resolve commit`, await resolveRoute.POST(mk(`/api/proposals/${p1}/resolve`, headers, { action: 'commit', domain: 'owner', shown_hash: 'sha256:' + 'a'.repeat(64) }), idp(p1)));
    await rec(`${who} GET ?status=committed`, await proposalsRoute.GET(mk('/api/proposals?status=committed', headers)));
    await rec(`${who} POST /api/as/ticket`, await ticketRoute.POST(mk('/api/as/ticket', headers, {
      authorizationId: authId, profileId: profile.id, action: 'pay__charge', actionType: 'charge',
      executionContext: { amount: 5 }, idempotencyKey: `idem-${who}`, proposalId: p1, toolArgs: { amount: 5 },
    })));
    await rec(`${who} POST /api/as/ticket replay`, await ticketRoute.POST(mk('/api/as/ticket', headers, {
      authorizationId: authId, profileId: profile.id, action: 'pay__charge', actionType: 'charge',
      executionContext: { amount: 5 }, idempotencyKey: `idem-${who}`, proposalId: p1, toolArgs: { amount: 5 },
    })));
    await rec(`${who} GET /:id after ticket`, await proposalRoute.GET(mk(`/api/proposals/${p1}`, headers), idpP(p1)));

    const p2 = (await (await proposalsRoute.POST(mk('/api/proposals', headers, sub()))).json()).proposal.id as string;
    names.set(p2, `${who}-p2`);
    await rec(`${who} resolve reject`, await resolveRoute.POST(mk(`/api/proposals/${p2}/resolve`, headers, { action: 'reject', domain: 'owner' }), idp(p2)));
    await rec(`${who} GET ?status=rejected`, await proposalsRoute.GET(mk('/api/proposals?status=rejected', headers)));

    const p3 = (await (await proposalsRoute.POST(mk('/api/proposals', headers, sub()))).json()).proposal.id as string;
    names.set(p3, `${who}-p3`);
    await rec(`${who} withdraw`, await withdrawRoute.POST(mk(`/api/proposals/${p3}/withdraw`, headers, { note: 'changed my mind' }), idp(p3)));
    await rec(`${who} withdraw again`, await withdrawRoute.POST(mk(`/api/proposals/${p3}/withdraw`, headers, {}), idp(p3)));
    await rec(`${who} approve unknown`, await approveRoute.POST(mk('/api/proposals/nope/approve', headers, {}), idp('nope')));
  }

  // ── team mandate with an above-cap approver ───────────────────────────────
  const lead = await newActor('legacy-lead');
  const approver = await newActor('legacy-approver');
  await actors(lead, 'lead');
  await actors(approver, 'approver');
  const { group: team } = await createGroup('Legacy team', lead.user.id);
  names.set(team.id, 'team');
  await addMemberDirect(team.id, approver.user.id);
  const teamProfile = await newProfile(lead.user.id, BOUNDS);
  names.set(teamProfile.id, 'team-profile');
  await setProfileConfig(team.id, teamProfile.id, { approvers: [approver.user.id], grantors: [lead.user.id], approvals: 1 });
  const teamAuth = await grant(lead, teamProfile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review', groupId: team.id });
  names.set(teamAuth, 'team-authz');
  const aboveCap = async (label: string) => {
    const p = await createProposal({
      authorizationId: teamAuth, profileId: teamProfile.id, path: 'owner', pendingDomains: [], tool: 'pay__charge',
      toolArgs: { amount: 5 }, executionContext: { amount: 5 }, expiresAt: Math.floor(Date.now() / 1000) + 3600,
      pendingApprovers: [approver.user.id], createdBy: lead.user.id,
    });
    names.set(p.id, label);
    return p;
  };
  for (const who of ['apikey', 'cookie'] as const) {
    const leadH = who === 'apikey' ? asKey(lead) : await asCookie(lead);
    const apprH = who === 'apikey' ? asKey(approver) : await asCookie(approver);
    const a1 = await aboveCap(`${who}-a1`);
    await rec(`${who} team GET ?creator=me`, await proposalsRoute.GET(mk('/api/proposals?creator=me', leadH)));
    await rec(`${who} team GET ?approver=me`, await proposalsRoute.GET(mk('/api/proposals?approver=me', apprH)));
    await rec(`${who} team GET /:id`, await proposalRoute.GET(mk(`/api/proposals/${a1.id}`, apprH), idpP(a1.id)));
    await rec(`${who} team approve`, await approveRoute.POST(mk(`/api/proposals/${a1.id}/approve`, apprH, {}), idp(a1.id)));
    await rec(`${who} team GET /:id after approve`, await proposalRoute.GET(mk(`/api/proposals/${a1.id}`, leadH), idpP(a1.id)));
    const a2 = await aboveCap(`${who}-a2`);
    await rec(`${who} team reject`, await rejectRoute.POST(mk(`/api/proposals/${a2.id}/reject`, apprH, { outcome: 'change_needed', note: 'lower the amount' }), idp(a2.id)));
    const a3 = await aboveCap(`${who}-a3`);
    await rec(`${who} team reject legacy reason`, await rejectRoute.POST(mk(`/api/proposals/${a3.id}/reject`, apprH, { reason: 'no' }), idp(a3.id)));
    const a4 = await aboveCap(`${who}-a4`);
    await rec(`${who} team approve by a stranger`, await approveRoute.POST(mk(`/api/proposals/${a4.id}/approve`, who === 'apikey' ? asKey(lead) : await asCookie(lead), {}), idp(a4.id)));
    await rec(`${who} team withdraw`, await withdrawRoute.POST(mk(`/api/proposals/${a4.id}/withdraw`, leadH, {}), idp(a4.id)));
  }

  // ── a v0.8 mandate: the normative proposal object, the fingerprint on every decision ─────────
  const v8 = await newActor('legacy-v08');
  await actors(v8, 'v08');
  const v8Profile = await newProfile(v8.user.id, BOUNDS);
  names.set(v8Profile.id, 'v08-profile');
  const v8Auth = mintAuthorizationId();
  names.set(v8Auth, 'v08-authz');
  const m = await mandateRoute.POST(req('/api/as/mandate', { headers: asKey(v8), body: {
    authorization_id: v8Auth, profile_id: v8Profile.id, profile_hash: computeProfileHash(v8Profile),
    supported_versions: ['0.8', '0.7'], group_id: v8.group.id, bounds: { profile: v8Profile.id, charge_daily_max: 10 },
    scope_hash: 'sha256:ctx', domain: 'owner', did: v8.user.did, gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: computeExecutionContextHash(v8Profile), ttl: 3600, commitment_mode: 'review',
  } }));
  if (m.status !== 201) throw new Error(`v0.8 mandate: ${m.status} ${await m.text()}`);
  const ownerDid = (await m.json()).mandate_owners?.[0]?.did ?? v8.user.did;
  for (const who of ['apikey', 'cookie'] as const) {
    const headers = who === 'apikey' ? asKey(v8) : await asCookie(v8);
    const submit = async (n: number) => {
      const hash = computeProposalContentHash({ amount: n });
      const wrap = () => ({ ct: Buffer.alloc(48, 1).toString('base64url'), enc: Buffer.alloc(32, 2).toString('base64url') });
      return proposalsRoute.POST(mk('/api/proposals', headers, {
        authorization_id: v8Auth, profile_id: v8Profile.id, tool: 'pay__charge', action: 'pay__charge', actionType: 'charge',
        execution_context: {}, pending_domains: ['owner'],
        content: { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: Buffer.alloc(40, 3).toString('base64url'), hash,
          keys: { [v8.user.id]: wrap() }, encrypted_keys: { [ownerDid]: wrap() }, readers: [ownerDid], unreadable: [] },
        proposalContentHash: hash,
      }));
    };
    const c1 = await submit(1);
    const q1 = (await c1.clone().json()).proposal as { id: string; contentHash: string };
    names.set(q1.id, `${who}-v08-q1`);
    await rec(`${who} v08 POST /api/proposals`, c1);
    await rec(`${who} v08 GET /:id`, await proposalRoute.GET(mk(`/api/proposals/${q1.id}`, headers), idpP(q1.id)));
    await rec(`${who} v08 resolve without fingerprint`, await resolveRoute.POST(mk(`/api/proposals/${q1.id}/resolve`, headers, { action: 'commit', domain: 'owner' }), idp(q1.id)));
    await rec(`${who} v08 resolve commit`, await resolveRoute.POST(mk(`/api/proposals/${q1.id}/resolve`, headers, { action: 'commit', domain: 'owner', proposalContentHash: q1.contentHash }), idp(q1.id)));
    await rec(`${who} v08 resolve again`, await resolveRoute.POST(mk(`/api/proposals/${q1.id}/resolve`, headers, { action: 'commit', domain: 'owner', proposalContentHash: q1.contentHash }), idp(q1.id)));
    const q2 = (await (await submit(2)).json()).proposal as { id: string; contentHash: string };
    names.set(q2.id, `${who}-v08-q2`);
    await rec(`${who} v08 withdraw`, await withdrawRoute.POST(mk(`/api/proposals/${q2.id}/withdraw`, headers, {}), idp(q2.id)));
    await rec(`${who} v08 GET ?status=all`, await proposalsRoute.GET(mk('/api/proposals?domain=owner&status=all', headers)));
  }
  return out;
}

describe('legacy bodies are unchanged (6.3)', () => {
  it('every 6.3 route answers a cookie or API-key caller as it did before, with the flag off and on', async () => {
    process.env.SUVEREN_DEVICE_KEYS = '';
    const off = await scenario();
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    const on = await scenario();
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    expect(JSON.stringify(on)).toBe(JSON.stringify(off));
    expect(JSON.stringify(on)).not.toContain('deviceDecisions');
    if (process.env.RECORD_LEGACY_BODIES === '1') writeFileSync(GOLDEN, JSON.stringify(off, null, 2) + '\n');
    expect(existsSync(GOLDEN)).toBe(true);
    expect(JSON.stringify(JSON.parse(readFileSync(GOLDEN, 'utf8')))).toBe(JSON.stringify(off));
  });
});
