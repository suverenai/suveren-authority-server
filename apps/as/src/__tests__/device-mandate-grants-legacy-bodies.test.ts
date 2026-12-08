/**
 * Device keys, step 13 (plan 4.4, 6.3): an account WITHOUT a device chain is issued mandates, tickets
 * and proposals exactly as before, with the flag off and on.
 *
 * The scenario runs POST /api/as/mandate (personal, team with promotion, v0.7, v0.8, refusals), the
 * ticket route and the proposal-create route for such accounts. Ids are replaced by NAMES the scenario
 * gave them, times, hashes, signatures and DIDs by placeholders; the signed mandate (`blob`) is decoded
 * and compared by its payload; key order and every other byte are compared as text.
 *
 * The fixture was recorded from the AS BEFORE the step-13 change (suveren-as main ca91fda) with
 * RECORD_LEGACY_BODIES=1. This file uses only the store-contract harness and the routes, so it runs on both trees.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { newActor, newProfile, BASE, type Actor, type BoundDef } from './store-contract/harness';
import { createGroup, addMemberDirect } from '../lib/groups-store';
import { setProfileConfig } from '../lib/profile-config-store';
import { createSession } from '../lib/session';
import { mintAuthorizationId } from '../lib/authz-store';
import { computeProfileHash, computeExecutionContextHash, decodeMandateBlob } from '@humanagencyp/hap-core';

const proposalsRoute = await import('../app/api/proposals/route');
const ticketRoute = await import('../app/api/as/ticket/route');
const mandateRoute = await import('../app/api/as/mandate/route');

const BOUNDS: Record<string, BoundDef> = { charge_max: { kind: 'per_transaction', of: 'charge_amount' }, charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } };
const GOLDEN = new URL('./fixtures/device-mandate-grants-legacy-bodies.json', import.meta.url);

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
    if (typeof v === 'string' && key && /^(boundsHash|bounds_hash|scope_hash|profile_hash|execution_context_hash)$/.test(key)) return '<hash>';
    if (typeof v === 'string' && key === 'blob') {
      const m = decodeMandateBlob(v);
      return { payload: this.value(m.payload), signed: typeof m.signature === 'string' && m.signature.length > 0 };
    }
    if (typeof v === 'string') {
      if (/^[A-Za-z0-9_-]{60,}$/.test(v) || /^[0-9a-f]{64,}$/.test(v)) return '<sig>';
      return this.string(v);
    }
    if (Array.isArray(v)) return v.map((x) => this.value(x));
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
  const post = (url: string, headers: Record<string, string>, body: unknown) => req(url, { headers, body });
  const asKey = (a: Actor) => ({ 'x-api-key': a.apiKey });
  const asCookie = async (a: Actor) => ({ cookie: `hap-session=${await createSession(a.user.id)}` });

  const owner = await newActor('legacy13-owner');
  names.set(owner.user.id, 'owner');
  names.set(owner.group.id, 'owner-group');
  const profile = await newProfile(owner.user.id, BOUNDS);
  names.set(profile.id, 'profile');

  const body = (a: Actor, groupId: string, extra: Record<string, unknown> = {}, bounds: Record<string, number> = { charge_daily_max: 50 }) => ({
    authorization_id: mintAuthorizationId(), profile_id: profile.id, profile_hash: computeProfileHash(profile),
    supported_versions: ['0.8', '0.7'], group_id: groupId, bounds: { profile: profile.id, ...bounds },
    scope_hash: 'sha256:ctx', domain: 'owner', did: a.user.did, gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: computeExecutionContextHash(profile), ttl: 3600, commitment_mode: 'automatic', ...extra,
  });
  const issue = async (label: string, a: Actor, headers: Record<string, string>, b: Record<string, unknown>) => {
    names.set(b.authorization_id as string, label);
    const res = await mandateRoute.POST(post('/api/as/mandate', headers, b));
    await rec(`${label} POST /api/as/mandate`, res.clone());
    return res.status === 201 ? b.authorization_id as string : null;
  };

  for (const [who, headers] of [['apikey', asKey(owner)], ['cookie', await asCookie(owner)]] as const) {
    const g = owner.group.id;
    const a08 = await issue(`${who}-auto-08`, owner, headers, body(owner, g));
    await issue(`${who}-review-08`, owner, headers, body(owner, g, { commitment_mode: 'review' }));
    await issue(`${who}-auto-07`, owner, headers, body(owner, g, { supported_versions: ['0.7'] }));
    // fields only an account with a device chain reads: ignored for every other account, as before
    await issue(`${who}-extra-fields`, owner, headers, body(owner, g, { mandate_id: 'ignored-id-12345', mandate_version: 3, mandate_owners: [{ did: owner.user.did }] }));
    await rec(`${who} missing fields`, await mandateRoute.POST(post('/api/as/mandate', headers, { authorization_id: mintAuthorizationId() })));
    await rec(`${who} wrong did`, await mandateRoute.POST(post('/api/as/mandate', headers, body(owner, g, { did: 'did:key:z6MkOther' }))));
    await rec(`${who} expires_at without co-signature`, await mandateRoute.POST(post('/api/as/mandate', headers, body(owner, g, { expires_at: Math.floor(Date.now() / 1000) + 600 }))));
    await rec(`${who} ttl too long`, await mandateRoute.POST(post('/api/as/mandate', headers, body(owner, g, { ttl: 999999 }))));
    await rec(`${who} unknown profile`, await mandateRoute.POST(post('/api/as/mandate', headers, body(owner, g, { profile_id: 'nope@1' }))));
    await rec(`${who} bad mode`, await mandateRoute.POST(post('/api/as/mandate', headers, body(owner, g, { commitment_mode: 'whenever' }))));
    // a ticket and a proposal under the mandate
    if (a08) {
      await rec(`${who} ticket`, await ticketRoute.POST(post('/api/as/ticket', headers, {
        authorizationId: a08, profileId: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { charge_amount: 5 }, idempotencyKey: `idem-${who}`,
      })));
    }
    const rv = await issue(`${who}-review-prop`, owner, headers, body(owner, g, { commitment_mode: 'review' }));
    if (rv) {
      await rec(`${who} proposal`, await proposalsRoute.POST(post('/api/proposals', headers, {
        authorization_id: rv, profile_id: profile.id, tool: 'pay__charge', tool_args: { amount: 5 }, execution_context: { charge_amount: 5 }, pending_domains: ['owner'], actionType: 'charge',
      })));
    }
  }

  // ── a team whose approval cap promotes an automatic mandate (the AS fills in the approvers: unchanged for legacy accounts)
  const lead = await newActor('legacy13-lead');
  const approver = await newActor('legacy13-approver');
  names.set(lead.user.id, 'lead');
  names.set(approver.user.id, 'approver');
  const { group: team } = await createGroup('Legacy13 team', lead.user.id);
  names.set(team.id, 'team');
  await addMemberDirect(team.id, approver.user.id);
  await setProfileConfig(team.id, profile.id, { approvers: [approver.user.id], grantors: [lead.user.id], approvals: 1, caps: { charge_max: { value: 5, kind: 'approval' } } });
  const leadHeaders = asKey(lead);
  const tb = (extra: Record<string, unknown> = {}, bounds: Record<string, number> = { charge_max: 10 }) => body(lead, team.id, extra, bounds);
  const promoted = await issue('team-auto-promoted', lead, leadHeaders, tb());
  await issue('team-review-carries-caps', lead, leadHeaders, tb({ commitment_mode: 'review' }));
  await issue('team-explicit-above-cap', lead, leadHeaders, tb({ commitment_mode: 'review_above_cap', above_cap_caps: { charge_max: 3 }, above_cap_approvers: [approver.user.did], above_cap_approvals: 1 }));
  await issue('team-hard-cap', lead, leadHeaders, tb({}, { charge_max: 10, charge_daily_max: 5 }));
  await rec('team not a grantor', await mandateRoute.POST(post('/api/as/mandate', asKey(approver), body(approver, team.id, {}, { charge_max: 10 }))));
  if (promoted) {
    await rec('team ticket over cap', await ticketRoute.POST(post('/api/as/ticket', leadHeaders, {
      authorizationId: promoted, profileId: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { charge_amount: 9 }, idempotencyKey: 'idem-team',
    })));
  }
  return out;
}

describe('legacy bodies are unchanged (step 13)', () => {
  it('an account without a device chain is issued mandates, tickets and proposals as before, with the flag off and on', async () => {
    process.env.SUVEREN_DEVICE_KEYS = '';
    const off = await scenario();
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    const on = await scenario();
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    expect(JSON.stringify(on)).toBe(JSON.stringify(off));
    if (process.env.RECORD_LEGACY_BODIES === '1') writeFileSync(GOLDEN, JSON.stringify(off, null, 2) + '\n');
    expect(existsSync(GOLDEN)).toBe(true);
    expect(JSON.stringify(JSON.parse(readFileSync(GOLDEN, 'utf8')))).toBe(JSON.stringify(off));
  });
});
