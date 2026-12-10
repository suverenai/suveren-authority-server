/**
 * POST /api/authorizations/:id/revoke and how the caller signed in. Real route, real Postgres, real chains.
 *
 * Device keys on, an account WITH a device chain: a device session (a gateway signed in with its device key) or a
 * dashboard session opened by passkey revokes; the API key, a browser session or a gateway session the key opened, and
 * an email-link session are refused (403) and nothing is revoked. A team admin with a chain is held to the same rule
 * for a member's mandate. An account WITHOUT a chain, and the switch off, answer exactly as before (same status, same
 * body apart from ids and times).
 */
import { describe, it, expect, afterEach } from 'vitest';
import { newDevice, newRoot, genesisEntry, headOf, req, signInAs } from './helpers/device-chain';
import { newActor, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';
afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const revokeRoute = await import('../app/api/authorizations/[id]/revoke/route');
const { createSession, createGatewaySession } = await import('../lib/session');
const { createAuthorization, getAuthzRevocation, mintAuthorizationId } = await import('../lib/authz-store');
const { createGroup, addMemberDirect } = await import('../lib/groups-store');

const REFUSAL = { error: 'This account uses device keys: end the mandate in your Suveren Gateway, or sign in here with your passkey.' };

async function withChain(actor: Actor): Promise<{ bearer: Record<string, string> }> {
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }));
  expect(code.status).toBe(201);
  const posted = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: (await code.json()).code } }));
  expect(posted.status).toBe(201);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, first, await headOf(g));
  return { bearer: { authorization: `Bearer ${token}` } };
}

async function mandateOf(actor: Actor, groupId = actor.group.id): Promise<string> {
  const id = mintAuthorizationId();
  await createAuthorization({
    authorizationId: id, boundsHash: `sha256:${'a'.repeat(64)}`, contextHash: `sha256:${'b'.repeat(64)}`, gateContentHashes: {},
    profileId: 'test@0.1', bounds: { profile: 'test@0.1' } as never, requiredDomains: ['owner'], deferredCommitmentDomains: [],
    createdAt: Math.floor(Date.now() / 1000), createdBy: actor.user.id, groupId, version: 1,
  });
  return id;
}

const revoke = (id: string, headers: Record<string, string>) =>
  revokeRoute.POST(req(`/api/authorizations/${id}/revoke`, { headers, body: { reason: 'test' } }), { params: { id } });

const keyHeaders = (a: Actor) => ({ 'x-api-key': a.apiKey });
const keyBrowser = async (a: Actor) => ({ cookie: `hap-session=${await createSession(a.user.id, 'browser')}` });
const keyGateway = async (a: Actor) => ({ cookie: `hap-session=${(await createGatewaySession(a.user.id)).token}` });
const passkeyBrowser = async (a: Actor) => ({ cookie: `hap-session=${await createSession(a.user.id, 'browser', 'passkey')}` });

describe('revoke, device keys on, an account with a device chain', () => {
  it('the API key, and a browser or gateway session the key opened, are refused with 403; nothing is revoked', async () => {
    const a = await newActor('revoke-chain-key');
    await withChain(a);
    const id = await mandateOf(a);
    for (const headers of [keyHeaders(a), await keyBrowser(a), await keyGateway(a)]) {
      const res = await revoke(id, headers);
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual(REFUSAL);
    }
    expect(await getAuthzRevocation(id)).toBeNull();
  });

  it('an email-link session is refused (read-only), nothing is revoked', async () => {
    const a = await newActor('revoke-chain-mail');
    await withChain(a);
    const id = await mandateOf(a);
    const res = await revoke(id, { cookie: `hap-session=${await createSession(a.user.id, 'email-link')}` });
    expect(res.status).toBe(403);
    expect(await getAuthzRevocation(id)).toBeNull();
  });

  it('a device session revokes (201)', async () => {
    const a = await newActor('revoke-chain-device');
    const { bearer } = await withChain(a);
    const id = await mandateOf(a);
    const res = await revoke(id, bearer);
    expect(res.status).toBe(201);
    expect((await getAuthzRevocation(id))?.revokedBy).toBe(a.user.id);
  });

  it('a dashboard session opened by passkey revokes (201)', async () => {
    const a = await newActor('revoke-chain-passkey');
    await withChain(a);
    const id = await mandateOf(a);
    const res = await revoke(id, await passkeyBrowser(a));
    expect(res.status).toBe(201);
  });

  it('the refusal comes before anything else: an unknown id is 403, not 404', async () => {
    const a = await newActor('revoke-chain-unknown');
    await withChain(a);
    expect((await revoke(mintAuthorizationId(), keyHeaders(a))).status).toBe(403);
  });
});

describe('revoke, a team admin with a device chain, a member\'s mandate', () => {
  it('the admin\'s API key is refused; the admin\'s device session revokes', async () => {
    const admin = await newActor('revoke-team-admin');
    const member = await newActor('revoke-team-member');
    const { group: team } = await createGroup('Revoke team', admin.user.id);
    await addMemberDirect(team.id, member.user.id);
    const { bearer } = await withChain(admin);
    const id = await mandateOf(member, team.id);
    const refused = await revoke(id, keyHeaders(admin));
    expect(refused.status).toBe(403);
    expect(await getAuthzRevocation(id)).toBeNull();
    expect((await revoke(id, bearer)).status).toBe(201);
    expect((await getAuthzRevocation(id))?.revokedBy).toBe(admin.user.id);
  });
});

describe('revoke, an account without a device chain: unchanged', () => {
  /** Status and body of each way in, ids and times scrubbed. */
  async function answers(): Promise<unknown[]> {
    const a = await newActor('revoke-nochain');
    const out: unknown[] = [];
    for (const headers of [keyHeaders(a), await keyBrowser(a), await keyGateway(a), await passkeyBrowser(a)]) {
      const id = await mandateOf(a);
      const res = await revoke(id, headers);
      const body = JSON.parse(JSON.stringify(await res.json(), (k, v) => (['authorizationId', 'revokedBy', 'revokedAt'].includes(k) ? '<scrubbed>' : v)));
      out.push({ status: res.status, body });
      out.push({ again: (await revoke(id, headers)).status });
    }
    return out;
  }

  it('every way in revokes (201), and the answers are the same with device keys on and off', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    const on = await answers();
    process.env.SUVEREN_DEVICE_KEYS = '';
    const off = await answers();
    expect(on).toEqual(off);
    expect(on.filter((x) => (x as { status?: number }).status !== undefined).every((x) => (x as { status: number }).status === 201)).toBe(true);
    expect(on.filter((x) => (x as { again?: number }).again !== undefined).every((x) => (x as { again: number }).again === 409)).toBe(true);
  });

  it('switch off: an account with a chain revokes with its API key, as before', async () => {
    const a = await newActor('revoke-chain-off');
    await withChain(a);
    const id = await mandateOf(a);
    process.env.SUVEREN_DEVICE_KEYS = '';
    expect((await revoke(id, keyHeaders(a))).status).toBe(201);
  });
});
