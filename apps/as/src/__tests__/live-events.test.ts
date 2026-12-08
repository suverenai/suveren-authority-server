/**
 * Live events (0.46.1, DEC-107): writes announce themselves (migrations 035/036) and GET /api/events carries the
 * announcements to the right caller only — in both modes: Postgres LISTEN/NOTIFY, and the log a server reads when its
 * connection cannot LISTEN. While the switch is off the triggers do nothing. Standard Postgres only (local test DB).
 */
import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { sql } from 'kysely';
import { newActor, newProfile, grant, propose, resolve } from './store-contract/harness';
import { getDb } from '../lib/db';
import { ensureInit } from '../lib/init';
import { liveMode, watch, readLog, versionOf, syncLiveEventsSetting, registerStream, maxStreamSeconds, MAX_STREAMS_PER_USER, _resetLiveEventsForTests, type LiveEvent } from '../lib/live-events';
import { getActiveMemberGroupIds } from '../lib/groups-store';
import { GET as eventsGET } from '../app/api/events/route';

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;

function until<T>(probe: () => T | undefined, ms: number): Promise<T> {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const tick = () => {
      const v = probe();
      if (v !== undefined) return resolve(v);
      if (Date.now() - start > ms) return reject(new Error(`not within ${ms} ms`));
      setTimeout(tick, 25);
    };
    tick();
  });
}

async function setup(name: string) {
  const a = await newActor(name);
  const profile = await newProfile(a.user.id, BOUNDS);
  const authId = await grant(a, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
  return { a, profile, authId };
}

const saved = { mode: process.env.SUVEREN_EVENTS_MODE, listen: process.env.SUVEREN_DB_LISTEN_URL, on: process.env.SUVEREN_LIVE_EVENTS, dep: process.env.SUVEREN_DEPLOYMENT };
/** Turn the feature on or off the way a server start does: the env switch, then the database switch the triggers read. */
async function setLive(on: boolean) {
  process.env.SUVEREN_DEPLOYMENT = 'test';
  if (on) process.env.SUVEREN_LIVE_EVENTS = 'on'; else delete process.env.SUVEREN_LIVE_EVENTS;
  await syncLiveEventsSetting();
}
const dbSwitch = async () => (await sql<{ enabled: boolean }>`select enabled from live_events_settings`.execute(getDb())).rows[0]?.enabled;
beforeEach(async () => { await ensureInit(); await _resetLiveEventsForTests(); await setLive(true); });
afterEach(async () => {
  await setLive(false);
  for (const [k, v] of [['SUVEREN_EVENTS_MODE', saved.mode], ['SUVEREN_DB_LISTEN_URL', saved.listen], ['SUVEREN_LIVE_EVENTS', saved.on], ['SUVEREN_DEPLOYMENT', saved.dep]] as const) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
  await _resetLiveEventsForTests();
});

describe('writes announce themselves (migrations 035/036)', () => {
  it('a proposal adds a log row for its group with kind and id, and a rejection adds another', async () => {
    const { a, profile, authId } = await setup('live-log');
    const key = `group:${a.group.id}`;
    const before = await versionOf([key]);
    const id = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
    const rows = await readLog([key], before);
    expect(rows.some((r) => r.type === 'proposal' && r.item === id && r.id > before)).toBe(true);
    const mid = await versionOf([key]);
    expect((await resolve(a, id, 'reject')).status).toBe(200);
    expect(await versionOf([key])).toBeGreaterThan(mid);
  });

  it('while the switch is off, a write announces nothing and writes no log row', async () => {
    const { a, profile, authId } = await setup('live-offwrite');
    await setLive(false);
    const key = `group:${a.group.id}`;
    const before = await versionOf([key]);
    const r = await propose(a, authId, profile, { pending_domains: ['owner'] });
    expect(r.status).toBe(201);
    expect(await versionOf([key])).toBe(before);
  });

  it('only a deployment that says what it is may set the switch; a preview or an unnamed one never does', async () => {
    expect(await dbSwitch()).toBe(true);
    for (const dep of ['preview', undefined]) {
      if (dep === undefined) delete process.env.SUVEREN_DEPLOYMENT; else process.env.SUVEREN_DEPLOYMENT = dep;
      delete process.env.SUVEREN_LIVE_EVENTS;
      await syncLiveEventsSetting();
      expect(await dbSwitch()).toBe(true);
    }
    process.env.SUVEREN_DEPLOYMENT = 'production';
    await syncLiveEventsSetting();
    expect(await dbSwitch()).toBe(false);
  });

  it('switching off empties the log', async () => {
    const { a, profile, authId } = await setup('live-offlog');
    await propose(a, authId, profile, { pending_domains: ['owner'] });
    expect(await versionOf([`group:${a.group.id}`])).toBeGreaterThan(0);
    await setLive(false);
    expect(Number((await sql<{ n: string }>`select count(*) n from live_event_log`.execute(getDb())).rows[0].n)).toBe(0);
  });

  it('a content-only update of a proposal announces nothing; a status change does', async () => {
    const { a, profile, authId } = await setup('live-content');
    const key = `group:${a.group.id}`;
    const id = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
    const v0 = await versionOf([key]);
    await sql`update proposals set shown_hashes = '[]'::jsonb where id = ${id}`.execute(getDb());
    expect(await versionOf([key])).toBe(v0);
    await sql`update proposals set status = 'rejected' where id = ${id}`.execute(getDb());
    expect(await versionOf([key])).toBeGreaterThan(v0);
  });

  it('user keys are only built from user ids, never from team domain names', async () => {
    const { a, profile, authId } = await setup('live-keys');
    const before = await versionOf([`user:finance`]);
    await propose(a, authId, profile, { pending_domains: ['owner'] });
    expect(await versionOf([`user:owner`])).toBe(0);
    expect(await versionOf([`user:finance`])).toBe(before);
  });

  it('the announcer never breaks the write it rides on', async () => {
    const { a, profile, authId } = await setup('live-safe');
    // Make every announcement fail inside the database: the write must still succeed.
    await sql`alter table live_event_log rename to live_event_log_away`.execute(getDb());
    try {
      const r = await propose(a, authId, profile, { pending_domains: ['owner'] });
      expect(r.status).toBe(201);
    } finally {
      await sql`alter table live_event_log_away rename to live_event_log`.execute(getDb());
    }
  });
});

describe('listen mode (Postgres LISTEN/NOTIFY)', () => {
  it('is chosen when a self-sent notice arrives, and delivers a change within a second', async () => {
    expect(await liveMode()).toBe('listen');
    const { a, profile, authId } = await setup('live-listen');
    const got: LiveEvent[] = [];
    const w = await watch([`user:${a.user.id}`, `group:${a.group.id}`], (e) => got.push(e));
    try {
      expect(w.mode).toBe('listen');
      const t0 = Date.now();
      const id = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
      const e = await until(() => got.find((x) => x.t === 'proposal' && x.i === id), 1_000);
      expect(e).toBeTruthy();
      expect(Date.now() - t0).toBeLessThan(1_000);
    } finally {
      w.stop();
    }
  });

  it("another person's change is never announced to this caller", async () => {
    const me = await setup('live-me');
    const other = await setup('live-other');
    const got: LiveEvent[] = [];
    const w = await watch([`user:${me.a.user.id}`, `group:${me.a.group.id}`], (e) => got.push(e));
    try {
      const id = (await propose(other.a, other.authId, other.profile, { pending_domains: ['owner'] })).body.proposal.id as string;
      await new Promise((r) => setTimeout(r, 500));
      expect(got.find((x) => x.i === id)).toBeUndefined();
    } finally {
      w.stop();
    }
  });

  it('falls back to the counter when LISTEN cannot be used (no reachable listening connection)', async () => {
    process.env.SUVEREN_DB_LISTEN_URL = 'postgres://postgres:x@127.0.0.1:1/none';
    expect(await liveMode()).toBe('counter');
  });
});

describe('counter mode (a connection that cannot LISTEN)', () => {
  it('delivers each change within one 2-second tick, with its kind and id', async () => {
    process.env.SUVEREN_EVENTS_MODE = 'counter';
    expect(await liveMode()).toBe('counter');
    const { a, profile, authId } = await setup('live-count');
    const got: LiveEvent[] = [];
    const w = await watch([`group:${a.group.id}`], (e) => got.push(e));
    try {
      expect(w.mode).toBe('counter');
      const id = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
      await until(() => got.find((x) => x.t === 'proposal' && x.i === id), 3_000);
      got.length = 0;
      const id2 = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
      const id3 = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
      await until(() => (got.some((x) => x.i === id2) && got.some((x) => x.i === id3) ? true : undefined), 3_000);
      // Each change once, also across the lookback window.
      await new Promise((r) => setTimeout(r, 2_500));
      expect(got.filter((x) => x.i === id2).length).toBe(1);
    } finally {
      w.stop();
    }
  });
});

async function readFrames(res: Response, ms: number, stopWhen: (text: string) => boolean): Promise<string> {
  const reader = res.body!.getReader();
  const dec = new TextDecoder();
  let text = '';
  const deadline = Date.now() + ms;
  while (Date.now() < deadline && !stopWhen(text)) {
    const r = await Promise.race([reader.read(), new Promise<null>((resolve) => setTimeout(() => resolve(null), deadline - Date.now()))]);
    if (!r || r.done) break;
    text += dec.decode(r.value);
  }
  await reader.cancel().catch(() => {});
  return text;
}

describe('GET /api/events', () => {
  it('answers 404 while the switch is off, exactly as before', async () => {
    await setLive(false);
    const { a } = await setup('live-off');
    const res = await eventsGET(new NextRequest('http://localhost/api/events', { headers: { 'X-API-Key': a.apiKey } }));
    expect(res.status).toBe(404);
  });

  it('refuses a caller without a session', async () => {
    process.env.SUVEREN_LIVE_EVENTS = 'on';
    const res = await eventsGET(new NextRequest('http://localhost/api/events'));
    expect(res.status).toBe(401);
  });

  it('streams hello, then the change — kind and id only, never content', async () => {
    process.env.SUVEREN_LIVE_EVENTS = 'on';
    const { a, profile, authId } = await setup('live-route');
    const res = await eventsGET(new NextRequest('http://localhost/api/events', { headers: { 'X-API-Key': a.apiKey } }));
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    const pending = readFrames(res, 3_000, (t) => t.includes('event: change'));
    await new Promise((r) => setTimeout(r, 300));
    const id = (await propose(a, authId, profile, { pending_domains: ['owner'] })).body.proposal.id as string;
    const text = await pending;
    const hello = JSON.parse(text.split('\n\n').find((f) => f.includes('event: hello'))!.split('data: ')[1]);
    expect(hello).toMatchObject({ mode: 'listen', maxStreamS: 240, catchUp: true });
    const change = JSON.parse(text.split('\n\n').find((f) => f.startsWith('event: change'))!.split('data: ')[1]);
    expect(change).toMatchObject({ t: 'proposal', i: id });
    expect(change.v).toBeGreaterThan(hello.v);
    expect(text).not.toContain('pay__charge');
  });

  it('a reconnect with the last version needs no catch-up; one after a change does', async () => {
    process.env.SUVEREN_LIVE_EVENTS = 'on';
    const { a, profile, authId } = await setup('live-since');
    const helloOf = async (since?: number) => {
      const res = await eventsGET(new NextRequest(`http://localhost/api/events${since !== undefined ? `?since=${since}` : ''}`, { headers: { 'X-API-Key': a.apiKey } }));
      const text = await readFrames(res, 2_000, (t) => t.includes('event: hello'));
      return JSON.parse(text.split('\n\n').find((f) => f.includes('event: hello'))!.split('data: ')[1]) as { v: number; catchUp: boolean };
    };
    const first = await helloOf();
    expect(first.catchUp).toBe(true);
    expect((await helloOf(first.v)).catchUp).toBe(false);
    await propose(a, authId, profile, { pending_domains: ['owner'] });
    const after = await helloOf(first.v);
    expect(after.catchUp).toBe(true);
    expect(after.v).toBeGreaterThan(first.v);
  });

  it('a disabled team member hears nothing of the team', async () => {
    const { a } = await setup('live-disabled');
    expect(await getActiveMemberGroupIds(a.user.id)).toContain(a.group.id);
    await sql`update group_members set status = 'disabled' where user_id = ${a.user.id} and group_id = ${a.group.id}`.execute(getDb());
    try {
      expect(await getActiveMemberGroupIds(a.user.id)).not.toContain(a.group.id);
    } finally {
      await sql`update group_members set status = 'active' where user_id = ${a.user.id} and group_id = ${a.group.id}`.execute(getDb());
    }
  });

  it("a caller's fourth open stream ends its oldest", () => {
    const ended: number[] = [];
    const releases = [0, 1, 2, 3].map((n) => registerStream('cap-user', () => ended.push(n)));
    expect(MAX_STREAMS_PER_USER).toBe(3);
    expect(ended).toEqual([0]);
    for (const r of releases) r?.();
  });

  it('a stream always ends before the route time limit', () => {
    process.env.SUVEREN_EVENTS_MAX_STREAM_S = '100000';
    try { expect(maxStreamSeconds()).toBe(280); } finally { delete process.env.SUVEREN_EVENTS_MAX_STREAM_S; }
  });

  it('ends itself after SUVEREN_EVENTS_MAX_STREAM_S', async () => {
    process.env.SUVEREN_LIVE_EVENTS = 'on';
    process.env.SUVEREN_EVENTS_MAX_STREAM_S = '10';
    try {
      const { a } = await setup('live-end');
      const res = await eventsGET(new NextRequest('http://localhost/api/events', { headers: { 'X-API-Key': a.apiKey } }));
      const reader = res.body!.getReader();
      const t0 = Date.now();
      let done = false;
      while (!done && Date.now() - t0 < 13_000) done = (await reader.read()).done;
      expect(done).toBe(true);
      expect(Date.now() - t0).toBeGreaterThanOrEqual(9_500);
    } finally {
      delete process.env.SUVEREN_EVENTS_MAX_STREAM_S;
    }
  }, 20_000);
});
