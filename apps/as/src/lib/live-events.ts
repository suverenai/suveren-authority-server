/**
 * Live events (0.46.1, DEC-107): one open stream per gateway instead of polling.
 *
 * Writes announce themselves in the database (migrations 035/036: a NOTIFY on channel `suveren_live` and one row per
 * key in the append-only `live_event_log`, in the writing transaction — only while live events are on, see
 * syncLiveEventsSetting; while off the triggers return at once and cost the write nothing). This module hands those announcements to the open streams of THIS server
 * process. Two modes, chosen by the server itself at first use — standard Postgres only, no hosting provider is
 * ever named or detected:
 *
 *   - "listen": one dedicated connection per process runs `LISTEN suveren_live`. Before trusting it, the server
 *     sends itself a NOTIFY over the ordinary pool and waits for it to arrive (a transaction pooler accepts LISTEN
 *     but never delivers, so only a delivered self-test counts). No query per stream at all.
 *   - "counter": when the self-test fails (or the listening connection drops), every open stream reads the log rows
 *     for its keys newer than the last one it saw, every 2 s (one indexed read), and sends an event per row.
 *
 * Settings (all optional, generic names):
 *   SUVEREN_LIVE_EVENTS=on          the server offers GET /api/events at all (off: 404, exactly as before)
 *   SUVEREN_DB_LISTEN_URL           a session-mode connection for LISTEN; unset → the main SUVEREN_DB_URL
 *   SUVEREN_EVENTS_MAX_STREAM_S     a stream ends itself after this many seconds (default 240) and the gateway
 *                                   reconnects at once — safe under any serverless time limit
 *   SUVEREN_EVENTS_MODE=counter     force the counter mode (tests, or an operator who knows LISTEN is unavailable)
 *
 * Events carry a kind and an id, never content: the gateway fetches that item the ordinary, authorised way.
 */

import { Client } from 'pg';
import { sql } from 'kysely';
import { buildPoolConfig, getDb, getPool } from './db';

export type LiveMode = 'listen' | 'counter';
export interface LiveEvent {
  /** proposal | mandates | devices | team | resync */
  t: string;
  /** The id of what changed (a proposal id, a mandate id), or null. */
  i: string | null;
}
type Handler = (event: LiveEvent) => void;

export const LIVE_CHANNEL = 'suveren_live';
export const COUNTER_POLL_MS = 2_000;
const SELFTEST_WAIT_MS = 3_000;
/** After a failed LISTEN self-test the next try waits 1 min, then 2, 4 … up to 30 min (reset by a success). */
const REDETECT_MIN_MS = 60_000;
const REDETECT_MAX_MS = 30 * 60_000;
/** Log rows only serve streams that are open now; older ones are pruned (at most once a minute per process). */
export const LOG_KEEP_S = 3_600;
const PRUNE_EVERY_MS = 60_000;
/** A late-committing write gets a log id below one already read; re-reading this window catches it. */
const LOOKBACK_S = 10;
/** The route's platform time limit (route segment config `maxDuration`); a stream always ends before it. */
export const ROUTE_MAX_DURATION_S = 300;
/** Open streams: per caller (a fourth ends the caller's oldest) and per server process (beyond: 503). */
export const MAX_STREAMS_PER_USER = 3;
export const MAX_STREAMS_PER_PROCESS = 500;

export function liveEventsEnabled(): boolean {
  return process.env.SUVEREN_LIVE_EVENTS === 'on';
}

export function maxStreamSeconds(): number {
  const n = Number(process.env.SUVEREN_EVENTS_MAX_STREAM_S);
  const v = Number.isFinite(n) && n >= 10 ? Math.floor(n) : 240;
  return Math.min(v, ROUTE_MAX_DURATION_S - 20);
}

/**
 * The database switch the triggers read (migration 036): set from SUVEREN_LIVE_EVENTS at server start. While it is
 * off the triggers return at once — no NOTIFY, no log row, no subtransaction — so a server that does not offer the
 * stream pays nothing on writes. Writes only when the value differs (no write per cold start).
 */
export async function syncLiveEventsSetting(): Promise<void> {
  if (!mayWriteLiveEventsSetting()) return;
  const on = liveEventsEnabled();
  await sql`update live_events_settings set enabled = ${on} where singleton and enabled is distinct from ${on}`.execute(getDb());
  // Switching off: what is in the log no longer serves anyone.
  if (!on) await sql`delete from live_event_log`.execute(getDb()).catch(() => {});
  else await pruneLog();
}

/**
 * Who may set the database switch. Several deployments can share one database (a preview build next to production),
 * and the one that cold-starts last must not flip the switch for the others. So the switch is written only by a
 * deployment that says what it is (SUVEREN_DEPLOYMENT): `production`, or a deployment with its own database
 * (`local`, `test`, `ci`, …). A `preview` deployment, and one that does not say, never writes it — it runs with
 * whatever the database's owner set.
 */
export function mayWriteLiveEventsSetting(): boolean {
  const d = (process.env.SUVEREN_DEPLOYMENT ?? '').trim().toLowerCase();
  return d !== '' && d !== 'preview';
}

interface ListenerState {
  mode: LiveMode | null;
  detecting: Promise<LiveMode> | null;
  client: Client | null;
  handlers: Map<string, Set<Handler>>;
  failedAt: number;
  failures: number;
  prunedAt: number;
  streams: Map<string, Array<() => void>>;
  streamCount: number;
}

const stateKey = Symbol.for('suveren-as-live-events');
function state(): ListenerState {
  const g = globalThis as Record<symbol, ListenerState | undefined>;
  if (!g[stateKey]) g[stateKey] = { mode: null, detecting: null, client: null, handlers: new Map(), failedAt: 0, failures: 0, prunedAt: 0, streams: new Map(), streamCount: 0 };
  return g[stateKey]!;
}

function dispatch(keys: string[], event: LiveEvent): void {
  const s = state();
  const seen = new Set<Handler>();
  for (const k of keys) {
    for (const h of s.handlers.get(k) ?? []) {
      if (seen.has(h)) continue;
      seen.add(h);
      try { h(event); } catch { /* one stream's failure must not stop the others */ }
    }
  }
}

function parseNotice(payload: string | undefined): { keys: string[]; event: LiveEvent } | null {
  if (!payload) return null;
  try {
    const p = JSON.parse(payload) as { k?: unknown; t?: unknown; i?: unknown; selftest?: unknown };
    if (!Array.isArray(p.k) || typeof p.t !== 'string') return null;
    const keys = p.k.filter((x): x is string => typeof x === 'string');
    return { keys, event: { t: p.t, i: typeof p.i === 'string' ? p.i : null } };
  } catch {
    return null;
  }
}

async function detect(): Promise<LiveMode> {
  const s = state();
  if (process.env.SUVEREN_EVENTS_MODE === 'counter') return 'counter';
  const url = process.env.SUVEREN_DB_LISTEN_URL || process.env.SUVEREN_DB_URL;
  if (!url) return 'counter';
  const client = new Client(buildPoolConfig(url));
  const nonce = `selftest-${Math.random().toString(36).slice(2)}`;
  try {
    await client.connect();
    const arrived = new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), SELFTEST_WAIT_MS);
      client.on('notification', (msg) => {
        if (msg.channel === LIVE_CHANNEL && msg.payload === JSON.stringify({ selftest: nonce })) {
          clearTimeout(timer);
          resolve(true);
        }
      });
    });
    await client.query(`LISTEN ${LIVE_CHANNEL}`);
    // Sent over the ORDINARY pool, as every real write is: proves the path writes take, not just this connection.
    await getPool().query('select pg_notify($1, $2)', [LIVE_CHANNEL, JSON.stringify({ selftest: nonce })]);
    if (!(await arrived)) throw new Error('LISTEN accepted but the self-test notice never arrived');
    client.on('notification', (msg) => {
      if (msg.channel !== LIVE_CHANNEL) return;
      const n = parseNotice(msg.payload);
      if (n) dispatch(n.keys, n.event);
    });
    const lost = () => {
      if (s.client !== client) return;
      s.client = null;
      s.mode = 'counter';
      s.failedAt = Date.now();
      console.warn('[AS] live events: the listening connection ended — open streams fall back to the counter');
      client.end().catch(() => {});
    };
    client.on('error', lost);
    client.on('end', lost);
    s.client = client;
    s.failures = 0;
    console.log('[AS] live events: listen mode (Postgres LISTEN/NOTIFY)');
    return 'listen';
  } catch (err) {
    client.end().catch(() => {});
    s.failedAt = Date.now();
    s.failures += 1;
    console.log(`[AS] live events: counter mode (${err instanceof Error ? err.message : String(err)})`);
    return 'counter';
  }
}

/** The mode this process runs in, detecting it on first use (and again a minute after the listener was lost). */
export async function liveMode(): Promise<LiveMode> {
  const s = state();
  const wait = Math.min(REDETECT_MAX_MS, REDETECT_MIN_MS * 2 ** Math.max(0, s.failures - 1));
  const stale = s.mode === 'counter' && !s.client && s.failedAt > 0 && Date.now() - s.failedAt > wait
    && process.env.SUVEREN_EVENTS_MODE !== 'counter';
  if (s.mode && !stale) return s.mode;
  if (!s.detecting) {
    s.detecting = detect().then((m) => { s.mode = m; return m; }).finally(() => { s.detecting = null; });
  }
  return s.detecting;
}

/** Subscribe a handler to keys (listen mode). Returns the unsubscribe. */
export function subscribe(keys: string[], handler: Handler): () => void {
  const s = state();
  for (const k of keys) {
    let set = s.handlers.get(k);
    if (!set) { set = new Set(); s.handlers.set(k, set); }
    set.add(handler);
  }
  return () => {
    for (const k of keys) {
      const set = s.handlers.get(k);
      if (!set) continue;
      set.delete(handler);
      if (set.size === 0) s.handlers.delete(k);
    }
  };
}

interface LogRow { id: number; key: string; type: string; item: string | null; at: number }

/** Counter mode: the log rows for some keys newer than `afterId` (and the last LOOKBACK_S seconds). One indexed read. */
export async function readLog(keys: string[], afterId: number): Promise<LogRow[]> {
  if (keys.length === 0) return [];
  const since = Math.floor(Date.now() / 1000) - LOOKBACK_S;
  const { rows } = await sql<{ id: string; key: string; type: string; item: string | null; at: string }>`
    select id, key, type, item, at from live_event_log
    where key = any(${keys}) and (id > ${afterId} or at >= ${since})
    order by id limit 200
  `.execute(getDb());
  return rows.map((r) => ({ id: Number(r.id), key: r.key, type: r.type, item: r.item, at: Number(r.at) }));
}

/**
 * The caller's version: the newest log id for any of its keys (0 when none). Every announced write raises it. A gateway
 * that reconnects with the version it last saw is told whether anything changed in between (`catchUp`), so a planned
 * reconnect costs it no re-reading when nothing happened. One index probe per key.
 */
export async function versionOf(keys: string[]): Promise<number> {
  if (keys.length === 0) return 0;
  const { rows } = await sql<{ v: string | null }>`
    select max((select max(id) from live_event_log l where l.key = k)) as v from unnest(${keys}::text[]) as k
  `.execute(getDb());
  return Number(rows[0]?.v ?? 0);
}

/** Drop log rows older than LOG_KEEP_S, at most once a minute per process. Never throws. */
export async function pruneLog(now: number = Date.now()): Promise<void> {
  const s = state();
  if (now - s.prunedAt < PRUNE_EVERY_MS) return;
  s.prunedAt = now;
  await sql`delete from live_event_log where at < ${Math.floor(now / 1000) - LOG_KEEP_S}`.execute(getDb()).catch(() => {});
}

/**
 * Register an open stream for a caller. Returns null when this process is full (the route answers 503); otherwise
 * the release function. A caller's fourth stream ends its oldest (a reconnect overlapping its predecessor wins).
 */
export function registerStream(userId: string, end: () => void): (() => void) | null {
  const s = state();
  if (s.streamCount >= MAX_STREAMS_PER_PROCESS) return null;
  const list = s.streams.get(userId) ?? [];
  while (list.length >= MAX_STREAMS_PER_USER) {
    const oldest = list.shift();
    try { oldest?.(); } catch { /* already ended */ }
  }
  list.push(end);
  s.streams.set(userId, list);
  s.streamCount += 1;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    s.streamCount = Math.max(0, s.streamCount - 1);
    const l = s.streams.get(userId);
    if (!l) return;
    const i = l.indexOf(end);
    if (i >= 0) l.splice(i, 1);
    if (l.length === 0) s.streams.delete(userId);
  };
}

/**
 * Watch some keys, calling `onEvent` for every change, in whichever mode this process runs. Returns a stop function.
 * In counter mode more than 20 new rows in one read report a single `resync` (the gateway re-reads everything once).
 */
export async function watch(keys: string[], onEvent: Handler): Promise<{ mode: LiveMode; stop: () => void }> {
  const mode = await liveMode();
  if (mode === 'listen') {
    let fallback: { stop: () => void } | null = null;
    const unsub = subscribe(keys, onEvent);
    // If the listener is lost while this stream is open, continue on the log for the rest of the stream.
    const check = setInterval(() => {
      if (state().client || fallback) return;
      unsub();
      void watchLog(keys, onEvent).then((f) => { fallback = f; });
    }, COUNTER_POLL_MS);
    return { mode, stop: () => { clearInterval(check); unsub(); fallback?.stop(); } };
  }
  const f = await watchLog(keys, onEvent);
  return { mode, stop: f.stop };
}

async function watchLog(keys: string[], onEvent: Handler): Promise<{ stop: () => void }> {
  let last = await versionOf(keys).catch(() => 0);
  const seen = new Set<number>();
  // What is already in the lookback window at the start is part of the version the caller got, not news.
  for (const r of await readLog(keys, last).catch(() => [] as LogRow[])) if (r.id <= last) seen.add(r.id);
  let stopped = false;
  let busy = false;
  const timer = setInterval(() => {
    if (stopped || busy) return;
    busy = true;
    void readLog(keys, last)
      .then((rows) => {
        // Rows above `last`, plus late commits inside the lookback window that were not seen yet.
        const news = rows.filter((r) => !seen.has(r.id));
        for (const r of news) seen.add(r.id);
        if (seen.size > 5_000) seen.clear();
        for (const r of rows) last = Math.max(last, r.id);
        // One event per item (several keys of one write share an item); a burst becomes one resync.
        const items = new Map<string, LiveEvent>();
        for (const r of news) items.set(`${r.type}:${r.item ?? ''}`, { t: r.type, i: r.item });
        if (items.size > 20) onEvent({ t: 'resync', i: null });
        else for (const e of items.values()) onEvent(e);
      })
      .catch(() => { /* a failed read is retried on the next tick */ })
      .finally(() => { busy = false; });
  }, COUNTER_POLL_MS);
  return { stop: () => { stopped = true; clearInterval(timer); } };
}

/** For tests: forget the detected mode and close the listener. */
export async function _resetLiveEventsForTests(): Promise<void> {
  const s = state();
  const c = s.client;
  s.client = null;
  s.mode = null;
  s.detecting = null;
  s.failedAt = 0;
  s.failures = 0;
  s.prunedAt = 0;
  s.streams.clear();
  s.streamCount = 0;
  s.handlers.clear();
  if (c) await c.end().catch(() => {});
}
