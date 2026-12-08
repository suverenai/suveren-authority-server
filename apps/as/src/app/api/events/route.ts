/**
 * GET /api/events — the gateway's live connection (0.46.1, DEC-107). Server-Sent Events, plain HTTP.
 *
 * The gateway opens it with its ordinary session and keeps it open; the server sends an event the moment something
 * the caller can see changes (a proposal, a mandate, a device, a team), and the gateway then fetches that item the
 * ordinary way. Events carry a kind and an id, never content.
 *
 * Off unless SUVEREN_LIVE_EVENTS=on: then 404, exactly as before, and gateways keep polling. The stream ends itself
 * after SUVEREN_EVENTS_MAX_STREAM_S seconds (default 240) — the gateway reconnects at once and reads once to catch up —
 * so it behaves the same on serverless hosting and on a long-running Node server. See lib/live-events.ts.
 *
 * Frames:
 *   event: hello   data: {"mode":"listen"|"counter","maxStreamS":240,"v":<n>,"catchUp":<bool>}   (first frame)
 *   event: change  data: {"t":"proposal"|"mandates"|"devices"|"team"|"resync","i":"<id>"|null,"v":<n>}
 *   :ka                                                                  (keepalive comment every 20 s)
 *
 * `v` is the caller's version (lib/live-events.ts versionOf). A client that reconnects with `?since=<v>` (the last
 * `v` it saw) gets `catchUp: false` when nothing changed in between — a planned reconnect then costs it nothing.
 */
import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { getActiveMemberGroupIds } from '@/lib/groups-store';
import { liveEventsEnabled, maxStreamSeconds, watch, versionOf, pruneLog, registerStream, type LiveEvent } from '@/lib/live-events';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';
// Next.js route segment config (any Next.js host): the platform may keep this response open this long; the stream
// ends itself earlier (maxStreamSeconds is capped below it). Must be a literal — equals ROUTE_MAX_DURATION_S.
export const maxDuration = 300;

const KEEPALIVE_MS = 20_000;
const KINDS = new Set(['proposal', 'mandates', 'devices', 'team', 'resync']);

export async function GET(request: NextRequest) {
  if (!liveEventsEnabled()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  let userId: string;
  try {
    userId = (await requireAuth(request)).userId;
  } catch (err) {
    if (err instanceof AuthError) return authErrorOr401(err);
    throw err;
  }

  // What this caller may hear about: their own user key and every group they are an ACTIVE member of (a personal
  // workspace is a group too; a disabled member hears nothing of the team). Membership changes reach a stream at its
  // next reconnect, at most maxStreamS later.
  const groupIds = await getActiveMemberGroupIds(userId);
  const keys = [`user:${userId}`, ...groupIds.map((id) => `group:${id}`)];
  const maxS = maxStreamSeconds();
  const sinceRaw = new URL(request.url).searchParams.get('since');
  const since = sinceRaw !== null && /^\d{1,15}$/.test(sinceRaw) ? Number(sinceRaw) : null;
  const enc = new TextEncoder();

  void pruneLog();
  let cleanup: (() => void) | null = null;
  let endStream: () => void = () => {};
  const release = registerStream(userId, () => endStream());
  if (!release) return NextResponse.json({ error: 'Too many open streams on this server; try again shortly.' }, { status: 503, headers: { 'Retry-After': '30' } });
  const body = new ReadableStream<Uint8Array>({
    async start(controller) {
      let closed = false;
      const send = (text: string) => {
        if (closed) return;
        try { controller.enqueue(enc.encode(text)); } catch { closed = true; }
      };
      const end = () => {
        if (closed) return;
        closed = true;
        release();
        cleanup?.();
        try { controller.close(); } catch { /* already closed */ }
      };
      // Events go out in order, each with the caller's version read after it (one indexed read per event).
      let chain: Promise<void> = Promise.resolve();
      const onEvent = (e: LiveEvent) => {
        if (!KINDS.has(e.t)) return;
        chain = chain.then(async () => {
          const v = await versionOf(keys).catch(() => null);
          send(`event: change\ndata: ${JSON.stringify({ t: e.t, i: typeof e.i === 'string' ? e.i : null, ...(v !== null ? { v } : {}) })}\n\n`);
        });
      };
      endStream = end;
      const w = await watch(keys, onEvent);
      const keepalive = setInterval(() => send(':ka\n\n'), KEEPALIVE_MS);
      const limit = setTimeout(end, maxS * 1000);
      cleanup = () => { clearInterval(keepalive); clearTimeout(limit); w.stop(); };
      // The version is read AFTER the watch started, so a change between the two is never lost: it is either in `v`
      // (and catchUp says so) or arrives as an event.
      const v = await versionOf(keys).catch(() => null);
      const catchUp = since === null || v === null || v !== since;
      send(`retry: 1000\nevent: hello\ndata: ${JSON.stringify({ mode: w.mode, maxStreamS: maxS, v, catchUp })}\n\n`);
      request.signal.addEventListener('abort', end);
    },
    cancel() {
      release();
      cleanup?.();
    },
  });

  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    },
  });
}
