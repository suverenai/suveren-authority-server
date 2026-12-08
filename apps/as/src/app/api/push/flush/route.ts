import { NextRequest, NextResponse } from 'next/server';
import { timingSafeEqual } from 'node:crypto';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { flushHeldNotifications } from '@/lib/device-keys/push';
import { liveEventsEnabled, pruneLog } from '@/lib/live-events';

/**
 * Sends the notifications held after a failed send (a push service answered 5xx/429 or was unreachable, twice) for
 * people under the hourly cap → 200 `{ sent }`. Every waiting proposal notifies at once (owner decision 2026-12-01),
 * so nothing is held for grouping any more; held ids otherwise go out with the person's next notification. No
 * scheduler calls this route (a cron wakes the database on every run): it is a manual, secret-protected route. A
 * submission never sends other people's held notifications.
 *
 * - `POST` with `Authorization: Bearer <SUVEREN_PUSH_FLUSH_SECRET>`.
 * - `GET` with `Authorization: Bearer <CRON_SECRET>`.
 *
 * TODO: the live-event log prune below used to run on the cron's every-run schedule; with no cron it no longer runs
 * periodically. Live events are off today; give the prune its own trigger before they are switched on.
 *
 * A secret shorter than 32 characters counts as unset. Without its secret a method answers 404, as with the switch
 * off; a wrong secret is 401. Compared in constant time.
 */
export const dynamic = 'force-dynamic';

function bearerMatches(request: NextRequest, secret: string | undefined): 'absent' | 'ok' | 'wrong' {
  if (!secret || secret.length < 32) return 'absent';
  const got = Buffer.from(request.headers.get('authorization') ?? '');
  const want = Buffer.from(`Bearer ${secret}`);
  return got.length === want.length && timingSafeEqual(got, want) ? 'ok' : 'wrong';
}

async function flush(request: NextRequest, secret: string | undefined) {
  // The live-event log is pruned here too (at most once a minute per process), so it cannot grow while no stream is
  // open. Independent of the device-keys switch and of the secret: it only deletes rows older than an hour.
  if (liveEventsEnabled()) {
    try { await ensureInit(); await pruneLog(); } catch { /* the next run tries again */ }
  }
  if (!deviceKeysEnabled()) return deviceKeysOff();
  const m = bearerMatches(request, secret);
  if (m === 'absent') return deviceKeysOff();
  if (m === 'wrong') return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  await ensureInit();
  return NextResponse.json({ sent: await flushHeldNotifications() });
}

export async function POST(request: NextRequest) {
  return flush(request, process.env.SUVEREN_PUSH_FLUSH_SECRET);
}

export async function GET(request: NextRequest) {
  return flush(request, process.env.CRON_SECRET);
}
