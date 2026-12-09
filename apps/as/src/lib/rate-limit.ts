/**
 * Fixed-window per-caller rate limiting for PUBLIC endpoints.
 * Postgres (`rate_limit_buckets` table). See docs/data-model.md.
 *
 * Public receipt surfaces are unauthenticated by necessity — the person holding
 * a delivered message or a released artifact has no API key, and requiring one
 * would defeat the point. That makes volume the only remaining control.
 */

import { sql } from 'kysely';
import { getDb } from './db';
import { selfHostedTrustedProxies } from './config';
import { maybeSweepExpired } from './housekeeping';

/** Public ticket lookup (/r/:id and its API), per caller: generous for a person, tight for bulk probing. */
export const PUBLIC_RECEIPT_LIMIT = 60;
export const PUBLIC_RECEIPT_WINDOW_SECONDS = 60;

export interface RateLimitResult {
  ok: boolean;
  /** Seconds until the window resets — surfaced as Retry-After. */
  retryAfter: number;
}

/**
 * Count one request against `key`. Returns `ok:false` once `limit` is exceeded
 * within `windowSeconds`.
 *
 * Fails OPEN on a storage error. A rate limiter that takes the endpoint down
 * when Postgres hiccups converts a throttling problem into an outage, and this
 * endpoint's job is to let honest people verify things.
 */
export async function rateLimit(key: string, limit: number, windowSeconds: number): Promise<RateLimitResult> {
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const bucket = Math.floor(nowSec / windowSeconds);
    const resetAt = (bucket + 1) * windowSeconds;
    const expiresAt = resetAt + windowSeconds; // retained one extra window for cleanup slack

    const { rows } = await sql<{ count: number }>`
      insert into rate_limit_buckets (key, bucket, count, expires_at)
      values (${key}, ${bucket}, 1, ${expiresAt})
      on conflict (key, bucket) do update set count = rate_limit_buckets.count + 1
      returning count
    `.execute(getDb());

    const count = rows[0]?.count ?? 1;
    // Expired rows hold caller IPs: the lazy sweep deletes them (lib/housekeeping.ts). Never fails the call.
    await maybeSweepExpired();
    return {
      ok: count <= limit,
      retryAfter: Math.max(1, resetAt - nowSec),
    };
  } catch {
    return { ok: true, retryAfter: 0 };
  }
}

/**
 * How many were counted for `key` in the current window, WITHOUT counting one. For callers that
 * count only some outcomes (failures) and refuse once the count is over the limit.
 * Fails open (0) on a storage error, like `rateLimit`.
 */
export async function rateLimitCount(key: string, windowSeconds: number): Promise<{ count: number; retryAfter: number }> {
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const bucket = Math.floor(nowSec / windowSeconds);
    const { rows } = await sql<{ count: number }>`select count from rate_limit_buckets where key = ${key} and bucket = ${bucket}`.execute(getDb());
    return { count: rows[0]?.count ?? 0, retryAfter: Math.max(1, (bucket + 1) * windowSeconds - nowSec) };
  } catch {
    return { count: 0, retryAfter: 0 };
  }
}

/**
 * Best-effort caller identity for throttling. Hosted: the first hop in `x-forwarded-for`, else
 * `x-real-ip`, else a shared bucket (Vercel sets them). Self-hosted: see selfHostedTrustedProxies().
 */
export function callerKey(request: Request): string {
  if (process.env.SUVEREN_EDITION === 'self-hosted') {
    // A client can send these headers itself. Only the entries our own proxies appended (the right end)
    // are believed; never the leftmost. No proxy, a missing/short header or a bad setting: one shared bucket
    // (throttling stays on, spoofing gains nothing).
    const hops = selfHostedTrustedProxies();
    if (!hops) return 'unknown';
    const parts = (request.headers.get('x-forwarded-for') ?? '').split(',').map((p) => p.trim());
    const entry = parts.length >= hops ? parts[parts.length - hops] : '';
    return entry || 'unknown';
  }
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) return forwarded.split(',')[0].trim();
  return request.headers.get('x-real-ip') ?? 'unknown';
}
