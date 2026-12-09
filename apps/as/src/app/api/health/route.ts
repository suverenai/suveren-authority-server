import { NextResponse } from 'next/server';
import { pingStore } from '@/lib/db';
import { getPublicKeyHex } from '@/lib/keys';
import { validateConfig } from '@/lib/config';
import { version } from '../../../../package.json';

/**
 * doc/self-hosted-as.md §6: "/api/health (DB reachable, key loaded,
 * migrations current)". `store` below is a live `SELECT 1` against Postgres
 * (lib/db.ts's pingStore) — migrations themselves run at server start
 * (ensureInit → runMigrations, lib/db.ts), under an advisory lock, before
 * any request is served, so "reachable" here already implies "current".
 * 503 if any check fails, so a container orchestrator's healthcheck (item
 * 9's Dockerfile HEALTHCHECK) can act on it.
 *
 * Deliberately unauthenticated (an install needs to probe this before any
 * admin exists) and deliberately reveals nothing beyond pass/fail booleans
 * and the released version (apps/as/package.json, tagged vX.Y.Z on release;
 * decided 2026-12-09 so operators and gateways can say which AS they run) —
 * no key material, no connection strings, no env values.
 *
 * Dynamic for the same reason this route already was: prerendered at build
 * time, this reported the timestamp (and, now, the checks) of the *build*
 * rather than of the running server.
 */
export const dynamic = 'force-dynamic';

async function checkStore(): Promise<boolean> {
  try {
    return await pingStore();
  } catch {
    return false;
  }
}

async function checkSigningKey(): Promise<boolean> {
  try {
    await getPublicKeyHex();
    return true;
  } catch {
    return false;
  }
}

function checkConfig(): boolean {
  try {
    validateConfig();
    return true;
  } catch {
    return false;
  }
}

/**
 * Self-hosted image only: which gateway source the phone app in the image was built from (the Dockerfile's
 * GATEWAY_REF / GATEWAY_SHA, baked in as environment). Hosted has no app baked in, so the key is absent and
 * the answer keeps exactly its old shape (gateways read this route).
 */
function approveApp(): { ref: string; sha: string } | null {
  const sha = process.env.SUVEREN_APPROVE_APP_SHA;
  if (!sha) return null;
  return { ref: process.env.SUVEREN_APPROVE_APP_REF || sha, sha };
}

export async function GET() {
  const [store, signingKey] = await Promise.all([checkStore(), checkSigningKey()]);
  const config = checkConfig();

  const checks = { store, signingKey, config };
  const healthy = store && signingKey && config;

  const app = approveApp();
  return NextResponse.json(
    { status: healthy ? 'ok' : 'error', version, ...(app ? { approve_app: app } : {}), checks, timestamp: new Date().toISOString() },
    { status: healthy ? 200 : 503 },
  );
}
