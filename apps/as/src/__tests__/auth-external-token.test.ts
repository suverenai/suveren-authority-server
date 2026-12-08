/**
 * AS-1 — the removed external-token auth path.
 *
 * `resolveAuth` once accepted an `x-github-token` header and minted a synthetic
 * user from the token's first 8 characters, validating the token with nobody.
 * Any string in that header therefore authenticated as a stable identity that
 * could attest and collect receipts.
 *
 * These tests pin the refusal, not a success: a request whose ONLY credential
 * is a provider token must be unauthenticated.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { resolveAuth, requireAuth, AuthError } from '../lib/auth';
import * as usersModule from '../lib/users';

function requestWith(headers: Record<string, string>): NextRequest {
  return new NextRequest('http://localhost/api/as/attest', { method: 'POST', headers });
}

describe('resolveAuth — external provider tokens are not identities', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('leaves a request bearing only x-github-token unauthenticated', async () => {
    const auth = await resolveAuth(requestWith({ 'x-github-token': 'ghp_deadbeefcafe0123' }));
    expect(auth).toBeNull();
  });

  it('does not derive a userId or DID from the token prefix', async () => {
    const auth = await resolveAuth(requestWith({ 'x-github-token': 'abcd1234efgh5678' }));
    // The old path returned userId `github:abcd1234` / did `did:github:abcd1234`.
    expect(auth).toBeNull();
    expect(JSON.stringify(auth)).not.toContain('abcd1234');
  });

  it('never consults the user store for a provider token (no lookup, no fallback)', async () => {
    const byApiKey = vi.spyOn(usersModule, 'getUserByApiKey');
    const byId = vi.spyOn(usersModule, 'getUserById');

    await resolveAuth(requestWith({ 'x-github-token': 'ghp_whatever' }));

    expect(byApiKey).not.toHaveBeenCalled();
    expect(byId).not.toHaveBeenCalled();
  });

  it('requireAuth throws AuthError when the only credential is a provider token', async () => {
    await expect(requireAuth(requestWith({ 'x-github-token': 'ghp_whatever' }))).rejects.toThrow(
      AuthError,
    );
  });

  it('an unknown api key still fails closed (no synthetic fallback identity)', async () => {
    vi.spyOn(usersModule, 'getUserByApiKey').mockResolvedValue(undefined);

    const auth = await resolveAuth(
      requestWith({ 'x-api-key': 'not-a-real-key', 'x-github-token': 'ghp_whatever' }),
    );
    expect(auth).toBeNull();
  });
});
