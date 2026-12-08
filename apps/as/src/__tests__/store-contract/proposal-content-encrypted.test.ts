/**
 * PE1 — proposals encrypted end to end (temp/briefs/pe1-encryption-brief.md).
 *
 * The AS must not be able to read what an action contains: `toolArgs`
 * (including `_imagePreview`) and the change-needed note are encrypted by
 * the gateway before they reach here; `executionContext`, tool name, ids,
 * timestamps and the content FINGERPRINT (`sha256:<hex>` over hap-core's JCS
 * of the plaintext) stay readable, because the AS enforces bounds against
 * them and matches content by hash, never by reading it.
 *
 * Covers:
 *   - a new encrypted proposal row holds no readable content (tool_args is
 *     actually NULL at the Postgres row, not just absent from the API shape)
 *   - a legacy (plaintext tool_args) create still works end to end, and is
 *     fingerprinted identically to an encrypted row
 *   - POST /api/as/ticket's review-mode content match is by FINGERPRINT,
 *     refuses a mismatch with a code and no content echoed, for both an
 *     encrypted proposal (proposal_content_hash) and a legacy one (toolArgs)
 *   - a decision (resolve/approve/reject) with a wrong content_hash is
 *     refused (409 CONTENT_MISMATCH) before any state change
 *   - SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1 refuses a plaintext create, and
 *     refuses `content` sent alongside readable `tool_args`
 *   - a change-needed note may be `note_encrypted` instead of `note` (G5),
 *     round-trips through storage and the decision response unchanged
 *   - the PE8 cleanup script: counts-only dry run, strips plaintext from
 *     terminal (executed|rejected) proposals only, leaves content_hash and
 *     encrypted rows untouched, and is idempotent
 */
import { createHash } from 'crypto';
import { describe, it, expect, afterEach } from 'vitest';
import { canonicalize } from '@humanagencyp/hap-core';
import {
  newActor,
  newProfile,
  grant,
  propose,
  resolve,
  approve,
  reject,
  ticket,
  code,
  uid,
  type Actor,
} from './harness';
import { getProposal, createProposal, updateProposal, type Proposal } from '../../lib/proposal-store';
import { computeToolArgsContentHash, type ProposalContent } from '../../lib/proposal-content';
import { mintAuthorizationId } from '../../lib/authz-store';
import { getDb } from '../../lib/db';
import { sql } from 'kysely';
import { runPe8Cleanup } from '../../../scripts/pe8-strip-proposal-plaintext';

function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

/** A shape-valid `content` envelope. `plaintext`, if given, makes `hash`
 * the REAL fingerprint of that object (so a ticket request can legitimately
 * match it) — tests that want a mismatch pass a different plaintext. */
function validContent(recipientUserId: string, plaintext: Record<string, unknown> = { amount: 5 }): ProposalContent {
  return {
    v: 1,
    alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM',
    ciphertext: Buffer.from('iv-and-ciphertext-bytes-opaque-to-the-as').toString('base64'),
    keys: { [recipientUserId]: { ct: Buffer.from('sealed-content-key').toString('base64'), enc: Buffer.from('ephemeral-pub').toString('base64') } },
    hash: `sha256:${sha256Hex(canonicalize(plaintext))}`,
  };
}

async function reviewGrant() {
  const alice = await newActor('alice');
  // C0: a ticketed action type must be governed by something in the profile.
  const profile = await newProfile(alice.user.id, { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
  const authorizationId = await grant(alice, profile, { bounds: {}, commitmentMode: 'review' });
  return { alice, profile, authorizationId };
}

const status = async (id: string) => (await getProposal(id))?.status;

// ─── Store level: content round-trips, readable only for legacy rows ─────────

describe('proposal-store: encrypted content holds no readable tool_args', () => {
  it('createProposal with toolArgs: null + content stores nothing readable; the raw row has tool_args = NULL', async () => {
    const content = validContent('alice-uid', { to: 'acme', amount: 500 });
    const p = await createProposal({
      authorizationId: mintAuthorizationId(),
      profileId: 'community/u/p',
      path: 'community/u/p',
      pendingDomains: ['owner'],
      tool: 'pay__charge',
      toolArgs: null,
      content,
      contentHash: content.hash,
      executionContext: { amount: 500 },
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });

    expect(p.toolArgs).toBeNull();
    expect(p.content).toEqual(content);
    expect(p.contentHash).toBe(content.hash);

    // Verify the ACTUAL persisted row, not just this function's own mapping.
    const { rows } = await sql<{ tool_args: unknown; content_ciphertext: string | null; content_hash: string | null }>`
      select tool_args, content_ciphertext, content_hash from proposals where id = ${p.id}
    `.execute(getDb());
    expect(rows[0].tool_args).toBeNull();
    expect(rows[0].content_ciphertext).toBe(content.ciphertext);
    expect(rows[0].content_hash).toBe(content.hash);
  });

  it('a legacy create (toolArgs, no content) is fingerprinted with the same JCS hash a verifier would compute', async () => {
    const toolArgs = { to: 'bob', amount: 42 };
    const p = await createProposal({
      authorizationId: mintAuthorizationId(),
      profileId: 'community/u/p',
      path: 'community/u/p',
      pendingDomains: ['owner'],
      tool: 'pay__charge',
      toolArgs,
      content: null,
      executionContext: { amount: 42 },
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });

    expect(p.content).toBeNull();
    expect(p.toolArgs).toEqual(toolArgs);
    expect(p.contentHash).toBe(computeToolArgsContentHash(toolArgs));
    expect(p.contentHash).toBe(`sha256:${sha256Hex(canonicalize(toolArgs))}`);
  });

  it('a pre-PE1 row (content_hash never written) is fingerprinted identically on read, not left null', async () => {
    const toolArgs = { to: 'carol', amount: 7 };
    const p = await createProposal({
      authorizationId: mintAuthorizationId(),
      profileId: 'community/u/p',
      path: 'community/u/p',
      pendingDomains: ['owner'],
      tool: 'pay__charge',
      toolArgs,
      content: null,
      contentHash: 'sha256:' + '0'.repeat(64), // written, then blanked below to simulate a pre-PE1 row
      executionContext: {},
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    await sql`update proposals set content_hash = null where id = ${p.id}`.execute(getDb());

    const reread = await getProposal(p.id);
    expect(reread?.contentHash).toBe(computeToolArgsContentHash(toolArgs));
  });
});

// ─── Route level: POST /api/proposals ─────────────────────────────────────────

describe('POST /api/proposals — content vs legacy tool_args', () => {
  it('an encrypted create: the response and every re-read carry `content`, never `toolArgs`', async () => {
    const g = await reviewGrant();
    const content = validContent(g.alice.user.id);
    const r = await propose(g.alice, g.authorizationId, g.profile, { content, tool_args: undefined, execution_context: { amount: 5 } });
    expect(r.status).toBe(201);
    expect(r.body.proposal.toolArgs).toBeNull();
    expect(r.body.proposal.content).toMatchObject({ ciphertext: content.ciphertext, hash: content.hash });
    expect(r.body.proposal.contentHash).toBe(content.hash);

    const reread = await getProposal(r.body.proposal.id as string);
    expect(reread?.toolArgs).toBeNull();
    expect(reread?.content?.hash).toBe(content.hash);
  });

  it('a legacy create (no content) still works: toolArgs round-trips, contentHash is always present', async () => {
    const g = await reviewGrant();
    const r = await propose(g.alice, g.authorizationId, g.profile);
    expect(r.status).toBe(201);
    expect(r.body.proposal.content).toBeNull();
    expect(r.body.proposal.toolArgs).toEqual({ amount: 5 });
    expect(r.body.proposal.contentHash).toBe(computeToolArgsContentHash({ amount: 5 }));
  });

  it('REFUSES malformed content (bad alg) — 400 MALFORMED_PROPOSAL_CONTENT', async () => {
    const g = await reviewGrant();
    const content = { ...validContent(g.alice.user.id), alg: 'rot13' };
    const r = await propose(g.alice, g.authorizationId, g.profile, { content, tool_args: undefined });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('MALFORMED_PROPOSAL_CONTENT');
  });

  it('REFUSES content with more than 50 recipients — 400 MALFORMED_PROPOSAL_CONTENT', async () => {
    const g = await reviewGrant();
    const content = validContent(g.alice.user.id);
    const keys: Record<string, { ct: string; enc: string }> = {};
    for (let i = 0; i < 51; i++) keys[`u${i}`] = { ct: 'x', enc: 'y' };
    const r = await propose(g.alice, g.authorizationId, g.profile, { content: { ...content, keys }, tool_args: undefined });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('MALFORMED_PROPOSAL_CONTENT');
  });

  describe('SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1', () => {
    const PREV = process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED;
    afterEach(() => {
      if (PREV === undefined) delete process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED;
      else process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED = PREV;
    });

    it('REFUSES a plaintext create — 400 CONTENT_NOT_ENCRYPTED', async () => {
      process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED = '1';
      const g = await reviewGrant();
      const r = await propose(g.alice, g.authorizationId, g.profile);
      expect(r.status).toBe(400);
      expect(r.body.code).toBe('CONTENT_NOT_ENCRYPTED');
    });

    it('REFUSES `content` sent alongside readable `tool_args` — 400 CONTENT_NOT_ENCRYPTED', async () => {
      process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED = '1';
      const g = await reviewGrant();
      const content = validContent(g.alice.user.id);
      const r = await propose(g.alice, g.authorizationId, g.profile, { content });
      expect(r.status).toBe(400);
      expect(r.body.code).toBe('CONTENT_NOT_ENCRYPTED');
    });

    it('a fully encrypted create still succeeds', async () => {
      process.env.SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED = '1';
      const g = await reviewGrant();
      const content = validContent(g.alice.user.id);
      const r = await propose(g.alice, g.authorizationId, g.profile, { content, tool_args: undefined });
      expect(r.status).toBe(201);
      expect(r.body.proposal.toolArgs).toBeNull();
    });
  });
});

// ─── POST /api/as/ticket — content match by fingerprint, no echo ─────────────

describe('POST /api/as/ticket — review-mode content match by fingerprint (PE1)', () => {
  it('an encrypted proposal: matching proposal_content_hash executes; the AS was never shown the plaintext', async () => {
    const g = await reviewGrant();
    const content = validContent(g.alice.user.id, { amount: 5 });
    const created = await propose(g.alice, g.authorizationId, g.profile, { content, tool_args: undefined, execution_context: { amount: 5 } });
    await resolve(g.alice, created.body.proposal.id, 'commit');

    const r = await ticket(g.alice, {
      authorizationId: g.authorizationId,
      profile: g.profile,
      proposalId: created.body.proposal.id,
      idempotencyKey: null,
      executionContext: { amount: 5 },
      proposalContentHash: content.hash,
    });
    expect(r.status).toBe(201);
    expect(await status(created.body.proposal.id)).toBe('executed');
  });

  it('an encrypted proposal: a WRONG proposal_content_hash is refused (409 CONTENT_MISMATCH), nothing echoed, nothing executed', async () => {
    const g = await reviewGrant();
    const content = validContent(g.alice.user.id, { amount: 5 });
    const created = await propose(g.alice, g.authorizationId, g.profile, { content, tool_args: undefined, execution_context: { amount: 5 } });
    await resolve(g.alice, created.body.proposal.id, 'commit');

    const wrongHash = `sha256:${sha256Hex('not the approved content')}`;
    const r = await ticket(g.alice, {
      authorizationId: g.authorizationId,
      profile: g.profile,
      proposalId: created.body.proposal.id,
      idempotencyKey: null,
      executionContext: { amount: 5 },
      proposalContentHash: wrongHash,
    });
    expect(r.status).not.toBe(201);
    expect(code(r)).toBe('CONTENT_MISMATCH');
    expect(JSON.stringify(r.body)).not.toContain(content.ciphertext);
    expect(await status(created.body.proposal.id)).toBe('committed'); // not executed
  });

  it('a legacy proposal: toolArgs fingerprinted and compared identically to an encrypted row', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile); // tool_args: { amount: 5 } (harness default)
    await resolve(g.alice, created.body.proposal.id, 'commit');

    const r = await ticket(g.alice, {
      authorizationId: g.authorizationId,
      profile: g.profile,
      proposalId: created.body.proposal.id,
      idempotencyKey: null,
      executionContext: { amount: 5 },
      toolArgs: { amount: 5 },
    });
    expect(r.status).toBe(201);
  });

  it('a review-mode ticket request naming neither proposal_content_hash nor toolArgs is malformed (fail-closed)', async () => {
    const g = await reviewGrant();
    const content = validContent(g.alice.user.id, { amount: 5 });
    const created = await propose(g.alice, g.authorizationId, g.profile, { content, tool_args: undefined, execution_context: { amount: 5 } });
    await resolve(g.alice, created.body.proposal.id, 'commit');

    const r = await ticket(g.alice, {
      authorizationId: g.authorizationId,
      profile: g.profile,
      proposalId: created.body.proposal.id,
      idempotencyKey: null,
      executionContext: { amount: 5 },
    });
    expect(r.status).not.toBe(201);
    expect(code(r)).toBe('MALFORMED_TICKET_REQUEST');
    expect(await status(created.body.proposal.id)).toBe('committed');
  });
});

// ─── Decision routes: content_hash mismatch refused before any state change ──

describe('resolve/approve/reject: a wrong content_hash is refused (409 CONTENT_MISMATCH)', () => {
  it('resolve commit with a wrong content_hash: refused, proposal stays pending', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', { content_hash: 'sha256:' + 'f'.repeat(64) });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('CONTENT_MISMATCH');
    expect(await status(created.body.proposal.id)).toBe('pending');
  });

  it('resolve reject with a wrong content_hash: refused, proposal stays pending', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'reject', 'owner', { content_hash: 'sha256:' + 'f'.repeat(64) });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('CONTENT_MISMATCH');
    expect(await status(created.body.proposal.id)).toBe('pending');
  });

  it('resolve commit with the RIGHT content_hash succeeds', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const r = await resolve(g.alice, created.body.proposal.id, 'commit', 'owner', {
      content_hash: created.body.proposal.contentHash,
    });
    expect(r.status).toBe(200);
    expect(await status(created.body.proposal.id)).toBe('committed');
  });

  async function approverGrantAndProposal() {
    const g = await reviewGrant();
    const bob = await newActor('bob');
    const r = await propose(g.alice, g.authorizationId, g.profile, {
      pending_approvers: [g.alice.user.id, bob.user.id],
      created_by: g.alice.user.id,
    });
    return { ...g, bob, proposalId: r.body.proposal.id as string, contentHash: r.body.proposal.contentHash as string };
  }

  it('approve with a wrong content_hash: refused, proposal stays pending', async () => {
    const g = await approverGrantAndProposal();
    const r = await approve(g.alice, g.proposalId, { content_hash: 'sha256:' + 'e'.repeat(64) });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('CONTENT_MISMATCH');
    expect(await status(g.proposalId)).toBe('pending');
  });

  it('approve with the RIGHT content_hash succeeds', async () => {
    const g = await approverGrantAndProposal();
    // bob, not alice: alice is the proposer (TR5 — never approves her own
    // above-cap action), so only bob can actually complete this approval.
    const r = await approve(g.bob, g.proposalId, { content_hash: g.contentHash });
    expect(r.status).toBe(200);
  });

  it('reject (above-cap route) with a wrong content_hash: refused, proposal stays pending', async () => {
    const g = await approverGrantAndProposal();
    const r = await reject(g.alice, g.proposalId, undefined, { content_hash: 'sha256:' + 'd'.repeat(64) });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('CONTENT_MISMATCH');
    expect(await status(g.proposalId)).toBe('pending');
  });
});

// ─── G5: note_encrypted round-trips like `note`, mutually exclusive ──────────

describe('G5 — a change_needed note may be note_encrypted instead of note', () => {
  const noteEncrypted = (userId: string) => ({
    ciphertext: Buffer.from('encrypted change-needed note').toString('base64'),
    keys: { [userId]: { ct: Buffer.from('ct').toString('base64'), enc: Buffer.from('enc').toString('base64') } },
  });

  it('resolve reject: note_encrypted is stored and returned verbatim, no plaintext note', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const enc = noteEncrypted(g.alice.user.id);
    const r = await resolve(g.alice, created.body.proposal.id, 'reject', 'owner', { outcome: 'change_needed', note_encrypted: enc });
    expect(r.status).toBe(200);
    expect(r.body.outcome).toBe('change_needed');
    expect(r.body.note).toBeUndefined();
    expect(r.body.noteEncrypted).toEqual(enc);

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.rejectedBy?.note).toBeUndefined();
    expect(stored?.rejectedBy?.noteEncrypted).toEqual(enc);
  });

  it('resolve reject: note AND note_encrypted together is refused (400)', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    const enc = noteEncrypted(g.alice.user.id);
    const r = await resolve(g.alice, created.body.proposal.id, 'reject', 'owner', {
      outcome: 'change_needed',
      note: 'plaintext',
      note_encrypted: enc,
    });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('INVALID_REQUEST');
    expect(await status(created.body.proposal.id)).toBe('pending');
  });

  it('above-cap reject route: note_encrypted round-trips the same way', async () => {
    const g = await reviewGrant();
    const bob = await newActor('bob');
    const created = await propose(g.alice, g.authorizationId, g.profile, {
      pending_approvers: [g.alice.user.id, bob.user.id],
      created_by: g.alice.user.id,
    });
    const enc = noteEncrypted(g.alice.user.id);
    const r = await reject(g.alice, created.body.proposal.id, undefined, { outcome: 'change_needed', note_encrypted: enc });
    expect(r.status).toBe(200);
    expect(r.body.noteEncrypted).toEqual(enc);

    const stored = await getProposal(created.body.proposal.id);
    expect(stored?.approverRejectedBy?.noteEncrypted).toEqual(enc);
    expect(stored?.approverRejectedBy?.note).toBeUndefined();
  });
});

// ─── PE8 — strip legacy plaintext from terminal proposals ─────────────────────

describe('PE8 cleanup script: strips legacy plaintext only from terminal proposals, counts only, idempotent', () => {
  async function terminalLegacyProposal(finalStatus: 'executed' | 'rejected'): Promise<Proposal> {
    const toolArgs = { to: 'acme', amount: 9 };
    const p = await createProposal({
      authorizationId: mintAuthorizationId(),
      profileId: 'community/u/p',
      path: 'community/u/p',
      pendingDomains: ['owner'],
      tool: 'pay__charge',
      toolArgs,
      content: null,
      executionContext: {},
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    await updateProposal({
      ...p,
      status: finalStatus,
      rejectedBy: finalStatus === 'rejected' ? { domain: 'owner', userId: 'alice', at: Math.floor(Date.now() / 1000), outcome: 'change_needed', note: 'lower the price' } : p.rejectedBy,
    });
    return (await getProposal(p.id))!;
  }

  it('dry run reports a count and changes nothing', async () => {
    const terminal = await terminalLegacyProposal('rejected');
    const lines: string[] = [];
    const result = await runPe8Cleanup({ apply: false, log: (l) => lines.push(l) });
    expect(result.eligible).toBeGreaterThanOrEqual(1);
    expect(result.stripped).toBeUndefined();
    // No per-row content in the report.
    expect(lines.join('\n')).not.toContain('lower the price');
    expect(lines.join('\n')).not.toContain('acme');

    const unchanged = await getProposal(terminal.id);
    expect(unchanged?.toolArgs).toEqual({ to: 'acme', amount: 9 });
    expect(unchanged?.rejectedBy?.note).toBe('lower the price');
  });

  it('--apply nulls tool_args and strips the plaintext note, but keeps content_hash intact', async () => {
    const terminal = await terminalLegacyProposal('rejected');
    const expectedHash = terminal.contentHash;

    await runPe8Cleanup({ apply: true, log: () => {} });

    const stripped = await getProposal(terminal.id);
    expect(stripped?.toolArgs).toBeNull();
    expect(stripped?.rejectedBy?.note).toBeUndefined();
    expect(stripped?.rejectedBy?.outcome).toBe('change_needed'); // other keys survive
    expect(stripped?.contentHash).toBe(expectedHash); // fingerprint still verifiable
  });

  it('is idempotent: a second --apply run strips nothing further', async () => {
    await terminalLegacyProposal('executed');
    await runPe8Cleanup({ apply: true, log: () => {} });
    const second = await runPe8Cleanup({ apply: true, log: () => {} });
    expect(second.stripped).toBe(0);
  });

  it('never touches a PENDING proposal\'s plaintext', async () => {
    const g = await reviewGrant();
    const created = await propose(g.alice, g.authorizationId, g.profile);
    await runPe8Cleanup({ apply: true, log: () => {} });
    const stillPending = await getProposal(created.body.proposal.id);
    expect(stillPending?.toolArgs).toEqual({ amount: 5 });
  });

  it('never touches an encrypted row\'s ciphertext/keys, even once terminal', async () => {
    const content = validContent('alice-uid');
    const p = await createProposal({
      authorizationId: mintAuthorizationId(),
      profileId: 'community/u/p',
      path: 'community/u/p',
      pendingDomains: ['owner'],
      tool: 'pay__charge',
      toolArgs: null,
      content,
      contentHash: content.hash,
      executionContext: {},
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    await updateProposal({ ...p, status: 'executed' });

    await runPe8Cleanup({ apply: true, log: () => {} });

    const reread = await getProposal(p.id);
    expect(reread?.content).toEqual(content);
  });
});
