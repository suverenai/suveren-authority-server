/**
 * Proposal content encryption — shape/size validation + the legacy
 * fingerprint, shared by the proposals store, the create/decision routes,
 * and the ticket route's content-match check.
 *
 * PE1 (temp/briefs/pe1-encryption-brief.md, decisions 1-5): the Authority
 * Server must never read what an action contains. `toolArgs` (including any
 * `_imagePreview` inside it) is encrypted end-to-end by the gateway before it
 * reaches here — this file only checks the SHAPE and SIZE of the ciphertext
 * envelope it is handed, never the plaintext inside it. The one place this
 * file touches plaintext at all is the legacy fingerprint: a gateway that has
 * not yet switched to encryption still sends readable `tool_args`, and
 * `computeToolArgsContentHash` hashes it so a legacy row can later be matched
 * by fingerprint exactly like an encrypted one (content -> hash is a one-way,
 * read-only direction — the AS is never asked to go from hash back to
 * content).
 *
 * Fingerprint: sha256 over hap-core's JCS (RFC 8785) of the record, formatted
 * `sha256:<hex>` — the same canonicalization frame.ts/content-binding.ts use
 * elsewhere in this codebase, so a legacy row hashed here and an encrypted
 * row hashed by the gateway are byte-for-byte comparable.
 */
import { createHash } from 'crypto';
import { canonicalize } from '@humanagencyp/hap-core';
import type { StructuredError } from './error-envelope';

/** Phase 1's one construction (decision 2) — device keys/master key are phase 2. */
export const PROPOSAL_CONTENT_ALG = 'HPKE-X25519-HKDF-SHA256-AES256GCM' as const;
export const PROPOSAL_CONTENT_VERSION = 1 as const;

const CONTENT_HASH_RE = /^sha256:[0-9a-f]{64}$/;

/** Shared shape for any `sha256:<64 lowercase hex>` fingerprint on the wire
 * (content_hash, shown_hash, …) — one regex, so the two never drift apart. */
export const SHA256_HASH_RE = CONTENT_HASH_RE;

/** `content.ciphertext` ≤ 2 MB of base64 text (wire contract). */
export const MAX_CONTENT_CIPHERTEXT_LENGTH = 2 * 1024 * 1024;
/** `content.keys` names at most this many recipients (wire contract). */
export const MAX_CONTENT_RECIPIENTS = 50;
/** `note_encrypted.ciphertext` ≤ 8 KB (wire contract, G5). */
export const MAX_NOTE_CIPHERTEXT_LENGTH = 8 * 1024;

export interface ProposalContentKeyEntry {
  ct: string;
  enc: string;
}

export interface ProposalContent {
  v: 1;
  alg: string;
  ciphertext: string;
  /** Per-reader wrapped content key. Keyed by userId for a legacy (v0.7)
   *  row, by the reader's DID for a v0.8 envelope. */
  keys: Record<string, ProposalContentKeyEntry>;
  hash: string;
  /** v0.8 envelope: present exactly on a row written from the normative
   *  object (protocol.md → Proposals, rule 2). */
  readers?: string[];
  unreadable?: string[];
}

export interface NoteEncrypted {
  ciphertext: string;
  keys: Record<string, ProposalContentKeyEntry>;
}

/** The legacy fingerprint: sha256 of hap-core's JCS over the plaintext tool_args. */
export function computeToolArgsContentHash(toolArgs: Record<string, unknown>): string {
  return `sha256:${createHash('sha256').update(canonicalize(toolArgs), 'utf8').digest('hex')}`;
}

function isKeyEntry(value: unknown): value is ProposalContentKeyEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return typeof v.ct === 'string' && v.ct.length > 0 && typeof v.enc === 'string' && v.enc.length > 0;
}

function validateKeys(
  keys: unknown,
  field: string,
): { ok: true; keys: Record<string, ProposalContentKeyEntry> } | { ok: false; error: StructuredError } {
  if (!keys || typeof keys !== 'object' || Array.isArray(keys)) {
    return {
      ok: false,
      error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: `${field} must be an object of { userId: { ct, enc } }`, field },
    };
  }
  const entries = Object.entries(keys as Record<string, unknown>);
  if (entries.length === 0) {
    return { ok: false, error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: `${field} must name at least one recipient`, field } };
  }
  if (entries.length > MAX_CONTENT_RECIPIENTS) {
    return {
      ok: false,
      error: {
        code: 'MALFORMED_PROPOSAL_CONTENT',
        message: `${field} names more than ${MAX_CONTENT_RECIPIENTS} recipients`,
        field,
        actual: entries.length,
      },
    };
  }
  const out: Record<string, ProposalContentKeyEntry> = {};
  for (const [userId, entry] of entries) {
    if (!isKeyEntry(entry)) {
      return {
        ok: false,
        error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: `${field}.${userId} must be { ct: string, enc: string }`, field: `${field}.${userId}` },
      };
    }
    out[userId] = { ct: entry.ct, enc: entry.enc };
  }
  return { ok: true, keys: out };
}

export type ProposalContentResult = { ok: true; content: ProposalContent } | { ok: false; error: StructuredError };

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/**
 * v0.8 — the NORMATIVE proposal object (protocol.md → *Proposals — what the
 * Authority Server receives*, rules 1–5): `content: { ciphertext,
 * encrypted_keys, readers, unreadable }` plus `proposalContentHash`. Shape
 * only — the server never decrypts. Every refusal here is
 * `PROPOSAL_NOT_ENCRYPTED` (rule 5; Error Codes → Proposal Errors): no
 * envelope, no fingerprint, readable arguments beside it, or readers that are
 * not the key set of `encrypted_keys`. Reader-set membership against the
 * signed deciders is the caller's next check (hap-core `checkProposalReaders`).
 */
export function validateNormativeProposalContent(
  content: unknown,
  proposalContentHash: unknown,
  toolArgsPresent: boolean,
): ProposalContentResult {
  const refuse = (message: string, field: string): ProposalContentResult => ({
    ok: false,
    error: { code: 'PROPOSAL_NOT_ENCRYPTED', message, field },
  });
  if (toolArgsPresent) {
    return refuse('A v0.8 proposal carries its content encrypted only — readable tool_args must not be sent.', 'tool_args');
  }
  if (!content || typeof content !== 'object' || Array.isArray(content)) {
    return refuse('Every proposal carries an encrypted content envelope (content: { ciphertext, encrypted_keys, readers, unreadable }).', 'content');
  }
  if (typeof proposalContentHash !== 'string' || !CONTENT_HASH_RE.test(proposalContentHash)) {
    return refuse('Every proposal carries proposalContentHash, "sha256:<64 lowercase hex>" over the JCS of its argument object.', 'proposalContentHash');
  }
  const c = content as Record<string, unknown>;
  if (typeof c.ciphertext !== 'string' || c.ciphertext.length === 0 || !BASE64URL_RE.test(c.ciphertext)) {
    return refuse('content.ciphertext must be base64url (IV ‖ ciphertext ‖ tag).', 'content.ciphertext');
  }
  if (c.ciphertext.length > MAX_CONTENT_CIPHERTEXT_LENGTH) {
    return { ok: false, error: { code: 'PROPOSAL_CONTENT_TOO_LARGE', message: `content.ciphertext exceeds ${MAX_CONTENT_CIPHERTEXT_LENGTH} chars`, field: 'content.ciphertext', actual: c.ciphertext.length } };
  }
  const keysResult = validateKeys(c.encrypted_keys, 'content.encrypted_keys');
  if (!keysResult.ok) return refuse(keysResult.error.message, keysResult.error.field ?? 'content.encrypted_keys');
  for (const [did, entry] of Object.entries(keysResult.keys)) {
    if (!BASE64URL_RE.test(entry.ct) || !BASE64URL_RE.test(entry.enc)) {
      return refuse(`content.encrypted_keys.${did}: ct and enc must be base64url.`, `content.encrypted_keys.${did}`);
    }
  }
  const isStringList = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');
  if (!isStringList(c.readers) || !isStringList(c.unreadable)) {
    return refuse('content.readers and content.unreadable must be lists of DIDs.', 'content.readers');
  }
  const readers = new Set(c.readers);
  const keyed = new Set(Object.keys(keysResult.keys));
  if (readers.size !== keyed.size || [...readers].some((d) => !keyed.has(d))) {
    return refuse('content.readers must equal the key set of content.encrypted_keys (Proposals, rule 2).', 'content.readers');
  }
  return {
    ok: true,
    content: {
      v: PROPOSAL_CONTENT_VERSION,
      alg: PROPOSAL_CONTENT_ALG,
      ciphertext: c.ciphertext,
      keys: keysResult.keys,
      hash: proposalContentHash,
      readers: [...readers],
      unreadable: [...new Set(c.unreadable)],
    },
  };
}

/**
 * v0.8 transition: the account-id-keyed `content.keys` a gateway may send
 * beside the DID-keyed `encrypted_keys` (the same wraps, under the name every
 * 0.40 gateway decrypts by). Returns only well-formed, non-DID entries, or
 * null when there are none — a DID-named entry here is ignored, so `keys`
 * can never carry a reader the `encrypted_keys` check did not see.
 */
export function legacyAccountKeys(content: unknown): Record<string, ProposalContentKeyEntry> | null {
  if (!content || typeof content !== 'object' || Array.isArray(content)) return null;
  const keys = (content as Record<string, unknown>).keys;
  if (keys === undefined) return null;
  const result = validateKeys(keys, 'content.keys');
  if (!result.ok) return null;
  const out: Record<string, ProposalContentKeyEntry> = {};
  for (const [name, entry] of Object.entries(result.keys)) {
    if (!isReaderDid(name)) out[name] = entry;
  }
  return Object.keys(out).length > 0 ? out : null;
}

/** A v0.8 reader is named by DID (protocol.md → Proposals, rule 2); an account id never starts with `did:`. */
export function isReaderDid(name: string): boolean {
  return name.startsWith('did:');
}

/**
 * Validate the shape and size of a `content` field from POST /api/proposals.
 * Never inspects plaintext — there isn't any here, only an opaque ciphertext
 * envelope. Fails closed on anything unexpected: a wire bug must not result
 * in storing something a recipient would silently fail to decrypt.
 */
export function validateProposalContent(input: unknown): ProposalContentResult {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: 'content must be an object', field: 'content' } };
  }
  const c = input as Record<string, unknown>;
  if (c.v !== PROPOSAL_CONTENT_VERSION) {
    return { ok: false, error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: `content.v must be ${PROPOSAL_CONTENT_VERSION}`, field: 'content.v' } };
  }
  if (c.alg !== PROPOSAL_CONTENT_ALG) {
    return {
      ok: false,
      error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: `content.alg must be "${PROPOSAL_CONTENT_ALG}"`, field: 'content.alg' },
    };
  }
  if (typeof c.ciphertext !== 'string' || c.ciphertext.length === 0) {
    return {
      ok: false,
      error: { code: 'MALFORMED_PROPOSAL_CONTENT', message: 'content.ciphertext must be a non-empty string', field: 'content.ciphertext' },
    };
  }
  if (c.ciphertext.length > MAX_CONTENT_CIPHERTEXT_LENGTH) {
    return {
      ok: false,
      error: {
        code: 'PROPOSAL_CONTENT_TOO_LARGE',
        message: `content.ciphertext exceeds ${MAX_CONTENT_CIPHERTEXT_LENGTH} base64 chars`,
        field: 'content.ciphertext',
        actual: c.ciphertext.length,
      },
    };
  }
  const keysResult = validateKeys(c.keys, 'content.keys');
  if (!keysResult.ok) return keysResult;
  if (typeof c.hash !== 'string' || !CONTENT_HASH_RE.test(c.hash)) {
    return { ok: false, error: { code: 'MALFORMED_CONTENT_HASH', message: 'content.hash must be formatted "sha256:<64 lowercase hex>"', field: 'content.hash' } };
  }
  return { ok: true, content: { v: PROPOSAL_CONTENT_VERSION, alg: PROPOSAL_CONTENT_ALG, ciphertext: c.ciphertext, keys: keysResult.keys, hash: c.hash } };
}

export type NoteEncryptedResult = { ok: true; note: NoteEncrypted } | { ok: false; error: StructuredError };

/**
 * Validate `note_encrypted` (G5 — the change-needed note, encrypted by the
 * deciding gateway for the submitter + mandate owner). Only shape and an
 * 8 KB ciphertext ceiling: the AS cannot check the 1-500 char rule that
 * applies to the plaintext — the gateway enforces that before it is ever
 * encrypted.
 */
export function validateNoteEncrypted(input: unknown): NoteEncryptedResult {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: { code: 'INVALID_REQUEST', message: 'note_encrypted must be an object', field: 'note_encrypted' } };
  }
  const n = input as Record<string, unknown>;
  if (typeof n.ciphertext !== 'string' || n.ciphertext.length === 0) {
    return { ok: false, error: { code: 'INVALID_REQUEST', message: 'note_encrypted.ciphertext must be a non-empty string', field: 'note_encrypted.ciphertext' } };
  }
  if (n.ciphertext.length > MAX_NOTE_CIPHERTEXT_LENGTH) {
    return {
      ok: false,
      error: {
        code: 'INVALID_REQUEST',
        message: `note_encrypted.ciphertext exceeds ${MAX_NOTE_CIPHERTEXT_LENGTH} chars`,
        field: 'note_encrypted.ciphertext',
        actual: n.ciphertext.length,
      },
    };
  }
  const keysResult = validateKeys(n.keys, 'note_encrypted.keys');
  if (!keysResult.ok) return keysResult;
  return { ok: true, note: { ciphertext: n.ciphertext, keys: keysResult.keys } };
}

/**
 * The content-fingerprint check shared by every proposal decision route
 * (resolve, approve, reject) — an OPTIONAL `content_hash` the caller can send
 * naming what it is deciding on. Present and different from what is stored →
 * refuse. Never echoes either hash's content (there is none to echo — both
 * sides only ever see the fingerprint), but deliberately does echo neither
 * hash value either, so a caller cannot use this as an oracle to find the
 * stored hash by guessing.
 */
export function contentHashMismatch(
  proposal: { contentHash: string },
  requestHash: unknown,
  opts: { required?: boolean; v08?: boolean } = {},
): StructuredError | null {
  if (requestHash === undefined) {
    if (!opts.required) return null;
    // v0.8 (Proposals, rule 8): every decision carries the fingerprint.
    return {
      code: 'PROPOSAL_CONTENT_MISMATCH',
      message: 'A decision carries proposalContentHash — the fingerprint of the content it was taken on. None was sent.',
      field: 'proposalContentHash',
    };
  }
  if (typeof requestHash !== 'string' || requestHash !== proposal.contentHash) {
    // Canonical code since v0.8 (Error Codes → Ticket Errors); a decision on
    // a proposal under a 0.7 mandate keeps the pre-0.8 spelling CONTENT_MISMATCH.
    return {
      code: opts.v08 ? 'PROPOSAL_CONTENT_MISMATCH' : 'CONTENT_MISMATCH',
      message: 'The content you are deciding on does not match what is stored for this proposal.',
      field: opts.v08 ? 'proposalContentHash' : 'content_hash',
    };
  }
  return null;
}

export type ShownHashResult = { ok: true; shownHash: string | undefined } | { ok: false; error: StructuredError };

/**
 * AU10 phase B (doc/au10-request-context.md §8.4): `shown_hash` is an
 * OPTIONAL fingerprint of exactly what the approval card rendered (AU8 +
 * AU10 data, read time), computed by the gateway — JSON -> JCS -> sha256 —
 * from the local snapshot it keeps. Unlike `content_hash`, it is never
 * compared against anything already stored: there is nothing to compare it
 * to, it is simply recorded on the decision so a later "What you saw" view
 * can re-verify the snapshot against it. Absent entirely → `undefined`,
 * which every decision route and CAS function treats as "older gateway,
 * nothing to record" (never a block).
 */
export function validateShownHash(input: unknown): ShownHashResult {
  if (input === undefined) return { ok: true, shownHash: undefined };
  if (typeof input !== 'string' || !SHA256_HASH_RE.test(input)) {
    return {
      ok: false,
      error: {
        code: 'MALFORMED_SHOWN_HASH',
        message: 'shown_hash must be formatted "sha256:<64 lowercase hex>"',
        field: 'shown_hash',
      },
    };
  }
  return { ok: true, shownHash: input };
}
