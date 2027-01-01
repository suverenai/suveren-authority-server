/**
 * The recovery hand-off, AS side.
 * The contract is the gateway's `device-recovery-contract.ts`; this file is its other half.
 *
 * A root-signed entry (`reset`, `rotate-root`) needs the root signature AND the person's email
 * The gateway must not carry the email proof, so:
 *
 * 1. `lookupRecoveryChain` (no session): a request signed by the root key IN FORCE returns the
 *    chain, once per signed request. Every failure is the same `404 NO_CHAIN`: no oracle.
 * 2. `stageHandoff` (no session): the entry is verified against the current head exactly as
 *    `appendEntry` would (hap-core `verifyChain`), NOTHING is appended, the entry is stored with
 *    the PKCE challenge, the loopback port and the hash of the state (fixed now, like an OAuth
 *    redirect_uri). The root signature is verified FIRST, and everything before it answers the same
 *    404 NO_CHAIN as an unknown account. The account is emailed a single-use 10-minute link naming
 *    this handoff, and the device-notice seam is called (no channel is wired yet: nobody is
 *    actually told). At most ONE open handoff per account: a new stage replaces the old.
 * 3. `consumeLink` (the person clicks the mailed link; POST): mints a session bound to THIS handoff.
 *    `authorizeHandoff` (browser: that session, CSRF token, same origin; the route checks those):
 *    claims the staged entry ONCE, then `appendEntry(entry, { emailLink: { userId } })`, and answers
 *    the loopback redirect built from the stored port. NO other session of the account can do this,
 *    however it was opened: a generic email-link session proves nothing about THIS entry.
 * 4. `redeemHandoff` (no session): one-time code + PKCE verifier -> the head the append made.
 *
 * The six-digit confirmation code is a CONSISTENCY CHECK for the person (the page and the gateway
 * show the same entry), not a security control: the mailed link is what ties the press to the
 * account's email, and the root signature is what ties the entry to the code.
 *
 * What the Authority Server does NOT do here: tell the person anything the staged entry did not
 * say. The effect text on the page is made from the stored entry, never from the URL.
 *
 * WITHOUT EMAIL (self-hosted, a transport that reaches nobody): no link is made or sent. The administrator's one-time code for
 * this one entry, typed on /recover, mints the same session (recovery-admin-code.ts). The stage answers `confirm: "admin_code"`
 * so the gateway and the phone can say so; an older gateway ignores it, and the page it opens says what to do.
 *
 * THE PHONE (`return: "app"`): a phone replaces the recovery code after it joined. It has no loopback
 * address and needs no redeem: it holds a device session and reads the chain itself. So a phone stages with
 * `{ entry, return: "app" }` (no port, no state, no PKCE), only a `rotate-root` co-signed by a device of kind
 * `approve-app`. The person opens the mailed link ON THE PHONE; its button uses the link up and shows the confirm form
 * at once (one page, one browser: no second tab to come back to). The confirm form names no handoff: the link session is
 * bound to exactly one, and the CSRF token is derived from the session and that handoff's id hash. Confirming appends
 * the entry as for a gateway and answers a page ("go back to the app"); the phone sees its entry in the chain.
 * Everything else is the same: the root signature first, one open handoff per account, the claim once, the mails.
 */
import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { sql } from 'kysely';
import {
  b64uBytes,
  b64uEncode,
  entrySignedBytes,
  sameMembers,
  signedBytes,
  validateEntryShape,
  verifyChain,
  verifyEd25519,
  type ChainEntry,
  type CheckKey,
} from '@humanagencyp/hap-core/device-keys';
import { decodeDidKey, encodeDidKey } from '@humanagencyp/hap-core';
import { SITE_URL } from '@/shared/config';
import { getDb } from '../db';
import { getPublicKeyHex } from '../keys';
import { getUserById } from '../users';
import { getEmailProvider } from '../email';
import { escapeHtml } from '../escape-html';
import { rateLimit } from '../rate-limit';
import { appendEntry, refuseRootSetUnlessAdd, refusePasskeyOnComputer, refuseTakenRootKey, type ChainHead } from './chain-store';
import { applyDueResets, openResetOf } from './identity-reset';
import { notifyDevicesOfStagedRecovery } from './device-notices';
import { DeviceRouteError, refuse } from './errors';
import { recoveryByAdminCode } from './recovery-admin-code';
import { installDeviceNoticeChannel } from './device-notice-channel';

// The notice seams go to the real channel in production (a test that sets its own sink replaces it).
installDeviceNoticeChannel();

export const RECOVERY_LOOKUP_TYP = 'suveren-recovery-lookup';
/** The lookup's `issued_at` may differ from the AS clock by this much, either way (as sign-in does, 4.1). */
export const RECOVERY_LOOKUP_MAX_SKEW = 300; // seconds
/** How long a staged entry (and the mailed link, and the session it mints) lives. The contract: at most 10 minutes. */
export const HANDOFF_TTL = 10 * 60; // seconds
/** How long the one-time code lives once the entry is appended (the contract: 60 seconds). */
export const HANDOFF_CODE_TTL = 60; // seconds
/** The fixed path of the loopback redirect (the contract: `callback`). */
export const RECOVERY_REDIRECT_PATH = '/recover/callback';
/** The cookie of the session the mailed link mints. Not `hap-session`: it is valid for one handoff only. */
export const RECOVERY_COOKIE = 'hap-recovery';
/** Over https (production) the cookie is `__Host-` prefixed: Secure, path /, no Domain, so no sibling host can set it. */
export function recoveryCookieName(): string {
  return process.env.NODE_ENV === 'production' ? `__Host-${RECOVERY_COOKIE}` : RECOVERY_COOKIE;
}

export const RECOVERY_LIMIT_PER_CALLER = 30;
export const RECOVERY_LIMIT_PER_KEY = 10;
export const RECOVERY_LIMIT_PER_ACCOUNT_STAGE = 5;
export const RECOVERY_LIMIT_PER_ACCOUNT_AUTHORIZE = 20;
export const RECOVERY_WINDOW_SECONDS = 60;

const NO_CHAIN_MESSAGE = 'no device chain for this request';
/** Candidate accounts looked at for one lookup. More than this is not an honest case. */
const MAX_CANDIDATES = 8;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function stateHashOf(state: string): string {
  return b64uEncode(new Uint8Array(createHash('sha256').update(state, 'utf8').digest()));
}

// ─── the confirmation code (contract: computed by BOTH sides from the entry hash) ──────────────

/** A consistency check for the person, NOT a security control (see the header). */
export function confirmCodeOf(entryHash: string): string {
  const d = createHash('sha256').update('suveren-recovery-confirm-v1\u0000', 'utf8').update(entryHash, 'ascii').digest();
  return String(d.readUInt32BE(0) % 1_000_000).padStart(6, '0');
}

// ─── mail ────────────────────────────────────────────────────────────────────

/** The root-signed entries handed off by email link: a new identity, a new code, or a computer's Touch ID key (a `set`). */
export type RecoveryOp = 'reset' | 'rotate-root' | 'set';

export type RecoveryMail =
  | { kind: 'link'; to: { email: string; name: string }; url: string; op: RecoveryOp; expiresAt: number; startedAt: number; network: string; app?: boolean }
  | { kind: 'appended'; to: { email: string; name: string }; op: RecoveryOp };

type Mailer = (mail: RecoveryMail) => void | Promise<void>;
let mailer: Mailer | null = null;
/** Tests observe the mail here; production uses the configured email provider. */
export function setRecoveryMailer(next: Mailer | null): void {
  mailer = next;
}

/** The phishing warning, on /recover and in the email. PLACEHOLDER wording. */
export const RECOVERY_WARNING =
  'Only continue if you yourself just typed your master code into a computer. If not, someone has your master code: do not continue, and replace it.';

/** The same warning for a recovery code replaced on a phone (`return: "app"`). DRAFT wording. */
export const RECOVERY_WARNING_APP =
  'Only continue if you yourself just started replacing your master code in the Suveren app on your phone. If not, someone has your master code: do not continue, and replace it.';

const WHAT = (op: string) =>
  op === 'rotate-root'
    ? 'replace your master code with a new one'
    : op === 'set'
      ? 'turn on Touch ID on one of your computers, so it can give mandates and confirm changes' // DRAFT
      : 'remove ALL your devices and make a NEW device the only one';

/** When a recovery was started, for the person: UTC, to the minute. */
export function startedText(startedAt: number): string {
  return new Date(startedAt * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

/** The confirm page's line: "Started on <date> at <HH:MM> UTC." (from the same UTC minute as startedText). */
export function startedOnLine(startedAt: number): string {
  const [date, time] = startedText(startedAt).split(' ');
  return `Started on ${date} at ${time} UTC.`; // approved 2026-11-30
}

/**
 * The text of the two mails. The device's own name (free text from whoever staged the entry, it can
 * hold a link) is NEVER in a mail: it is shown on /recover only, escaped. Nothing here says devices
 * were told: no channel exists yet.
 */
export function recoveryMailText(mail: RecoveryMail): { subject: string; text: string } {
  if (mail.kind === 'link') {
    return {
      subject: 'Suveren - confirm your recovery',
      text: `Someone holding your master code asked to ${WHAT(mail.op)}.\n\n${mail.app ? RECOVERY_WARNING_APP : RECOVERY_WARNING}\n\n` +
        `Started: ${startedText(mail.startedAt)}.\n\n` + // approved 2026-11-30: no network part
        (mail.app
          ? `If this is you, open this link on your phone: ${mail.url}\n\n` // DRAFT
          : `If this is you, open this link in the browser where your computer opened Suveren: ${mail.url}\n\n`) +
        `The link works once and for 10 minutes. If this is not you, do nothing: nothing changes without the link.`,
    };
  }
  return {
    subject: 'Suveren - your recovery was completed',
    text: `Your recovery was completed: your account was asked to ${WHAT(mail.op)}. If this was not you, contact support now.`,
  };
}

async function sendRecoveryMail(mail: RecoveryMail): Promise<void> {
  if (mailer) return mailer(mail);
  const { subject, text } = recoveryMailText(mail);
  await getEmailProvider().send({
    to: { email: mail.to.email, name: mail.to.name },
    subject,
    htmlContent: `<p>${escapeHtml(text).replace(/\n/g, '<br>')}</p>`,
    textContent: text,
  });
}

// ─── 1. lookup ───────────────────────────────────────────────────────────────

export interface RecoveryChain {
  root_did: string;
  entries: ChainEntry[];
  head: ChainHead;
  /** An open request for a new root DID of this account, only while there is one. */
  pending_identity_reset?: { id: string; effective_at: number };
}

/**
 * Answers the chain whose root key IN FORCE at its head signed `body`, or throws the one
 * `404 NO_CHAIN`. Nothing in the answer, and no input that gets this far, differs between "no
 * such key", "a key that was replaced", "a stale, replayed or foreign request" and "a bad signature".
 * The signature is checked before the database is touched, so a caller without the key learns
 * nothing from timing either; a caller WITH the key learns only about its own key. Only a refusal
 * by rate limit (429) differs, and that needs the valid signature too.
 */
export async function lookupRecoveryChain(body: Record<string, unknown>): Promise<RecoveryChain> {
  let found: RecoveryChain | null = null;
  try {
    found = await lookupInner(body);
  } catch (e) {
    if (e instanceof DeviceRouteError && e.status === 429) throw e;
    found = null;
  }
  if (!found) return refuse(404, 'NO_CHAIN', NO_CHAIN_MESSAGE);
  return found;
}

async function lookupInner(body: Record<string, unknown>): Promise<RecoveryChain | null> {
  const lookup = body.lookup;
  if (!isObj(lookup) || typeof body.sig !== 'string') return null;
  if (!sameMembers(lookup, ['typ', 'v', 'aud', 'root_pub', 'issued_at'])) return null;
  if (lookup.typ !== RECOVERY_LOOKUP_TYP || lookup.v !== 1) return null;
  // Bound to THIS Authority Server: a lookup made for another one is not honoured here.
  if (typeof lookup.aud !== 'string' || lookup.aud !== (await getPublicKeyHex())) return null;
  const issuedAt = lookup.issued_at;
  if (typeof issuedAt !== 'number' || !Number.isSafeInteger(issuedAt)) return null;
  if (Math.abs(nowSec() - issuedAt) > RECOVERY_LOOKUP_MAX_SKEW) return null;
  const rootPub = b64uBytes(lookup.root_pub, 32, 'root_pub');
  const sig = b64uBytes(body.sig, 64, 'sig');
  // Strict Ed25519 over utf8(JCS(lookup)), `typ` and `v` inside.
  if (!(await verifyEd25519(rootPub, signedBytes(lookup), sig))) return null;

  // From here the caller holds the key. Per key: a stolen-key guesser or a loop gets slowed down.
  const rootPubText = lookup.root_pub as string;
  const limited = await rateLimit(`recovery-lookup:key:${sha256Hex(rootPubText)}`, RECOVERY_LIMIT_PER_KEY, RECOVERY_WINDOW_SECONDS);
  if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
  // A signed request is answered ONCE: the same bytes again, inside the window, are a replay.
  const now = nowSec();
  await sql`delete from recovery_lookup_seen where expires_at < ${now}`.execute(getDb());
  const seen = await sql<{ sig_hash: string }>`
    insert into recovery_lookup_seen (sig_hash, expires_at)
    values (${sha256Hex(body.sig)}, ${now + 2 * RECOVERY_LOOKUP_MAX_SKEW})
    on conflict (sig_hash) do nothing
    returning sig_hash
  `.execute(getDb());
  if (!seen.rows[0]) return null;

  const rootDid = encodeDidKey(rootPub);
  // Accounts that could have this key in force: it is their first root, or a `rotate-root` made it their root.
  const { rows: candidates } = await sql<{ id: string; root_did: string }>`
    select u.id, u.root_did from users u
    where u.status <> 'suspended' and u.root_did is not null and (
      u.root_did = ${rootDid}
      or u.id in (
        select e.user_id from device_chain_entries e
        where e.entry->>'op' = 'rotate-root' and e.entry->>'new_root' = ${rootPubText}
      )
    )
    limit ${MAX_CANDIDATES + 1}
  `.execute(getDb());
  if (candidates.length === 0 || candidates.length > MAX_CANDIDATES) return null;

  const matches: RecoveryChain[] = [];
  for (const c of candidates) {
    // First: it may apply a request that is due, which changes what the chain below is.
    const pending = await openResetOf(c.id);
    const { rows } = await sql<{ seq: number; entry_hash: string; entry: ChainEntry }>`
      select seq, entry_hash, entry from device_chain_entries where user_id = ${c.id} order by seq
    `.execute(getDb());
    if (rows.length === 0) continue;
    const entries = rows.map((r) => r.entry);
    let state;
    try {
      state = await verifyChain({ expectedRootDid: c.root_did, entries });
    } catch {
      continue; // a stored chain that does not verify is not served
    }
    // The root key IN FORCE only: after a `rotate-root` the earlier key finds nothing.
    if (state.root_pub !== rootPubText) continue;
    const last = rows[rows.length - 1];
    matches.push({
      root_did: c.root_did, entries, head: { seq: last.seq, hash: last.entry_hash },
      // Omitted when there is none, never null.
      ...(pending ? { pending_identity_reset: { id: pending.id, effective_at: pending.effective_at } } : {}),
    });
  }
  // Two accounts claiming one root key in force is not an honest state; the answer is none rather than a guess.
  return matches.length === 1 ? matches[0] : null;
}

// ─── 2. stage ────────────────────────────────────────────────────────────────

function checkChallenge(challenge: unknown, what: string): string {
  // base64url of a 32-byte SHA-256 (PKCE S256 challenge, hash of the state).
  try {
    b64uBytes(challenge, 32, what);
  } catch {
    refuse(400, 'MALFORMED', `${what} must be a base64url SHA-256`);
  }
  return challenge as string;
}

export function checkPort(port: unknown): number {
  const n = typeof port === 'string' && /^\d{1,5}$/.test(port) ? Number(port) : port;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1024 || n > 65535) {
    return refuse(400, 'MALFORMED', 'port must be a number from 1024 to 65535');
  }
  return n;
}

export function checkState(state: unknown): string {
  if (typeof state !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(state)) {
    return refuse(400, 'MALFORMED', 'state must be 16 to 128 characters, base64url');
  }
  return state;
}

/** A network for the person to recognise, not an address: IPv4 a.b.c.x, IPv6 the first three groups. */
export function coarseNetwork(ip: string): string {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(ip);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.x`;
  if (/^[0-9a-fA-F:]+$/.test(ip) && ip.includes(':')) return `${ip.split(':').slice(0, 3).join(':')}::/48`;
  return 'unknown';
}

/** The root key in force at the head of a stored chain: the first root, or the last `rotate-root`'s new root. */
function rootKeyInForce(rootDid: string, entries: ChainEntry[]): Uint8Array {
  let pub = decodeDidKey(rootDid);
  for (const e of entries) if (e.op === 'rotate-root' && e.new_root) pub = b64uBytes(e.new_root, 32, 'new_root');
  return pub;
}

/** The `port` of a handoff staged by a phone (`return: "app"`): no loopback. */
export const APP_RETURN_PORT = 0;

export async function stageHandoff(body: Record<string, unknown>, ctx: { ip: string }): Promise<{ handoff_id: string; expires_at: number; confirm?: 'admin_code' }> {
  const appMode = body.return === 'app';
  if (body.return !== undefined && !appMode) refuse(400, 'MALFORMED', 'return must be "app" or absent');
  // A phone needs neither a loopback port and state nor a code to redeem (see the top of this file).
  const challenge = appMode ? '' : checkChallenge(body.code_challenge, 'code_challenge');
  const stateHash = appMode ? '' : checkChallenge(body.state_hash, 'state_hash');
  const port = appMode ? APP_RETURN_PORT : checkPort(body.port);
  const entry = validateEntryShape(body.entry); // throws MALFORMED
  if ((entry.op !== 'reset' && entry.op !== 'rotate-root' && entry.op !== 'set') || entry.signer !== 'root') {
    refuse(400, 'BAD_OP', 'only a reset, a rotate-root or a set signed by the root key is handed off');
  }
  // A root-signed `set` is handed off only to ADD a Touch ID key (a platform check key) to a computer that has none: never
  // to replace or clear one, and never for a phone (its check key is its passkey, made with the phone itself).
  // The full rule (refuseRootSetUnlessAdd) runs below, once the account's devices are known.
  if (entry.op === 'set' && (!entry.check || entry.check.type !== 'platform')) {
    refuse(400, 'BAD_OP', 'a root-signed set is handed off only to add a computer\'s platform check key');
  }
  if (appMode && entry.op !== 'rotate-root') refuse(400, 'BAD_OP', 'a phone hands off only a rotate-root');
  if (entry.device?.kind === 'approve-app') {
    refuse(400, 'PASSKEY_REQUIRED', 'a phone is admitted only with a passkey registration from the app address (not available yet)');
  }
  // A passkey is a phone's, never a computer's (recheck R5 F2): refused here, before a hand-off is staged and mailed.
  refusePasskeyOnComputer(entry, []);

  // EVERYTHING up to the root signature answers the same 404 NO_CHAIN: an unknown DID, a suspended
  // account, a chain that is not there and a signature that is not the root key's are one answer.
  // Nothing about the account (its head, its state) is revealed before the signature verifies.
  const findUser = async () => (await sql<{ id: string; root_did: string | null; status: string }>`
    select id, root_did, status from users where root_did = ${entry.root_did}
  `.execute(getDb())).rows[0];
  let user = await findUser();
  if (!user || !user.root_did) return refuse(404, 'NO_CHAIN', NO_CHAIN_MESSAGE);
  // A new root DID that is due takes effect first: the chain below is then the one that counts.
  await applyDueResets(user.id);
  user = await findUser();
  if (!user || !user.root_did || user.status === 'suspended') return refuse(404, 'NO_CHAIN', NO_CHAIN_MESSAGE);
  const rootDid = user.root_did;

  const { rows } = await sql<{ seq: number; entry_hash: string; entry: ChainEntry }>`
    select seq, entry_hash, entry from device_chain_entries where user_id = ${user.id} order by seq
  `.execute(getDb());
  if (rows.length === 0) return refuse(404, 'NO_CHAIN', NO_CHAIN_MESSAGE);
  let signedByRoot = false;
  try {
    const rootSig = entry.sigs.find((x) => x.by === 'root');
    signedByRoot = !!rootSig && (await verifyEd25519(rootKeyInForce(rootDid, rows.map((r) => r.entry)), entrySignedBytes(entry), b64uBytes(rootSig.sig, 64, 'sig')));
  } catch {
    signedByRoot = false;
  }
  if (!signedByRoot) return refuse(404, 'NO_CHAIN', NO_CHAIN_MESSAGE);

  // From here the caller holds the root key. Only VERIFIED stages count against the account: a stranger
  // who does not hold the key cannot use the account's allowance up (and so cannot block its recovery).
  const limited = await rateLimit(`recovery-stage:user:${user.id}`, RECOVERY_LIMIT_PER_ACCOUNT_STAGE, RECOVERY_WINDOW_SECONDS);
  if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });

  const head = { seq: rows[rows.length - 1].seq, hash: rows[rows.length - 1].entry_hash };
  if (entry.seq <= head.seq) refuse(409, 'CHAIN_HEAD_MOVED', 'the chain has moved on; fetch it and sign again', { head });
  // The same verification `appendEntry` runs (hap-core verifyChain against the stored head): all the
  // entry's own refusals (WRONG_ROOT, BAD_SEQ, BAD_PREV, NOT_AUTHORISED, CHECK_REQUIRED, ...) come out of here.
  const state = await verifyChain({ expectedRootDid: rootDid, entries: [...rows.map((r) => r.entry), entry], storedHead: head });
  const entryHash = state.hashes[entry.seq];
  if (entry.op === 'set') {
    // Add-only, from the devices as they are now (the same rule appendEntry applies again at the button).
    const { rows: now } = await sql<{ key_id: string; kind: string; check: CheckKey | null }>`
      select key_id, kind, "check" from devices where user_id = ${user.id} and removed_seq is null
    `.execute(getDb());
    refuseRootSetUnlessAdd(entry, now);
  }
  if (appMode) {
    // The app return is for a phone: the granting device that co-signs must be one.
    const co = entry.sigs.find((x) => x.by !== 'root');
    if (!co || state.devices[co.by]?.kind !== 'approve-app') refuse(400, 'BAD_OP', 'the app return is for a rotate-root a phone co-signs');
  }

  // The same refusal the append will make: better here than at the button.
  if (entry.op === 'rotate-root' && entry.new_root) await refuseTakenRootKey(getDb(), user.id, entry.new_root);

  const account = await getUserById(user.id);
  if (!account) return refuse(404, 'NO_CHAIN', NO_CHAIN_MESSAGE);

  const now = nowSec();
  const id = b64uEncode(new Uint8Array(randomBytes(32)));
  // Without email there is no link at all: the administrator's code confirms (recovery-admin-code.ts).
  const byAdminCode = recoveryByAdminCode();
  const linkToken = byAdminCode ? null : b64uEncode(new Uint8Array(randomBytes(32)));
  const expiresAt = now + HANDOFF_TTL;
  const network = coarseNetwork(ctx.ip);
  await getDb().transaction().execute(async (trx) => {
    // The account row is locked: two stages of one account run one after the other (and the partial
    // unique index backs it). Housekeeping, then ONE open handoff per account: a new stage replaces the old.
    await sql`select id from users where id = ${user.id} for update`.execute(trx);
    await sql`delete from recovery_handoffs where expires_at < ${now - 3600}`.execute(trx);
    await sql`update recovery_handoffs set status = 'replaced' where user_id = ${user.id} and status = 'staged'`.execute(trx);
    await sql`
      insert into recovery_handoffs (id_hash, user_id, entry, entry_hash, code_challenge, port, state_hash, created_at, expires_at, link_hash, requested_from)
      values (${sha256Hex(id)}, ${user.id}, ${JSON.stringify(entry)}::jsonb, ${entryHash}, ${challenge}, ${port}, ${stateHash}, ${now}, ${expiresAt}, ${linkToken === null ? null : sha256Hex(linkToken)}, ${network})
    `.execute(trx);
  });

  // The account is told by mail (the link IS the way to continue). No device label in it.
  if (linkToken !== null) try {
    await sendRecoveryMail({
      kind: 'link',
      to: { email: account.email, name: account.name },
      url: `${SITE_URL}/recover/link?token=${linkToken}`,
      op: entry.op as RecoveryOp,
      expiresAt,
      startedAt: now,
      network,
      ...(appMode ? { app: true } : {}),
    });
  } catch {
    await sql`update recovery_handoffs set status = 'failed' where id_hash = ${sha256Hex(id)}`.execute(getDb());
    refuse(502, 'MAIL_FAILED', 'the confirmation email could not be sent; try again');
  }
  // The seam for "every device is told": no channel is wired yet, so in production nobody is told.
  const { rows: active } = await sql<{ key_id: string }>`
    select key_id from devices where user_id = ${user.id} and removed_seq is null
  `.execute(getDb());
  await notifyDevicesOfStagedRecovery({ userId: user.id, op: entry.op, entryHash, recipientKeyIds: active.map((r) => r.key_id) });
  return { handoff_id: id, expires_at: expiresAt, ...(byAdminCode ? { confirm: 'admin_code' as const } : {}) };
}

// ─── the mailed link (3a) ────────────────────────────────────────────────────

/** Whether a mailed link token can still be used. Changes nothing: a mail scanner's GET must not burn it. */
export async function linkIsUsable(token: unknown): Promise<boolean> {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(token)) return false;
  const { rows } = await sql<{ n: string }>`
    select count(*)::text as n from recovery_handoffs
    where link_hash = ${sha256Hex(token)} and link_used_at is null and status = 'staged' and expires_at > ${nowSec()}
  `.execute(getDb());
  return Number(rows[0].n) === 1;
}

/** The click on the link's button (POST): uses the link up and mints the session of THIS handoff. */
export async function consumeLink(token: unknown): Promise<{ session: string; expiresAt: number; idHash: string; app: boolean }> {
  const bad = (): never => refuse(410, 'LINK_INVALID', 'this link does not work (used, expired, or replaced); start again on your computer');
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(token)) return bad();
  const session = b64uEncode(new Uint8Array(randomBytes(32)));
  const now = nowSec();
  const { rows } = await sql<{ expires_at: number; id_hash: string; port: number }>`
    update recovery_handoffs
    set link_used_at = ${now}, session_hash = ${sha256Hex(session)}, session_expires_at = expires_at
    where link_hash = ${sha256Hex(token)} and link_used_at is null and status = 'staged' and expires_at > ${now}
    returning expires_at, id_hash, port
  `.execute(getDb());
  if (!rows[0]) return bad();
  return { session, expiresAt: rows[0].expires_at, idHash: rows[0].id_hash, app: rows[0].port === APP_RETURN_PORT };
}

/** Whether a usable mailed link belongs to a phone's handoff (the page then speaks of the phone). Changes nothing. */
export async function linkIsForApp(token: unknown): Promise<boolean> {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(token)) return false;
  const { rows } = await sql<{ port: number }>`
    select port from recovery_handoffs where link_hash = ${sha256Hex(token)} and link_used_at is null and status = 'staged' and expires_at > ${nowSec()}
  `.execute(getDb());
  return rows[0]?.port === APP_RETURN_PORT;
}

/**
 * The phone's confirm form names no handoff: the link session is bound to exactly one. Refused like
 * `requireRecoverySession` when there is none, and when the session's handoff is not a phone's.
 */
export async function requireAppRecoverySession(sessionValue: string | undefined): Promise<{ idHash: string; userId: string }> {
  if (!sessionValue || sessionValue.length > 128) refuse(401, 'EMAIL_LINK_SESSION_REQUIRED', 'open the link from your email first');
  const { rows } = await sql<{ id_hash: string; user_id: string; port: number }>`
    select id_hash, user_id, port from recovery_handoffs
    where session_hash = ${sha256Hex(sessionValue)} and session_expires_at > ${nowSec()}
  `.execute(getDb());
  if (!rows[0]) return refuse(401, 'EMAIL_LINK_SESSION_REQUIRED', 'open the link from your email first');
  if (rows[0].port !== APP_RETURN_PORT) refuse(403, 'HANDOFF_OTHER', 'this session belongs to a computer\'s hand-off');
  return { idHash: rows[0].id_hash, userId: rows[0].user_id };
}

/**
 * The handoff a browser session belongs to, or a refusal. `handoffId` is the one the form names:
 * a session minted for another handoff (or another account) is `HANDOFF_OTHER`.
 */
export async function requireRecoverySession(sessionValue: string | undefined, handoffId: unknown): Promise<{ idHash: string; userId: string }> {
  if (!sessionValue || sessionValue.length > 128) refuse(401, 'EMAIL_LINK_SESSION_REQUIRED', 'open the link from your email first');
  const { rows } = await sql<{ id_hash: string; user_id: string }>`
    select id_hash, user_id from recovery_handoffs
    where session_hash = ${sha256Hex(sessionValue)} and session_expires_at > ${nowSec()}
  `.execute(getDb());
  if (!rows[0]) return refuse(401, 'EMAIL_LINK_SESSION_REQUIRED', 'open the link from your email first');
  if (typeof handoffId !== 'string' || sha256Hex(handoffId) !== rows[0].id_hash) {
    refuse(403, 'HANDOFF_OTHER', 'this session belongs to another hand-off');
  }
  return { idHash: rows[0].id_hash, userId: rows[0].user_id };
}

// ─── the page ────────────────────────────────────────────────────────────────

export const HANDOFF_ID_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export interface StagedView {
  userId: string;
  status: string;
  expired: boolean;
  op: RecoveryOp;
  deviceLabel: string | null;
  /** For a `set`: the label of the computer that gets the Touch ID key (from the devices table, never the URL). */
  targetLabel: string | null;
  confirmCode: string;
  port: number;
  stateHash: string;
  startedAt: number;
  requestedFrom: string;
  /** The devices on the account now, from the stored chain state. */
  devices: Array<{ label: string; kind: string }>;
}

/** What the page may say, taken from the stored entry and the chain's devices. Null for an unknown id. */
export async function stagedView(handoffId: unknown): Promise<StagedView | null> {
  if (typeof handoffId !== 'string' || !HANDOFF_ID_PATTERN.test(handoffId)) return null;
  return stagedViewByHash(sha256Hex(handoffId));
}

/** The same, by the stored id hash (the phone's page knows only its session's handoff). */
export async function stagedViewByHash(idHash: string): Promise<StagedView | null> {
  const { rows } = await sql<{ user_id: string; status: string; expires_at: number; entry: ChainEntry; entry_hash: string; port: number; state_hash: string; created_at: number; requested_from: string }>`
    select user_id, status, expires_at, entry, entry_hash, port, state_hash, created_at, requested_from from recovery_handoffs where id_hash = ${idHash}
  `.execute(getDb());
  const r = rows[0];
  if (!r) return null;
  const { rows: devs } = await sql<{ label: string; kind: string; key_id: string }>`
    select label, kind, key_id from devices where user_id = ${r.user_id} and removed_seq is null order by added_seq
  `.execute(getDb());
  const targetLabel = r.entry.op === 'set' ? devs.find((d) => d.key_id === r.entry.target)?.label ?? null : null;
  return {
    userId: r.user_id,
    status: r.status,
    expired: r.expires_at <= nowSec(),
    op: r.entry.op === 'rotate-root' ? 'rotate-root' : r.entry.op === 'set' ? 'set' : 'reset',
    deviceLabel: r.entry.device?.label ?? null,
    targetLabel,
    confirmCode: confirmCodeOf(r.entry_hash),
    port: r.port,
    stateHash: r.state_hash,
    startedAt: Number(r.created_at),
    requestedFrom: r.requested_from,
    devices: devs.map(({ label, kind }) => ({ label, kind })),
  };
}

// ─── 3. authorise ────────────────────────────────────────────────────────────

/**
 * The CSRF token of the page's form: derived from the recovery session's cookie value (which only
 * the browser's cookie and the server know) AND the handoff id, so a token read from one page is no
 * token for another. Rendered by the server; a cross-site page can neither read nor compute it.
 */
export function recoveryCsrfToken(sessionValue: string, handoffId: string): string {
  return sha256Hex(`suveren-recovery-csrf:${sessionValue}:${handoffId}`);
}

export function recoveryCsrfMatches(sessionValue: string, handoffId: string, presented: unknown): boolean {
  if (typeof presented !== 'string') return false;
  const a = Buffer.from(recoveryCsrfToken(sessionValue, handoffId));
  const b = Buffer.from(presented);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** True when `port` and `state` are exactly the ones fixed at stage time. */
export function matchesStaged(view: { port: number; stateHash: string }, port: unknown, state: unknown): boolean {
  try {
    return checkPort(port) === view.port && stateHashOf(checkState(state)) === view.stateHash;
  } catch {
    return false;
  }
}

export function recoveryRedirect(base: { port: number; state: string }, result: { code: string } | { error: string }): string {
  const params = new URLSearchParams('code' in result ? { code: result.code, state: base.state } : { error: result.error, state: base.state });
  return `http://127.0.0.1:${base.port}${RECOVERY_REDIRECT_PATH}?${params.toString()}`;
}

/** A refusal code that is safe to put in a redirect: upper case letters, digits, underscore. */
function redirectableCode(e: unknown): string | null {
  let code: string | null = null;
  if (e instanceof DeviceRouteError) code = e.code;
  else if (typeof e === 'object' && e !== null && (e as { name?: unknown }).name === 'DeviceKeysError') code = String((e as { code?: unknown }).code);
  return code !== null && /^[A-Z][A-Z0-9_]{1,63}$/.test(code) ? code : null;
}

/**
 * The button. The caller has already checked the recovery session, the origin and the CSRF token.
 * Port and state must be the ones fixed at stage time (a plain 400 otherwise: nothing safe to
 * redirect to). From there every refusal is a redirect carrying its code, so the gateway can say
 * what happened.
 */
export async function authorizeHandoff(
  session: { idHash: string; userId: string },
  input: { port: unknown; state: unknown },
): Promise<{ redirect: string }> {
  const { rows } = await sql<{ port: number; state_hash: string }>`
    select port, state_hash from recovery_handoffs where id_hash = ${session.idHash}
  `.execute(getDb());
  const staged = rows[0];
  if (!staged) return refuse(404, 'HANDOFF_UNKNOWN', 'unknown recovery hand-off');
  const state = checkState(input.state);
  if (!matchesStaged({ port: staged.port, stateHash: staged.state_hash }, input.port, state)) {
    refuse(400, 'MALFORMED', 'port and state are not the ones this recovery was started with');
  }
  // A phone's handoff is never confirmed through the computer's form (it has no port to redirect to).
  if (staged.port === APP_RETURN_PORT) refuse(400, 'MALFORMED', 'this recovery is confirmed on the phone');
  const base = { port: staged.port, state };
  try {
    return { redirect: recoveryRedirect(base, { code: await authorizeInner(session) }) };
  } catch (e) {
    const code = redirectableCode(e);
    if (code === null) throw e;
    return { redirect: recoveryRedirect(base, { error: code }) };
  }
}

/**
 * The phone's button (`return: "app"`): the same claim and append, answered as a result for the page instead of a
 * redirect. `{ done: true }`, or the refusal's code (the same codes a gateway would get in its redirect).
 */
export async function authorizeAppHandoff(session: { idHash: string; userId: string }): Promise<{ done: true } | { error: string }> {
  try {
    await authorizeInner(session);
    return { done: true };
  } catch (e) {
    const code = redirectableCode(e);
    if (code === null) throw e;
    // A second press (a double tap, a reload, a retry after a lost answer) of a handoff whose entry IS appended is no failure:
    // the page says what is true, "done".
    if (code === 'HANDOFF_USED' && (await appHandoffAppended(session.idHash))) return { done: true };
    return { error: code };
  }
}

/** Whether a handoff's entry is in the chain: marked appended, or claimed and found at its seq with its hash. */
export async function appHandoffAppended(idHash: string): Promise<boolean> {
  const { rows } = await sql<{ status: string; user_id: string; entry_hash: string; entry_seq: string }>`
    select status, user_id, entry_hash, entry->>'seq' as entry_seq from recovery_handoffs where id_hash = ${idHash}
  `.execute(getDb());
  const r = rows[0];
  if (!r) return false;
  if (r.status === 'appended') return true;
  if (r.status !== 'authorized') return false;
  const { rows: stored } = await sql<{ entry_hash: string }>`
    select entry_hash from device_chain_entries where user_id = ${r.user_id} and seq = ${Number(r.entry_seq)}
  `.execute(getDb());
  return stored[0]?.entry_hash === r.entry_hash;
}

/** The HTTP status of a phone's refusal page (the code also goes in X-Recovery-Error). */
export function appRefusalStatus(code: string): number {
  if (code === 'HANDOFF_EXPIRED' || code === 'LINK_INVALID') return 410;
  if (code === 'ACCOUNT_SUSPENDED') return 403;
  if (code === 'HANDOFF_UNKNOWN') return 404;
  if (code === 'RATE_LIMITED') return 429;
  return 409;
}

/** Claims the staged entry once and appends it. Returns the one-time code a gateway redeems (a phone does not). */
async function authorizeInner(session: { idHash: string; userId: string }): Promise<string> {
  const idHash = session.idHash;
  const { rows } = await sql<{ status: string; expires_at: number; entry: ChainEntry; entry_hash: string }>`
    select status, expires_at, entry, entry_hash from recovery_handoffs where id_hash = ${idHash}
  `.execute(getDb());
  const row = rows[0];
  if (!row) refuse(404, 'HANDOFF_UNKNOWN', 'unknown recovery hand-off');
  if (row.status === 'replaced') refuse(410, 'HANDOFF_EXPIRED', 'a newer recovery was started; use the newest one');
  if (row.status !== 'staged') refuse(409, 'HANDOFF_USED', 'this recovery was already used');
  if (row.expires_at <= nowSec()) refuse(410, 'HANDOFF_EXPIRED', 'this recovery has expired; start again on the computer');
  // The account may have been suspended since the link was opened.
  const owner = await getUserById(session.userId);
  if (!owner || owner.status === 'suspended') refuse(403, 'ACCOUNT_SUSPENDED', 'account suspended');

  // Claim it ONCE, before the append: two presses, or a press and a retry, cannot both pass this.
  const code = b64uEncode(new Uint8Array(randomBytes(32)));
  const claimed = await sql<{ id_hash: string }>`
    update recovery_handoffs
    set status = 'authorized', authorized_at = ${nowSec()}, code_hash = ${sha256Hex(code)}
    where id_hash = ${idHash} and status = 'staged' and expires_at > ${nowSec()}
    returning id_hash
  `.execute(getDb());
  if (!claimed.rows[0]) refuse(409, 'HANDOFF_USED', 'this recovery was already used');

  let head: ChainHead;
  try {
    ({ head } = await appendEntry(row.entry, { emailLink: { userId: session.userId } }));
  } catch (e) {
    // The entry may be stored although something after the commit failed (the notice to the devices):
    // what counts is the chain, so look there before calling it a refusal.
    const { rows: stored } = await sql<{ entry_hash: string }>`
      select entry_hash from device_chain_entries where user_id = ${session.userId} and seq = ${row.entry.seq}
    `.execute(getDb());
    if (stored[0] && stored[0].entry_hash === row.entry_hash) {
      head = { seq: row.entry.seq, hash: row.entry_hash };
    } else {
      // A refused append spends the handoff: the code was never shown to anyone.
      await sql`update recovery_handoffs set status = 'failed' where id_hash = ${idHash}`.execute(getDb());
      throw e;
    }
  }
  try {
    await sql`
      update recovery_handoffs
      set status = 'appended', head_seq = ${head.seq}, head_hash = ${head.hash}, code_expires_at = ${nowSec() + HANDOFF_CODE_TTL}
      where id_hash = ${idHash}
    `.execute(getDb());
  } catch (err) {
    // The entry IS stored. Not a 500: the answer comes from the chain, and redeem accepts a claimed
    // handoff whose entry is in the chain (see redeemHandoff).
    console.error('[device-keys] recovery: marking the append failed', session.userId, err instanceof Error ? err.message : 'error');
  }
  // The account is told it happened (every device was told by appendEntry's notice seam).
  const account = await getUserById(session.userId);
  if (account) {
    try {
      await sendRecoveryMail({ kind: 'appended', to: { email: account.email, name: account.name }, op: row.entry.op as RecoveryOp });
    } catch (err) {
      console.error('[device-keys] recovery completed mail failed', session.userId, err instanceof Error ? err.message : 'error');
    }
  }
  return code;
}

// ─── 4. redeem ───────────────────────────────────────────────────────────────

export async function redeemHandoff(body: Record<string, unknown>): Promise<{ head: ChainHead; entry_hash: string }> {
  if (typeof body.code !== 'string' || body.code.length === 0 || body.code.length > 128) {
    refuse(404, 'HANDOFF_UNKNOWN', 'unknown recovery code');
  }
  const verifier = body.code_verifier;
  if (typeof verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) {
    refuse(400, 'MALFORMED', 'code_verifier must be 43 to 128 characters (RFC 7636)');
  }
  const codeHash = sha256Hex(body.code);
  const challenge = b64uEncode(new Uint8Array(createHash('sha256').update(verifier, 'ascii').digest()));

  const out = await getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{
      code_challenge: string; code_expires_at: number | null; redeemed_at: number | null; status: string;
      head_seq: number | null; head_hash: string | null; entry_hash: string; user_id: string; authorized_at: number | null; entry_seq: string;
    }>`
      select code_challenge, code_expires_at, redeemed_at, status, head_seq, head_hash, entry_hash, user_id, authorized_at, entry->>'seq' as entry_seq
      from recovery_handoffs where code_hash = ${codeHash} for update
    `.execute(trx);
    const row = rows[0];
    if (!row) return { err: { status: 404, code: 'HANDOFF_UNKNOWN' } };
    // Any attempt uses the code up (RFC 7636 guidance): a wrong verifier does not allow a second guess.
    if (row.redeemed_at !== null) return { err: { status: 409, code: 'HANDOFF_USED' } };
    await sql`update recovery_handoffs set redeemed_at = ${nowSec()} where code_hash = ${codeHash} and redeemed_at is null`.execute(trx);
    // A code whose entry was not appended (still in the append, or refused) is not a code. The state says
    // `appended`; if marking it failed after a successful append the row still says `authorized`, and then
    // the CHAIN decides: the entry must be stored at its seq with its hash.
    let head: ChainHead | null = null;
    let codeExpires: number | null = null;
    if (row.status === 'appended' && row.head_seq !== null && row.head_hash !== null && row.code_expires_at !== null) {
      head = { seq: row.head_seq, hash: row.head_hash };
      codeExpires = row.code_expires_at;
    } else if (row.status === 'authorized' && row.authorized_at !== null) {
      const { rows: stored } = await sql<{ entry_hash: string }>`
        select entry_hash from device_chain_entries where user_id = ${row.user_id} and seq = ${Number(row.entry_seq)}
      `.execute(trx);
      if (stored[0] && stored[0].entry_hash === row.entry_hash) {
        head = { seq: Number(row.entry_seq), hash: row.entry_hash };
        codeExpires = Number(row.authorized_at) + HANDOFF_CODE_TTL;
      }
    }
    if (!head || codeExpires === null) return { err: { status: 404, code: 'HANDOFF_UNKNOWN' } };
    if (codeExpires <= nowSec()) return { err: { status: 410, code: 'HANDOFF_EXPIRED' } };
    const a = Buffer.from(row.code_challenge);
    const b = Buffer.from(challenge);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return { err: { status: 403, code: 'PKCE_MISMATCH' } };
    return { ok: { head, entry_hash: row.entry_hash } };
  });
  if ('err' in out && out.err) refuse(out.err.status, out.err.code, `recovery refused: ${out.err.code}`);
  return out.ok!;
}
