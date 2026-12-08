/**
 * Registration Store — Postgres. See docs/data-model.md.
 *
 * Tables: pending_registrations, resend_cooldowns, waitlist_entries,
 * invite_codes, login_tokens.
 */

import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import { getDb, type Executor } from './db';

const PENDING_TTL = 24 * 60 * 60; // 24 hours (seconds)
const RESEND_COOLDOWN = 5 * 60; // 5 minutes between verification-email re-sends

export const PURPOSE_KEYS = [
  'private',
  'testing',
  'evaluating',
  'organization',
  'institution',
  'research',
  'leader_conversation',
  'ai_implementation',
] as const;
export type PurposeKey = typeof PURPOSE_KEYS[number];

export const COMPANY_SIZE_KEYS = ['lt50', '50-199', '200-999', '1000plus'] as const;
export type CompanySizeKey = typeof COMPANY_SIZE_KEYS[number];

export interface RegistrationDetails {
  company?: string;
  companySize?: CompanySizeKey;
  phone?: string;
}

export interface PendingRegistration {
  token: string;
  email: string;
  name: string;
  purpose?: PurposeKey;
  purposeNote?: string;
  details?: RegistrationDetails;
  inviteCode?: string;
  createdAt: number;
}

export interface WaitlistEntry {
  email: string;
  name: string;
  purpose?: PurposeKey;
  purposeNote?: string;
  details?: RegistrationDetails;
  emailVerifiedAt: number;
  status: 'pending' | 'approved' | 'rejected';
  approvedAt?: number;
  approvedBy?: string;
}

export interface InviteCode {
  code: string;
  createdBy: string;
  createdAt: number;
  expiresAt: number | null;
  maxUses: number | null;
  usedCount: number;
  usedBy: string[];
}

function nowMs(): number {
  return Date.now();
}

// ─── Pending Registrations ───────────────────────────────────────────────────

interface PendingRow {
  token: string;
  email: string;
  name: string;
  purpose: string | null;
  purpose_note: string | null;
  details: RegistrationDetails | null;
  invite_code: string | null;
  created_at: number;
  expires_at: number;
}

function pendingFromRow(row: PendingRow): PendingRegistration {
  return {
    token: row.token,
    email: row.email,
    name: row.name,
    purpose: (row.purpose as PurposeKey) ?? undefined,
    purposeNote: row.purpose_note ?? undefined,
    details: row.details ?? undefined,
    inviteCode: row.invite_code ?? undefined,
    createdAt: row.created_at,
  };
}

export async function createPendingRegistration(
  email: string,
  name: string,
  inviteCode?: string,
  purpose?: PurposeKey,
  purposeNote?: string,
  details?: RegistrationDetails,
): Promise<string> {
  const token = randomUUID();
  const lower = email.toLowerCase();
  const createdAt = nowMs();
  const expiresAt = createdAt + PENDING_TTL * 1000;

  // A dedup email pointer with the same 24h TTL, so at most one live pending
  // registration exists per email (mirrors the Redis `reg:pending-email:` key).
  await sql`
    insert into pending_registrations (token, email, name, purpose, purpose_note, details, invite_code, created_at, expires_at)
    values (${token}, ${lower}, ${name}, ${purpose ?? null}, ${purposeNote ?? null}, ${details ? JSON.stringify(details) : null}::jsonb, ${inviteCode ?? null}, ${createdAt}, ${expiresAt})
    on conflict (email) do update set
      token = excluded.token, name = excluded.name, purpose = excluded.purpose,
      purpose_note = excluded.purpose_note, details = excluded.details,
      invite_code = excluded.invite_code, created_at = excluded.created_at, expires_at = excluded.expires_at
  `.execute(getDb());

  return token;
}

/** The pending-registration token for an email, or null. */
export async function getPendingTokenByEmail(email: string): Promise<string | null> {
  const { rows } = await sql<{ token: string }>`
    select token from pending_registrations where email = ${email.toLowerCase()} and expires_at > ${nowMs()}
  `.execute(getDb());
  return rows[0]?.token ?? null;
}

/** Re-arm the 24h validity on an existing pending registration (token reused). */
export async function refreshPendingRegistration(pending: PendingRegistration): Promise<void> {
  const expiresAt = nowMs() + PENDING_TTL * 1000;
  await sql`
    update pending_registrations set expires_at = ${expiresAt} where token = ${pending.token}
  `.execute(getDb());
}

/**
 * Seconds left on the verification-email resend cooldown for an email
 * (0 = a re-send is allowed).
 */
export async function resendCooldownRemaining(email: string): Promise<number> {
  const { rows } = await sql<{ expires_at: number }>`
    select expires_at from resend_cooldowns where email = ${email.toLowerCase()}
  `.execute(getDb());
  const row = rows[0];
  if (!row) return 0;
  return Math.max(0, Math.ceil((row.expires_at - nowMs()) / 1000));
}

/** Start (or restart) the resend cooldown for an email. */
export async function startResendCooldown(email: string): Promise<void> {
  const expiresAt = nowMs() + RESEND_COOLDOWN * 1000;
  await sql`
    insert into resend_cooldowns (email, expires_at) values (${email.toLowerCase()}, ${expiresAt})
    on conflict (email) do update set expires_at = excluded.expires_at
  `.execute(getDb());
}

export async function getPendingRegistration(token: string): Promise<PendingRegistration | null> {
  const { rows } = await sql<PendingRow>`
    select * from pending_registrations where token = ${token} and expires_at > ${nowMs()}
  `.execute(getDb());
  return rows[0] ? pendingFromRow(rows[0]) : null;
}

export async function deletePendingRegistration(token: string, email: string): Promise<void> {
  await sql`delete from pending_registrations where token = ${token} or email = ${email.toLowerCase()}`.execute(getDb());
}

export async function hasPendingRegistration(email: string): Promise<boolean> {
  const { rows } = await sql<{ token: string }>`
    select token from pending_registrations where email = ${email.toLowerCase()} and expires_at > ${nowMs()}
  `.execute(getDb());
  return rows.length > 0;
}

/** All pending email-verification registrations, newest first. */
export async function getPendingRegistrations(): Promise<PendingRegistration[]> {
  const { rows } = await sql<PendingRow>`
    select * from pending_registrations where expires_at > ${nowMs()} order by created_at desc
  `.execute(getDb());
  return rows.map(pendingFromRow);
}

/** Clear a pending registration by email (token record + email pointer). */
export async function deletePendingByEmail(email: string): Promise<void> {
  await sql`delete from pending_registrations where email = ${email.toLowerCase()}`.execute(getDb());
}

// ─── Waitlist ────────────────────────────────────────────────────────────────

interface WaitlistRow {
  email: string;
  name: string;
  purpose: string | null;
  purpose_note: string | null;
  details: RegistrationDetails | null;
  email_verified_at: number;
  status: string;
  approved_at: number | null;
  approved_by: string | null;
}

function waitlistFromRow(row: WaitlistRow): WaitlistEntry {
  return {
    email: row.email,
    name: row.name,
    purpose: (row.purpose as PurposeKey) ?? undefined,
    purposeNote: row.purpose_note ?? undefined,
    details: row.details ?? undefined,
    emailVerifiedAt: row.email_verified_at,
    status: row.status as WaitlistEntry['status'],
    approvedAt: row.approved_at ?? undefined,
    approvedBy: row.approved_by ?? undefined,
  };
}

export async function addToWaitlist(
  email: string,
  name: string,
  purpose?: PurposeKey,
  purposeNote?: string,
  details?: RegistrationDetails,
): Promise<WaitlistEntry> {
  const lower = email.toLowerCase();
  const emailVerifiedAt = nowMs();
  await sql`
    insert into waitlist_entries (email, name, purpose, purpose_note, details, email_verified_at, status)
    values (${lower}, ${name}, ${purpose ?? null}, ${purposeNote ?? null}, ${details ? JSON.stringify(details) : null}::jsonb, ${emailVerifiedAt}, 'pending')
    on conflict (email) do update set name = excluded.name, purpose = excluded.purpose,
      purpose_note = excluded.purpose_note, details = excluded.details, email_verified_at = excluded.email_verified_at
  `.execute(getDb());

  return { email: lower, name, purpose, purposeNote, details, emailVerifiedAt, status: 'pending' };
}

/**
 * Put an address on the waitlist only if it has no entry yet, in ONE statement (no check-then-write
 * race, nothing overwritten). True if this call made the entry.
 */
export async function addToWaitlistIfAbsent(email: string, name: string): Promise<boolean> {
  const { rows } = await sql`
    insert into waitlist_entries (email, name, email_verified_at, status)
    values (${email.toLowerCase()}, ${name}, ${nowMs()}, 'pending')
    on conflict (email) do nothing returning email
  `.execute(getDb());
  return rows.length === 1;
}

export async function getWaitlistEntry(email: string): Promise<WaitlistEntry | null> {
  const { rows } = await sql<WaitlistRow>`select * from waitlist_entries where email = ${email.toLowerCase()}`.execute(getDb());
  return rows[0] ? waitlistFromRow(rows[0]) : null;
}

export async function getWaitlist(): Promise<WaitlistEntry[]> {
  const { rows } = await sql<WaitlistRow>`select * from waitlist_entries order by email_verified_at asc`.execute(getDb());
  return rows.map(waitlistFromRow);
}

export async function removeWaitlistEntry(email: string): Promise<void> {
  await sql`delete from waitlist_entries where email = ${email.toLowerCase()}`.execute(getDb());
}

export async function updateWaitlistEntry(email: string, update: Partial<WaitlistEntry>): Promise<void> {
  const entry = await getWaitlistEntry(email);
  if (!entry) return;

  const merged = { ...entry, ...update };
  await sql`
    update waitlist_entries set
      name = ${merged.name}, purpose = ${merged.purpose ?? null}, purpose_note = ${merged.purposeNote ?? null},
      details = ${merged.details ? JSON.stringify(merged.details) : null}::jsonb,
      email_verified_at = ${merged.emailVerifiedAt}, status = ${merged.status},
      approved_at = ${merged.approvedAt ?? null}, approved_by = ${merged.approvedBy ?? null},
      rejected_at = case when ${merged.status} = 'rejected' then coalesce(rejected_at, ${nowMs()}) else null end
    where email = ${email.toLowerCase()}
  `.execute(getDb());
}

// ─── Invite Codes ────────────────────────────────────────────────────────────

interface InviteRow {
  code: string;
  created_by: string;
  created_at: number;
  expires_at: number | null;
  max_uses: number | null;
  used_count: number;
  used_by: string[];
}

function inviteFromRow(row: InviteRow): InviteCode {
  return {
    code: row.code,
    createdBy: row.created_by,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    maxUses: row.max_uses,
    usedCount: row.used_count,
    usedBy: row.used_by,
  };
}

export async function createInviteCode(
  createdBy: string,
  options?: { maxUses?: number; expiresInHours?: number },
): Promise<InviteCode> {
  const code = randomUUID().slice(0, 8).toUpperCase();
  const createdAt = nowMs();
  const expiresAt = options?.expiresInHours ? createdAt + options.expiresInHours * 60 * 60 * 1000 : null;
  const maxUses = options?.maxUses ?? null;

  await sql`
    insert into invite_codes (code, created_by, created_at, expires_at, max_uses, used_count, used_by)
    values (${code}, ${createdBy}, ${createdAt}, ${expiresAt}, ${maxUses}, 0, '[]'::jsonb)
  `.execute(getDb());

  return { code, createdBy, createdAt, expiresAt, maxUses, usedCount: 0, usedBy: [] };
}

export async function validateInviteCode(code: string): Promise<InviteCode | null> {
  const { rows } = await sql<InviteRow>`select * from invite_codes where code = ${code.toUpperCase()}`.execute(getDb());
  const row = rows[0];
  if (!row) return null;
  const invite = inviteFromRow(row);
  if (invite.expiresAt && Date.now() > invite.expiresAt) return null;
  if (invite.maxUses !== null && invite.usedCount >= invite.maxUses) return null;
  return invite;
}

/**
 * Atomic increment (fixes the lost-update read-then-write race: two parallel
 * consumes of the same code must both be recorded, not one overwrite the other).
 */
export async function consumeInviteCode(code: string, email: string): Promise<void> {
  await sql`
    update invite_codes
    set used_count = used_count + 1, used_by = used_by || to_jsonb(${email.toLowerCase()}::text)
    where code = ${code.toUpperCase()}
  `.execute(getDb());
}

/**
 * Use an invite code once, in ONE statement that also checks it (exists, not expired, uses left).
 * Returns false (and changes nothing) when it cannot be used. Two parallel callers cannot both
 * take the last use. Runs on `db`, so a caller's transaction can roll the use back.
 */
export async function tryConsumeInviteCode(code: string, email: string, db: Executor = getDb()): Promise<boolean> {
  const { rows } = await sql`
    update invite_codes
    set used_count = used_count + 1, used_by = used_by || to_jsonb(${email.toLowerCase()}::text)
    where code = ${code.toUpperCase()}
      and (expires_at is null or expires_at >= ${nowMs()})
      and (max_uses is null or used_count < max_uses)
    returning code
  `.execute(db);
  return rows.length === 1;
}

// ─── One-Time Login Tokens ───────────────────────────────────────────────────

const LOGIN_TOKEN_TTL = 7 * 24 * 60 * 60; // 7 days (seconds)

export async function createLoginToken(userId: string): Promise<string> {
  const token = randomUUID();
  const expiresAt = nowMs() + LOGIN_TOKEN_TTL * 1000;
  await sql`insert into login_tokens (token, user_id, expires_at) values (${token}, ${userId}, ${expiresAt})`.execute(getDb());
  return token;
}

/** Atomic DELETE … RETURNING: a token is consumed exactly once even under concurrency. */
export async function consumeLoginToken(token: string): Promise<string | null> {
  const { rows } = await sql<{ user_id: string; expires_at: number }>`
    delete from login_tokens where token = ${token} returning user_id, expires_at
  `.execute(getDb());
  const row = rows[0];
  if (!row) return null;
  if (row.expires_at <= nowMs()) return null;
  return row.user_id;
}

// ─── Invite Codes (listing) ───────────────────────────────────────────────────

export async function getAllInviteCodes(): Promise<InviteCode[]> {
  const { rows } = await sql<InviteRow>`select * from invite_codes order by created_at desc`.execute(getDb());
  return rows.map(inviteFromRow);
}
