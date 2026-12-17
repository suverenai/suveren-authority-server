/**
 * Profile Config Store — Postgres (`group_profile_configs` table).
 * See docs/data-model.md.
 *
 * Per-profile role and cap configuration for teams. Replaces the write path
 * of limits-store.ts.
 *
 * Team permissions, above-cap approval, read limits (direction: content/0.7/review.md "Group roles: who
 * may grant, who approves above the cap" and "A group can cap reads and
 * capability switches", hap-protocol #14) replaces the single `approvers`
 * role (grant + above-cap control conflated) with two roles:
 *
 *   - `grantors`  — who may SIGN (create) a mandate for this profile in this
 *     team. `'all'` means every current and future member. Never empty when
 *     a config exists (an empty grantor list is "not available", same as
 *     today's empty `approvers`).
 *   - `approvers` — who may approve a proposal an above-cap action raises.
 *     MAY be empty — with no approvers every cap collapses to hard (below).
 *   - `approvals` — how many DISTINCT approvers must approve before an
 *     above-cap proposal commits. Default 1 ("one approval is enough"). The proposer themselves never counts (enforced
 *     at the approve route, not here — this store only holds the number).
 *
 * Semantics, as enforced by the mandate route's team gate:
 *   - `grantors` is WHO MAY SIGN this profile in the team. Empty (or no
 *     config at all) means the profile is not available to the team.
 *   - Caps are optional, per-field, and each carries a `kind`:
 *       - `'hard'`     — a request above the cap is refused at signing time,
 *                        never routed to approval.
 *       - `'approval'` — a request above the cap is signed as a
 *                        `review_above_cap` mandate; a CALL that then
 *                        exceeds it at ticket time is routed to `approvers`.
 *     `effectiveCapKind` below OVERRIDES the stored kind to `'hard'` in two
 *     cases the admin cannot choose around, regardless of what is stored:
 *       1. the field is `enforcedBy: "gatekeeper"` (a read limit — reads
 *          carry no ticket, so nothing could ever clear an approval one read
 *          at a time; review.md "A group can cap reads...", rule 1);
 *       2. the field's `boundType.kind === 'enum'` (a capability switch —
 *          there is no per-call amount to approve one unit of; review.md
 *          same entry, rule 3 only ever describes enum caps as checked at
 *          signing, never as a ticket-time approval path);
 *       3. the config has no approvers at all (review.md rule 5: "With no
 *          above-cap approvers every cap is hard").
 *     This is why `caps` stores a `kind` the admin picked, but nothing
 *     downstream may trust it blindly — always read through
 *     `effectiveCapKind`/`checkCaps`.
 *
 * Cap VALUES may be numbers (per_transaction/cumulative_*) or strings (an
 * enum bound's value). `enumExceedsCap` below is how a string cap is
 * compared — see its doc comment for an important, unresolved finding about
 * the `values` ordering every current profile actually uses.
 */

import { sql } from 'kysely';
import { getDb } from './db';

// ─── Types ──────────────────────────────────────────────────────────────────

export type CapKind = 'hard' | 'approval';

export interface CapConfig {
  value: number | string;
  kind: CapKind;
}

/**
 * What the store persists and resolves to. `grantors`/`approvals` are typed
 * optional even though every REAL read (`getProfileConfig`,
 * `getProfileConfigsForGroup`) always fills them — this is deliberate so a
 * test double (or any other hand-built `ProfileConfig`) that predates TR5
 * and only sets `approvers` still behaves correctly under the fallback
 * rules below, rather than every call site needing its own `?? default`.
 * `isGrantor`/`effectiveCapKind`/every route in this phase read through
 * those fallbacks — never `config.grantors`/`config.approvals` directly.
 */
export interface ProfileConfig {
  /** Who may grant (sign) this profile for the team. `'all'` = every member.
   *  Absent → falls back to `approvers` (pre-TR5 behaviour: the one role
   *  that existed covered both). */
  grantors?: string[] | 'all';
  /** Who may approve an above-cap proposal. May be empty. */
  approvers: string[];
  /** Distinct approvals needed before an above-cap proposal commits. >= 1.
   *  Absent → defaults to 1 ("one approval is enough"). */
  approvals?: number;
  caps?: Record<string, CapConfig>;
}

/** `config.grantors`, defaulted. Every reader of grantors goes through this
 *  (never `config.grantors` directly) — see `ProfileConfig`'s doc comment. */
export function effectiveGrantors(config: Pick<ProfileConfig, 'grantors' | 'approvers'>): string[] | 'all' {
  return config.grantors ?? config.approvers;
}

/** Is the area on for the team? Settings exist AND name at least one grantor ("all" counts). One answer for the mandate route,
 *  the ticket route and the dashboard's switch-off: settings without grantors are the same as no settings. */
export function areaIsOn(config: Pick<ProfileConfig, 'grantors' | 'approvers'> | null | undefined): boolean {
  if (!config) return false;
  const grantors = effectiveGrantors(config);
  return grantors === 'all' || grantors.length > 0;
}

/** `config.approvals`, defaulted. Every reader of the approvals count goes
 *  through this (never `config.approvals` directly). */
export function effectiveApprovals(config: Pick<ProfileConfig, 'approvals'>): number {
  return config.approvals ?? 1;
}

/**
 * What a caller may PASS to `setProfileConfig` — `grantors`/`approvals` are
 * optional (defaulted), and a cap's value may be given as a bare number for
 * backward compatibility with every pre-TR5 caller (defaults to `kind:
 * 'approval'` — the TR5 migration's own rule for existing data: "nobody
 * loses grant permission", and a bare number predates the hard/approval
 * choice existing at all, so it is read as the more permissive of the two).
 */
export interface ProfileConfigInput {
  approvers: string[];
  grantors?: string[] | 'all';
  approvals?: number;
  caps?: Record<string, CapConfig | number | string>;
}

/**
 * What a route hands back to a CLIENT (gateway or the AS's own dashboard) —
 * never `ProfileConfig` directly.
 *
 * Production compat fix (PR #86 follow-up, 2026-10-14): #86 changed
 * `ProfileConfig['caps']` from `Record<string, number | string>` (a bare
 * value) to `Record<string, CapConfig>` (`{ value, kind }`) so a cap could
 * carry hard/approval. Every installed gateway (BoundsEditor.tsx's
 * `computeCapZone`/`violatingKeys`) still does `val > cap` against
 * `caps: Record<string, number>` — against an object that comparison is
 * always `false`, so the above-cap/hard-ceiling zone silently stopped
 * rendering the moment a team's caps endpoint started returning `#86`'s
 * shape. `caps` on the wire must stay EXACTLY the pre-#86 shape (the value
 * only); the `kind` choice goes in a new, additive field instead, so an
 * old client that has never heard of it is unaffected.
 */
export interface ClientProfileConfig {
  approvers: string[];
  grantors?: string[] | 'all';
  approvals?: number;
  /** Bare cap values only — pre-#86 shape, unchanged on purpose. */
  caps?: Record<string, number | string>;
  /** NEW, additive: the `kind` choice `caps` no longer carries inline. Keyed
   *  the same as `caps`. Absent entirely on a config with no caps, same as
   *  `caps` itself. An old client that doesn't know this field simply never
   *  reads it — `caps` alone is enough to reproduce its pre-#86 behaviour. */
  capKinds?: Record<string, CapKind>;
}

/** `ProfileConfig` (internal store/resolve shape) → `ClientProfileConfig`
 *  (wire shape) — see that type's doc comment for why this split exists.
 *  Every route that sends a `ProfileConfig` to a client goes through this,
 *  never serializes `config.caps` directly. */
export function toClientProfileConfig(
  config: ProfileConfig,
  /** The profile's bounds fields. When given, `capKinds` reports the kind each
   *  cap is ENFORCED as under v0.8 (a cap on a cumulative bound is hard), not
   *  the stored choice, so a gateway never offers "above N needs approval" on
   *  a bound where the Authority Server refuses it. Stored rows are not changed. */
  fieldDefs?: Record<string, CapFieldShape>,
): ClientProfileConfig {
  const { caps, ...rest } = config;
  if (!caps || Object.keys(caps).length === 0) return { ...rest };

  const flatCaps: Record<string, number | string> = {};
  const capKinds: Record<string, CapKind> = {};
  for (const [field, cap] of Object.entries(caps)) {
    flatCaps[field] = cap.value;
    capKinds[field] = fieldDefs ? effectiveCapKind(config, fieldDefs[field], cap.kind, { v08: true }) : cap.kind;
  }
  return { ...rest, caps: flatCaps, capKinds };
}

function normalizeCaps(
  caps: ProfileConfigInput['caps'],
): Record<string, CapConfig> | undefined {
  if (!caps) return undefined;
  const out: Record<string, CapConfig> = {};
  for (const [field, v] of Object.entries(caps)) {
    out[field] = typeof v === 'object' && v !== null ? v : { value: v, kind: 'approval' };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Fill every optional field with its decided default — EXCEPT `grantors`,
 * which is deliberately left as-given (possibly absent). `approvals`
 * defaults safely to a literal 1 because nothing else derives it. `grantors`
 * must NOT default to a snapshot of `approvers` here: that would freeze
 * today's approvers into a stored grantors list, and a LATER write that
 * only changes `approvers` (e.g. `scripts/migrate-team-approvers.ts`
 * spreading `{...existingConfig, approvers: target}`) would silently keep
 * the stale snapshot instead of tracking the new approvers — exactly the
 * "fell back to approvers" behaviour the absence of a row is supposed to
 * give for free. Leaving it absent/null keeps the fallback genuinely
 * dynamic: `effectiveGrantors`/`isGrantor` compute it from CURRENT
 * `approvers` on every read, never a frozen copy.
 */
export function normalizeProfileConfig(input: ProfileConfigInput): ProfileConfig {
  return {
    ...(input.grantors !== undefined ? { grantors: input.grantors } : {}),
    approvers: input.approvers,
    approvals: input.approvals ?? 1,
    ...(normalizeCaps(input.caps) ? { caps: normalizeCaps(input.caps) } : {}),
  };
}

export async function getProfileConfig(groupId: string, profileId: string): Promise<ProfileConfig | null> {
  const { rows } = await sql<{
    approvers: string[];
    grantors: string[] | 'all' | null;
    approvals: number | null;
    caps: Record<string, CapConfig> | null;
  }>`
    select approvers, grantors, approvals, caps from group_profile_configs where group_id = ${groupId} and profile_id = ${profileId}
  `.execute(getDb());
  const row = rows[0];
  if (!row) return null;
  return {
    approvers: row.approvers,
    // NOT `?? row.approvers` — see normalizeProfileConfig's doc comment.
    // null stays null/absent so effectiveGrantors recomputes from the
    // CURRENT approvers every read, not whatever they were when this row
    // was last written.
    ...(row.grantors !== null ? { grantors: row.grantors } : {}),
    approvals: row.approvals ?? 1,
    ...(row.caps ? { caps: row.caps } : {}),
  };
}

export async function setProfileConfig(groupId: string, profileId: string, config: ProfileConfigInput): Promise<void> {
  const normalized = normalizeProfileConfig(config);
  await sql`
    insert into group_profile_configs (group_id, profile_id, approvers, grantors, approvals, caps)
    values (
      ${groupId}, ${profileId},
      ${JSON.stringify(normalized.approvers)}::jsonb,
      ${normalized.grantors !== undefined ? JSON.stringify(normalized.grantors) : null}::jsonb,
      ${normalized.approvals},
      ${normalized.caps ? JSON.stringify(normalized.caps) : null}::jsonb
    )
    on conflict (group_id, profile_id) do update set
      approvers = excluded.approvers,
      grantors = excluded.grantors,
      approvals = excluded.approvals,
      caps = excluded.caps
  `.execute(getDb());
}

/**
 * Every configured profile id for a group, keyed by the full profile id
 * (e.g. `github.com/…/customers@0.9`). Used by profile-config-inherit.ts to
 * find the nearest older configured version of a profile when the exact
 * version has no config of its own — the carry-over map must see every
 * version the group has ever saved, not just the one being requested.
 */
export async function getProfileConfigsForGroup(groupId: string): Promise<Record<string, ProfileConfig>> {
  const { rows } = await sql<{
    profile_id: string;
    approvers: string[];
    grantors: string[] | 'all' | null;
    approvals: number | null;
    caps: Record<string, CapConfig> | null;
  }>`
    select profile_id, approvers, grantors, approvals, caps from group_profile_configs where group_id = ${groupId}
  `.execute(getDb());
  const out: Record<string, ProfileConfig> = {};
  for (const row of rows) {
    out[row.profile_id] = {
      approvers: row.approvers,
      // See getProfileConfig's comment: NOT `?? row.approvers`.
      ...(row.grantors !== null ? { grantors: row.grantors } : {}),
      approvals: row.approvals ?? 1,
      ...(row.caps ? { caps: row.caps } : {}),
    };
  }
  return out;
}

export async function deleteProfileConfig(groupId: string, profileId: string): Promise<void> {
  await sql`delete from group_profile_configs where group_id = ${groupId} and profile_id = ${profileId}`.execute(getDb());
}

/**
 * The area of a profile id is `profileKeyOf` (profile-versions.ts): the id up to the LAST `@`, the same split the carry-over
 * between versions uses. SQL twin of it, for set-based statements: the id without a trailing `@<version>`.
 */
export const AREA_SQL_OF = (column: string): string => `regexp_replace(${column}, '@[^@]*$', '')`;

export async function deleteAllProfileConfigsForGroup(groupId: string): Promise<void> {
  await sql`delete from group_profile_configs where group_id = ${groupId}`.execute(getDb());
}

// ─── Grantor check ──────────────────────────────────────────────────────────

/** Is `userId` allowed to grant (sign) a mandate under this config? `'all'`
 *  means every member — the caller already knows `userId` is a member (the
 *  mandate route's membership gate runs first), so no member list is needed
 *  here. */
export function isGrantor(config: ProfileConfig, userId: string): boolean {
  const grantors = effectiveGrantors(config);
  return grantors === 'all' || grantors.includes(userId);
}

// ─── Cap field shape (schema-driven; never field names hardcoded) ──────────

/**
 * The minimal shape of a profile bounds field this module reads. hap-core's
 * `ProfileBoundsField` does not (yet) declare `enforcedBy` — it is read as
 * loose JSON here, same as every profile already carries it (e.g.
 * `email@0.8`'s `read_max_age_days`), just previously unread by any
 * enforcement code. Intersect/cast at the call site; this module never
 * assumes a concrete field NAME.
 */
export interface CapFieldShape {
  enforcedBy?: string;
  boundType?: { kind: string; values?: readonly string[] };
}

/**
 * The effective kind a cap is enforced as — overriding the admin's stored
 * choice in the cases nobody may choose around. See the module header for
 * the three forcing rules.
 */
export function effectiveCapKind(
  config: Pick<ProfileConfig, 'approvers'>,
  fieldDef: CapFieldShape | undefined,
  stored: CapKind,
  opts?: { v08?: boolean },
): CapKind {
  if (config.approvers.length === 0) return 'hard';
  if (fieldDef?.enforcedBy === 'gatekeeper') return 'hard';
  if (fieldDef?.boundType?.kind === 'enum') return 'hard';
  // v0.8 (protocol.md, Commitment Modes rule 7): a cap on a cumulative bound is
  // a hard group cap, decided at signing; approval above a limit works per
  // single action only. v0.7 keeps promoting cumulative approval caps.
  if (opts?.v08 && isCumulativeField(fieldDef)) return 'hard';
  return stored;
}

/** True for a bound whose type is known and is not per_transaction. */
export function isCumulativeField(fieldDef: CapFieldShape | undefined): boolean {
  const kind = fieldDef?.boundType?.kind;
  return kind !== undefined && kind !== 'per_transaction';
}

/**
 * Compare an enum cap against a requested value.
 *
 * review.md ("A group can cap reads and capability switches", rule 3) says
 * an enum bound's `values` are ordered MOST restrictive to LEAST — "a
 * mandate whose value comes later in the order exceeds the cap". That is
 * NOT how any shipped profile actually orders them: every enum boundType in
 * every bundled/hap-profiles profile checked while building this (email,
 * customers, reporting, records, sales, delegation, deploy —
 * `read_access`, `export_access`, `delete_access`, `archive_access`,
 * `rollback_allowed`) lists the PERMISSIVE value FIRST and the restrictive
 * one LAST — e.g. `read_access: ["unlimited", "none"]`, `rollback_allowed:
 * ["yes", "no"]`. Applying review.md's rule literally to the real arrays
 * would invert every comparison (capping at "none" would let "unlimited"
 * through, since index 0 < index 1). This function instead orders by the
 * ACTUAL, consistently-observed convention — index 0 = most permissive,
 * last index = most restrictive — and flags "exceeds" when the requested
 * value is EARLIER (more permissive) than the cap. This is a real
 * discrepancy between the written direction and every current profile's
 * data; it is not silently resolved — see the PR description for the
 * decision this needs from the maintainer (fix review.md's wording, or re-order
 * every profile's `values`, a breaking version bump per profile).
 */
export function enumExceedsCap(values: readonly string[], cap: string, requested: string): boolean {
  const capIndex = values.indexOf(cap);
  const reqIndex = values.indexOf(requested);
  if (capIndex === -1 || reqIndex === -1) return false; // unknown value — not this function's job to validate
  return reqIndex < capIndex;
}

export interface CapViolation {
  field: string;
  cap: number | string;
  requested: number | string;
  /** The EFFECTIVE kind (after effectiveCapKind's overrides) — never the
   *  raw stored choice. */
  kind: CapKind;
}

/**
 * Every cap in `config.caps` that `requestedBounds` exceeds, with its
 * effective kind. A field absent from `requestedBounds` is never flagged
 * here — see `findOmittedHardCapField` for the separate "team caps a
 * gatekeeper-enforced field but the mandate doesn't even mention it" case.
 */
export function checkCaps(
  config: ProfileConfig,
  requestedBounds: Record<string, unknown>,
  fieldDefs: Record<string, CapFieldShape>,
): CapViolation[] {
  const violations: CapViolation[] = [];
  if (!config.caps) return violations;
  for (const [field, capCfg] of Object.entries(config.caps)) {
    const requested = requestedBounds[field];
    if (requested === undefined) continue;
    const fieldDef = fieldDefs[field];
    const kind = effectiveCapKind(config, fieldDef, capCfg.kind);
    let exceeds = false;
    if (typeof capCfg.value === 'number' && typeof requested === 'number') {
      exceeds = requested > capCfg.value;
    } else if (typeof capCfg.value === 'string' && typeof requested === 'string') {
      const values = fieldDef?.boundType?.kind === 'enum' ? fieldDef.boundType.values ?? [] : [];
      exceeds = enumExceedsCap(values, capCfg.value, requested);
    }
    if (exceeds) violations.push({ field, cap: capCfg.value, requested: requested as number | string, kind });
  }
  return violations;
}

/**
 * Fields the team caps on a `enforcedBy: "gatekeeper"` field (always hard —
 * see `effectiveCapKind`) that `requestedBounds` does not even mention.
 *
 * Decision: REFUSE rather than silently fill in the team's
 * cap value as a default. The alternative — the AS filling the gap — would
 * sign a bound value the owner never actually chose; a clear refusal naming
 * the field and the required value is the honest option and lets the owner
 * (or the gateway on their behalf) resubmit with it set explicitly.
 */
export function findOmittedHardCapField(
  config: ProfileConfig,
  requestedBounds: Record<string, unknown>,
  fieldDefs: Record<string, CapFieldShape>,
): { field: string; cap: number | string } | null {
  if (!config.caps) return null;
  for (const [field, capCfg] of Object.entries(config.caps)) {
    if (requestedBounds[field] !== undefined) continue;
    const fieldDef = fieldDefs[field];
    if (fieldDef?.enforcedBy !== 'gatekeeper') continue; // only this forcing rule applies to "omitted" — an enum field is required:true on every profile checked, so it can't be omitted; a plain hard cap with no value is just unbounded, not a gap
    return { field, cap: capCfg.value };
  }
  return null;
}

// ─── Reset (for testing) ──────────────────────────────────────────────────────

export async function resetProfileConfigStore(): Promise<void> {
  await sql`truncate table group_profile_configs`.execute(getDb());
}
