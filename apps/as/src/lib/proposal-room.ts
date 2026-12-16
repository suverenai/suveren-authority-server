import type { ProfileBoundsField } from '@humanagencyp/hap-core';
import { checkBound, type BoundFailure } from '@/lib/bound-check';
import { selectBound, boundActionTypeScope } from '@/lib/bound-selection';
import { getProfileLimits } from '@/lib/limits-store';
import { resolveProfile } from '@/lib/profiles-store';
import { getWindowedConsumption } from '@/lib/receipts-store';
import type { AuthorizationRecord } from '@/lib/authz-store';

/**
 * Is there ROOM today for one more execution of this action under this
 * mandate's cumulative bounds?
 *
 * A proposal that could never be ticketed is a dead proposal: a person
 * approves it and the ticket is then refused ("Cumulative daily count (6)
 * exceeds send_daily_max=5"). The proposal route asks this question first and
 * refuses to create the proposal when the answer is no, with the very code and
 * message the ticket would have used (CUMULATIVE_LIMIT_EXCEEDED) — the check is
 * `checkBound` from lib/bound-check.ts, shared with the ticket route.
 *
 * Only the cumulative kinds are asked. Per-transaction and enum bounds are the
 * gateway's own local check and the ticket's; they do not change with time, so
 * they never turn an approved proposal dead.
 *
 * Consumption is read the way the ticket reads it: per (group, profile),
 * over the action types each bound governs (`appliesTo`, else all) and every
 * ticket of the group — not per mandate. The limit is
 * the stricter of the mandate's bound and the group's ceiling, exactly as at
 * ticket time. This is a read, not a reservation: the ticket still enforces
 * under its lock, and a limit that fills up AFTER the proposal exists is still
 * refused there (the proposal then carries `refusal`).
 *
 * Returns null when there is room, or when it cannot be asked (no actionType
 * on the request — an older gateway — or a profile without a bounds schema).
 */
export async function findNoRoomRefusal(input: {
  record: AuthorizationRecord;
  profileId: string;
  actionType: unknown;
  executionContext: Record<string, string | number>;
  v08: boolean;
}): Promise<BoundFailure | null> {
  const { record, profileId, actionType, executionContext, v08 } = input;
  if (typeof actionType !== 'string' || actionType.length === 0) return null;
  if (!record.groupId) return null;

  const profile = await resolveProfile(profileId);
  const boundsFields = profile?.boundsSchema?.fields;
  if (!profile || !boundsFields) return null;

  // Same reading of the stored bounds as the ticket route (see its note on
  // the legacy `{ _hash }` placeholder).
  const hasCleartextBounds =
    record.bounds && Object.keys(record.bounds).length > 0 && !('_hash' in record.bounds);
  const authBounds = (hasCleartextBounds ? record.bounds : {}) as Record<string, string | number>;
  const groupCeilings = (await getProfileLimits(record.groupId, profileId)) ?? {};
  // Per bound: the receipts of every action type that bound governs, as the ticket reads them.
  const windows = new Map<string, Awaited<ReturnType<typeof getWindowedConsumption>>>();

  for (const [fieldName, fieldDef] of Object.entries(boundsFields)) {
    if (fieldName === 'profile' || fieldName === 'path') continue;
    const kind = (fieldDef as ProfileBoundsField).boundType?.kind;
    if (kind !== 'cumulative_sum' && kind !== 'cumulative_count') continue;
    if (!selectBound(fieldDef as ProfileBoundsField, actionType).applies) continue;

    const authValue = authBounds[fieldName];
    const groupCeiling = (groupCeilings as Record<string, unknown>)[fieldName];
    const limits = [authValue, groupCeiling].filter((v): v is number => typeof v === 'number');
    if (limits.length === 0) continue;

    const scope = boundActionTypeScope(fieldDef as ProfileBoundsField);
    const scopeKey = scope === null ? '*' : JSON.stringify([...scope].sort());
    if (!windows.has(scopeKey)) {
      windows.set(scopeKey, await getWindowedConsumption(record.groupId, profileId, scope));
    }
    const failure = checkBound(fieldName, (fieldDef as ProfileBoundsField).boundType, Math.min(...limits), {
      windowed: windows.get(scopeKey)!,
      execCtx: executionContext,
      actionType,
      v08,
    });
    if (failure) return failure;
  }
  return null;
}

/** One cumulative bound as it stands today, for one action type. */
export interface CumulativeUsageEntry {
  /** The profile bound, e.g. "send_daily_max". */
  field: string;
  /** The action type this row is listed under. `used` counts every action type the bound governs. */
  action_type: string;
  kind: 'cumulative_count' | 'cumulative_sum';
  window: 'daily' | 'weekly' | 'monthly';
  /** cumulative_sum only: the execution field that is summed. */
  of?: string;
  /** Consumed in the window, team-wide — the numbers the ticket check adds one more call to. */
  used: number;
  /** The limit the ticket enforces: the stricter of the mandate's bound and the group ceiling. null if none is set. */
  limit: number | null;
}

/**
 * Today's consumption against every cumulative bound of a mandate, per
 * (group, profile) over the action types each bound governs, over every window the profile declares —
 * read exactly as the ticket reads it (getWindowedConsumption), so a card can
 * say "5 of 5" without a second source of truth.
 */
export async function cumulativeUsageFor(record: AuthorizationRecord): Promise<CumulativeUsageEntry[]> {
  if (!record.groupId) return [];
  const profile = await resolveProfile(record.profileId);
  const boundsFields = profile?.boundsSchema?.fields;
  if (!profile || !boundsFields) return [];
  const registry = (profile.boundsSchema as { actionTypes?: unknown }).actionTypes;
  const hasCleartextBounds =
    record.bounds && Object.keys(record.bounds).length > 0 && !('_hash' in record.bounds);
  const authBounds = (hasCleartextBounds ? record.bounds : {}) as Record<string, string | number>;
  const groupCeilings = ((await getProfileLimits(record.groupId, record.profileId)) ?? {}) as Record<string, unknown>;

  const windows = new Map<string, Awaited<ReturnType<typeof getWindowedConsumption>>>();
  const out: CumulativeUsageEntry[] = [];
  for (const [fieldName, fieldDef] of Object.entries(boundsFields)) {
    const def = fieldDef as ProfileBoundsField;
    const bt = def.boundType;
    if (bt?.kind !== 'cumulative_count' && bt?.kind !== 'cumulative_sum') continue;
    const candidates: string[] = Array.isArray(def.appliesTo) && def.appliesTo.length > 0
      ? def.appliesTo
      : Array.isArray(registry) ? (registry as string[]) : [];
    for (const actionType of candidates) {
      if (!selectBound(def, actionType).applies) continue;
      // `used` is what the bound is checked against: every action type it governs, not just this one.
      const scope = boundActionTypeScope(def);
      const scopeKey = scope === null ? '*' : JSON.stringify([...scope].sort());
      if (!windows.has(scopeKey)) {
        windows.set(scopeKey, await getWindowedConsumption(record.groupId, record.profileId, scope));
      }
      const w = windows.get(scopeKey)![bt.window];
      const limits = [authBounds[fieldName], groupCeilings[fieldName]].filter((v): v is number => typeof v === 'number');
      out.push({
        field: fieldName,
        action_type: actionType,
        kind: bt.kind,
        window: bt.window,
        ...(bt.kind === 'cumulative_sum' ? { of: bt.of } : {}),
        used: bt.kind === 'cumulative_sum' ? (w.sums[bt.of] ?? 0) : w.count,
        limit: limits.length ? Math.min(...limits) : null,
      });
    }
  }
  return out;
}
