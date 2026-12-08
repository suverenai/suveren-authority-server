/**
 * Two ticket-path checks that read only what the profile declares (security plan C0 and C8).
 * Nothing here names a profile, an action type, a bound or a field.
 */
import type { AgentProfile, ProfileBoundsField } from '@humanagencyp/hap-core';
import { selectBound } from '@/lib/bound-selection';

/**
 * C0: does anything in the profile govern this action type?
 *
 * An action type that no bound and no capability switch governs is ticketed without any limit: nothing the
 * Authority Server checks can stop it, and a mandate that reads "no create, no update, no delete" says nothing
 * about it. Governed means one of:
 *   - a cumulative (count or sum) bound that the profile says applies to it (`selectBound`, the same rule the
 *     bound check itself uses);
 *   - a per-transaction bound that lists it in `requiredFor` (without that, an absent value is simply skipped);
 *   - a capability switch (an enum bound) that names it in `appliesTo`, or is named for it (`<actionType>_...`,
 *     the convention the shipped profiles use for their switches).
 *
 * A profile that declares no `actionTypes` registry (old versions) cannot say which types exist, so nothing is
 * refused for it. Returns true when the action type is NOT governed.
 */
export function isUngovernedActionType(profile: AgentProfile, actionType: string): boolean {
  const schema = profile.boundsSchema as { actionTypes?: unknown; fields?: Record<string, ProfileBoundsField> } | undefined;
  if (!Array.isArray(schema?.actionTypes) || schema.actionTypes.length === 0) return false;
  for (const [name, def] of Object.entries(schema.fields ?? {})) {
    if (name === 'profile' || name === 'path') continue;
    const bt = def.boundType;
    if (!bt) continue;
    switch (bt.kind) {
      case 'cumulative_count':
      case 'cumulative_sum':
        if (selectBound(name, def, actionType).applies) return false;
        break;
      case 'per_transaction':
        if (bt.requiredFor?.includes(actionType)) return false;
        break;
      case 'enum':
        if (def.appliesTo?.includes(actionType) || name.startsWith(`${actionType}_`)) return false;
        break;
    }
  }
  return true;
}

/**
 * C8: every value a bound reads (`of` of a sum or per-transaction bound) must be a finite, non-negative number
 * when present. A plain decimal string is accepted, as the older gateways may send one. Returns the first
 * offending field name, or null. A value that is present but not a number, on a field a per-transaction bound
 * requires for this action type (`requiredFor`), is left to that bound's own refusal (BOUND_EXCEEDED, as before).
 */
export function findInvalidAmount(execution: Record<string, unknown>, profile: AgentProfile, actionType?: string): string | null {
  const fields = (profile.boundsSchema?.fields ?? {}) as Record<string, ProfileBoundsField>;
  const read = new Set<string>();
  const ownRefusal = new Set<string>();
  for (const def of Object.values(fields)) {
    const bt = def.boundType;
    if (bt && (bt.kind === 'cumulative_sum' || bt.kind === 'per_transaction')) read.add(bt.of);
    if (bt?.kind === 'per_transaction' && actionType !== undefined && bt.requiredFor?.includes(actionType)) ownRefusal.add(bt.of);
  }
  for (const field of read) {
    const v = execution[field];
    if (v === undefined || v === null) continue;
    if (typeof v === 'number') {
      if (!Number.isFinite(v) || v < 0) return field;
    } else if (typeof v === 'string') {
      // A string that is not a plain non-negative decimal: refused, except where the bound's own requiredFor
      // refusal (BOUND_EXCEEDED, as before) answers for it. Arrays, booleans and objects are always refused.
      if (/^\s*-/.test(v) || (!/^\d+(\.\d+)?$/.test(v) && !ownRefusal.has(field))) return field;
    } else {
      return field;
    }
  }
  return null;
}
