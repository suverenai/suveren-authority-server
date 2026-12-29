/**
 * Ticket-path checks that read only what the profile declares (security plan C0 and C8, security review 1a).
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
        if (selectBound(def, actionType).applies) return false;
        break;
      case 'per_transaction':
        if (bt.requiredFor?.includes(actionType)) return false;
        break;
      case 'enum':
        if (switchGoverns(name, def, actionType)) return false;
        break;
    }
  }
  return true;
}

/**
 * Does this capability switch (an enum bound) govern this action type? It names it in `appliesTo`, or it is named for it
 * (`<actionType>_...`, the convention the shipped profiles use for their switches, e.g. `delete_access` for `delete`). The one rule
 * for C0 above and for the switched-off check below, so the two can never disagree on which switch governs an action.
 */
function switchGoverns(name: string, def: ProfileBoundsField, actionType: string): boolean {
  return def.appliesTo?.includes(actionType) === true || name.startsWith(`${actionType}_`);
}

export interface SwitchedOff {
  /** The switch (bounds field) that turns this action type off. */
  field: string;
  /** The value the mandate signed for it: the profile's most restrictive one. */
  value: string;
  /** The switch's allowed values, most permissive first (spec rule 10). */
  values: string[];
}

/**
 * C0b (security review 1a): a capability switch that governs this action type and that the mandate sets to the profile's MOST
 * RESTRICTIVE value (the last of its `values`; an enum's values are ordered most permissive first, spec rule 10) turns the action
 * off: `delete_access: "none"` means no `delete`. The Gatekeeper refuses such a call before it asks for a ticket (spec: an enum
 * bound is a capability check at tool-proxy time); this is the Authority Server refusing it as well, for a request that did not come
 * through such a Gatekeeper (a colleague's account, a modified gateway). Defence in depth: it only ever refuses more.
 *
 * Read from the profile only (which switch governs, and which value is the most restrictive); no profile, action type or field is
 * named here. A switch with fewer than two values has no "off" and is skipped. `bounds` are the mandate's signed cleartext bounds.
 * Returns the first switch that turns the action off, in the profile's field order, or null.
 */
export function findSwitchedOff(profile: AgentProfile, bounds: Record<string, unknown>, actionType: string): SwitchedOff | null {
  const fields = (profile.boundsSchema?.fields ?? {}) as Record<string, ProfileBoundsField>;
  for (const [name, def] of Object.entries(fields)) {
    if (name === 'profile' || name === 'path') continue;
    const bt = def.boundType;
    if (bt?.kind !== 'enum' || !Array.isArray(bt.values) || bt.values.length < 2) continue;
    if (!switchGoverns(name, def, actionType)) continue;
    const value = bounds[name];
    if (typeof value === 'string' && value === bt.values[bt.values.length - 1]) return { field: name, value, values: [...bt.values] };
  }
  return null;
}

/**
 * C8: every value a bound reads (`of` of a sum or per-transaction bound) must be a finite, non-negative number
 * when present. A plain decimal string is accepted, as the older gateways may send one. Returns the first
 * offending field name, or null. A value that is present but not a number, on a field a per-transaction bound
 * requires for this action type (`requiredFor`), is left to that bound's own refusal (BOUND_EXCEEDED, as before).
 */
export function findInvalidAmount(
  execution: Record<string, unknown>,
  profile: AgentProfile,
  actionType?: string,
  bounds?: Record<string, unknown>,
): string | null {
  const fields = (profile.boundsSchema?.fields ?? {}) as Record<string, ProfileBoundsField>;
  const read = new Set<string>();
  const ownRefusal = new Set<string>();
  for (const [name, def] of Object.entries(fields)) {
    const bt = def.boundType;
    if (bt && (bt.kind === 'cumulative_sum' || bt.kind === 'per_transaction')) read.add(bt.of);
    // Security review A6-3: the bound's own refusal answers only when that bound actually runs, i.e. the mandate sets it
    // (`bounds` given). Without it a blank or hex string on a requiredFor field slipped through untouched.
    if (bt?.kind === 'per_transaction' && actionType !== undefined && bt.requiredFor?.includes(actionType)
        && (bounds === undefined || bounds[name] !== undefined)) ownRefusal.add(bt.of);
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
