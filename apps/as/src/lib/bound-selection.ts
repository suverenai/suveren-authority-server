/**
 * Which bounds govern the action being attempted?
 *
 * A cumulative bound counts the action types it governs (its `appliesTo`, else
 * every action type of the profile), so a ticket for a "write" must be checked
 * against the write limit and not the delete limit. Getting this
 * wrong is silent in both directions: apply too many bounds and unrelated
 * actions block each other; apply too few and a limit the user configured is
 * never enforced and nothing says so.
 *
 * The answer is read from the profile only (protocol.md → Bounds Schema,
 * rules 3 and 7):
 *   - a bound that declares `appliesTo` governs exactly the action types it names;
 *   - a bound without `appliesTo` governs EVERY action type of the profile.
 *
 * The bound's name is never read. An earlier version inferred the action type
 * from it (`write_daily_max` → `write`) and skipped the bound when the guess did
 * not match — calendar's `booking_daily_max` against an action type of `write`
 * enforced nothing for as long as it shipped. Reading absence as "all" can only
 * add a limit, never drop one.
 *
 * Per-transaction and enum bounds never carry `appliesTo`; for them this always
 * answers "applies", and their own check decides.
 */

export interface BoundSelectionField {
  boundType?: { kind?: string };
  appliesTo?: string[];
}

export interface BoundSelection {
  /** Whether this bound should be enforced for the current action. */
  applies: boolean;
}

/** An action type we could not determine carries no selection information. */
function isKnown(actionType: string | undefined): actionType is string {
  return !!actionType && actionType !== 'unknown';
}

export function selectBound(
  fieldDef: BoundSelectionField,
  actionType: string | undefined,
): BoundSelection {
  // No declaration: the bound governs every action type.
  if (!fieldDef.appliesTo) return { applies: true };
  // With no usable action type we cannot exclude anything, so the bound is
  // enforced (fail closed).
  if (!isKnown(actionType)) return { applies: true };
  return { applies: fieldDef.appliesTo.includes(actionType) };
}

/**
 * The action types whose receipts a cumulative bound counts: the list its
 * `appliesTo` names, or `null` — every action type of the profile — when it
 * declares none (protocol.md, Cumulative Tracking rule 4). Pass the result to
 * `getWindowedConsumption`. The bound's name is never read.
 */
export function boundActionTypeScope(fieldDef: BoundSelectionField): string[] | null {
  return fieldDef.appliesTo ? [...fieldDef.appliesTo] : null;
}
