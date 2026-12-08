/**
 * Which bounds govern the action being attempted?
 *
 * Cumulative consumption is tracked per action type, so a receipt for a "write"
 * must be checked against the write limit and not the delete limit. Getting this
 * wrong is silent in both directions: apply too many bounds and unrelated
 * actions block each other; apply too few and a limit the user configured is
 * never enforced and nothing says so.
 *
 * Preferred answer is the profile's declared `appliesTo`. Absent that, the
 * action type is inferred from the FIELD NAME (`write_daily_max` → `write`),
 * which is a convention rather than a contract — calendar's `booking_daily_max`
 * against an action type of `write` matched nothing and was skipped for as long
 * as it shipped. Every fallback that skips a bound returns a warning so those
 * cases are visible instead of silent.
 *
 * Extracted from the receipt route so the rule can be table-tested directly:
 * it is the logic that quietly dropped a real limit, and it was previously
 * reachable only through a full end-to-end run.
 */

export interface BoundSelectionField {
  boundType?: { kind?: string };
  appliesTo?: string[];
}

export interface BoundSelection {
  /** Whether this bound should be enforced for the current action. */
  applies: boolean;
  /** Present only when the name-convention fallback SKIPPED the bound. */
  warning?: string;
}

/** An action type we could not determine carries no selection information. */
function isKnown(actionType: string | undefined): actionType is string {
  return !!actionType && actionType !== 'unknown';
}

export function selectBound(
  fieldName: string,
  fieldDef: BoundSelectionField,
  actionType: string | undefined,
  profileId = 'unknown',
): BoundSelection {
  // Declared wins. With no usable action type we cannot exclude anything, so
  // the bound is enforced (fail closed).
  if (fieldDef.appliesTo) {
    if (!isKnown(actionType)) return { applies: true };
    return { applies: fieldDef.appliesTo.includes(actionType) };
  }

  // The convention only ever disambiguated count bounds. Sum bounds are
  // governed by their `of` field and stay unfiltered.
  if (fieldDef.boundType?.kind !== 'cumulative_count' || !isKnown(actionType)) {
    return { applies: true };
  }

  const prefix = fieldName.replace(/_(?:daily|monthly|weekly)_max$/, '');
  const namedForAnAction = prefix !== fieldName;
  // `transaction_count_*` bounds intentionally span every action type.
  const matches = prefix === actionType || prefix.startsWith('transaction');

  if (namedForAnAction && !matches) {
    return {
      applies: false,
      warning:
        `[AS] Bound "${fieldName}" (profile ${profileId}) declares no appliesTo, and its ` +
        `inferred action type "${prefix}" does not match "${actionType}" — NOT ENFORCED for ` +
        `this call. Add appliesTo: ["${actionType}"] to the profile's boundsSchema if it ` +
        `should apply here.`,
    };
  }

  return { applies: true };
}
