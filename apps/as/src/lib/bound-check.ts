import type { BoundType } from '@humanagencyp/hap-core';
import type { StructuredError } from '@/lib/error-envelope';

/**
 * Bound enforcement shared by the ticket route (every bound, at issuance)
 * and the proposal route (cumulative bounds only, at creation — see
 * lib/proposal-room.ts). One implementation, so a proposal is refused with
 * exactly the code and message the ticket would have used.
 */

import type { WindowedConsumption } from '@/lib/receipts-store';

/**
 * A bound failure, as data rather than a built NextResponse. `checkBound`
 * used to return `NextResponse | null` directly, but a review-mode caller
 * now needs the raw `{ code, message }` BEFORE the response is built, to
 * refuse the committed proposal atomically (see `refuseTicket` below) —
 * cloning and re-parsing a NextResponse's body just to recover what we
 * already had would be the wrong direction to get it back.
 */
export interface BoundFailure {
  status: number;
  error: StructuredError;
}

export function limitExceeded(code: string, message: string, limit: number, actual: number, field?: string): BoundFailure {
  return { status: 403, error: { code, message, ...(field ? { field } : {}), expected: limit, actual } };
}

/**
 * The number a bound reads from an execution value (security review A6-3). A number is itself; a string counts only when it
 * is a plain non-negative decimal ("12", "12.5"), the one string form older gateways send. Anything else is NaN: `Number('')`,
 * `Number('  ')` and `Number('0x64')` are 0, 0 and 100, so an empty amount was read as "zero" and a hex one as a number.
 * `undefined`/`null` stay absent (the caller decides what absence means).
 */
export function amountOf(raw: unknown): number | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'number') return raw;
  if (typeof raw === 'string' && /^\d+(\.\d+)?$/.test(raw)) return Number(raw);
  return NaN;
}

// ── Bound type dispatch ────────────────────────────────────────────────────

export interface BoundCheckState {
  // Windowed consumption of PRIOR receipts (rolling daily/weekly, calendar
  // monthly), computed from receipt history. The current call's contribution
  // is added here at check time.
  windowed: WindowedConsumption;
  execCtx: Record<string, string | number>;
  // The request's actionType — needed to decide whether a per_transaction
  // bound's requiredFor (v0.8+) is ENGAGED for this call. See hap-core's
  // BoundType.per_transaction doc comment for the full rationale.
  actionType: string;
  /** The mandate is a v0.8 one — the v0.8 rules apply (Ticket Issuance, stage 7). */
  v08?: boolean;
  /** Checking an above_cap_caps entry: under v0.8 an ABSENT capped value is
   * above the cap, never a skip. */
  asCap?: boolean;
}

/**
 * Enforce a single bound against the current cumulative state and the
 * caller's execution context. Returns a NextResponse on limit exceeded,
 * or null when the bound is satisfied. Dispatches on boundType.kind so
 * no naming conventions are assumed — the profile declares exactly how
 * its bound is checked.
 *
 * A missing boundType is an authoring error and fails closed with a
 * PROFILE_BOUND_UNCONFIGURED response; the gateway should log this and
 * the profile should be fixed.
 */
export function checkBound(
  fieldName: string,
  boundType: BoundType | undefined,
  effectiveLimit: number | string,
  state: BoundCheckState,
): BoundFailure | null {
  if (!boundType) {
    return {
      status: 500,
      error: {
        code: 'PROFILE_BOUND_UNCONFIGURED',
        message: `Profile bound "${fieldName}" has no boundType declared. Update the profile's boundsSchema.`,
        field: fieldName,
      },
    };
  }

  const { windowed, execCtx, actionType } = state;

  switch (boundType.kind) {
    case 'per_transaction': {
      if (typeof effectiveLimit !== 'number') return null;
      const raw = execCtx[boundType.of] as unknown;
      // `null` is "missing", not the number 0 — JSON has no undefined, so a
      // value lost upstream (an unmapped connector field) commonly arrives as
      // null. Number(null) === 0 would otherwise read as a declared amount of
      // zero, within bound, which is the exact silent-pass this closes.
      const missing = raw === undefined || raw === null;
      const actual: number = missing ? NaN : (amountOf(raw) as number);

      // requiredFor (v0.8+): for a listed actionType, a missing or
      // non-numeric value is a refusal, not a skip — closes the hole where a
      // cap refused a declared over-limit value but admitted a call that
      // declared no value at all (content/0.7/review.md → "Per-transaction
      // bounds must be able to require their value"). Unlisted actionTypes,
      // or a bound with no requiredFor, keep the pre-existing skip-on-absence
      // behaviour in the fallthrough below.
      const requiredFor = boundType.requiredFor;
      const engaged = !!requiredFor?.length && requiredFor.includes(actionType);
      if (engaged && (missing || Number.isNaN(actual))) {
        return {
          status: 403,
          error: {
            code: 'BOUND_EXCEEDED',
            field: boundType.of,
            message: missing
              ? `Bound "${fieldName}" requires "${boundType.of}" for "${actionType}" calls, but this ` +
                `call exposes no ${boundType.of} to check against it. Refusing: the call cannot be ` +
                `shown to stay within ${fieldName}.`
              : `Bound "${fieldName}" requires a numeric "${boundType.of}" for "${actionType}" calls, ` +
                `but this call's value (${String(raw)}) is not a number. Refusing: the call cannot ` +
                `be shown to stay within ${fieldName}.`,
            expected: effectiveLimit,
            actual: raw as unknown,
          },
        };
      }

      if (missing && state.v08 && state.asCap) {
        // v0.8 — an action whose amount is unknown is treated as above the
        // cap, so it needs the approval rather than slipping under it.
        return {
          status: 403,
          error: {
            code: 'APPROVAL_REQUIRED',
            field: boundType.of,
            message: `${fieldName} caps "${boundType.of}" at ${effectiveLimit}, and this call carries no ${boundType.of}: an unknown amount is above the cap.`,
            expected: effectiveLimit,
            actual: null,
          },
        };
      }
      if (missing) return null;
      if (Number.isNaN(actual)) return null;
      if (actual > effectiveLimit) {
        return limitExceeded(
          'BOUND_EXCEEDED',
          `Per-transaction ${boundType.of} (${actual}) exceeds ${fieldName}=${effectiveLimit}`,
          effectiveLimit,
          actual,
          fieldName,
        );
      }
      return null;
    }

    case 'cumulative_sum': {
      if (typeof effectiveLimit !== 'number') return null;
      const raw = execCtx[boundType.of];
      const addend = amountOf(raw) ?? 0;
      // Security review A6-3: a value that is present but is no number would add nothing to the running total. Refused, never read as zero.
      if (Number.isNaN(addend)) {
        return {
          status: 403,
          error: {
            code: 'BOUND_EXCEEDED',
            field: boundType.of,
            message:
              `Bound "${fieldName}" sums "${boundType.of}", but this call's value (${String(raw)}) is not a number. Refusing: ` +
              `the call cannot be shown to stay within ${fieldName}.`,
            expected: effectiveLimit,
            actual: raw as unknown,
          },
        };
      }
      // Prior consumption in this bound's window (rolling daily/weekly, calendar
      // monthly), summed over the bound's `of` field from receipt history.
      const runningTotal = windowed[boundType.window].sums[boundType.of] ?? 0;
      const total = runningTotal + addend;
      if (total > effectiveLimit) {
        return limitExceeded(
          'CUMULATIVE_LIMIT_EXCEEDED',
          `Cumulative ${boundType.window} ${boundType.of} (${total}) exceeds ${fieldName}=${effectiveLimit}`,
          effectiveLimit,
          total,
          fieldName,
        );
      }
      return null;
    }

    case 'cumulative_count': {
      if (typeof effectiveLimit !== 'number') return null;
      const runningCount = windowed[boundType.window].count;
      const total = runningCount + 1;
      if (total > effectiveLimit) {
        return limitExceeded(
          'CUMULATIVE_LIMIT_EXCEEDED',
          `Cumulative ${boundType.window} count (${total}) exceeds ${fieldName}=${effectiveLimit}`,
          effectiveLimit,
          total,
          fieldName,
        );
      }
      return null;
    }

    case 'enum': {
      // Enum bounds are capability flags enforced at MANDATE-issuance time
      // (protocol.md -> Bounds Checking table: "Enforced at issuance time
      // (the AS rejects bounds whose values are not in the allowed set)")
      // and at tool-proxy time. A conformant mandate therefore never
      // reaches this branch at ticket time; kept as defense-in-depth with
      // the closest canonical code (a bound was violated).
      if (typeof effectiveLimit === 'string' && !boundType.values.includes(effectiveLimit)) {
        return {
          status: 403,
          error: {
            code: 'BOUND_EXCEEDED',
            message: `Bound "${fieldName}"="${effectiveLimit}" is not in allowed values [${boundType.values.join(', ')}]`,
            field: fieldName,
            expected: boundType.values,
            actual: effectiveLimit,
          },
        };
      }
      return null;
    }
  }

  // Unreachable — the switch above is exhaustive over BoundType.kind,
  // but TypeScript's narrowing doesn't prove it, so we return null here.
  return null;
}
