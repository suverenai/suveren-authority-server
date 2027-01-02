/**
 * What does a newer profile version allow that an older one did not? The team's admin decided the settings looking at the older
 * version, so they are carried over automatically only when the answer is "nothing" (profile-config-inherit.ts).
 *
 * Read from what the two profiles declare; no profile, action type or field is named here. Counted as "allows more":
 *   - a longer maximum duration (`ttl.max`);
 *   - an action type that was not declared before, or that no bound governed before (such a ticket is refused: ticket-governance.ts);
 *   - a new choice, or a higher `maximum`, of a field both versions have.
 * A field that is new is not listed: `planCopy` reports it (`newFields`).
 *
 * Pure, safe in client components.
 */

import type { AgentProfile } from '@humanagencyp/hap-core';
import { isUngovernedActionType } from './ticket-governance';

export type ComparableProfile = Pick<AgentProfile, 'boundsSchema' | 'ttl'> & { scopeSchema?: unknown };

export type ProfileAddition =
  | { kind: 'duration'; from: number; to: number }
  | { kind: 'action'; value: string }
  | { kind: 'choice'; field: string; label: string; value: string }
  | { kind: 'maximum'; field: string; label: string; from: number; to: number | null };

interface Field {
  displayName?: string;
  enum?: readonly string[];
  maximum?: number;
  boundType?: { values?: readonly string[] };
}

const fieldsOf = (schema: unknown): Record<string, Field> => (schema as { fields?: Record<string, Field> } | undefined)?.fields ?? {};
const choicesOf = (f: Field): readonly string[] | undefined => f.boundType?.values ?? f.enum;

/** The action types a ticket can be issued for. Null: the version lists none (old versions), so it never limited them. */
function actionTypesOf(p: ComparableProfile): string[] | null {
  const listed = (p.boundsSchema as { actionTypes?: unknown } | undefined)?.actionTypes;
  if (!Array.isArray(listed) || listed.length === 0) return null;
  return (listed as string[]).filter((t) => !isUngovernedActionType(p as AgentProfile, t));
}

export function profileAdditions(older: ComparableProfile, newer: ComparableProfile): ProfileAddition[] {
  const out: ProfileAddition[] = [];
  if (newer.ttl.max > older.ttl.max) out.push({ kind: 'duration', from: older.ttl.max, to: newer.ttl.max });

  const before = actionTypesOf(older);
  if (before) {
    for (const value of actionTypesOf(newer) ?? []) if (!before.includes(value)) out.push({ kind: 'action', value });
  }

  for (const [a, b] of [[older.boundsSchema, newer.boundsSchema], [older.scopeSchema, newer.scopeSchema]]) {
    const olderFields = fieldsOf(a);
    for (const [field, now] of Object.entries(fieldsOf(b))) {
      const was = olderFields[field];
      if (!was) continue;
      const label = now.displayName ?? field;
      const choices = choicesOf(was);
      if (choices) for (const value of choicesOf(now) ?? []) if (!choices.includes(value)) out.push({ kind: 'choice', field, label, value });
      if (typeof was.maximum === 'number' && !(typeof now.maximum === 'number' && now.maximum <= was.maximum)) {
        out.push({ kind: 'maximum', field, label, from: was.maximum, to: now.maximum ?? null });
      }
    }
  }
  return out;
}

function durationText(seconds: number): string {
  const [n, unit] = seconds >= 86400 ? [seconds / 86400, 'day'] : seconds >= 3600 ? [seconds / 3600, 'hour'] : [seconds / 60, 'minute'];
  const shown = Number(n.toFixed(1));
  return `${shown} ${unit}${shown === 1 ? '' : 's'}`;
}

/** One addition in plain words, for the refusal and the dashboard. DRAFT wording. */
export function additionText(a: ProfileAddition, olderVersion: string): string {
  switch (a.kind) {
    case 'duration':
      return `a mandate can last up to ${durationText(a.to)} (${durationText(a.from)} in ${olderVersion})`;
    case 'action':
      return `a new kind of action: "${a.value}"`;
    case 'choice':
      return `a new choice for ${a.label}: "${a.value}"`;
    case 'maximum':
      return a.to === null ? `${a.label} has no upper limit any more (${a.from} in ${olderVersion})` : `${a.label} can be up to ${a.to} (${a.from} in ${olderVersion})`;
  }
}
