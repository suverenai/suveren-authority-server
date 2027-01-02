/**
 * May a team's settings for one version of a profile stand for a newer one? Only when the newer version allows no more than the
 * one the admin decided on. Otherwise the admin confirms the new version (profile-config-inherit.ts).
 *
 * Fail closed: everything the two versions declare is compared, and each difference waits for the admin unless it is known to be
 * narrower or equal, or only words. A key this file does not know waits too. Read from what the profiles declare; no profile, action
 * type or field is named here.
 *   - Only words or a prefill: names, descriptions, what's new, tools, icons, defaults, key order.
 *   - Narrower: a shorter maximum duration, fewer action types, choices or modes, a lower or first `maximum`, a limit or scope
 *     field now required, a limit that counts or is required for more, a new scope field that must be filled in, a new scope rule,
 *     a further gate, more content bound. (A new scope field that can be left empty may open something the older version did not
 *     have, e.g. a list of what may be attached; it waits.)
 *   - A limit the older version declared as not enforced (`enforced: false`) was none, so its removal takes nothing away.
 * A bound field that is new is not listed here: `planCopy` reports it (`newFields`), and it waits too.
 *
 * The gateway asks the opposite question of the same pair (does the newer version ONLY add permission?), to decide whether the
 * older one may still be given meanwhile.
 *
 * Pure, safe in client components.
 */

import type { AgentProfile } from '@humanagencyp/hap-core';
import { isUngovernedActionType } from './ticket-governance';

export type ComparableProfile = object;

export type ProfileAddition =
  /** A maximum duration. `null`: the newer version declares none. */
  | { kind: 'duration'; from: number; to: number | null }
  | { kind: 'action'; value: string }
  /** `value` null: any value is accepted now. */
  | { kind: 'choice'; field: string; label: string; value: string | null }
  | { kind: 'maximum'; field: string; label: string; from: number; to: number | null }
  | { kind: 'limit_gone'; field: string; label: string }
  | { kind: 'limit_optional'; field: string; label: string }
  /** The limit no longer counts, or is no longer required for, an action it governed. */
  | { kind: 'limit_skips'; field: string; label: string; value: string }
  | { kind: 'scope_new'; field: string; label: string }
  | { kind: 'mode'; value: string }
  | { kind: 'signature' }
  /** Any other difference: a field whose rule changed, or a part of the profile (`field` is its path). */
  | { kind: 'rule'; field: string; label: string | null };

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const obj = (v: unknown): Json => (isObj(v) ? v : {});
const list = (v: unknown): string[] | null => (Array.isArray(v) ? (v as string[]) : null);
const same = (a: unknown, b: unknown): boolean => canonical(a) === canonical(b);
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (isObj(v)) return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v) ?? 'undefined';
}
/** Every entry of `b` is in `a`. */
const within = (b: readonly unknown[], a: readonly unknown[]): boolean => b.every((x) => a.includes(x));

const PROFILE_WORDS = new Set(['id', 'version', 'name', 'description', 'whatsNew', 'icon']);
const FIELD_WORDS = new Set(['displayName', 'description', 'toolsDescription', 'default', 'paths']);

/** The names v0.7 gave to parts older versions spell differently (v0.7 renamed, it did not change them). */
function normalised(p: ComparableProfile): Json {
  const { contextSchema, receipt_lookup, requiredGates, ...rest } = p as Json;
  return {
    ...rest,
    ...(rest.scopeSchema === undefined && contextSchema !== undefined ? { scopeSchema: contextSchema } : {}),
    ...(rest.ticket_lookup === undefined && receipt_lookup !== undefined ? { ticket_lookup: receipt_lookup } : {}),
    ...(Array.isArray(requiredGates) ? { requiredGates: requiredGates.map((g) => (g === 'decision_owner' ? 'mandate_owner' : g)) } : {}),
  };
}

const labelOf = (field: string, ...defs: Json[]): string => (defs.map((d) => d.displayName).find((n) => typeof n === 'string') as string | undefined) ?? field;
/** The action types a ticket can be issued for. Null: the version lists none (old versions), so it never limited them. */
function actionTypesOf(p: Json): string[] | null {
  const listed = list(obj(p.boundsSchema).actionTypes);
  return listed && listed.length > 0 ? listed.filter((t) => !isUngovernedActionType(p as unknown as AgentProfile, t)) : null;
}

export function profileAdditions(older: ComparableProfile, newer: ComparableProfile): ProfileAddition[] {
  const a = normalised(older);
  const b = normalised(newer);
  const out: ProfileAddition[] = [];

  for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const was = a[key];
    const now = b[key];
    if (PROFILE_WORDS.has(key) || same(was, now)) continue;
    switch (key) {
      case 'ttl': compareDuration(obj(was), obj(now), out); break;
      case 'boundsSchema': compareBounds(a, b, out); break;
      case 'scopeSchema': compareScope(obj(was), obj(now), out); break;
      case 'executionContextSchema': compareContext(obj(was), obj(now), out); break;
      case 'commitment_modes': {
        // Absent: every mode.
        const before = list(was);
        const after = list(now);
        if (before && !after) out.push({ kind: 'mode', value: 'automatic' });
        else if (before && after) for (const value of after) if (!before.includes(value)) out.push({ kind: 'mode', value });
        break;
      }
      case 'ownerSignature':
        if (obj(was).required === true && obj(now).required !== true) out.push({ kind: 'signature' });
        else if (was !== undefined) out.push({ kind: 'rule', field: key, label: null });
        break;
      case 'content_binding': if (!bindsAsMuch(was, now)) out.push({ kind: 'rule', field: key, label: null }); break;
      case 'requiredGates': if (!within(list(was) ?? [], list(now) ?? [])) out.push({ kind: 'rule', field: key, label: null }); break;
      case 'retention_minimum': if (!(typeof now === 'number' && (typeof was !== 'number' || now >= was))) out.push({ kind: 'rule', field: key, label: null }); break;
      default: out.push({ kind: 'rule', field: key, label: null });
    }
  }
  // `enum` repeats the choices of a switch: the same finding is kept once.
  return out.filter((x, i) => out.findIndex((y) => same(x, y)) === i);
}

function compareDuration(was: Json, now: Json, out: ProfileAddition[]): void {
  if (typeof was.max === 'number' && !(typeof now.max === 'number' && now.max <= was.max)) {
    out.push({ kind: 'duration', from: was.max, to: typeof now.max === 'number' ? now.max : null });
  }
  unknownKeys('ttl', was, now, new Set(['max', 'default']), out);
}

function unknownKeys(at: string, was: Json, now: Json, known: ReadonlySet<string>, out: ProfileAddition[]): void {
  for (const key of new Set([...Object.keys(was), ...Object.keys(now)])) {
    if (!known.has(key) && !same(was[key], now[key])) out.push({ kind: 'rule', field: `${at}.${key}`, label: null });
  }
}

function compareBounds(a: Json, b: Json, out: ProfileAddition[]): void {
  const was = obj(a.boundsSchema);
  const now = obj(b.boundsSchema);
  const before = actionTypesOf(a);
  const after = actionTypesOf(b);
  if (before && !after) out.push({ kind: 'rule', field: 'boundsSchema.actionTypes', label: null });
  for (const value of (before && after) || []) if (!before!.includes(value)) out.push({ kind: 'action', value });
  unknownKeys('boundsSchema', was, now, new Set(['actionTypes', 'keyOrder', 'fields']), out);

  const fields = obj(now.fields);
  for (const [field, raw] of Object.entries(obj(was.fields))) {
    const f = obj(raw);
    if (field === 'profile' || field === 'path') continue;
    if (f.enforced === false && !(field in fields)) continue;
    if (!(field in fields)) { out.push({ kind: 'limit_gone', field, label: labelOf(field, f) }); continue; }
    compareField(field, f, obj(fields[field]), after, out);
  }
}

function compareScope(was: Json, now: Json, out: ProfileAddition[]): void {
  unknownKeys('scopeSchema', was, now, new Set(['keyOrder', 'fields', 'atLeastOne']), out);
  const rules = list(now.atLeastOne) ?? [];
  if (!(list(was.atLeastOne) ?? []).every((r) => rules.some((n) => same(r, n)))) out.push({ kind: 'rule', field: 'scopeSchema.atLeastOne', label: null });
  const fields = obj(now.fields);
  for (const [field, raw] of Object.entries(obj(was.fields))) {
    const f = obj(raw);
    if (!(field in fields)) out.push({ kind: 'limit_gone', field, label: labelOf(field, f) });
    else compareField(field, f, obj(fields[field]), null, out);
  }
  for (const [field, raw] of Object.entries(fields)) {
    if (!(field in obj(was.fields)) && obj(raw).required !== true) out.push({ kind: 'scope_new', field, label: labelOf(field, obj(raw)) });
  }
}

/** One field both versions have. `actions`: the newer version's action types, for a bound. */
function compareField(field: string, was: Json, now: Json, actions: string[] | null, out: ProfileAddition[]): void {
  const label = labelOf(field, now, was);
  let rule = false;
  for (const key of new Set([...Object.keys(was), ...Object.keys(now)])) {
    if (FIELD_WORDS.has(key) || same(was[key], now[key])) continue;
    switch (key) {
      case 'required':
        if (was.required === true) out.push({ kind: 'limit_optional', field, label });
        break;
      case 'enum': compareChoices(field, label, was.enum, now.enum, false, out); break;
      case 'maximum':
        if (typeof was.maximum === 'number' && !(typeof now.maximum === 'number' && now.maximum <= was.maximum)) {
          out.push({ kind: 'maximum', field, label, from: was.maximum, to: typeof now.maximum === 'number' ? now.maximum : null });
        }
        break;
      case 'appliesTo': {
        // Absent: every action type. What matters is every action the newer version has.
        const before = list(was.appliesTo);
        const after = list(now.appliesTo);
        if (!after) break;
        if (!actions) { rule ||= !(before && within(before, after)); break; }
        for (const value of actions) if ((!before || before.includes(value)) && !after.includes(value)) out.push({ kind: 'limit_skips', field, label, value });
        break;
      }
      case 'boundType': {
        const { values, requiredFor, ...kindWas } = obj(was.boundType);
        const { values: valuesNow, requiredFor: requiredNow, ...kindNow } = obj(now.boundType);
        rule ||= !same(kindWas, kindNow);
        compareChoices(field, label, values, valuesNow, true, out);
        for (const value of list(requiredFor) ?? []) if (!(list(requiredNow) ?? []).includes(value)) out.push({ kind: 'limit_skips', field, label, value });
        break;
      }
      case 'constraint': {
        const { requiredFor, ...rest } = obj(was.constraint);
        const { requiredFor: requiredNow, ...restNow } = obj(now.constraint);
        rule ||= !same(rest, restNow);
        for (const value of list(requiredFor) ?? []) if (!(list(requiredNow) ?? []).includes(value)) out.push({ kind: 'limit_skips', field, label, value });
        break;
      }
      case 'enforced': rule ||= now.enforced === false; break;
      case 'valuesFrom': rule ||= list(was.enum) === null; break; // with a list of choices before, its removal is already said
      default: rule = true;
    }
  }
  if (rule) out.push({ kind: 'rule', field, label });
}

/** The choices that stayed stand in the same order (a switch is ordered from what it allows most to least). */
function inOrder(was: unknown, now: unknown): boolean {
  const before = list(was) ?? [];
  const kept = (list(now) ?? []).filter((v) => before.includes(v));
  return same(kept, before.filter((v) => kept.includes(v)));
}

function compareChoices(field: string, label: string, was: unknown, now: unknown, ordered: boolean, out: ProfileAddition[]): void {
  const before = list(was);
  const after = list(now);
  if (!before || same(before, after)) return;
  if (!after) { out.push({ kind: 'choice', field, label, value: null }); return; }
  for (const value of after) if (!before.includes(value)) out.push({ kind: 'choice', field, label, value });
  if (ordered && !inOrder(before, after)) out.push({ kind: 'rule', field, label });
}

/** What a call is checked against: nothing may go or change; more may be checked. */
function compareContext(was: Json, now: Json, out: ProfileAddition[]): void {
  unknownKeys('executionContextSchema', was, now, new Set(['fields']), out);
  const fields = obj(now.fields);
  for (const [field, raw] of Object.entries(obj(was.fields))) {
    const f = obj(raw);
    const n = obj(fields[field]);
    const differs = Object.keys({ ...f, ...n }).some((k) => !FIELD_WORDS.has(k) && !same(f[k], n[k]) && !(k === 'required' && n.required === true));
    if (!(field in fields) || differs) out.push({ kind: 'rule', field: `executionContextSchema.${field}`, label: null });
  }
}

/** The newer version binds at least the content the older one did, in the same way. */
function bindsAsMuch(was: unknown, now: unknown): boolean {
  if (was === undefined) return isObj(now);
  const { fields, required_fields, appliesTo, ...kind } = obj(was);
  const { fields: fieldsNow, required_fields: requiredNow, appliesTo: appliesNow, ...kindNow } = obj(now);
  const more = (x: unknown, y: unknown): boolean => within(list(x) ?? [], list(y) ?? []);
  const applies = !list(appliesNow) || (list(appliesTo) !== null && more(appliesTo, appliesNow));
  return same(kind, kindNow) && more(fields, fieldsNow) && more(required_fields, requiredNow) && applies;
}

function durationText(seconds: number): string {
  const [n, unit] = seconds >= 86400 ? [seconds / 86400, 'day'] : seconds >= 3600 ? [seconds / 3600, 'hour'] : [seconds / 60, 'minute'];
  const shown = Number(n.toFixed(1));
  return `${shown} ${unit}${shown === 1 ? '' : 's'}`;
}

/** The first one found for a field is the one worth saying. */
const IMPORTANCE: readonly ProfileAddition['kind'][] = ['limit_gone', 'choice', 'limit_optional', 'maximum', 'limit_skips', 'scope_new', 'rule'];

/** The additions in plain words: one sentence part per field (the most important), and one for all parts without a field. */
export function additionTexts(additions: readonly ProfileAddition[], olderVersion: string): string[] {
  const texts: string[] = [];
  const said = new Set<string>();
  for (const a of additions) {
    if (!('field' in a) || a.label === null) { texts.push(additionText(a, olderVersion)); continue; }
    if (said.has(a.field)) continue;
    said.add(a.field);
    const here = additions.filter((x) => 'field' in x && x.label !== null && x.field === a.field);
    const top = here.reduce((x, y) => (IMPORTANCE.indexOf(y.kind) < IMPORTANCE.indexOf(x.kind) ? y : x));
    const choices = here.flatMap((x) => (x.kind === 'choice' && x.value !== null ? [`"${x.value}"`] : []));
    texts.push(top.kind === 'choice' && top.value !== null && choices.length > 1 ? `new choices for "${a.label}": ${choices.join(', ')}` : additionText(top, olderVersion));
  }
  return [...new Set(texts)];
}

/** One addition in plain words, for the refusal and the dashboard. DRAFT wording. */
export function additionText(a: ProfileAddition, olderVersion: string): string {
  switch (a.kind) {
    case 'duration':
      return a.to === null ? `a mandate has no longest duration any more (${durationText(a.from)} in ${olderVersion})` : `a mandate can last up to ${durationText(a.to)} (${durationText(a.from)} in ${olderVersion})`;
    case 'action':
      return `a new kind of action: "${a.value}"`;
    case 'choice':
      return a.value === null ? `any value is possible for "${a.label}"` : `a new choice for "${a.label}": "${a.value}"`;
    case 'maximum':
      return a.to === null ? `"${a.label}" has no upper limit any more (${a.from} in ${olderVersion})` : `"${a.label}" can be up to ${a.to} (${a.from} in ${olderVersion})`;
    case 'limit_gone':
      return `the limit "${a.label}" is gone`;
    case 'limit_optional':
      return `"${a.label}" can be left empty`;
    case 'limit_skips':
      return `"${a.label}" no longer covers the action "${a.value}"`;
    case 'scope_new':
      return `a new setting: "${a.label}"`;
    case 'mode':
      return a.value === 'automatic' ? 'the AI may be allowed to act without asking each time' : `a new way to decide: "${a.value}"`;
    case 'signature':
      return "the person's own signature is no longer needed";
    case 'rule':
      return a.label === null ? 'another rule of this area changed' : `the rule for "${a.label}" changed`;
  }
}
