'use client';

import { useState, useEffect, useMemo } from 'react';
import { useRouter } from 'next/navigation';
import { BoundedNumberInput, FieldLabel } from '@/components/BoundedNumberInput';
import { Hint } from '@/components/Hint';
import { VersionFilter } from '@/components/VersionFilter';
import { compareVersionsDesc, latestVersionPerProfile, versionOf } from '@/lib/profile-versions';
import { carry, pickCopySource, planCopy, type CopyPlan, type CopyableCapConfig, type CopyableConfig } from '@/lib/profile-config-copy';
import { additionTexts } from '@/lib/profile-additions';

type CapKind = 'hard' | 'approval';

interface BoundsField {
  type: string;
  displayName?: string;
  description?: string;
  required?: boolean;
  unit?: string;
  /** Untyped in hap-core today (see profile-config-store.ts's
   *  CapFieldShape) — read as loose JSON, same as the profile already
   *  carries it. A read limit the Gatekeeper alone enforces; always hard. */
  enforcedBy?: string;
  boundType?: { kind: string; values?: readonly string[] };
}

interface ProfileInfo {
  id: string;
  name?: string;
  boundsSchema?: {
    fields: Record<string, BoundsField>;
  };
}

interface CapConfig {
  value: number | string;
  kind: CapKind;
}

/**
 * Wire shape from GET/PUT /api/groups/:id/profile-config/:profileId —
 * `toClientProfileConfig` in the AS (profile-config-store.ts). `caps` is the
 * bare value only (the shape every installed gateway also expects); the
 * hard/approval choice travels separately in `capKinds`, keyed the same as
 * `caps`. Never reconstruct a `{ value, kind }` object from these two except
 * through `capConfigOf` below.
 */
interface ProfileConfig {
  approvers: string[];
  /** Absent → falls back to `approvers` (see profile-config-store.ts). */
  grantors?: string[] | 'all';
  /** Absent → defaults to 1 ("one approval is enough"). */
  approvals?: number;
  caps?: Record<string, number | string>;
  capKinds?: Record<string, CapKind>;
}

/** What GET /api/groups/:id/profile-config/:profileId answers: the settings a new mandate is given under. */
interface EffectiveConfig {
  config: ProfileConfig | null;
  inheritedFrom: string | null;
  limitedBy: string | null;
  /** Caps of the newer settings this older version cannot keep: then nothing is given under it, and `config` is null. */
  capsNotKept: string[];
}

/** `{ value, kind }` for one cap field, or `undefined` if the field has no
 *  cap — the one place this component reassembles the pre-wire-split shape
 *  it was written against, so the rest of the component (and the copy-plan
 *  helpers, which still use that shape) doesn't have to change. */
function capConfigOf(config: ProfileConfig | null | undefined, field: string): CapConfig | undefined {
  const value = config?.caps?.[field];
  if (value === undefined) return undefined;
  return { value, kind: config?.capKinds?.[field] ?? 'approval' };
}

/** `ProfileConfig` (wire shape) → `CopyableConfig` (profile-config-copy.ts's
 *  `{ value, kind }`-per-cap shape) — the copy-plan helpers predate the
 *  wire split and still expect that shape. */
function toCopyableConfig(config: ProfileConfig): CopyableConfig {
  const { caps, capKinds, ...rest } = config;
  if (!caps) return rest;
  const out: Record<string, CopyableCapConfig> = {};
  for (const key of Object.keys(caps)) out[key] = capConfigOf(config, key)!;
  return { ...rest, caps: out };
}

interface MemberInfo {
  userId: string;
  name: string;
}

/** An older version of the same profile whose team settings can pre-fill this card's form. */
interface CopySource {
  version: string;
  config: ProfileConfig;
  fields: Record<string, BoundsField>;
  /** What this card's version allows beyond the source version, in words. */
  additions: string[];
}

/**
 * The JSON body of an OK answer, else null — and the body of a refusal is READ (and dropped) too. The self-hosted
 * edition sends `Cache-Control: no-store` on every /api answer (middleware.ts), and Chromium keeps a no-store answer
 * whose body the page never reads open as a pending request: the Profiles tab's 404s ("not enabled") never finished,
 * so the page never went network-idle. A cacheable answer is drained by the browser's cache, which is why hosted
 * did not show it.
 */
async function jsonIfOk(res: Response): Promise<any> {
  if (res.ok) return res.json();
  await res.text().catch(() => undefined);
  return null;
}

function effectiveOf(data: Partial<EffectiveConfig> | null): EffectiveConfig {
  return { config: data?.config ?? null, inheritedFrom: data?.inheritedFrom ?? null, limitedBy: data?.limitedBy ?? null, capsNotKept: data?.capsNotKept ?? [] };
}

/** Every version's settings as the server works them out, by profile id. */
async function readSettings(groupId: string, profiles: ProfileInfo[]): Promise<Record<string, EffectiveConfig>> {
  const read = async (id: string): Promise<EffectiveConfig> => {
    const res = await fetch(`/api/groups/${groupId}/profile-config/${encodeURIComponent(id)}`);
    // A 404 can say why there are none (see the route), so its body counts too.
    return effectiveOf(res.status === 404 ? await res.json() : await jsonIfOk(res));
  };
  return Object.fromEntries(await Promise.all(profiles.map(async (p) => [p.id, await read(p.id).catch(() => effectiveOf(null))] as const)));
}

function capFieldsOf(profile: ProfileInfo | undefined): Record<string, BoundsField> {
  const out: Record<string, BoundsField> = {};
  for (const [k, f] of Object.entries(profile?.boundsSchema?.fields ?? {})) {
    if (k !== 'profile' && k !== 'path') out[k] = f;
  }
  return out;
}

/** What keeps the settings of `source` from standing for `target` without the admin, in words (the server asks the same: `carry`). */
function additionsOf(config: CopyableConfig, source: ProfileInfo, target: ProfileInfo, members: MemberInfo[]): string[] {
  const carried = carry(config, source, target, members.map((m) => m.userId));
  return 'waits' in carried ? additionTexts(carried.waits.additions ?? [], versionOf(source.id)) : [];
}

function shortName(id: string): string {
  return id.replace(/@.*$/, '').split('/').pop() ?? id;
}

/** The kind a cap is ACTUALLY enforced as — overrides the admin's stored
 *  choice in the two cases nobody may choose around, mirroring
 *  lib/profile-config-store.ts's `effectiveCapKind` exactly (read-model
 *  only; the server is still the one that enforces it). */
function effectiveKind(field: BoundsField, hasApprovers: boolean, stored: CapKind): CapKind {
  if (!hasApprovers) return 'hard';
  if (field.enforcedBy === 'gatekeeper') return 'hard';
  if (field.boundType?.kind === 'enum') return 'hard';
  // v0.8: a cap on a cumulative bound is a hard group cap (mirrors the server).
  if (isCumulativeBound(field)) return 'hard';
  return stored;
}

/** The kind a cap starts as (and is saved as): a cumulative bound is always hard. */
function startKind(field: BoundsField, stored: CapKind | undefined): CapKind {
  return isCumulativeBound(field) ? 'hard' : stored ?? 'approval';
}

function isCumulativeBound(field: BoundsField): boolean {
  const k = field.boundType?.kind;
  return k !== undefined && k !== 'per_transaction';
}

function isEnumField(field: BoundsField): boolean {
  return field.boundType?.kind === 'enum' && Array.isArray(field.boundType.values);
}

function isReadLimitField(field: BoundsField): boolean {
  return field.enforcedBy === 'gatekeeper';
}

// ─── MemberPicker (reused for both grantors and approvers) ────────────────────

function MemberPicker({
  members,
  selected,
  onChange,
  emptyLabel,
}: {
  members: MemberInfo[];
  selected: string[];
  onChange: (ids: string[]) => void;
  emptyLabel: string;
}) {
  const [query, setQuery] = useState('');

  const filtered = members.filter(
    (m) =>
      !selected.includes(m.userId) &&
      (m.name.toLowerCase().includes(query.toLowerCase()) ||
        m.userId.toLowerCase().includes(query.toLowerCase())),
  );

  function add(userId: string) {
    onChange([...selected, userId]);
    setQuery('');
  }

  function remove(userId: string) {
    onChange(selected.filter((id) => id !== userId));
  }

  const selectedMembers = members.filter((m) => selected.includes(m.userId));

  return (
    <div>
      <div className="flex" style={{ flexWrap: 'wrap', gap: '0.25rem', marginBottom: '0.375rem', minHeight: '1.5rem' }}>
        {selectedMembers.map((m) => (
          <span key={m.userId} className="domain-tag">
            {m.name}
            <button
              className="domain-tag-remove"
              onClick={() => remove(m.userId)}
              aria-label={`Remove ${m.name}`}
            >
              &times;
            </button>
          </span>
        ))}
        {selectedMembers.length === 0 && (
          <span className="text-tertiary text-sm">{emptyLabel}</span>
        )}
      </div>

      {members.length > 0 && (
        <div style={{ position: 'relative' }}>
          <input
            type="text"
            className="form-input config-text-input"
            placeholder="Search team members…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {query.length > 0 && filtered.length > 0 && (
            <div
              style={{
                position: 'absolute',
                top: '100%',
                left: 0,
                right: 0,
                background: 'var(--surface, #fff)',
                border: '1px solid var(--border, #e5e7eb)',
                borderRadius: '0.375rem',
                zIndex: 10,
                boxShadow: '0 4px 8px rgba(0,0,0,0.08)',
                maxHeight: '10rem',
                overflowY: 'auto',
              }}
            >
              {filtered.map((m) => (
                <button
                  key={m.userId}
                  onClick={() => add(m.userId)}
                  style={{
                    display: 'block',
                    width: '100%',
                    textAlign: 'left',
                    padding: '0.4rem 0.6rem',
                    fontSize: '0.85rem',
                    background: 'none',
                    border: 'none',
                    cursor: 'pointer',
                  }}
                  className="text-primary"
                >
                  {m.name}
                </button>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

interface Copied {
  version: string;
  plan: CopyPlan;
  additions: string[];
}

/** What was copied into the form, what is new in this version, and what was left out. */
export function CopiedNotice({ copied, version }: { copied: Copied; version: string }) {
  return (
    <div
      className="text-sm"
      role="status"
      style={{
        marginBottom: '0.5rem',
        padding: '0.5rem 0.625rem',
        border: '1px solid var(--danger)',
        borderRadius: '0.375rem',
      }}
    >
      <strong>Copied from {copied.version} — not saved yet.</strong> Check the values, then click Save.
      {(copied.additions.length > 0 ||
        copied.plan.droppedCaps.length > 0 ||
        copied.plan.newFields.length > 0 ||
        copied.plan.droppedApprovers.length > 0 ||
        copied.plan.droppedGrantors.length > 0) && (
        <ul style={{ margin: '0.375rem 0 0 1rem', padding: 0 }}>
          {copied.additions.map((a) => (
            <li key={a}>New in {version}: {a}.</li>
          ))}
          {copied.plan.droppedCaps.map((d) => (
            <li key={`cap-${d.field}`}>
              <code className="mono">{d.field}</code>{' '}
              {d.reason === 'missing'
                ? `no longer exists in ${version}`
                : `is a different kind of value in ${version}`}{' '}
              — not copied (was {d.value}).
            </li>
          ))}
          {copied.plan.newFields.map((f) => (
            <li key={`new-${f}`}>
              <code className="mono">{f}</code> is new in {version} — no cap yet.
            </li>
          ))}
          {copied.plan.droppedApprovers.map((a) => (
            <li key={`appr-${a}`}>
              Approver <code className="mono">{a}</code> is no longer in the team — not copied.
            </li>
          ))}
          {copied.plan.droppedGrantors.map((a) => (
            <li key={`grant-${a}`}>
              Grantor <code className="mono">{a}</code> is no longer in the team — not copied.
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ─── ProfileCard ──────────────────────────────────────────────────────────────

export function ProfileCard({
  profile,
  boundsFields,
  config,
  inheritedFrom,
  limitedBy,
  capsNotKept = [],
  isAdmin,
  members,
  groupId,
  copySource,
  onSaved,
}: {
  profile: ProfileInfo;
  boundsFields: [string, BoundsField][];
  config: ProfileConfig | null;
  /** The older profile id this config was carried over from (Build C), or
   *  null when the group has an explicit, saved config for THIS version. */
  inheritedFrom: string | null;
  /** The newer saved version that limits this one, if any. Then this card only shows what counts: its values are worked out from
   *  both versions, and saving them here would replace what was decided for this one. */
  limitedBy: string | null;
  capsNotKept?: string[];
  isAdmin: boolean;
  members: MemberInfo[];
  groupId: string;
  copySource: CopySource | null;
  /** Reads every version's settings again: one version's settings count for the others too. */
  onSaved: () => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [editGrantorsAll, setEditGrantorsAll] = useState(true);
  const [editGrantors, setEditGrantors] = useState<string[]>([]);
  const [editApprovers, setEditApprovers] = useState<string[]>([]);
  const [editApprovals, setEditApprovals] = useState(1);
  // Per field: the number/string value (as a string, for the input) and kind.
  const [editCapValues, setEditCapValues] = useState<Record<string, string>>({});
  const [editCapKinds, setEditCapKinds] = useState<Record<string, CapKind>>({});
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  // Set while the form holds values copied from an older version. Purely
  // client-side: nothing is stored until the admin clicks Save.
  const [copied, setCopied] = useState<Copied | null>(null);

  function capsFromConfig(c: ProfileConfig | null): { values: Record<string, string>; kinds: Record<string, CapKind> } {
    const values: Record<string, string> = {};
    const kinds: Record<string, CapKind> = {};
    for (const [key, field] of boundsFields) {
      const cap = capConfigOf(c, key);
      values[key] = cap !== undefined ? String(cap.value) : '';
      kinds[key] = startKind(field, cap?.kind);
    }
    return { values, kinds };
  }

  // True iff the in-flight edits differ from the saved baseline.
  const isDirty = useMemo(() => {
    const origApprovers = (config?.approvers ?? []).slice().sort();
    const nextApprovers = editApprovers.slice().sort();
    if (origApprovers.length !== nextApprovers.length || origApprovers.some((a, i) => a !== nextApprovers[i])) return true;

    const origGrantors = config?.grantors ?? config?.approvers ?? [];
    const nextGrantors: string[] | 'all' = editGrantorsAll ? 'all' : editGrantors.slice().sort();
    if (origGrantors === 'all' || nextGrantors === 'all') {
      if (origGrantors !== nextGrantors) return true;
    } else {
      const o = origGrantors.slice().sort();
      if (o.length !== nextGrantors.length || o.some((a, i) => a !== nextGrantors[i])) return true;
    }

    if ((config?.approvals ?? 1) !== editApprovals) return true;

    const { values: origValues, kinds: origKinds } = capsFromConfig(config);
    for (const [key] of boundsFields) {
      if ((origValues[key] ?? '') !== (editCapValues[key] ?? '').trim()) return true;
      if ((origKinds[key] ?? 'approval') !== (editCapKinds[key] ?? 'approval')) return true;
    }
    return false;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [config, editApprovers, editGrantorsAll, editGrantors, editApprovals, editCapValues, editCapKinds]);

  function startEdit() {
    setEditApprovers(config?.approvers ?? []);
    const grantors = config?.grantors ?? config?.approvers ?? [];
    setEditGrantorsAll(grantors === 'all');
    setEditGrantors(grantors === 'all' ? [] : grantors);
    setEditApprovals(config?.approvals ?? 1);
    const { values, kinds } = capsFromConfig(config);
    setEditCapValues(values);
    setEditCapKinds(kinds);
    setCopied(null);
    setSaveError(null);
    setEditing(true);
  }

  // Pre-fill the form from an older version. Same form, same Save — the
  // server enforces per exact version, so this is never an inheritance.
  function startCopy() {
    if (!copySource) return;
    const plan = planCopy(
      toCopyableConfig(copySource.config),
      copySource.fields,
      Object.fromEntries(boundsFields),
      members.map((m) => m.userId),
    );
    setEditApprovers(plan.approvers);
    setEditGrantorsAll(plan.grantors === 'all');
    setEditGrantors(plan.grantors === 'all' ? [] : plan.grantors);
    setEditApprovals(plan.approvals);
    const values: Record<string, string> = {};
    const kinds: Record<string, CapKind> = {};
    for (const [key, field] of boundsFields) {
      // A cap already saved on this version (caps-only config) wins over the copy.
      const own = capConfigOf(config, key);
      const copiedCap: CopyableCapConfig | undefined = plan.caps[key];
      const cap = own ?? copiedCap;
      values[key] = cap !== undefined ? String(cap.value) : '';
      kinds[key] = startKind(field, cap?.kind);
    }
    setEditCapValues(values);
    setEditCapKinds(kinds);
    setCopied({ version: copySource.version, plan, additions: copySource.additions });
    setSaveError(null);
    setEditing(true);
  }

  function cancelEdit() {
    setSaveError(null);
    setCopied(null);
    setEditing(false);
  }

  async function save() {
    setSaving(true);
    try {
      const capsObj: Record<string, CapConfig> = {};
      for (const [key, field] of boundsFields) {
        const raw = (editCapValues[key] ?? '').trim();
        if (raw === '') continue;
        const value: number | string = isEnumField(field) ? raw : Number(raw);
        capsObj[key] = { value, kind: startKind(field, editCapKinds[key]) };
      }

      const grantors: string[] | 'all' = editGrantorsAll ? 'all' : editGrantors;

      // A config with no grantors, no approvers AND no caps is meaningless —
      // same as not configured. Treat as a remove rather than an explicit
      // empty record.
      const isEmpty = !editGrantorsAll && editGrantors.length === 0 && editApprovers.length === 0 && Object.keys(capsObj).length === 0;
      if (isEmpty) {
        // Emptying a version's settings is switching the area off: the same confirm and the same server path as "Remove".
        if (inheritedFrom || config !== null) await switchOff();
        else {
          setCopied(null);
          setEditing(false);
        }
        return;
      }

      // "All team members" needs no approvers list of its own to be a valid
      // grant scope; but caps/approvers without ANY grantor is not a
      // configuration the server honours (the mandate route's grantor gate
      // refuses every ceremony while the grantor set is empty).
      if (!editGrantorsAll && editGrantors.length === 0) {
        setSaveError('Choose "All team members", or add at least one grantor — nobody could grant this profile otherwise.');
        return;
      }
      setSaveError(null);

      const body: { approvers: string[]; grantors: string[] | 'all'; approvals: number; caps?: Record<string, CapConfig> } = {
        approvers: editApprovers,
        grantors,
        approvals: editApprovals,
      };
      if (Object.keys(capsObj).length > 0) {
        body.caps = capsObj;
      }

      const res = await fetch(
        `/api/groups/${groupId}/profile-config/${encodeURIComponent(profile.id)}`,
        {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        },
      );

      if (res.ok) {
        await res.text();
        await onSaved();
        setCopied(null);
        setEditing(false);
      } else {
        setSaveError('Could not save. Nothing was changed — try again.');
      }
    } finally {
      setSaving(false);
    }
  }

  const grantorsValue = config?.grantors ?? config?.approvers ?? [];
  const isEmptyConfig =
    config !== null &&
    grantorsValue !== 'all' &&
    grantorsValue.length === 0 &&
    (config.approvers?.length ?? 0) === 0 &&
    (!config.caps || Object.keys(config.caps).length === 0);

  /** The one way an area is switched off here: ask first, then DELETE (the server removes every version's settings and ends the area's mandates in one step). */
  async function switchOff(): Promise<void> {
    if (!confirm(switchOffConfirmText(shortName(profile.id)))) return;
    setRemoving(true);
    try {
      const res = await fetch(
        `/api/groups/${groupId}/profile-config/${encodeURIComponent(profile.id)}`,
        { method: 'DELETE' },
      );
      if (res.ok) {
        await onSaved();
        setCopied(null);
        setEditing(false);
      } else {
        setSaveError('Could not switch this off. Nothing was changed — try again.');
      }
    } finally {
      setRemoving(false);
    }
  }
  const remove = switchOff;

  const name = shortName(profile.id);
  const hasCaps = config?.caps && Object.keys(config.caps).length > 0;
  const hasApprovers = (config?.approvers?.length ?? 0) > 0;
  const grantorNames = grantorsValue === 'all'
    ? 'All team members'
    : grantorsValue.map((uid) => members.find((m) => m.userId === uid)?.name ?? uid).join(', ') || '(none)';
  const approverNames = (config?.approvers ?? [])
    .map((uid) => members.find((m) => m.userId === uid)?.name ?? uid)
    .join(', ');

  let stateNote: string | null = null;
  if (config) {
    if (hasCaps && hasApprovers) {
      stateNote = `Enabled for this team. Above a cap, ${(config.approvals ?? 1) === 1 ? 'one approval from the approvers list is enough' : `${config.approvals} distinct approvals are needed`}.`;
    } else if (hasCaps && !hasApprovers) {
      stateNote = 'No approvers configured — every cap below is hard (no approval path exists).';
    } else if (!hasCaps && hasApprovers) {
      stateNote = 'Enabled for this team. No caps — every grant follows the profile’s own limits.';
    } else {
      stateNote = 'Enabled for this team. No caps, no above-cap approvers.';
    }
  }

  // D3-equivalent: the only approver is also someone who may grant (create
  // mandates) under this profile — they could create an above-cap action of
  // their own that nobody else could clear, since the approve route always
  // refuses the proposer. Computed from the IN-FLIGHT edit state so the
  // warning updates live as the admin edits.
  const editGrantorSet = editGrantorsAll ? 'all' : editGrantors;
  const soleApprover = editApprovers.length === 1 ? editApprovers[0] : null;
  const soleApproverIsGrantor =
    soleApprover !== null && (editGrantorSet === 'all' || editGrantorSet.includes(soleApprover));
  const soleApproverName = soleApprover ? (members.find((m) => m.userId === soleApprover)?.name ?? soleApprover) : null;

  return (
    <div className="card" style={{ marginBottom: '0.75rem' }}>
      <div
        className="flex items-center"
        style={{ justifyContent: 'space-between', marginBottom: '0.5rem' }}
      >
        <h3 style={{ fontSize: '1rem' }}>
          <code className="mono">{name}</code>
          {versionOf(profile.id) && (
            <span
              className="mono text-secondary"
              style={{ fontSize: '0.8rem', marginLeft: '0.4rem', fontWeight: 400 }}
            >
              @{versionOf(profile.id)}
            </span>
          )}
        </h3>
        {isAdmin && !editing && !limitedBy && (
          <div className="flex gap-1">
            {copySource && (
              <button onClick={startCopy} className="btn btn-sm btn-secondary">
                Copy settings from {copySource.version}
              </button>
            )}
            {config === null || isEmptyConfig ? (
              <button onClick={startEdit} className="btn btn-sm btn-secondary">
                Configure
              </button>
            ) : (
              <>
                <button onClick={startEdit} className="btn btn-sm btn-secondary">
                  Edit
                </button>
                {!inheritedFrom && (
                  <button
                    onClick={remove}
                    className="btn btn-sm btn-danger"
                    disabled={removing}
                  >
                    {removing ? '…' : 'Remove'}
                  </button>
                )}
              </>
            )}
          </div>
        )}
        {editing && (
          <div className="flex gap-1">
            <button
              onClick={save}
              className="btn btn-sm btn-primary"
              disabled={saving || !isDirty}
            >
              {saving ? 'Saving…' : 'Save'}
            </button>
            <button onClick={cancelEdit} className="btn btn-sm btn-secondary">
              Cancel
            </button>
          </div>
        )}
      </div>

      {editing && copied && <CopiedNotice copied={copied} version={versionOf(profile.id)} />}

      {editing && saveError && (
        <p className="text-sm" style={{ color: 'var(--danger)', marginBottom: '0.5rem' }}>{saveError}</p>
      )}

      {!editing && limitedBy && capsNotKept.length > 0 && (
        <p className="text-secondary text-sm">
          Nobody can give a mandate under this version: it cannot keep the limit for {capsNotKept.map((c) => `"${c}"`).join(', ')} from
          the newer settings of {versionOf(limitedBy)}. Mandates are given under {versionOf(limitedBy)}.
        </p>
      )}

      {!editing && limitedBy && capsNotKept.length === 0 && (
        <p className="text-secondary text-sm" style={{ marginBottom: '0.375rem' }}>
          The newer settings of <code className="mono">{versionOf(limitedBy)}</code> count here too: only people named there can give,
          its approvers decide, and the lower cap applies. To change something, edit {versionOf(limitedBy)}.
        </p>
      )}

      {/* Read view */}
      {!editing && !limitedBy && (config === null || isEmptyConfig) && (
        <p className="text-secondary text-sm">
          {copySource && copySource.additions.length > 0
            ? `Not enabled for this team yet. ${versionOf(profile.id)} adds to ${copySource.version}: ${copySource.additions.join('; ')}. To enable it, press "Copy settings from ${copySource.version}", then Save.`
            : 'Not enabled for this team. Nobody can give a mandate here until an admin names who may give.'}
        </p>
      )}

      {!editing && config !== null && !isEmptyConfig && inheritedFrom && (
        <p className="text-secondary text-sm" style={{ marginBottom: '0.375rem' }}>
          Settings carried over from <code className="mono">{versionOf(inheritedFrom)}</code> — nothing is
          saved for this version yet. Click Edit, then Save, to make it explicit.
        </p>
      )}

      {!editing && config !== null && !isEmptyConfig && (
        <div style={{ fontSize: '0.875rem' }}>
          <div style={{ marginBottom: '0.25rem' }}>
            <span className="text-secondary" style={{ marginRight: '0.4rem' }}>May grant:</span>
            <span>{grantorNames}</span>
          </div>
          {hasApprovers && (
            <div style={{ marginBottom: '0.25rem' }}>
              <span className="text-secondary" style={{ marginRight: '0.4rem' }}>Approves above the cap:</span>
              <span>{approverNames}</span>
              <span className="text-tertiary" style={{ marginLeft: '0.4rem' }}>
                ({config.approvals ?? 1} needed)
              </span>
            </div>
          )}
          {hasCaps && (
            <div style={{ marginBottom: '0.25rem' }}>
              <span className="text-secondary" style={{ marginRight: '0.4rem' }}>Caps:</span>
              {Object.keys(config.caps!).map((key, i) => {
                const cap = capConfigOf(config, key)!;
                const field = Object.fromEntries(boundsFields)[key];
                const kind = field ? effectiveKind(field, hasApprovers, cap.kind) : cap.kind;
                return (
                  <span key={key}>
                    {i > 0 && <span style={{ margin: '0 0.3rem', color: 'var(--text-tertiary)' }}>·</span>}
                    <span className="text-secondary" style={{ marginRight: '0.15rem' }}>{key}:</span>
                    <strong>{String(cap.value)}</strong>
                    <span
                      className={`cap-row-kind-badge ${kind === 'hard' ? '' : 'cap-row-kind-approval'}`}
                      style={{ marginLeft: '0.3rem', verticalAlign: 'middle' }}
                    >
                      {kind === 'hard' ? 'Hard' : 'Needs approval'}
                    </span>
                  </span>
                );
              })}
            </div>
          )}
          {stateNote && (
            <p className="text-secondary text-sm" style={{ marginTop: '0.375rem' }}>
              {stateNote}
            </p>
          )}
        </div>
      )}

      {/* Edit form */}
      {editing && (
        <div className="config-form">
          {/* May create mandates (grantors) */}
          <section className="config-section">
            <header className="config-section-header">
              <h4 className="config-section-title">May create mandates</h4>
              <p className="config-section-subtitle">
                Who on this team can create a mandate under this profile at all.
              </p>
            </header>
            <div className="radio-pair">
              <label className="radio-opt">
                <input
                  type="radio"
                  name={`grantors-${profile.id}`}
                  checked={editGrantorsAll}
                  onChange={() => setEditGrantorsAll(true)}
                />
                <span>
                  All team members
                  <span className="radio-opt-sub">Anyone on the team — including future members.</span>
                </span>
              </label>
              <label className="radio-opt">
                <input
                  type="radio"
                  name={`grantors-${profile.id}`}
                  checked={!editGrantorsAll}
                  onChange={() => setEditGrantorsAll(false)}
                />
                <span>
                  Only:
                  <span className="radio-opt-sub">Pick specific members.</span>
                </span>
              </label>
            </div>
            {!editGrantorsAll && (
              <MemberPicker
                members={members}
                selected={editGrantors}
                onChange={setEditGrantors}
                emptyLabel="No grantors selected — nobody can grant"
              />
            )}
          </section>

          {/* Approves above the cap */}
          <section className="config-section">
            <header className="config-section-header">
              <h4 className="config-section-title">Approves above the cap</h4>
              <p className="config-section-subtitle">
                {editApprovals === 1
                  ? 'One approval from this list is enough — not everyone on it needs to sign off.'
                  : `${editApprovals} distinct approvals from this list are needed.`}{' '}
                May be left empty.
              </p>
            </header>
            <MemberPicker
              members={members}
              selected={editApprovers}
              onChange={setEditApprovers}
              emptyLabel="No approvers selected"
            />
            {editApprovers.length > 1 && (
              <div className="flex items-center gap-2" style={{ marginTop: '0.4rem' }}>
                <label htmlFor={`approvals-${profile.id}`} className="text-sm text-secondary">
                  Approvals needed:
                </label>
                <input
                  id={`approvals-${profile.id}`}
                  type="number"
                  min={1}
                  max={editApprovers.length}
                  className="form-input config-text-input"
                  style={{ width: '4rem' }}
                  value={editApprovals}
                  onChange={(e) => {
                    const n = Math.max(1, Math.min(editApprovers.length, Number(e.target.value) || 1));
                    setEditApprovals(n);
                  }}
                />
              </div>
            )}

            {editApprovers.length === 0 ? (
              <div className="hint-box hint-warning">
                <span className="hint-icon">!</span>
                <div className="hint-body">
                  No approvers set — there is nobody to clear an above-cap action, so every cap below is a
                  hard ceiling. Mandates can still be created, just never above these numbers. Add an
                  approver to allow a cap to be raised with approval.
                </div>
              </div>
            ) : soleApproverIsGrantor && soleApproverName && (
              <div className="hint-box hint-warning">
                <span className="hint-icon">!</span>
                <div className="hint-body">
                  <strong>{soleApproverName} is the only approver and can&rsquo;t approve their own actions.</strong>{' '}
                  If {soleApproverName} creates an above-cap mandate, nobody can clear it. Add a second
                  approver, or remove {soleApproverName} from &ldquo;May create mandates&rdquo; for this profile.
                </div>
              </div>
            )}
          </section>

          {/* Caps */}
          {boundsFields.length > 0 && (
            <section className="config-section">
              <header className="config-section-header">
                <h4 className="config-section-title">Caps</h4>
                <p className="config-section-subtitle">
                  Action caps can be raised with approval, or kept hard — your choice per cap. Read limits
                  and capability switches are always hard.
                </p>
              </header>
              <div className="cap-fields-list">
                {boundsFields.map(([key, field]) => {
                  const label = field.displayName ?? key.replace(/_/g, ' ');
                  const fieldId = `cap-${profile.id}-${key}`;
                  const hasApproversNow = editApprovers.length > 0;

                  if (isEnumField(field)) {
                    const values = field.boundType!.values!;
                    const current = editCapValues[key] || values[0];
                    return (
                      <div key={key} className="cap-field-row">
                        <div className="cap-field-label">
                          <FieldLabel htmlFor={fieldId} label={label} description={field.description} />
                          <div className="text-tertiary" style={{ fontSize: '0.76rem' }}>
                            A choice, not a number — also a capability switch, so always hard.
                          </div>
                        </div>
                        <div className="cap-field-input">
                          <span className="text-tertiary" style={{ fontSize: '0.78rem', marginRight: '0.4rem' }}>At most:</span>
                          <div className="seg">
                            {values.map((v) => (
                              <button
                                key={v}
                                type="button"
                                className={current === v ? 'seg-on' : ''}
                                onClick={() => setEditCapValues((prev) => ({ ...prev, [key]: v }))}
                              >
                                {v}
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>
                    );
                  }

                  const kind = effectiveKind(field, hasApproversNow, editCapKinds[key] ?? 'approval');
                  const forcedHard = kind === 'hard' && (isReadLimitField(field) || !hasApproversNow || isCumulativeBound(field));

                  return (
                    <div key={key} className="cap-field-row">
                      <div className="cap-field-label">
                        <FieldLabel htmlFor={fieldId} label={label} description={field.description} />
                      </div>
                      <div className="cap-field-input">
                        <BoundedNumberInput
                          id={fieldId}
                          value={editCapValues[key] ?? ''}
                          onChange={(v) => setEditCapValues((prev) => ({ ...prev, [key]: v }))}
                          unit={field.unit}
                          placeholder="No cap"
                        />
                        <div className="flex items-center gap-2" style={{ marginTop: '0.3rem' }}>
                          <span className={`cap-row-kind-badge ${isReadLimitField(field) ? 'cap-row-kind-readlimit' : kind === 'hard' ? '' : 'cap-row-kind-approval'}`}>
                            {isReadLimitField(field) ? 'Hard · read limit' : kind === 'hard' ? 'Hard' : 'Needs approval'}
                          </span>
                          {!forcedHard && hasApproversNow && !isReadLimitField(field) && (
                            <div className="seg">
                              <button
                                type="button"
                                className={(editCapKinds[key] ?? 'approval') === 'hard' ? 'seg-on' : ''}
                                onClick={() => setEditCapKinds((prev) => ({ ...prev, [key]: 'hard' }))}
                              >
                                Hard
                              </button>
                              <button
                                type="button"
                                className={(editCapKinds[key] ?? 'approval') === 'approval' ? 'seg-on' : ''}
                                onClick={() => setEditCapKinds((prev) => ({ ...prev, [key]: 'approval' }))}
                              >
                                Needs approval
                              </button>
                            </div>
                          )}
                        </div>
                        {isCumulativeBound(field) && !isReadLimitField(field) && (
                          <div className="text-tertiary" style={{ fontSize: '0.74rem', marginTop: '0.2rem', textAlign: 'right' }}>
                            A daily or other cumulative limit is always hard. Approval above a limit works per single action.
                          </div>
                        )}
                        {isReadLimitField(field) && (
                          <div className="text-tertiary" style={{ fontSize: '0.74rem', marginTop: '0.2rem', textAlign: 'right' }}>
                            Read limit — a read can&rsquo;t be approved one at a time, so this is always hard.
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          <Hint>
            Changes apply to mandates created from now on. Existing mandates keep the grantor/approver list
            and caps they were created with.
          </Hint>
        </div>
      )}
    </div>
  );
}

// ─── ProfileConfigTab ─────────────────────────────────────────────────────────

/** The text shown before an area is switched off, from "Remove" and from saving a version with everything cleared. */
function switchOffConfirmText(area: string): string {
  return (
    `Nobody on the team will be able to use ${area} any more. ` +
    'All existing mandates in it end for good, in every version, and open requests are refused. ' +
    'You can switch it on again later, but everyone must grant a new mandate.'
  );
}

export function ProfileConfigTab({
  groupId,
  isAdmin,
  members,
}: {
  groupId: string;
  isAdmin: boolean;
  members: MemberInfo[];
}) {
  const [profiles, setProfiles] = useState<ProfileInfo[]>([]);
  const [fullProfiles, setFullProfiles] = useState<Record<string, ProfileInfo>>({});
  const [showAllVersions, setShowAllVersions] = useState(false);
  const [effective, setEffective] = useState<Record<string, EffectiveConfig>>({});
  const [loading, setLoading] = useState(true);
  const router = useRouter();

  // Load all profiles and their configs in parallel
  useEffect(() => {
    async function load() {
      setLoading(true);
      try {
        const profData = await fetch('/api/profiles')
          .then((r) => r.json())
          .catch(() => ({ profiles: [] }));

        const profileList: ProfileInfo[] = profData.profiles ?? [];
        setProfiles(profileList);

        const [fullMap, configResults] = await Promise.all([
          Promise.all(
            profileList.map((p) =>
              fetch(`/api/profiles/${encodeURIComponent(p.id)}`)
                .then(jsonIfOk)
                .then((full) => (full ? ([p.id, full] as const) : null))
                .catch(() => null),
            ),
          ).then((results) => {
            const map: Record<string, ProfileInfo> = {};
            for (const r of results) if (r) map[r[0]] = r[1];
            return map;
          }),

          readSettings(groupId, profileList),
        ]);

        setFullProfiles(fullMap);
        setEffective(configResults);
      } finally {
        setLoading(false);
      }
    }

    load();
  }, [groupId]);

  async function handleSaved() {
    setEffective(await readSettings(groupId, profiles));
    router.refresh();
  }

  // pickCopySource/planCopy predate the wire split (see toCopyableConfig) and
  // still want every config in the `{ value, kind }`-per-cap shape. Hooks
  // must run before the early returns below (React #310 otherwise).
  const copyableConfigs: Record<string, CopyableConfig | null> = useMemo(
    () => Object.fromEntries(Object.entries(effective).map(([id, { config }]) => [id, config ? toCopyableConfig(config) : config])),
    [effective],
  );

  if (loading) return <p className="text-secondary">Loading…</p>;

  if (profiles.length === 0) {
    return <p className="text-secondary">No profiles available.</p>;
  }

  const visible = showAllVersions ? profiles : latestVersionPerProfile(profiles);
  const sorted = [...visible].sort((a, b) => {
    const byName = shortName(a.id).localeCompare(shortName(b.id));
    if (byName !== 0) return byName;
    return compareVersionsDesc(versionOf(a.id), versionOf(b.id));
  });

  return (
    <>
      <p className="text-secondary text-sm" style={{ marginBottom: '1rem' }}>
        Enable a profile for this team by naming who may grant it (grantors). Above-cap approvers are a
        separate role — caps are optional.
        {!isAdmin && ' Contact your admin to change these settings.'}
      </p>

      <VersionFilter
        showAll={showAllVersions}
        total={profiles.length}
        onChange={setShowAllVersions}
      />

      {sorted.map((profile) => {
        const full = fullProfiles[profile.id] ?? profile;
        const boundsFields = full.boundsSchema?.fields
          ? Object.entries(full.boundsSchema.fields).filter(
              ([k]) => k !== 'profile' && k !== 'path',
            )
          : [];

        const sourceId = isAdmin ? pickCopySource(profile.id, copyableConfigs) : null;
        const copySource: CopySource | null =
          sourceId && effective[sourceId]?.config && fullProfiles[sourceId] && fullProfiles[profile.id]
            ? {
                version: versionOf(sourceId),
                config: effective[sourceId].config!,
                fields: capFieldsOf(fullProfiles[sourceId]),
                additions: additionsOf(copyableConfigs[sourceId]!, fullProfiles[sourceId], fullProfiles[profile.id], members),
              }
            : null;

        return (
          <ProfileCard
            key={profile.id}
            profile={full}
            boundsFields={boundsFields}
            config={effective[profile.id]?.config ?? null}
            inheritedFrom={effective[profile.id]?.inheritedFrom ?? null}
            limitedBy={effective[profile.id]?.limitedBy ?? null}
            capsNotKept={effective[profile.id]?.capsNotKept}
            isAdmin={isAdmin}
            members={members}
            groupId={groupId}
            copySource={copySource}
            onSaved={handleSaved}
          />
        );
      })}
    </>
  );
}
