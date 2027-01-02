import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup, getGroupMember } from '@/lib/groups-store';
import {
  setProfileConfig,
  areaIsOn,
  normalizeProfileConfig,
  toClientProfileConfig,
  type ProfileConfigInput,
  isCumulativeField,
  type CapConfig,
  type CapFieldShape,
} from '@/lib/profile-config-store';
import { resolveProfile } from '@/lib/profiles-store';

/**
 * Team settings offer only a HARD limit for a cumulative bound, for every
 * protocol version. v0.7 signing still promotes a stored 'approval'
 * on such a bound for v0.7-only requests; the settings no longer create new ones.
 *
 * resolveProfile returns undefined both for an unknown id and when the profile
 * source (git manifest/network, cache expired) cannot be reached, and cannot
 * tell them apart, so an unresolvable profile is answered 503 (retryable),
 * never silently skipped.
 */
function profileUnavailable(profileId: string) {
  return NextResponse.json(
    { code: 'PROFILE_UNAVAILABLE', error: `Profile ${profileId} could not be loaded, so its limits cannot be checked. Try again shortly.` },
    { status: 503 },
  );
}

async function boundFields(profileId: string): Promise<Record<string, CapFieldShape> | null> {
  const profile = await resolveProfile(profileId);
  if (!profile) return null;
  return (profile.boundsSchema?.fields ?? {}) as unknown as Record<string, CapFieldShape>;
}
import { resolveProfileConfig } from '@/lib/profile-config-inherit';
import { deviceKeysEnabled, teamConfigSignedEnabled } from '@/lib/device-keys/flag';
import { consumeTeamConfigConfirmation } from '@/lib/device-keys/team-config-confirmation';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';
import { eligibleApproverIds, approversWithoutActiveMembership } from '@/lib/device-keys/approver-confirmation';
import { getDb } from '@/lib/db';
import { sql } from 'kysely';
import { switchOffArea } from '@/lib/member-side-effects';

/**
 * GET /api/groups/:id/profile-config/:profileId
 *
 * Returns the EFFECTIVE profile config for this group+profile: the explicit
 * saved config if there is one, else a config carried over from the nearest
 * older configured version (Build C — see profile-config-inherit.ts), else
 * 404 if the profile isn't enabled either way. `inheritedFrom` is the older
 * profile id when the config was carried over, `null` for an explicit one —
 * the dashboard (ProfileConfigTab.tsx) uses it to show "Settings carried
 * over from X" instead of "Not enabled". Any group member may read the config.
 *
 * `config` is sent through `toClientProfileConfig` — see its doc comment
 * (profile-config-store.ts): `caps` on the wire stays the pre-#86
 * `Record<string, number | string>` shape every installed gateway expects;
 * the hard/approval choice travels in the additive `capKinds` field instead.
 */
export async function GET(
  request: NextRequest,
  { params }: { params: { id: string; profileId: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId, profileId } = params;

    const group = await getGroup(groupId);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    const member = await getGroupMember(groupId, auth.userId);
    if (!member) return forbiddenResponse('Not a member of this group.');

    const resolved = await resolveProfileConfig(groupId, profileId);
    if (!resolved.config) {
      const { reason, newestId, capLabels } = resolved.gap;
      return NextResponse.json({
        error: 'No config set for this profile',
        // Additive: an older version that cannot keep a cap of the team's newest settings.
        ...(reason === 'cap_not_kept' ? { limitedBy: newestId, capsNotKept: capLabels } : {}),
      }, { status: 404 });
    }

    let fields: Record<string, CapFieldShape> | undefined;
    if (resolved.config.caps && Object.keys(resolved.config.caps).length > 0) {
      // GET never fails on an unloadable profile: released gateways read any non-200
      // as "not enabled in your team". Stored kinds are answered instead; the v0.8
      // signing path enforces hard on cumulative bounds regardless.
      fields = (await boundFields(profileId)) ?? undefined;
    }
    const answer = {
      profileId,
      config: toClientProfileConfig(resolved.config, fields),
      inheritedFrom: resolved.inheritedFrom,
      // Additive, and only when newer settings of the team limit this version.
      ...(resolved.limitedBy ? { limitedBy: resolved.limitedBy } : {}),
    };
    if (!deviceKeysEnabled()) return NextResponse.json(answer);

    // Device keys on: who may approve, with the DID a device grant names. The same list the mandate
    // route signs (eligibleApproverIds), in ascending DID order (null DIDs last, by user id). `did` is the
    // approver's verified device-chain root DID, or null when the approver has no chain (a gateway refuses then).
    const ids = await eligibleApproverIds(groupId, resolved.config.approvers);
    const { rows } = ids.length === 0
      ? { rows: [] as { id: string; root_did: string | null }[] }
      : await sql<{ id: string; root_did: string | null }>`select id, root_did from users where id = any(${[...ids]})`.execute(getDb());
    const rootDid = new Map(rows.map((r) => [r.id, r.root_did]));
    const eligible_approvers = ids
      .map((id) => ({ user_id: id, did: rootDid.get(id) ?? null }))
      .sort((a, b) =>
        a.did === null || b.did === null
          ? (a.did === null ? 1 : 0) - (b.did === null ? 1 : 0) || (a.user_id < b.user_id ? -1 : 1)
          : a.did < b.did ? -1 : a.did > b.did ? 1 : 0,
      );
    return NextResponse.json({ ...answer, eligible_approvers });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

/**
 * PUT /api/groups/:id/profile-config/:profileId
 *
 * Admin-only. Set or replace the profile config for this group+profile.
 * Replaces the old PUT /api/groups/:id/limits write path.
 *
 * Body: {
 *   approvers: string[];
 *   grantors?: 'all' | string[];      // default: approvers (unchanged behaviour)
 *   approvals?: number;               // default: 1 ("one approval is enough")
 *   caps?: Record<string, { value: number | string; kind: 'hard' | 'approval' }>;
 * }
 * A bare number/string is also accepted per cap (kind defaults to
 * 'approval') for callers that haven't adopted the kind choice yet.
 */
export async function PUT(
  request: NextRequest,
  { params }: { params: { id: string; profileId: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId, profileId } = params;

    const group = await getGroup(groupId);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can set profile config.');
    }

    const body = await request.json();
    const { approvers, grantors, approvals, caps } = body as {
      approvers?: unknown;
      grantors?: unknown;
      approvals?: unknown;
      caps?: unknown;
    };

    if (!Array.isArray(approvers)) {
      return NextResponse.json(
        { error: 'Missing or invalid field: approvers (must be an array of userIds)' },
        { status: 400 },
      );
    }
    if (!approvers.every((a) => typeof a === 'string')) {
      return NextResponse.json(
        { error: 'approvers must be an array of strings (userIds)' },
        { status: 400 },
      );
    }

    // A team with a signed member list: an approver is an active member (a person who left or was removed cannot be named).
    const notMembers = await approversWithoutActiveMembership(groupId, approvers as string[]);
    if (notMembers.length > 0) {
      return NextResponse.json(
        { error: 'An approver is not an active member of this team (someone who left or was removed cannot approve).', code: 'APPROVER_NOT_MEMBER', approvers: notMembers },
        { status: 400 },
      );
    }

    if (grantors !== undefined) {
      const validList = Array.isArray(grantors) && grantors.every((g) => typeof g === 'string');
      if (grantors !== 'all' && !validList) {
        return NextResponse.json(
          { error: 'grantors must be "all" or an array of strings (userIds)' },
          { status: 400 },
        );
      }
    }

    if (approvals !== undefined) {
      if (typeof approvals !== 'number' || !Number.isInteger(approvals) || approvals < 1) {
        return NextResponse.json(
          { error: 'approvals must be a positive integer' },
          { status: 400 },
        );
      }
    }

    if (caps !== undefined) {
      if (typeof caps !== 'object' || caps === null || Array.isArray(caps)) {
        return NextResponse.json(
          { error: 'caps must be an object mapping bound field names to cap configs' },
          { status: 400 },
        );
      }
      for (const [field, v] of Object.entries(caps as Record<string, unknown>)) {
        if (typeof v === 'number' || typeof v === 'string') continue; // legacy bare value — defaults to kind: 'approval'
        if (
          typeof v !== 'object' || v === null ||
          !('value' in v) || !('kind' in v) ||
          (typeof (v as CapConfig).value !== 'number' && typeof (v as CapConfig).value !== 'string') ||
          ((v as CapConfig).kind !== 'hard' && (v as CapConfig).kind !== 'approval')
        ) {
          return NextResponse.json(
            { error: `caps["${field}"] must be a number, a string, or { value: number | string; kind: "hard" | "approval" }` },
            { status: 400 },
          );
        }
      }
    }

    // Settings that name no grantor are the same as no settings (the mandate and ticket routes agree), so saving them would
    // switch the area off without anyone asking for it. Refused: DELETE is the only way to switch an area off.
    if (!areaIsOn({ approvers: approvers as string[], ...(grantors !== undefined ? { grantors: grantors as 'all' | string[] } : {}) })) {
      return NextResponse.json(
        { code: 'NO_GRANTOR', error: 'Name at least one grantor ("all" or a list), or switch the area off with DELETE.' },
        { status: 400 },
      );
    }
    // v0.8 (Commitment Modes rule 7): a cap on a cumulative bound is a hard
    // group cap. "Needs approval" works per single action only, so refuse it
    // here instead of storing a setting the signing step cannot honour.
    let capsToStore = caps as Record<string, CapConfig | number | string> | undefined;
    let fields: Record<string, CapFieldShape> | undefined;
    if (caps !== undefined) {
      const f = await boundFields(profileId);
      if (!f) return profileUnavailable(profileId);
      fields = f;
      capsToStore = {};
      for (const [field, v] of Object.entries(caps as Record<string, CapConfig | number | string>)) {
        if (typeof v === 'object' && v !== null) {
          if (v.kind === 'approval' && isCumulativeField(fields[field])) {
            return NextResponse.json(
              {
                code: 'CAP_KIND_NOT_SUPPORTED',
                field,
                error:
                  'A daily or other cumulative limit can only be a hard limit. ' +
                  'Approval above a limit works per single action.',
              },
              { status: 400 },
            );
          }
          capsToStore[field] = v;
        } else {
          // Bare value: the legacy default is 'approval', which a cumulative bound cannot have.
          capsToStore[field] = isCumulativeField(fields[field]) ? { value: v, kind: 'hard' } : v;
        }
      }
    }

    const config: ProfileConfigInput = {
      approvers: approvers as string[],
      ...(grantors !== undefined ? { grantors: grantors as 'all' | string[] } : {}),
      ...(approvals !== undefined ? { approvals: approvals as number } : {}),
      ...(capsToStore !== undefined ? { caps: capsToStore } : {}),
    };

    // C6: with the switch on, the admin's device must have confirmed exactly this change (checked last, so a
    // refusal for a malformed body comes first and nothing is consumed for a request that would not apply).
    if (teamConfigSignedEnabled()) {
      await consumeTeamConfigConfirmation({ adminUserId: auth.userId, requestId: (body as { change_request_id?: unknown }).change_request_id, teamId: groupId, profileId, change: Object.fromEntries(Object.entries({ approvers, grantors, approvals, caps }).filter(([, v]) => v !== undefined)) });
    }
    await setProfileConfig(groupId, profileId, config);
    // Same wire shape as GET — see toClientProfileConfig's doc comment.
    // Echoing the raw request body back (pre-fix behaviour) leaked #86's
    // `{ value, kind }` cap shape whenever a caller PUT it explicitly.
    return NextResponse.json({ profileId, config: toClientProfileConfig(normalizeProfileConfig(config), fields) });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

/**
 * DELETE /api/groups/:id/profile-config/:profileId
 *
 * Admin-only. Switch the AREA off for the team (every version): its settings are removed and every mandate of the area ends
 * for good, in one transaction. `ended` counts what ended.
 */
export async function DELETE(
  request: NextRequest,
  { params }: { params: { id: string; profileId: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { id: groupId, profileId } = params;

    const group = await getGroup(groupId);
    if (!group) return NextResponse.json({ error: 'Group not found' }, { status: 404 });

    if (group.createdBy !== auth.userId) {
      return forbiddenResponse('Only the group admin can delete profile config.');
    }
    if (group.isPersonal) {
      return NextResponse.json({ error: 'A personal workspace has no team settings to switch off.' }, { status: 400 });
    }

    if (teamConfigSignedEnabled()) {
      const reqId = request.headers.get('x-change-request-id') ?? ((await request.json().catch(() => ({}))) as { change_request_id?: unknown }).change_request_id;
      await consumeTeamConfigConfirmation({ adminUserId: auth.userId, requestId: reqId, teamId: groupId, profileId, change: null });
    }
    const ended = await switchOffArea(groupId, profileId, auth.userId);
    return NextResponse.json({ ok: true, ended: { mandates: ended.mandatesRevoked, proposals: ended.proposalsRejected } });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
