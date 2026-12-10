/**
 * Active Workspace — WS1/WS2 (work-plan "Added 2026-10-11 — an account is
 * Personal OR in one team").
 *
 * An account's active workspace is its active team if it has one, else its
 * own Personal group. Two things key off this:
 *
 *   - Decision 4, "Personal paused": while an account has an active team,
 *     no NEW mandate/proposal/ticket may be created against its OWN
 *     Personal group. `personalPausedError` is that check — call it with
 *     the group an action targets, from every create path (mandate, ticket,
 *     proposal creation).
 *   - Decision 6 (WS2), "a gateway only reaches the active workspace": every
 *     route a gateway uses to LIST mandates/proposals/tickets filters to
 *     `getActiveWorkspace(userId).group.id`. Browser/history views are
 *     explicitly exempted by the brief and do not call this.
 *
 * Both are read-only, defence-in-depth checks: decision 3 already revokes/
 * rejects a Personal workspace's authorities and proposals the moment an
 * account moves into a team (see member-side-effects.ts), so in the steady
 * state there is nothing live left to filter or refuse. These exist for the
 * window between "account is active in a team" and "every one of its old
 * Personal rows has been revoked" — a race, a WS5-migration-pending legacy
 * account, or a bug in that revocation path — so a Personal mandate can
 * never be exercised by an account that is currently in a team, regardless
 * of whether the revocation already caught it.
 */

import { getActiveTeamMembership, getPersonalGroup, type Group } from './groups-store';
import { getUserAuthorizationIds, getAuthorization, getAuthzRevocation } from './authz-store';
import { getProposalsByAuthorization } from './proposal-store';

export interface ActiveWorkspace {
  group: Group;
  /** true = the account's active team; false = Personal (no active team). */
  isTeam: boolean;
}

/**
 * The account's current active workspace: its active team if any, else its
 * own Personal group. Throws if a REGISTERED user somehow has neither — that
 * is a registration invariant violation, not a normal "no workspace yet"
 * case (every registered user gets a Personal group; see groups-store.ts).
 */
export async function getActiveWorkspace(userId: string): Promise<ActiveWorkspace> {
  const active = await getActiveTeamMembership(userId);
  if (active) return { group: active.group, isTeam: true };

  const personal = await getPersonalGroup(userId);
  if (!personal) {
    throw new NoActiveWorkspaceError(userId);
  }
  return { group: personal, isTeam: false };
}

/**
 * The account has no active team and no Personal group. On a self-hosted (team-only) server that is an account its
 * administrator removed from the team: the listing routes refuse it with `NO_TEAM` (`noWorkspaceResponse`). On master
 * it is a registration invariant violation and stays the 500 it always was.
 */
export class NoActiveWorkspaceError extends Error {
  constructor(userId: string) {
    super(`getActiveWorkspace: user ${userId} has no active team and no Personal group`);
    this.name = 'NoActiveWorkspaceError';
  }
}

export interface PersonalPausedError {
  code: 'PERSONAL_PAUSED';
  message: string;
}

/**
 * Decision 4: while in an active team, the account's OWN Personal workspace
 * is paused. Returns the refusal when `targetGroup` IS the caller's own
 * Personal group AND the caller currently has an active team; `null`
 * otherwise — including when `targetGroup` belongs to someone else or to a
 * team, which is a different question this function does not answer (the
 * existing group-membership / approver gates at each call site already
 * cover those).
 */
export async function personalPausedError(
  targetGroup: Pick<Group, 'isPersonal' | 'ownerUserId'>,
  userId: string,
): Promise<PersonalPausedError | null> {
  if (!targetGroup.isPersonal || targetGroup.ownerUserId !== userId) return null;

  const active = await getActiveTeamMembership(userId);
  if (!active) return null;

  return {
    code: 'PERSONAL_PAUSED',
    message:
      `Your Personal workspace is paused while you are in "${active.group.name}". ` +
      'Its mandates were ended when you joined the team; act under the team instead, ' +
      'or leave it to resume Personal.',
  };
}

export interface PersonalMandateSummary {
  id: string;
  profileId: string;
  title: string | null;
  commitmentMode: 'automatic' | 'review' | 'review_above_cap' | null;
}

export interface PersonalEndingSummary {
  personalMandates: PersonalMandateSummary[];
  pendingPersonalProposals: number;
}

/**
 * What decision 3 would end if `userId` joined/created a team right now:
 * every live (unrevoked) mandate under their OWN Personal group, and the
 * count of still-pending proposals riding on those mandates. Read-only — no
 * state change. Backs both preview endpoints (`GET /api/groups/join/preview`,
 * `GET /api/groups/create/preview`) with the exact same scan
 * `applyMemberSideEffects` performs, so the preview and the real `ended`
 * counts returned on confirm/create agree barring a race in between.
 */
export async function summarizePersonalEnding(userId: string): Promise<PersonalEndingSummary> {
  const personal = await getPersonalGroup(userId);
  if (!personal) return { personalMandates: [], pendingPersonalProposals: 0 };

  const ids = await getUserAuthorizationIds(userId);
  const personalMandates: PersonalMandateSummary[] = [];
  let pendingPersonalProposals = 0;

  for (const id of ids) {
    const record = await getAuthorization(id);
    if (!record || record.groupId !== personal.id) continue;
    const revoked = await getAuthzRevocation(id);
    if (revoked) continue;

    personalMandates.push({
      id,
      profileId: record.profileId,
      title: record.title ?? null,
      commitmentMode: (record.commitmentMode as PersonalMandateSummary['commitmentMode']) ?? null,
    });

    const proposals = await getProposalsByAuthorization(id);
    pendingPersonalProposals += proposals.filter((p) => p.status === 'pending').length;
  }

  return { personalMandates, pendingPersonalProposals };
}
