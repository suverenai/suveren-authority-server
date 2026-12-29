/**
 * What the person sees about a team they are no longer an active member of (text round 2026-12-31, items 12 and 72).
 * A team they left stays on "My Teams", marked; its page and its data (members, emails, invite code) are refused.
 */
import type { GroupMember } from './groups-store';

export const LEFT_TEAM_TEXT = {
  /** Item 12, decided wording ("You left this team"). */
  left: 'You left this team',
  /** The team admin disabled the membership. DRAFT (not in the text round: the item named only leaving). */
  removed: 'The team admin removed you from this team', // DRAFT
  /** Item 72: the team page, refused. DRAFT (the decision is "refused"; this sentence is new). */
  pageRefused: 'You are no longer a member of this team, so its page is not shown.', // DRAFT
};

/** The marker for a membership that is no longer active, or null for an active one. */
export function formerMemberText(m: Pick<GroupMember, 'status' | 'disabledBy'> | null | undefined): string | null {
  if (!m || (m.status ?? 'active') !== 'disabled') return null;
  return m.disabledBy === 'self' ? LEFT_TEAM_TEXT.left : LEFT_TEAM_TEXT.removed;
}
