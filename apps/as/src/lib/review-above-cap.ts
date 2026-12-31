/**
 * Does a proposal under a v0.8 `review` mandate in a team also need the team's above-cap approvers?
 *
 * content/0.8/protocol.md → Group roles, rule 7: a `review` mandate in a group with approval-kind caps is signed as `review` AND
 * carries the group's `above_cap_caps`, `above_cap_approvers` and `above_cap_approvals`. "Every action still waits for the Mandate
 * Owner; a proposal whose values exceed a cap is committed only when the owner and `above_cap_approvals` other approvers have
 * approved." So below the caps the owner alone decides, and above them both do.
 *
 * Read the way the owner's gateway reads it (suveren-gateway apps/mcp-server/src/lib/device-decisions.ts, readSignedCaps): a cap is
 * read only as a per-transaction bound of the profile the mandate was signed under, through hap-core's `capsExceeded` (a missing or
 * non-numeric value counts as above). A cap that cannot be read that way counts as exceeded. The gateway asks for the approvers'
 * decisions whenever the Authority Server's proposal names approvers, so the two must agree: where this answers "no", the gateway's
 * own reading of the same signed caps answers "no" too. Signing refuses an approval cap on a cumulative bound (Commitment Modes,
 * rule 7), so a per-transaction reading covers every cap a v0.8 mandate can carry.
 */
import { capsExceeded } from '@humanagencyp/hap-core';
import { resolveProfileConfig } from '@/lib/profile-config-inherit';
import { latestMandatePayloadFor } from '@/lib/hap-version';

type Profile = { boundsSchema?: { fields?: Record<string, { boundType?: { kind?: string; of?: string } }> } };

export function reviewNeedsAboveCapApprovers(
  aboveCapCaps: Record<string, unknown> | undefined,
  executionContext: Record<string, unknown>,
  profile: Profile | null,
): boolean {
  if (!aboveCapCaps || Object.keys(aboveCapCaps).length === 0) return false;
  if (!profile) return true;
  for (const [name, cap] of Object.entries(aboveCapCaps)) {
    const bt = profile.boundsSchema?.fields?.[name]?.boundType;
    if (!bt || bt.kind !== 'per_transaction' || typeof bt.of !== 'string' || typeof cap !== 'number') return true;
  }
  try {
    return capsExceeded(executionContext, { above_cap_caps: aboveCapCaps as Record<string, number> }, profile as never).length > 0;
  } catch {
    return true;
  }
}

/**
 * How many DISTINCT above-cap approvals a proposal needs before it is committed: v0.8, the count the owner signed
 * (`above_cap_approvals`), else the team's stored setting, else 1. The one number `casApprove` (approve route) and
 * `casCommitDomain` (resolve route, for a proposal that names approvers) both count against.
 */
export async function aboveCapApprovalsNeeded(authorizationId: string, meta: { groupId: string | null | undefined; profileId: string }, v08: boolean): Promise<number> {
  const resolvedConfig = meta.groupId ? await resolveProfileConfig(meta.groupId, meta.profileId) : null;
  const teamApprovals = Math.max(1, resolvedConfig?.config?.approvals ?? 1);
  if (!v08) return teamApprovals;
  const signed = (await latestMandatePayloadFor(authorizationId))?.above_cap_approvals;
  return Math.max(1, signed ?? teamApprovals);
}
