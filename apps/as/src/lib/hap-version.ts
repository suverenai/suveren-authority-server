/**
 * HAP v0.8 wire — which version a request is served and which rules apply
 * (suveren-as/docs/v08-wire-plan.md, Track B).
 *
 * v0.8 is a re-grant release (protocol.md → *Migration from v0.7*): a v0.8
 * Authority Server issues 0.8 only and refuses tickets against 0.7 mandates.
 * That part breaks every v0.7 Gatekeeper, so it sits behind ONE switch,
 * `SUVEREN_HAP_V08_ONLY=1`, which is OFF in production until switch day.
 *
 * Off (the transition): a request is served the highest version it and this
 * server both support — 0.8 to a 0.8 Gatekeeper, 0.7 to a 0.7 one — and each
 * artifact is checked under ITS OWN version's rules (*Version negotiation*,
 * rule 4). On: `ISSUABLE_VERSIONS` only; a 0.7 mandate is `VERSION_UNSUPPORTED`
 * at ticket time, with a message that says "grant again".
 */
import {
  decodeMandateBlob,
  isSupportedVersion,
  ISSUABLE_VERSIONS,
  SUPPORTED_VERSIONS,
  type MandatePayload,
  type ProtocolVersion,
} from '@humanagencyp/hap-core';
import { getRetainedAuthzAttestations } from './authz-store';
import { getGroup, getGroupMember, memberStatus } from './groups-store';

/** The switch. Read per request so a test can flip it on a spawned server. */
export function v08Only(): boolean {
  return process.env.SUVEREN_HAP_V08_ONLY === '1';
}

/** What this server is willing to issue right now. */
export function issuableVersions(): readonly string[] {
  return v08Only() ? ISSUABLE_VERSIONS : SUPPORTED_VERSIONS;
}

/** What `/api/as/compat` advertises as supported. */
export function advertisedVersions(): readonly string[] {
  return issuableVersions();
}

export function isV08(version: unknown): version is '0.8' {
  return version === '0.8';
}

/**
 * Whether a mandate of this version is still EXERCISED here (tickets issued,
 * proposals accepted). A version this package can verify is always
 * verifiable as evidence; what the switch changes is exercise.
 */
export function mandateVersionExercised(version: unknown): boolean {
  if (!isSupportedVersion(version)) return false;
  return v08Only() ? version === '0.8' : true;
}

/** The owner-facing text for a mandate this server no longer exercises. */
export const GRANT_AGAIN_MESSAGE =
  'This Authority Server now speaks protocol version 0.8 and no longer issues tickets against ' +
  'mandates granted under 0.7. The mandate stays valid as evidence. Grant it again from your gateway ' +
  '(update the gateway first if it does not offer 0.8).';

/**
 * The protocol version of the mandate an authorization currently carries —
 * decoded from the most recently published retained blob. `null` when none
 * is readable. Used to pick the rule set for a proposal or a decision, where
 * the request itself carries no version.
 */
/**
 * The signed payload of the mandate an authorization currently carries — its
 * most recently published retained blob, decoded (not re-verified here; the
 * ticket route verifies). Proposals and decisions read the deciders and the
 * version from it.
 */
export async function latestMandatePayloadFor(authorizationId: string): Promise<MandatePayload | null> {
  const retained = await getRetainedAuthzAttestations(authorizationId);
  const latest = [...retained].sort((a, b) => b.publishedAt - a.publishedAt);
  for (const att of latest) {
    if (!att.blob) continue;
    try {
      return decodeMandateBlob(att.blob).payload;
    } catch {
      continue;
    }
  }
  return null;
}

export async function mandateVersionFor(authorizationId: string): Promise<ProtocolVersion | null> {
  const retained = await getRetainedAuthzAttestations(authorizationId);
  const latest = [...retained].sort((a, b) => b.publishedAt - a.publishedAt);
  for (const att of latest) {
    if (!att.blob) continue;
    try {
      const v = decodeMandateBlob(att.blob).payload.version;
      if (isSupportedVersion(v)) return v;
    } catch {
      continue;
    }
  }
  return null;
}

/**
 * v0.8 (Group roles, rule 5, "Approval that became unreachable"): a signed
 * approver who has left a TEAM group, or been disabled in it, can no longer
 * decide. True when that is the case. Outside a team (owner-chosen approvers
 * in a Personal group) membership is not the test, so this is false there.
 */
export async function deciderLeftGroup(groupId: string | undefined, userId: string): Promise<boolean> {
  if (!groupId) return false;
  const group = await getGroup(groupId);
  if (!group || group.isPersonal) return false;
  const member = await getGroupMember(groupId, userId);
  return !member || memberStatus(member) === 'disabled';
}
