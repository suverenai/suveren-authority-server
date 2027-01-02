import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, unauthorizedResponse, authErrorResponse } from '@/lib/auth';
import {
  computeBoundsHash,
  computeProfileHash,
  computeIntentDisclosureHash,
  encodeMandateBlob,
  signMandate,
  allowedCommitmentModes,
  isCommitmentModeAllowed,
  validateSubject,
  validateProfile,
  checkDiscloseSubset,
  negotiateVersion,
  checkOwnerSignatureRequirement,
  verifyOwnerSignature,
  computeExecutionContextHash,
  checkBoundsValues,
  validateBoundsParams,
  validateAboveCapConfig,
  checkGroupCeilings,
  isKeyBearingDid,
  CanonicalValueError,
  HapError,
  type GroupCaps,
  type Mandate,
  type MandatePayload,
  type MandateOwnerEntry,
  type ProtocolVersion,
  type Subject,
} from '@humanagencyp/hap-core';
import { issuableVersions, isV08 } from '@/lib/hap-version';
import { getUsersByIds, ensureKeyBearingDid } from '@/lib/users';
import { eligibleApproverIds } from '@/lib/device-keys/approver-confirmation';
import { accountHasChain, didsWithChain, endIfRevokedMeanwhile, grantFieldsOf, recordIssuance, requireValidGrant } from '@/lib/device-keys/mandate-grants';
import { mandateIdIsValid } from '@/lib/device-keys/mandate-bodies';
import { DeviceRouteError, deviceErrorResponse } from '@/lib/device-keys/errors';
import { jcs } from '@humanagencyp/hap-core/device-keys';
import { getPrivateKeyBytes, getIssuerDid } from '@/lib/keys';
import { errorResponse, type StructuredError } from '@/lib/error-envelope';
import { getGroupMember, getGroup, memberStatus, type Group } from '@/lib/groups-store';
import { personalPausedError } from '@/lib/active-workspace';
import { resolveProfile } from '@/lib/profiles-store';
import { pinProfileSnapshot } from '@/lib/profile-pin';
import { getProfileDomains, getGroupPathDomains, setGroupPathDomains } from '@/lib/path-domains-store';
import {
  isGrantor,
  areaIsOn,
  checkCaps,
  findOmittedHardCapField,
  effectiveApprovals,
  effectiveCapKind,
  type ProfileConfig,
  type CapFieldShape,
} from '@/lib/profile-config-store';
import { additionTexts } from '@/lib/profile-additions';
import { teamConfigSignedEnabled } from '@/lib/device-keys/flag';
import { resolveProfileConfig, carryOverUnreadable, gapFromNewestEnabled, type ProfileConfigGap } from '@/lib/profile-config-inherit';
import { withAreaLock, AREA_SWITCHED_OFF_REASON } from '@/lib/member-side-effects';
import { versionOf } from '@/lib/profile-versions';
import { findBoundAboveMaximum } from '@/lib/bound-maximum';
import { replacesRefusal } from '@/lib/replaces-check';
import { claimOwnerNonce } from '@/lib/mandate-nonce-store';
import {
  isValidAuthorizationId,
  contentMatches,
  createAuthorization,
  revokeAuthorization,
  getAuthorization,
  bumpAuthorizationVersion,
  addAttestedDomain,
  getAttestedDomains,
  addDeferredCommitmentDomain,
  getDeferredCommitmentDomains,
  publishAuthzAttestation,
  getAuthzRevocation,
  indexUserAuthorization,
  indexFingerprint,
  type AuthorizationRecord,
} from '@/lib/authz-store';

export const dynamic = 'force-dynamic';

const SEMANTIC_GATE_KEYS: Record<string, string> = { intent: 'intent' };
const STRUCTURAL_GATES = new Set(['bounds', 'commitment', 'decision_owner', 'mandate_owner']);

/** Commitment modes a mandate REQUEST may ask for. `review_above_cap` is
 * accepted only when the request itself supplies `above_cap_caps` +
 * `above_cap_approvers` (the owner explicitly choosing it) — it is not
 * derived from the team-ceiling mechanism below ("above-cap promotion"
 * from the team ceiling is the promotion further down). */
const VALID_COMMITMENT_MODES = new Set(['automatic', 'review', 'review_above_cap']);

const DEFAULT_PERSONAL_DOMAIN = 'owner';

/** Whether the request's `mandate_owners` entry carries an owner signature. */
function isCosignedRequest(requested: unknown): boolean {
  const entry = Array.isArray(requested) ? (requested[0] as Record<string, unknown> | undefined) : undefined;
  return typeof entry?.signature === 'string';
}

/**
 * Build C+B: the "profile not enabled for group" refusal, made actionable —
 * who to ask, and (when a carry-over was blocked) what the new version adds
 * and the admin needs to decide. Shared by every caller of resolveProfileConfig so
 * a gateway sees one message shape regardless of which branch produced it.
 */
function profileNotEnabledError(
  group: Pick<Group, 'id' | 'name'>,
  profileId: string,
  profileName: string | undefined,
  gap: ProfileConfigGap | undefined,
): StructuredError {
  const displayName = profileName ?? profileId.replace(/@.*$/, '').split('/').pop() ?? profileId;
  const version = versionOf(profileId);
  const askAdmin = `Ask an admin of "${group.name}" to enable ${displayName}${version ? ` ${version}` : ''}.`;

  if (gap?.reason === 'cap_not_kept' && gap.newestId) {
    // DRAFT wording.
    const newest = versionOf(gap.newestId);
    return {
      code: 'PROFILE_NOT_ENABLED_FOR_GROUP',
      message:
        `"${group.name}" has a limit for ${(gap.capLabels ?? []).map((l) => `"${l}"`).join(', ')} that ${displayName} ${version} cannot keep. Nothing was given. ` +
        `Give the mandate under ${newest} instead. If your gateway does not offer ${newest}, update the gateway.`,
      field: 'profile_id',
    };
  }

  if (gap?.reason === 'allows_more' && gap.sourceId && gap.additions) {
    // DRAFT wording.
    const older = versionOf(gap.sourceId);
    const adds = [
      ...additionTexts(gap.additions, older),
      ...(gap.newFieldLabels ?? gap.newFields ?? []).map((f) => `a new limit: "${f}"`),
    ].join('; ');
    return {
      code: 'PROFILE_NOT_ENABLED_FOR_GROUP',
      message:
        `"${group.name}" has not enabled ${displayName} ${version} yet. It adds to ${older}: ${adds}. ` +
        `An admin of "${group.name}" opens the team's settings, presses "Copy settings from ${older}" and ` +
        (teamConfigSignedEnabled() ? 'saves, then confirms it on their own device.' : 'saves.'),
      field: 'profile_id',
      additions: gap.additions,
      ...(gap.newFields ? { newFields: gap.newFields } : {}),
      carriedOverFrom: gap.sourceId,
    };
  }

  if (gap?.reason === 'new_fields_need_values' && gap.newFields && gap.newFields.length > 0) {
    const fieldWord = gap.newFields.length === 1 ? 'a new field' : 'new fields';
    return {
      code: 'PROFILE_NOT_ENABLED_FOR_GROUP',
      message:
        `Profile "${profileId}" would otherwise carry over the team's settings from "${gap.sourceId}", ` +
        `but it adds ${fieldWord} (${gap.newFields.join(', ')}) that config has no value for, so it ` +
        `is not enabled automatically. ${askAdmin}`,
      field: 'profile_id',
      newFields: gap.newFields,
      carriedOverFrom: gap.sourceId,
    };
  }

  return {
    code: 'PROFILE_NOT_ENABLED_FOR_GROUP',
    message:
      `Profile "${profileId}" has no approver configuration in group "${group.id}", ` +
      `so it is not available to the group. ${askAdmin}`,
    field: 'profile_id',
  };
}

export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const body = await request.json();
    // Device keys: an account with a device chain (flag on) is issued a
    // mandate only under a grant its devices stored, and the AS fills in nothing: the
    // mandate it signs is exactly what the grant covers. Every other account: unchanged.
    const chainAccount = await accountHasChain(auth.userId);
    const {
      authorization_id,
      renew,
      replaces,
      profile_id,
      profile_hash: providedProfileHash,
      supported_versions,
      group_id,
      bounds,
      bounds_hash: providedBoundsHash,
      scope_hash,
      domain,
      did,
      mandate_owners: requestedMandateOwners,
      disclose_fields,
      gate_content_hashes,
      execution_context_hash,
      ttl,
      expires_at: requestedExpiresAt,
      commitment_mode,
      above_cap_caps,
      above_cap_approvers,
      above_cap_approvals,
      title,
      // E2EE intent (all optional; if any present, all three required)
      intent_ciphertext,
      encrypted_keys,
      approvers_frozen,
    } = body;

    // ── Version negotiation FIRST (protocol.md -> Version negotiation v0.7).
    // A request without `supported_versions` is read as ["0.6"] — this is
    // the primary "old gateway" detector: an unmigrated gateway fails here,
    // with a clear re-approve-shaped message, rather than tripping over a
    // dozen field-name mismatches below. v0.7 only: no verification path for
    // 0.5/0.6.
    // v0.8 wire (lib/hap-version.ts): served the highest version both sides
    // support — 0.8 to a 0.8 Gatekeeper, 0.7 to a 0.7 one while the switch is
    // off; 0.8 only once SUVEREN_HAP_V08_ONLY=1. Every rule below that is new
    // in v0.8 is gated on `v08`, so a 0.7 request keeps 0.7 behaviour
    // (protocol.md → Version negotiation, rule 4).
    let negotiated: ProtocolVersion;
    try {
      negotiated = negotiateVersion(supported_versions, issuableVersions()) as ProtocolVersion;
    } catch (e) {
      const code = e instanceof HapError ? e.code : 'VERSION_UNSUPPORTED';
      const offered = issuableVersions().join(', ');
      return errorResponse(426, {
        code,
        message:
          `This Authority Server issues protocol version(s) [${offered}]. ` +
          `The request named supported_versions=[${Array.isArray(supported_versions) ? supported_versions.join(', ') : '0.6 (default, none sent)'}]. ` +
          'Update the gateway, then grant this mandate again (re-approve).',
      });
    }
    const v08 = isV08(negotiated);
    if (chainAccount && !v08) {
      return errorResponse(426, {
        code: 'VERSION_UNSUPPORTED',
        message: 'An account with a device chain is granted protocol v0.8 mandates only. Update the gateway, then grant again.',
      });
    }

    // v0.4+ explicitly rejects retired fields — no transition window.
    if ('defer_commitment' in body) {
      return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'Unknown field: defer_commitment (use commitment_mode).' });
    }
    if ('path' in body || 'execution_path' in body) {
      return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'Unknown field: path (execution paths do not exist).' });
    }
    if ('context_hash' in body) {
      return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'Unknown field: context_hash — v0.7 renames it to scope_hash.' });
    }

    // Missing required fields. `scope_hash` replaces `context_hash`;
    // `profile_hash` is new in v0.7. Canonical code: MALFORMED_MANDATE
    // (protocol.md error table: "missing scope_hash or commitment_mode").
    const missingFields = [
      ['authorization_id', authorization_id],
      ['profile_id', profile_id],
      ['profile_hash', providedProfileHash],
      // `bounds` is REQUIRED plaintext — required-refusals "bounds-hash-only":
      // a request carrying bounds_hash but no plaintext bounds MUST be refused.
      ['bounds', bounds],
      ['group_id', group_id],
      ['domain', domain],
      ['did', did],
      ['gate_content_hashes', gate_content_hashes],
      ['execution_context_hash', execution_context_hash],
      ['scope_hash', scope_hash],
      ['commitment_mode', commitment_mode],
    ].filter(([, v]) => !v).map(([k]) => k);

    if (missingFields.length > 0) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: `Missing required fields: ${missingFields.join(', ')}`,
        fields: missingFields,
      });
    }

    if (typeof bounds !== 'object' || Array.isArray(bounds)) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: 'bounds must be an object of boundsSchema field names to values.',
        field: 'bounds',
      });
    }

    // v0.6 Identity & Authorization rule 6: the AS MUST NOT accept a
    // caller-supplied owner DID that differs from the authenticated identity.
    // Non-canonical: the spec's closest rule ("Owner identity cannot be
    // verified") carries no "(return X)" code assignment, so this keeps its
    // own AS-specific code rather than being folded into MALFORMED_MANDATE,
    // which would lose the distinction for callers (same rationale as
    // ttl_exceeds_max below).
    if (did !== auth.user.did) {
      if (auth.user.previousDid !== undefined && did === auth.user.previousDid) {
        // v0.8 (lib/users.ts → ensureKeyBearingDid): this account was moved to
        // a key-bearing did:key; the gateway still holds the old one.
        return errorResponse(403, {
          code: 'DID_MISMATCH',
          message:
            'Your account now has a key-bearing DID (protocol v0.8); your gateway still holds the old one. ' +
            'Sign in to the gateway again, then retry.',
        });
      }
      return errorResponse(403, { code: 'DID_MISMATCH', message: "did must equal the authenticated identity's DID." });
    }

    if (typeof authorization_id !== 'string' || !isValidAuthorizationId(authorization_id)) {
      return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'Invalid authorization_id: expected "authz_<uuid>" format.' });
    }
    if (replaces !== undefined && (typeof replaces !== 'string' || !isValidAuthorizationId(replaces))) {
      return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'Invalid replaces: expected "authz_<uuid>" format.' });
    }

    let chainMandate: { id: string; version: number } | undefined;
    if (chainAccount) {
      if (body.mandate_id === undefined || body.mandate_version === undefined) {
        return errorResponse(403, {
          code: 'MANDATE_GRANT_REQUIRED',
          message:
            'This account has a device chain: a mandate is granted on a device first (a grant stored at /api/mandates/<mandate_id>/grants), ' +
            'and the request names that mandate_id and mandate_version.',
        });
      }
      if (!mandateIdIsValid(body.mandate_id) || typeof body.mandate_version !== 'number' || !Number.isSafeInteger(body.mandate_version) || body.mandate_version < 1) {
        return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'mandate_id must be the id the grant names and mandate_version an integer from 1.' });
      }
      if (body.ttl !== undefined) {
        return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'A mandate for an account with a device chain carries the expires_at the owner granted, not a ttl.' });
      }
      chainMandate = { id: body.mandate_id, version: body.mandate_version };
    }

    if (!VALID_COMMITMENT_MODES.has(commitment_mode)) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: `commitment_mode must be "automatic", "review", or "review_above_cap" (got ${JSON.stringify(commitment_mode)}).`,
      });
    }
    // review_above_cap is only accepted here when the request itself names
    // the caps/approvers (the owner's own choice) — see module header.
    if (commitment_mode === 'review_above_cap' && (!above_cap_caps || !Array.isArray(above_cap_approvers) || above_cap_approvers.length === 0)) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: 'commitment_mode "review_above_cap" requires above_cap_caps and a non-empty above_cap_approvers.',
      });
    }

    // E2EE intent fields (unchanged from v0.5/0.6). `invalid_encrypted_intent`
    // is a companion-spec (intent-disclosure@0.1) validation code, not a
    // HapErrorCode -- distinct on purpose from MALFORMED_MANDATE (the
    // overall request shape), so a caller can tell "the intent block is
    // malformed" from "the mandate request is malformed".
    const hasIntentFields =
      intent_ciphertext !== undefined || encrypted_keys !== undefined || approvers_frozen !== undefined;
    let intentDisclosureHash: string | undefined;
    if (hasIntentFields) {
      if (typeof intent_ciphertext !== 'string' || intent_ciphertext.length === 0) {
        return errorResponse(400, { code: 'invalid_encrypted_intent', message: 'intent_ciphertext must be a non-empty string' });
      }
      if (
        encrypted_keys === null ||
        typeof encrypted_keys !== 'object' ||
        Array.isArray(encrypted_keys) ||
        Object.keys(encrypted_keys as object).length === 0
      ) {
        return errorResponse(400, { code: 'invalid_encrypted_intent', message: 'encrypted_keys must be a non-empty object' });
      }
      if (!Array.isArray(approvers_frozen) || (approvers_frozen as unknown[]).length === 0) {
        return errorResponse(400, { code: 'invalid_encrypted_intent', message: 'approvers_frozen must be a non-empty array' });
      }
      const approverSet = approvers_frozen as string[];
      const keyIds = Object.keys(encrypted_keys as Record<string, unknown>);
      const missingKeys = approverSet.filter((uid) => !(encrypted_keys as Record<string, unknown>)[uid]);
      const extraKeys = keyIds.filter((uid) => !approverSet.includes(uid));
      if (missingKeys.length > 0 || extraKeys.length > 0) {
        return errorResponse(400, {
          code: 'invalid_encrypted_intent',
          message: `encrypted_keys key set must equal approvers_frozen (missing: ${missingKeys.join(', ') || 'none'}; extra: ${extraKeys.join(', ') || 'none'})`,
        });
      }
      intentDisclosureHash = computeIntentDisclosureHash(intent_ciphertext as string, approverSet);
      const claimedDisclosureHash = body.intent_disclosure_hash;
      if (claimedDisclosureHash !== undefined && claimedDisclosureHash !== intentDisclosureHash) {
        return errorResponse(400, {
          code: 'invalid_encrypted_intent',
          message: 'intent_disclosure_hash does not match the supplied intent_ciphertext + approvers_frozen',
        });
      }
    }

    // ── Resolve profile + authoring-time validation (PROFILE_INVALID) ──────
    const profile = await resolveProfile(profile_id);
    if (!profile) {
      return errorResponse(400, { code: 'PROFILE_NOT_FOUND', message: `Unknown profile: ${profile_id}` });
    }
    // v0.7 structural rules (appliesTo membership, boundType presence,
    // commitment_modes shape, etc.) — an old/invalid profile version stays
    // LISTABLE (history) but can no longer be issued a NEW mandate under.
    const profileErrors = validateProfile(profile);
    if (profileErrors.length > 0) {
      return errorResponse(422, {
        code: 'PROFILE_INVALID',
        message: `Profile ${profile.id} fails v0.7 validation and cannot be issued a new mandate under: ` +
          profileErrors.map((e) => e.message).join('; '),
        errors: profileErrors,
      });
    }

    // `profile_hash` — the content address of the AS's own provisioned bytes
    // for this profile_id. Two parties who disagree about the profile must
    // not sign anything under it (protocol.md -> Profile hash).
    const expectedProfileHash = computeProfileHash(profile);
    if (providedProfileHash !== expectedProfileHash) {
      return errorResponse(409, {
        code: 'PROFILE_HASH_MISMATCH',
        message:
          `profile_hash does not match this Authority Server's provisioned bytes for ${profile.id}. ` +
          'The gateway and the AS disagree about the profile — re-sync the profile bundle before retrying.',
        expected: expectedProfileHash,
        actual: providedProfileHash,
      });
    }
    // C10: keep these bytes under their hash, so a later in-place edit of the published file cannot change what
    // this mandate meant when tickets are drawn.
    await pinProfileSnapshot(expectedProfileHash, profile);

    if (replaces !== undefined && !renew) {
      const refused = await replacesRefusal(replaces, { authorizationId: authorization_id, userId: auth.userId, groupId: group_id, profileId: profile_id });
      if (refused) return errorResponse(403, refused);
    }

    // review_above_cap counts as its own mode (content/0.7/review.md, "A profile
    // can restrict the commitment modes of its mandates", rule 1): below the
    // caps it runs without approval, so it is never read as "review". hap-core's
    // isCommitmentModeAllowed knows only the signable modes and a profile cannot
    // list review_above_cap (validateProfile refuses it), so it is admitted only
    // by a profile that declares no commitment_modes at all.
    // v0.8 (Commitment Modes, rule 8): hap-core decides, including that
    // review_above_cap is admitted iff automatic is. Canonical code since
    // v0.8 — the AS-specific lowercase spelling is retired.
    // A 0.7 request keeps the 0.7 reading: review_above_cap only under a
    // profile that declares no commitment_modes at all.
    const modeAllowed = v08 || commitment_mode !== 'review_above_cap'
      ? isCommitmentModeAllowed(profile, commitment_mode)
      : (profile as { commitment_modes?: unknown }).commitment_modes === undefined;
    if (!modeAllowed) {
      const allowed = allowedCommitmentModes(profile);
      return errorResponse(422, {
        code: 'COMMITMENT_MODE_NOT_ALLOWED',
        message: `Profile ${profile.id} does not allow commitment_mode "${commitment_mode}" (allowed: ${allowed.join(', ') || 'none'}).`,
        allowed,
      });
    }

    if (commitment_mode === 'review_above_cap') {
      const boundFieldNames = new Set(Object.keys(profile.boundsSchema?.fields ?? {}));
      const badCapFields = Object.keys(above_cap_caps as Record<string, number>).filter((f) => !boundFieldNames.has(f));
      if (badCapFields.length > 0) {
        return errorResponse(422, {
          code: 'ABOVE_CAP_CONFIG_INVALID',
          message: `above_cap_caps names field(s) not in profile ${profile.id}'s boundsSchema: ${badCapFields.join(', ')}.`,
          fields: badCapFields,
        });
      }
    }
    // v0.8 — the owner-chosen above-cap configuration (Commitment Modes, rule
    // 7; Group roles, rules 2 and 4; Mandate rule 10): caps on numeric
    // per_transaction bounds only, key-bearing approvers, and outside a group
    // a count ≥ 1 that the approvers other than the owner can reach. The
    // group case is validated against the GROUP's roles further down.
    if (v08 && commitment_mode === 'review_above_cap') {
      try {
        validateAboveCapConfig(
          {
            caps: above_cap_caps as Record<string, number>,
            approvers: above_cap_approvers as string[],
            approvals: above_cap_approvals as number | undefined,
          },
          profile,
          { ownerDid: did, inGroup: false },
        );
      } catch (e) {
        const code = e instanceof HapError ? e.code : 'ABOVE_CAP_CONFIG_INVALID';
        return errorResponse(422, { code, message: e instanceof Error ? e.message : String(e) });
      }
    }

    const aboveMaximum = findBoundAboveMaximum(profile as never, bounds as Record<string, unknown>);
    if (aboveMaximum) {
      return errorResponse(422, {
        code: 'BOUNDS_INVALID_VALUE',
        message: `Bound "${aboveMaximum.field}" may be at most ${aboveMaximum.maximum} for profile ${profile.id} (requested ${String((bounds as Record<string, unknown>)[aboveMaximum.field])}).`,
        field: aboveMaximum.field,
        maximum: aboveMaximum.maximum,
      });
    }

    // Verify all profile-required gates are closed.
    const missingGates: string[] = [];
    for (const gate of profile.requiredGates) {
      if (STRUCTURAL_GATES.has(gate)) continue;
      const hashKey = SEMANTIC_GATE_KEYS[gate];
      if (hashKey && !gate_content_hashes[hashKey]) missingGates.push(gate);
    }
    if (missingGates.length > 0) {
      // Non-canonical: the closest validation rule ("gate_content_hashes.intent
      // is missing") carries no "(return X)" assignment either -- kept
      // distinct from MALFORMED_MANDATE for the same reason as the others.
      return errorResponse(400, {
        code: 'GATES_NOT_CLOSED',
        message: `Missing gate_content_hashes for required gates: ${missingGates.join(', ')}`,
        required: profile.requiredGates,
        missing_hashes: missingGates.map((g) => SEMANTIC_GATE_KEYS[g]),
      });
    }

    // ── Group / team authority gate ─────────────────────────────────────────
    // GROUP_NOT_FOUND: non-canonical. protocol.md's Mandate Errors table has
    // no code for "the request names a group that does not exist" -- the
    // coordinator's suggested fit, OWNER_NOT_COVERED, is documented as
    // "Emitted by: AS · ticket" only (a *ticket*-time coverage check, "a
    // required approver has no valid mandate for this execution"), so using
    // it here at *mandate* time would misrepresent its emitter per the
    // spec's own table -- a real disagreement, decided in the
    // spec's favour. Folding into MALFORMED_MANDATE was also considered and
    // rejected: PROFILE_NOT_FOUND gets its own dedicated code for an
    // unresolvable profile_id rather than being folded into MALFORMED_MANDATE,
    // and an unresolvable group_id is the same class of problem one level up.
    const group = await getGroup(group_id);
    if (!group) {
      return errorResponse(404, { code: 'GROUP_NOT_FOUND', message: `Group "${group_id}" not found`, field: 'group_id' });
    }
    // Non-canonical: basic group-membership standing, not profile/approver
    // specific — mirrors the ticket route's own NOT_AUTHORIZED_FOR_MANDATE
    // for the same underlying concept (caller lacks standing over this
    // group/authorization), so a gateway sees one name for it everywhere.
    const member = await getGroupMember(group_id, auth.userId);
    if (!member) {
      return errorResponse(403, { code: 'NOT_AUTHORIZED_FOR_MANDATE', message: `You are not a member of group "${group_id}"` });
    }
    if (memberStatus(member) === 'disabled') {
      return errorResponse(403, {
        code: 'NOT_AUTHORIZED_FOR_MANDATE',
        message: `Your membership in group "${group_id}" has been disabled. Contact the team admin to be reactivated.`,
      });
    }

    // While the caller is active in a
    // team, their OWN Personal group is paused — no new mandate (ceremony OR
    // renew) against it. This also enforces that a mandate
    // request naming a group_id other than the caller's active workspace is
    // refused — for a FOREIGN group that is the pre-existing
    // NOT_AUTHORIZED_FOR_MANDATE check above; for the caller's OWN Personal
    // group (always still a group they're a member of) it is this check.
    const paused = await personalPausedError(group, auth.userId);
    if (paused) {
      return errorResponse(403, { code: paused.code, message: paused.message });
    }

    // Settings are stored per EXACT profile version id (profile-config-store's
    // header), so a brand-new version normally starts with no config. Build
    // C+B: resolveProfileConfig carries one over from the nearest older
    // configured version when that's safe (profile-config-inherit.ts); when
    // it isn't, `gap` says why and the refusal below names it.
    let resolvedTeamConfig: ProfileConfig | null = null;
    if (!group.isPersonal) {
      const resolved = await resolveProfileConfig(group_id, profile_id);
      // Availability now turns on GRANTORS, not approvers — a team can
      // legitimately configure 'all' (or a non-empty explicit list) for
      // grantors with NO above-cap approvers at all (every cap is then
      // hard — review.md rule 5 — which is a valid, if simple, team
      // configuration, not an unconfigured one).
      // Limited by newer settings, the list of people may be empty: then it is this person who may not give (below), not the area.
      if (!resolved.config || (!areaIsOn(resolved.config) && !resolved.limitedBy)) {
        const gap = resolved.config === null ? await gapFromNewestEnabled(group_id, profile_id, resolved.gap) : undefined;
        return errorResponse(403, profileNotEnabledError(group, profile_id, profile.name, gap));
      }
      resolvedTeamConfig = resolved.config;
      // Grant permission is now `grantors`, not `approvers` — a team
      // can have members who may grant but never clear an above-cap
      // proposal, and vice versa (content/0.7/review.md "Group roles: who
      // may grant, who approves above the cap"). The WIRE CODE stays
      // OWNER_NOT_APPROVER — content/0.7/vectors/required-refusals.json
      // (published, immutable) pins this exact string for "the
      // authenticated identity is not a required approver for this
      // profile", and that vector is not being changed in this phase. Only
      // the message changes, to name the real reason (grantor, not
      // approver) a reader would otherwise have to guess at.
      if (!isGrantor(resolvedTeamConfig, auth.userId)) {
        return errorResponse(403, {
          code: 'OWNER_NOT_APPROVER',
          message:
            `You may not grant profile "${profile_id}" in group "${group_id}" — ` +
            `only a configured grantor can sign a mandate under it. ` +
            `(Approving an above-cap action is a separate role; being an approver does not make you a grantor.)` +
            (resolved.limitedBy ? ` The team's newest settings (${versionOf(resolved.limitedBy)}) decide who may give, for older versions too.` : ''),
          field: 'profile_id',
        });
      }
    }

    let resolvedDomain: string;
    let requiredDomains: string[];
    if (group.allowLazyEnable) {
      let profileDomains = await getProfileDomains(group_id, profile_id);
      if (!profileDomains || profileDomains.length === 0) {
        const existing = await getGroupPathDomains(group_id);
        const defaultDomains = [DEFAULT_PERSONAL_DOMAIN];
        await setGroupPathDomains(group_id, { ...existing, [profile_id]: defaultDomains as unknown as typeof existing[string] });
        profileDomains = defaultDomains;
      }
      resolvedDomain = DEFAULT_PERSONAL_DOMAIN;
      requiredDomains = profileDomains;
    } else {
      resolvedDomain = auth.userId;
      requiredDomains = [auth.userId];
    }

    // ── v0.8 stage 4 — the values against the profile (Mandate Issuance &
    // Validation): a missing required key or a key outside keyOrder is
    // MALFORMED_MANDATE; a non-number where the field is numeric, a value
    // above `maximum`, or an enum value outside `values` is
    // BOUNDS_INVALID_VALUE (Bounds Schema rules 9–10) — before the hash.
    if (v08) {
      const shape = validateBoundsParams(bounds as Record<string, string | number>, profile);
      if (!shape.valid) {
        const typeOnly = shape.errors.every((m) => / must be a (number|string), got /.test(m));
        if (!typeOnly) {
          return errorResponse(400, { code: 'MALFORMED_MANDATE', message: shape.errors.join('; '), field: 'bounds' });
        }
      }
      try {
        checkBoundsValues(bounds as Record<string, string | number>, profile);
      } catch (e) {
        const code = e instanceof HapError ? e.code : 'BOUNDS_INVALID_VALUE';
        return errorResponse(422, { code, message: e instanceof Error ? e.message : String(e), field: 'bounds' });
      }
    }

    // ── Bounds hash: ALWAYS computed here, never taken from the caller ─────
    let boundsHash: string;
    try {
      boundsHash = computeBoundsHash(bounds, profile);
    } catch (e) {
      if (e instanceof CanonicalValueError) {
        return errorResponse(422, { code: e.code, message: e.message, field: e.field });
      }
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: e instanceof Error ? e.message : 'bounds failed profile validation',
        field: 'bounds',
      });
    }
    // Mandate rule 6: bounds.profile MUST equal payload.profile_id.
    if ((bounds as Record<string, unknown>).profile !== profile_id) {
      return errorResponse(400, { code: 'MALFORMED_MANDATE', message: 'bounds.profile must equal profile_id.', field: 'bounds.profile' });
    }

    if (providedBoundsHash !== undefined && providedBoundsHash !== boundsHash) {
      return errorResponse(409, {
        code: 'BOUNDS_HASH_MISMATCH',
        message:
          'Supplied bounds_hash does not match the hash computed from bounds. ' +
          'The AS signs its own computation — resend with matching bounds, or omit bounds_hash.',
        field: 'bounds_hash',
        expected: boundsHash,
        actual: providedBoundsHash,
      });
    }

    // v0.8 (stage 4): execution_context_hash is the hash of the PROFILE's
    // executionContextSchema (protocol.md → Execution Context Schema), and the
    // AS holds the profile, so it can and MUST check it. A 0.7 request is
    // signed as sent, as before.
    if (v08) {
      const expectedEcHash = computeExecutionContextHash(profile);
      if (execution_context_hash !== expectedEcHash) {
        return errorResponse(400, {
          code: 'MALFORMED_MANDATE',
          message:
            "execution_context_hash must be sha256 over the JCS of the profile's executionContextSchema " +
            '(protocol.md → Execution Context Schema). It is not the hash of per-call values.',
          field: 'execution_context_hash',
          expected: expectedEcHash,
          actual: execution_context_hash,
        });
      }
    }

    // ── Team caps ──────────────────────────────────────────────────
    // Hard caps refuse signing outright. Approval-kind caps PROMOTE this
    // mandate into a signed `review_above_cap` authority, reusing the
    // EXISTING hap-core mandate fields `above_cap_caps`/`above_cap_approvers`
    // — no hap-core change needed (this is the "above-cap promotion" the
    // module header mentions). Only engages when the REQUEST itself asked for
    // commitment_mode "automatic": "review" already proposes every call
    // regardless of any cap, and an explicit owner-chosen "review_above_cap"
    // (its own validation ran above, lines ~234-239) brings its own
    // caps/approvers and is left alone in this phase — see module header.
    let aboveCap = false;
    let teamAboveCapCaps: Record<string, number> | undefined;
    let teamAboveCapApprovers: string[] | undefined;
    let teamAboveCapApprovals: number | undefined;
    // v0.8 — Group roles, rules 2, 5 and 7 (protocol.md → Commitment Modes):
    // hard caps refuse at signing (GROUP_CAP_EXCEEDED, hap-core
    // checkGroupCeilings, enum order normative); approval-kind caps that this
    // owner's mandate can REACH (approvers other than the owner ≥ approvals)
    // are signed — automatic is promoted to review_above_cap, review carries
    // the same three fields; where the owner cannot reach them, every cap is
    // hard for this mandate. Approvers are signed by key-bearing DID.
    if (v08 && !group.isPersonal && resolvedTeamConfig) {
      const boundFieldDefs = (profile.boundsSchema?.fields ?? {}) as unknown as Record<string, CapFieldShape>;
      const groupCaps: GroupCaps = { approval: {}, hard: {} };
      for (const [field, capCfg] of Object.entries(resolvedTeamConfig.caps ?? {})) {
        const kind = effectiveCapKind(resolvedTeamConfig, boundFieldDefs[field], capCfg.kind, { v08: true });
        if (kind === 'approval' && typeof capCfg.value === 'number') groupCaps.approval![field] = capCfg.value;
        else groupCaps.hard![field] = capCfg.value;
      }
      // A member with a new root DID is no approver until a team admin confirmed them again.
      const approverUsers = await getUsersByIds(await eligibleApproverIds(group.id, resolvedTeamConfig.approvers));
      const approverDids: string[] = [];
      if (chainAccount) {
        // Plan 9.2: no mixing. A team approver without a device chain is refused, and is not given a new DID here.
        const have = await didsWithChain(approverUsers.map((u) => u.did));
        if (approverUsers.some((u) => !have.has(u.did))) {
          return errorResponse(409, {
            code: 'MIXED_CHAIN_ACCOUNTS',
            message: 'A team approver has no device chain. A mandate does not mix accounts with and without one; the approver sets up device keys first.',
          });
        }
      }
      for (const u of approverUsers) approverDids.push((await ensureKeyBearingDid(u)).did);
      const approvalsNeeded = effectiveApprovals(resolvedTeamConfig);
      const reachable = approverDids.filter((d) => d !== did).length >= approvalsNeeded;
      const approvalCapFields = Object.keys(groupCaps.approval ?? {});
      const capsToRefuse: GroupCaps = reachable
        ? groupCaps
        : { hard: { ...groupCaps.hard, ...groupCaps.approval }, approval: {} };
      // Rule 7: a co-signed request cannot be altered after the owner signed
      // it, so the group's imposition must already be in the request.
      if (approvalCapFields.length > 0 && reachable && commitment_mode === 'automatic' && isCosignedRequest(requestedMandateOwners)) {
        return errorResponse(400, {
          code: 'MALFORMED_MANDATE',
          message:
            `Group "${group.name}" imposes above-cap approval on ${approvalCapFields.join(', ')}: this mandate is issued as ` +
            "review_above_cap with the group's caps, approvers and count. A co-signed request must already name them — " +
            'the Authority Server cannot alter a projection the owner signed.',
        });
      }
      try {
        checkGroupCeilings(bounds as Record<string, string | number>, profile, capsToRefuse);
      } catch (e) {
        const code = e instanceof HapError ? e.code : 'GROUP_CAP_EXCEEDED';
        return errorResponse(422, { code, message: e instanceof Error ? e.message : String(e) });
      }
      if (commitment_mode === 'review_above_cap') {
        if (approvalCapFields.length === 0 || !reachable) {
          return errorResponse(422, {
            code: 'ABOVE_CAP_CONFIG_INVALID',
            message:
              `review_above_cap needs approval-kind caps this mandate can reach in group "${group.name}"; ` +
              (approvalCapFields.length === 0
                ? 'the group configures none.'
                : `the group's approvers other than you (${approverDids.filter((d) => d !== did).length}) cannot reach its approvals count (${approvalsNeeded}).`),
          });
        }
        // The owner's own caps where stricter; approvers and count the group's.
        const merged: Record<string, number> = { ...groupCaps.approval };
        for (const [f, c] of Object.entries(above_cap_caps as Record<string, number>)) {
          merged[f] = merged[f] === undefined ? c : Math.min(merged[f], c);
        }
        teamAboveCapCaps = merged;
        teamAboveCapApprovers = approverDids;
        teamAboveCapApprovals = approvalsNeeded;
        aboveCap = true;
      } else if (approvalCapFields.length > 0 && reachable) {
        teamAboveCapCaps = { ...groupCaps.approval };
        teamAboveCapApprovers = approverDids;
        teamAboveCapApprovals = approvalsNeeded;
        aboveCap = true;
      }
    } else if (!group.isPersonal && resolvedTeamConfig) {
      // Reuses the SAME resolved config (explicit or carried-over) the
      // grantor gate above already fetched — one resolution per request.
      const boundFieldDefs = (profile.boundsSchema?.fields ?? {}) as unknown as Record<string, CapFieldShape>;

      // A team cap on a gatekeeper-enforced field (always hard — see
      // effectiveCapKind) that this request doesn't even mention. Decided:
      // refuse rather than silently fill in a value the owner
      // never chose — see findOmittedHardCapField's doc comment.
      const omitted = findOmittedHardCapField(resolvedTeamConfig, bounds as Record<string, unknown>, boundFieldDefs);
      if (omitted) {
        return errorResponse(422, {
          // v0.7 path: the pre-0.8 Suveren code, unchanged for 0.7 gateways.
          code: 'cap_exceeded',
          message:
            `The team caps "${omitted.field}" at ${omitted.cap} and it is enforced locally (a read limit) — ` +
            `this mandate must set it explicitly (at most ${omitted.cap}); it cannot be left unset.`,
          field: omitted.field,
          cap: omitted.cap,
        });
      }

      const violations = checkCaps(resolvedTeamConfig, bounds as Record<string, unknown>, boundFieldDefs);
      const hardViolation = violations.find((v) => v.kind === 'hard');
      if (hardViolation) {
        return errorResponse(422, {
          // v0.7 path: the pre-0.8 Suveren code, unchanged for 0.7 gateways.
          code: 'cap_exceeded',
          message:
            `Bound "${hardViolation.field}" exceeds the group's configured cap of ${hardViolation.cap} ` +
            `(requested ${hardViolation.requested}) and is hard — no approval path exists for it.`,
          field: hardViolation.field,
          cap: hardViolation.cap,
          requested: hardViolation.requested,
        });
      }

      const softViolations = violations.filter((v) => v.kind === 'approval');
      if (softViolations.length > 0) {
        aboveCap = true;
        if (commitment_mode === 'automatic') {
          // above_cap_caps is Record<string, number> in hap-core — an enum
          // violation is always 'hard' (effectiveCapKind) and never reaches
          // this branch, so every entry here is genuinely numeric.
          teamAboveCapCaps = {};
          for (const v of softViolations) {
            if (typeof v.cap === 'number') teamAboveCapCaps[v.field] = v.cap;
          }
          // A member with a new root DID is no approver until a team admin confirmed them again (also on the 0.7 path).
          teamAboveCapApprovers = await eligibleApproverIds(group.id, resolvedTeamConfig.approvers);
        } else if (commitment_mode === 'review_above_cap') {
          // Security review A6-2: an owner-chosen review_above_cap in a team used to keep the owner's own caps and approvers, so a
          // member could name any approver (or a cap of their own above the team's) and clear the team's approval cap alone. As on
          // v0.8: the team's caps apply (the owner's own where stricter) and the team decides who approves.
          const merged: Record<string, number> = { ...(above_cap_caps as Record<string, number>) };
          for (const v of softViolations) {
            if (typeof v.cap === 'number') merged[v.field] = merged[v.field] === undefined ? v.cap : Math.min(merged[v.field], v.cap);
          }
          teamAboveCapCaps = merged;
          teamAboveCapApprovers = await eligibleApproverIds(group.id, resolvedTeamConfig.approvers);
        } else {
          // Security review A6-2: a v0.7 `review` mandate carries no above-cap fields (hap-core: only under review_above_cap), so the
          // owner would commit their own proposals above the team's approval cap with nobody the team names deciding. v0.8 carries the
          // caps beside `review`; on 0.7 the mandate is refused, never signed without the team's rule.
          const first = softViolations[0];
          return errorResponse(422, {
            // v0.7 path: the same code and fields as a hard cap above, which 0.7 gateways already read.
            code: 'cap_exceeded',
            // approved 2026-12-29 (text round item 32 B)
            message:
              `Not issued: above ${String(first.cap)}, the team's approvers decide on "${first.field}", and this mandate's version ` +
              `cannot carry that rule. Ask for "${first.field}" of at most ${String(first.cap)}, or update the gateway.`,
            field: first.field,
            cap: first.cap,
            requested: first.requested,
          });
        }
      }
    }

    // The effective commitment mode / above-cap fields actually signed —
    // a team promotion (above) overrides the request's own choice; an
    // owner-chosen review_above_cap (validated earlier) is untouched.
    // v0.8: `review` in a group with reachable approval caps stays `review`
    // AND carries the group's above-cap fields (Group roles, rule 7).
    const effectiveCommitmentMode: 'automatic' | 'review' | 'review_above_cap' =
      teamAboveCapCaps && teamAboveCapApprovers
        ? (v08 && commitment_mode === 'review' ? 'review' : 'review_above_cap')
        : commitment_mode;
    const carriesAboveCap = effectiveCommitmentMode === 'review_above_cap' || (v08 && teamAboveCapApprovers !== undefined);
    const effectiveAboveCapCaps: Record<string, number> | undefined =
      carriesAboveCap ? teamAboveCapCaps ?? (above_cap_caps as Record<string, number>) : undefined;
    // Device-grant path only: the approvers are signed in a fixed order (DIDs ascending, bytewise), because the
    // owner's grant names them and is compared member by member (order-sensitive JCS). The team's list comes
    // from the database in no defined order. Every other account keeps the order it always had.
    const approversInOrder = (list: string[] | undefined): string[] | undefined =>
      chainAccount && list ? [...list].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)) : list;
    const effectiveAboveCapApprovers: string[] | undefined =
      carriesAboveCap ? approversInOrder(teamAboveCapApprovers ?? (above_cap_approvers as string[])) : undefined;
    const effectiveAboveCapApprovals: number | undefined =
      v08 && carriesAboveCap ? teamAboveCapApprovals ?? (above_cap_approvals as number) : undefined;
    if (v08 && effectiveAboveCapApprovers?.some((d) => !isKeyBearingDid(d))) {
      return errorResponse(422, {
        code: 'ABOVE_CAP_CONFIG_INVALID',
        message: 'Every above-cap approver is named by a key-bearing DID (Group roles, rule 2).',
      });
    }

    // ── Device grant: the AS fills in nothing. Everything above computed what
    // it WOULD have signed from the team's settings; for an account with a device chain the owner's
    // grant already covers mode, caps, approvers and count, so the request must say exactly that.
    // A difference is refused, never corrected (MALFORMED_MANDATE, as the co-signed path does).
    if (chainAccount) {
      const sameCaps = jcs(effectiveAboveCapCaps ?? null) === jcs(carriesAboveCap ? (above_cap_caps ?? null) : null);
      const requestedApprovers = Array.isArray(above_cap_approvers) ? (above_cap_approvers as string[]) : null;
      const sameApprovers = !carriesAboveCap
        ? true
        : requestedApprovers !== null &&
          requestedApprovers.length === (effectiveAboveCapApprovers ?? []).length &&
          jcs([...requestedApprovers].sort()) === jcs([...(effectiveAboveCapApprovers ?? [])].sort());
      const sameApprovals = !carriesAboveCap || effectiveAboveCapApprovals === above_cap_approvals;
      if (effectiveCommitmentMode !== commitment_mode || (carriesAboveCap && !(sameCaps && sameApprovers && sameApprovals))) {
        return errorResponse(400, {
          code: 'MALFORMED_MANDATE',
          message:
            `The team settings of group "${group.name}" require commitment_mode "${effectiveCommitmentMode}"` +
            (carriesAboveCap ? ` with above_cap_caps ${JSON.stringify(effectiveAboveCapCaps)}, above_cap_approvers (${(effectiveAboveCapApprovers ?? []).length}) and above_cap_approvals ${String(effectiveAboveCapApprovals)}` : '') +
            ', but the mandate asks for something else. The Authority Server does not fill in or change what the owner granted: ' +
            'prepare the mandate with the team settings, grant it again, then retry.',
        });
      }
    }

    // ── TTL / expires_at ─────────────────────────────────────────────────────
    const now = Math.floor(Date.now() / 1000);

    // ── mandate_owners (replaces resolved_owners + resolved_domains) ────────
    // Exactly one entry (Mandate rule 7). Falls back to a bare identity entry
    // when the request carries no cosigning fields — today's gateway path.
    const requestedEntry: Partial<MandateOwnerEntry> | undefined = Array.isArray(requestedMandateOwners)
      ? (requestedMandateOwners[0] as Partial<MandateOwnerEntry> | undefined)
      : undefined;
    if (requestedEntry?.did !== undefined && requestedEntry.did !== did) {
      return errorResponse(403, { code: 'DID_MISMATCH', message: 'mandate_owners[0].did must equal did (the authenticated identity).' });
    }
    if (chainAccount && requestedEntry && Object.keys(requestedEntry).some((k) => k !== 'did')) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: 'For an account with a device chain, mandate_owners[0] names only did: the grant is not an owner signature, and nothing else may ride in the mandate.',
      });
    }
    const ownerEntry: MandateOwnerEntry = { ...(requestedEntry ?? {}), did };
    const OWNER_SIG_FIELDS: Array<keyof MandateOwnerEntry> = ['alg', 'signature', 'signed_at', 'nonce', 'binding', 'signing_surface'];
    const presentSigFields = OWNER_SIG_FIELDS.filter((f) => ownerEntry[f] !== undefined);
    const isCosigned = presentSigFields.length === OWNER_SIG_FIELDS.length;
    if (presentSigFields.length > 0 && !isCosigned) {
      const missing = OWNER_SIG_FIELDS.filter((f) => ownerEntry[f] === undefined);
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: `mandate_owners[0] carries [${presentSigFields.join(', ')}] but not [${missing.join(', ')}] — signature fields are present together or absent together (Mandate rule 7).`,
      });
    }

    // required-refusals: cosigned-without-expires-at / expires-at-without-signature.
    // A device grant covers the expiry as well: the owner chooses it, the AS may not invent it.
    const ownerSetsExpiry = isCosigned || chainAccount;
    if (ownerSetsExpiry && requestedExpiresAt === undefined) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: isCosigned
          ? 'A co-signing mandate_owners entry requires expires_at — the owner signs the expiry; the AS may not invent it.'
          : 'A mandate for an account with a device chain requires expires_at — the grant covers the expiry; the AS may not invent it.',
      });
    }
    if (!ownerSetsExpiry && requestedExpiresAt !== undefined) {
      return errorResponse(400, {
        code: 'MALFORMED_MANDATE',
        message: 'expires_at is only accepted together with a co-signing mandate_owners entry.',
      });
    }

    let expiresAt: number;
    if (ownerSetsExpiry) {
      // required-refusals: expires-at-beyond-profile-max.
      if (chainAccount && typeof requestedExpiresAt === 'number' && requestedExpiresAt <= now) {
        return errorResponse(422, {
          code: 'MALFORMED_MANDATE',
          message: 'expires_at is already in the past. Grant the mandate again with a later expiry.',
          actual: requestedExpiresAt,
        });
      }
      if (typeof requestedExpiresAt !== 'number' || requestedExpiresAt > now + profile.ttl.max) {
        return errorResponse(422, {
          code: 'MALFORMED_MANDATE',
          message: `expires_at must be a unix timestamp no later than now + profile ${profile.id}'s max TTL (${profile.ttl.max}s).`,
          max: now + profile.ttl.max,
          actual: requestedExpiresAt,
        });
      }
      expiresAt = requestedExpiresAt;
    } else {
      const requestedTtl = ttl ?? profile.ttl.default;
      if (requestedTtl > profile.ttl.max) {
        // Not a canonical HapErrorCode -- the spec names this validation
        // rule ("Requested TTL exceeds the profile's max TTL") without
        // assigning it one, unlike the rows it explicitly marks "(return
        // MALFORMED_MANDATE)" elsewhere in the same list. Kept as the
        // pre-existing AS-specific code rather than folded into
        // MALFORMED_MANDATE, which would lose this distinction for callers.
        return errorResponse(422, {
          code: 'ttl_exceeds_max',
          message: `Requested TTL ${requestedTtl}s exceeds profile ${profile.id}'s max of ${profile.ttl.max}s`,
          requested: requestedTtl,
          max: profile.ttl.max,
        });
      }
      expiresAt = now + requestedTtl;
    }

    // required-refusals: nonce-reused (defence-in-depth against third
    // parties replaying a signed projection, never against the AS itself).
    if (isCosigned) {
      const fresh = await claimOwnerNonce(ownerEntry.did, ownerEntry.nonce!);
      if (!fresh) {
        return errorResponse(409, {
          code: 'MALFORMED_MANDATE',
          message: `(owner_did, nonce) pair was already signed by this Authority Server — a nonce is never reused across mandates.`,
        });
      }
    }

    // v0.6 Identity Assurance — stamp the owner's verified identity.
    let subjects: Subject[] | undefined;
    const idr = auth.user?.identity;
    const discloseIdentity = body.disclose_identity === true || auth.user?.discloseIdentityAlways === true;
    if (discloseIdentity && idr && idr.method !== 'self_declared') {
      const subject: Subject = {
        did,
        assurance: 'high',
        method: idr.method,
        trust_root: idr.trust_root,
        verifier: idr.verifier,
        disclose: { name: idr.verified_name },
        verified_at: idr.verified_at,
      };
      const v = validateSubject(subject);
      if (!v.valid) {
        // Deliberately NOT a protocol refusal, and NOT MALFORMED_MANDATE as
        // suggested in review: this Subject is built from THIS user's OWN
        // stored identity record (lib/auth.ts), not from anything the caller
        // supplied in the request body — if it fails validateSubject, this
        // AS's own identity data for the owner is corrupt. A client cannot
        // fix that by resubmitting, so labelling it a malformed *request*
        // would mislead a gateway into retrying/reformulating for no effect.
        // Kept as a non-protocol server fault (INTERNAL_ prefix — protocol.md
        // -> Error Codes explicitly carves these out of the protocol
        // surface), status 500, same envelope shape as every other code here.
        console.error('[AS] Mandate: stored identity record failed validateSubject:', v.errors);
        return errorResponse(500, { code: 'INTERNAL_ERROR', message: 'This Authority Server could not construct a valid identity subject from its own stored data for this owner.' });
      }
      subjects = [subject];
    }

    // disclose_fields MUST be a subset of the profile's own list.
    if (disclose_fields !== undefined) {
      try {
        checkDiscloseSubset(disclose_fields, profile.disclose_fields);
      } catch (e) {
        const code = e instanceof HapError ? e.code : 'MALFORMED_MANDATE';
        return errorResponse(400, { code, message: e instanceof Error ? e.message : String(e) });
      }
    }

    // The payload the AS signs: built here so a device grant can be checked against it BEFORE any record
    // is written; the same builder produces the signed one below.
    const issuer = await getIssuerDid();
    const buildPayload = (mandateIdValue: string): MandatePayload => ({
      mandate_id: mandateIdValue,
      version: negotiated,
      profile_id,
      bounds_hash: boundsHash,
      scope_hash,
      execution_context_hash,
      profile_hash: expectedProfileHash,
      issuer,
      mandate_owners: [ownerEntry],
      gate_content_hashes,
      ...(subjects ? { subjects } : {}),
      ...(intentDisclosureHash ? { intent_disclosure_hash: intentDisclosureHash } : {}),
      ...(disclose_fields ? { disclose_fields } : {}),
      commitment_mode: effectiveCommitmentMode,
      ...(carriesAboveCap
        ? {
            above_cap_caps: effectiveAboveCapCaps!,
            above_cap_approvers: effectiveAboveCapApprovers!,
            ...(effectiveAboveCapApprovals !== undefined ? { above_cap_approvals: effectiveAboveCapApprovals } : {}),
          }
        : {}),
      issued_at: now,
      expires_at: expiresAt,
    });
    if (chainMandate) {
      // The stored grant must hold for exactly this mandate, against the owner's chain as it is now:
      // a signer removed since, a field that differs, an older version, a revocation: refused.
      await requireValidGrant({
        ownerUserId: auth.userId,
        mandateId: chainMandate.id,
        mandateVersion: chainMandate.version,
        mode: 'issuing',
        fields: await grantFieldsOf(buildPayload(chainMandate.id), { authorizationId: authorization_id, groupId: group_id, replaces: typeof replaces === 'string' ? replaces : null }),
      });
    }

    // ── Authorization identity gate (before signing) ────────────────────────
    // AUTHZ_REVOKED/AUTHZ_MISMATCH (below): non-canonical. These describe
    // AS-side per-ceremony identity bookkeeping (authz_<uuid> ceremonies)
    // that protocol.md does not model
    // at all -- it is an implementation extension for tracking same-bounds
    // grants as distinct decisions, not a mandate-content validation rule.
    if (await getAuthzRevocation(authorization_id)) {
      return errorResponse(409, {
        code: 'AUTHZ_REVOKED',
        message: 'This authorization was revoked. Revocation is permanent — create a new authorization instead.',
      });
    }

    const candidateRecord: AuthorizationRecord = {
      authorizationId: authorization_id,
      boundsHash,
      // Internal storage keeps the pre-existing column name (`context_hash`)
      // -- it now holds the mandate's scope_hash value (tables and columns
      // are never renamed; scope_hash is stored in the existing
      // context_hash column").
      contextHash: scope_hash,
      gateContentHashes: gate_content_hashes,
      profileId: profile_id,
      bounds,
      requiredDomains,
      // SECURITY FIX (2026-10-15, regression since #86/b4be240): ONLY
      // 'review' defers to a domain-commit proposal. 'review_above_cap'
      // (owner-chosen OR team-promoted, see effectiveCommitmentMode above)
      // MUST NOT — protocol.md "Review-Above-Cap Mode", Normative Rule 6:
      // the agent acts AUTOMATICALLY within the signed above_cap_caps; the
      // Gatekeeper requests a ticket SYNCHRONOUSLY for every call, and only
      // an AS-returned APPROVAL_REQUIRED turns it into a proposal addressed
      // to above_cap_approvers. Deferring every call to a domain-commit
      // proposal here (the #86 regression) forced EVERY call under an
      // above-cap-promoted automatic mandate through the domain-deferred
      // path instead, which (a) never runs the above_cap_caps check below
      // at all, and (b) let the owner clear his own team cap by committing
      // his own domain proposal — see the ticket route's matching fix
      // (`aboveCapAlreadyCleared`) for the second half of this.
      deferredCommitmentDomains: effectiveCommitmentMode === 'review' ? [resolvedDomain] : [],
      createdAt: now,
      createdBy: auth.userId,
      groupId: group_id,
      commitmentMode: effectiveCommitmentMode === 'review_above_cap' ? 'review' : effectiveCommitmentMode,
      aboveCap: (aboveCap || carriesAboveCap) || undefined,
      approversFrozen: hasIntentFields ? (approvers_frozen as string[]) : undefined,
      intentCiphertext: hasIntentFields ? (intent_ciphertext as string) : undefined,
      encryptedKeys: hasIntentFields ? (encrypted_keys as Record<string, { ct: string; enc: string }>) : undefined,
      title: title || undefined,
      replaces: replaces || undefined,
      version: 1,
    };

    const createResult = await createAuthorization(candidateRecord);
    if (createResult === 'exists') {
      const existing = (await getAuthorization(authorization_id))!;
      // Review of A3-1: the same content re-posted by another account onto this authorization_id would overwrite the owner's
      // stored mandate while `createdBy` (whom tickets go to) stays the owner. Only the owner re-posts or renews.
      if (existing.createdBy !== auth.userId) {
        return errorResponse(403, {
          code: 'AUTHZ_MISMATCH',
          message: 'authorization_id belongs to another account. A different decision must mint a new authorization_id.',
        });
      }
      if (existing.groupId !== group_id) {
        return errorResponse(403, {
          code: 'AUTHZ_MISMATCH',
          message: 'authorization_id belongs to a different group. A different decision must mint a new authorization_id.',
        });
      }
      if (
        existing.profileId !== profile_id ||
        existing.commitmentMode !== candidateRecord.commitmentMode ||
        !contentMatches(existing, { boundsHash, contextHash: scope_hash, gateContentHashes: gate_content_hashes })
      ) {
        return errorResponse(409, {
          code: 'AUTHZ_MISMATCH',
          message: 'authorization_id already exists with different content. A different decision must mint a new authorization_id.',
        });
      }
      if (renew === true) {
        await bumpAuthorizationVersion(authorization_id);
      }
    }

    // A revoke may have been stored since the grant was checked: end the authorization at once, before anything is published.
    if (chainMandate && (await endIfRevokedMeanwhile({ mandateId: chainMandate.id, authorizationId: authorization_id, userId: auth.userId }))) {
      return errorResponse(403, { code: 'MANDATE_REVOKED', message: 'This mandate was revoked on a device while it was being issued.' });
    }

    // The team may have switched the area off between the check above and the store. Take the area lock as a barrier only
    // (a switch-off in progress holds it until it commits), then look again. Only the authorization THIS request just created
    // can end here; one that existed before (a renewal) was ended by the switch-off itself if it was to end. An unreadable
    // profile source is not "off": 503, nothing revoked.
    if (!group.isPersonal && createResult === 'created') {
      await withAreaLock(group_id, profile_id, async () => undefined);
      const again = await resolveProfileConfig(group_id, profile_id);
      if (!areaIsOn(again.config)) {
        if (again.config === null && (await carryOverUnreadable(group_id, profile_id))) {
          return errorResponse(503, {
            code: 'PROFILE_UNAVAILABLE',
            message: 'The rules of this area could not be checked just now. Try again in a few minutes.',
            field: 'profile_id',
          });
        }
        await revokeAuthorization(authorization_id, auth.userId, AREA_SWITCHED_OFF_REASON);
        return errorResponse(403, profileNotEnabledError(group, profile_id, profile.name, undefined));
      }
    }

    // ── Build the v0.7 mandate payload ──────────────────────────────────────
    // An account with a device chain signs under the id its grant names; every other account gets one minted here.
    const mandateId = chainMandate ? chainMandate.id : crypto.randomUUID();
    const payload: MandatePayload = buildPayload(mandateId);

    // Owner-signature floor + actual co-sign verification (Owner Signatures ->
    // "Where the requirement lives", profile-floor tier). Verified here, not
    // only shape-checked: the AS will not sign a mandate whose claimed
    // co-signature does not actually verify against the owner's own DID.
    try {
      checkOwnerSignatureRequirement(payload, profile.ownerSignature);
    } catch (e) {
      const code = e instanceof HapError ? e.code : 'OWNER_SIGNATURE_REQUIRED';
      return errorResponse(422, { code, message: e instanceof Error ? e.message : String(e) });
    }
    if (isCosigned) {
      try {
        await verifyOwnerSignature({ payload } as Mandate, ownerEntry);
      } catch (e) {
        // v0.8 (Standing disclosure choice, rule 2): the owner's projection
        // states `subjects_disclosed`. If the signature verifies over the
        // OPPOSITE choice, the request disagrees with the standing choice this
        // server holds — MALFORMED_MANDATE, not an invalid signature.
        if (v08) {
          const toggled: MandatePayload = subjects
            ? (({ subjects: _s, ...rest }) => rest as MandatePayload)(payload)
            : { ...payload, subjects: [{ did, assurance: 'low', method: 'self_declared', trust_root: 'self' }] };
          const disagrees = await verifyOwnerSignature({ payload: toggled } as Mandate, ownerEntry).then(() => true, () => false);
          if (disagrees) {
            return errorResponse(400, {
              code: 'MALFORMED_MANDATE',
              message:
                `The owner's projection says subjects_disclosed: ${subjects ? 'false' : 'true'}, but the owner's standing ` +
                `disclosure choice on this Authority Server is ${subjects ? 'set' : 'not set'}. Change the choice, or sign again.`,
            });
          }
        }
        const code = e instanceof HapError ? e.code : 'OWNER_SIGNATURE_INVALID';
        return errorResponse(422, { code, message: e instanceof Error ? e.message : String(e) });
      }
    }

    // Sign with hap-core's signMandate — base64url, no hand-rolled encoding.
    const privateKeyBytes = await getPrivateKeyBytes();
    const mandate: Mandate = await signMandate(payload, privateKeyBytes);
    const blob = encodeMandateBlob(mandate);

    await publishAuthzAttestation({ authorizationId: authorization_id, domain: resolvedDomain, blob, expiresAt, publishedAt: now });
    await addAttestedDomain(authorization_id, resolvedDomain);
    // See the matching fix on candidateRecord.deferredCommitmentDomains
    // above — this secondary store backs the fallback in
    // POST /api/proposals (`pending_domains ?? deferredDomains ?? []`), so
    // it must stay in sync: 'review_above_cap' never defers a domain here
    // either, or an omitted pending_domains on a proposal create would
    // silently resurrect the same bypass.
    if (effectiveCommitmentMode === 'review') {
      await addDeferredCommitmentDomain(authorization_id, resolvedDomain);
    }
    await indexUserAuthorization(auth.userId, authorization_id);
    if (chainMandate) {
      await recordIssuance({ userId: auth.userId, mandateId: chainMandate.id, version: chainMandate.version, authorizationId: authorization_id });
    }
    if (createResult === 'created') {
      await indexFingerprint(boundsHash, group_id, authorization_id);
    }

    const record = (await getAuthorization(authorization_id))!;
    const attestedDomains = await getAttestedDomains(authorization_id);
    const deferredDomains = await getDeferredCommitmentDomains(authorization_id);
    const isComplete = record.requiredDomains.every((d) => attestedDomains.includes(d));

    return NextResponse.json({
      authorization_id,
      mandate_id: payload.mandate_id,
      bounds_hash: boundsHash,
      scope_hash,
      domain: resolvedDomain,
      blob,
      expires_at: expiresAt,
      commitment_mode: effectiveCommitmentMode,
      status: isComplete ? 'active' : 'pending',
      attested_domains: attestedDomains,
      required_domains: record.requiredDomains,
      deferred_commitment_domains: deferredDomains,
      above_cap: record.aboveCap ?? false,
      version: record.version,
      ...(chainMandate ? { mandate_version: chainMandate.version } : {}),
    }, { status: 201 });
  } catch (error) {
    if (error instanceof AuthError) {
      // A cross-site cookie write (security review A6-5) answers its own 403, never a bare 401 ("signed out").
      return error.code === 'CROSS_SITE' ? authErrorResponse(error) : unauthorizedResponse();
    }
    if (error instanceof DeviceRouteError) return deviceErrorResponse(error);
    console.error('[AS] Mandate error:', error);
    return errorResponse(500, { code: 'INTERNAL_ERROR', message: 'Internal server error' });
  }
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
