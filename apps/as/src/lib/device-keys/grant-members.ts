/** The fixed members of every grant (hap-core `buildGrant`); `sig`, `sigs` and `checks` are never members. */
const FIXED_MEMBERS = new Set(['typ', 'v', 'op', 'owner_did', 'key_id', 'chain_seq', 'chain_head', 'mandate_id', 'mandate_version', 'granted_at', 'nonce']);

/** The members of a grant that are not fixed ones: what it says about the mandate. */
export function mandateMembersOf(grant: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(grant)) if (!FIXED_MEMBERS.has(k)) out[k] = v;
  return out;
}
