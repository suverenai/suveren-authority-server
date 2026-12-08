/**
 * Is the mandate behind a waiting proposal still alive?
 *
 * A proposal rides on a mandate. Once that mandate is revoked or has expired
 * the proposal can never be approved or ticketed, but nothing changes its row
 * until someone tries. Readers (the approval card, the AI asking about its
 * proposal) need to know BEFORE anyone presses Approve, so the read routes add
 * one field to a waiting proposal: `mandateEnded`, present only when the
 * mandate is dead. Additive: a gateway that does not read it behaves as before.
 *
 * Reads the same two facts the commit, approve and ticket routes refuse on.
 */
import { getAuthzAttestations, getAuthzRevocation } from './authz-store';
import type { Proposal } from './proposal-store';

export type MandateEnded = 'revoked' | 'expired';

/** Why this mandate can no longer carry anything, or null when it still can. */
export async function mandateEndedFor(authorizationId: string): Promise<MandateEnded | null> {
  if (await getAuthzRevocation(authorizationId)) return 'revoked';
  const live = await getAuthzAttestations(authorizationId);
  return live.length === 0 ? 'expired' : null;
}

/** The wire error for a dead mandate: the code and message the routes have always answered with. */
export function deadMandateError(ended: MandateEnded): { code: string; message: string } {
  return ended === 'revoked'
    ? { code: 'MANDATE_REVOKED', message: 'The parent mandate has been revoked' }
    : { code: 'MANDATE_EXPIRED', message: 'The parent mandate has expired' };
}

/** Adds `mandateEnded` to each still-waiting proposal whose mandate is dead. Other rows pass through untouched. */
export async function withMandateEnded<P extends Proposal>(proposals: P[]): Promise<Array<P & { mandateEnded?: MandateEnded }>> {
  const waiting = [...new Set(proposals.filter((p) => p.status === 'pending').map((p) => p.authorizationId))];
  const ended = new Map(await Promise.all(waiting.map(async (id) => [id, await mandateEndedFor(id)] as const)));
  return proposals.map((p) => {
    const why = p.status === 'pending' ? ended.get(p.authorizationId) : null;
    return why ? { ...p, mandateEnded: why } : p;
  });
}
