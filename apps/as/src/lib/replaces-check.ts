/**
 * `replaces` on a new mandate says "this mandate takes over from that one". The
 * Authority Server used to store it without looking. A replacement must stand in
 * the old mandate's place exactly: same person, same workspace, same area, and
 * only one replacement per mandate.
 *
 * Additive: a request without `replaces` is untouched, and the gateway's Edit
 * screen only ever replaces a person's own live mandate.
 */
import { getAuthorization, getAuthzRevocation, listReplacementsOf } from './authz-store';

const shortOf = (profileId: string) => profileId.replace(/@.*$/, '').split('/').pop() ?? profileId;

export async function replacesRefusal(
  replaces: string,
  request: { authorizationId: string; userId: string; groupId: string; profileId: string },
): Promise<{ code: 'REPLACES_INVALID'; message: string } | null> {
  const old = await getAuthorization(replaces);
  const refuse = (message: string) => ({ code: 'REPLACES_INVALID' as const, message });
  if (!old) return refuse(`Mandate ${replaces} does not exist, so it cannot be replaced.`);
  if (old.createdBy !== request.userId) return refuse('Only the person who gave a mandate can replace it.');
  if (old.groupId !== request.groupId) return refuse('A replacement must be in the same workspace as the mandate it replaces.');
  if (shortOf(old.profileId) !== shortOf(request.profileId)) return refuse('A replacement must be for the same area as the mandate it replaces.');
  for (const id of await listReplacementsOf(replaces)) {
    if (id !== request.authorizationId && !(await getAuthzRevocation(id))) {
      return refuse(`Mandate ${replaces} has already been replaced by ${id}.`);
    }
  }
  return null;
}
