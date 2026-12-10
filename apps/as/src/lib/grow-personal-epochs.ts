/**
 * The switch and the handover record of option B (lib/grow-personal.ts), kept apart from that module so
 * groups-store.ts and device-keys/team-trust.ts can record a handover without an import cycle.
 */
import { sql } from 'kysely';
import { getDb, type Executor } from './db';

/** SUVEREN_GROW_PERSONAL=on. Read per request so a deployment (or a test) can flip it without a rebuild. */
export function growPersonalEnabled(): boolean {
  return process.env.SUVEREN_GROW_PERSONAL === 'on';
}

/**
 * Admin of `groupId` passed to `newAdminUserId`: the mandates signed before now are "from earlier rules" for them.
 * No-op with the switch off. Call inside the transaction that changes `groups.created_by`.
 */
export async function recordHandoverEpoch(groupId: string, newAdminUserId: string, db: Executor = getDb()): Promise<void> {
  if (!growPersonalEnabled()) return;
  await sql`
    insert into group_rule_epochs (group_id, kind, at, admin_user_id)
    values (${groupId}, 'handover', ${Math.floor(Date.now() / 1000)}, ${newAdminUserId})
  `.execute(db);
}
