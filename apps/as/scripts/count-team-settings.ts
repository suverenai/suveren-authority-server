/**
 * Counts for the team settings of profile versions: whom does a change of the carry-over rules reach? READ-ONLY.
 *
 * Every query runs in one `read only` transaction. Prints team and profile ids and counts, no names of people.
 * NOBODY runs this against the production database without the owner's explicit ok.
 *
 *   A  Settings that name who may give but no approver, above older settings with an approver. Until 0.6.5 a version above them ran
 *      on the older ones.
 *   B  Settings that name nobody ("off"), above older settings that name someone. Until 0.6.5 the older ones came back.
 *   C  Mandates in use on a version without settings of its own, by the saved version they rest on. Tickets for them go on.
 *   D  Caps on a limit that a later version no longer has. New mandates under that version wait for the admin.
 *   E  Mandates in use given by someone the team's newest settings do not let give. They go on until they end; the admin can
 *      end them.
 *
 * In use: not revoked, and a signed mandate that has not expired.
 *
 * Usage (SUVEREN_DB_URL from the environment or .env.local; D also reads the profile source the server uses):
 *   npx tsx scripts/count-team-settings.ts
 */
import { sql, type Transaction } from 'kysely';
import { closeDb, getDb, type Database } from '../src/lib/db';
import { listAllProfiles } from '../src/lib/profiles-store';
import { compareVersionsDesc, profileKeyOf, versionOf } from '../src/lib/profile-versions';

const AREA = (column: string) => sql.raw(`regexp_replace(${column}, '@[^@]*$', '')`);
const VERSION = (column: string) => sql.raw(`string_to_array(regexp_replace(${column}, '^.*@', ''), '.')::int[]`);
const NUMBERED = (column: string) => sql.raw(`${column} ~ '@[0-9]+(\\.[0-9]+)*$'`);

const SETTINGS = sql`
  settings as (
    select p.group_id, p.profile_id, ${AREA('p.profile_id')} as area, ${VERSION('p.profile_id')} as v, p.caps, p.approvers,
           coalesce(p.grantors, p.approvers) as givers,
           jsonb_array_length(p.approvers) > 0 as names_approver,
           coalesce(p.grantors, p.approvers) = '"all"'::jsonb
             or (jsonb_typeof(coalesce(p.grantors, p.approvers)) = 'array' and jsonb_array_length(coalesce(p.grantors, p.approvers)) > 0) as names_giver
    from group_profile_configs p join groups g on g.id = p.group_id
    where not g.is_personal and ${NUMBERED('p.profile_id')}
  ),
  in_use as (
    select a.authorization_id, a.group_id, a.profile_id, a.created_by, ${AREA('a.profile_id')} as area, ${VERSION('a.profile_id')} as v
    from authorizations a join groups g on g.id = a.group_id
    where not g.is_personal and ${NUMBERED('a.profile_id')}
      and not exists (select 1 from authorization_revocations r where r.authorization_id = a.authorization_id)
      and exists (select 1 from authorization_attestations t where t.authorization_id = a.authorization_id and t.expires_at > extract(epoch from now()))
  )`;

type Row = Record<string, unknown>;
export async function countTeamSettings(): Promise<Record<'A' | 'B' | 'C' | 'D' | 'E', Row[]>> {
  const profiles = await listAllProfiles();
  return getDb().transaction().execute(async (trx: Transaction<Database>) => {
    await sql`set transaction read only`.execute(trx);
    const rows = async (q: ReturnType<typeof sql>): Promise<Row[]> => (await q.execute(trx)).rows as Row[];

    const A = await rows(sql`with ${SETTINGS}
      select s.group_id, s.profile_id as newest_settings,
             (select count(*)::int from in_use m where m.group_id = s.group_id and m.area = s.area and m.v > s.v) as mandates_in_use_above
      from settings s
      where not s.names_approver and s.names_giver
        and exists (select 1 from settings o where o.group_id = s.group_id and o.area = s.area and o.v < s.v and o.names_approver)
      order by 1, 2`);
    const B = await rows(sql`with ${SETTINGS}
      select s.group_id, s.profile_id as off_at,
             (select count(*)::int from in_use m where m.group_id = s.group_id and m.area = s.area and m.v > s.v) as mandates_in_use_above
      from settings s
      where not s.names_approver and not s.names_giver
        and exists (select 1 from settings o where o.group_id = s.group_id and o.area = s.area and o.v < s.v and (o.names_approver or o.names_giver))
      order by 1, 2`);
    const C = await rows(sql`with ${SETTINGS}, carried as (
        select m.*, (select s.profile_id from settings s where s.group_id = m.group_id and s.area = m.area and s.v < m.v order by s.v desc limit 1) as rests_on
        from in_use m
        where not exists (select 1 from settings s where s.group_id = m.group_id and s.profile_id = m.profile_id)
      )
      select profile_id as mandate_version, rests_on, count(*)::int as mandates_in_use, count(distinct group_id)::int as teams from carried group by 1, 2 order by 1, 2`);
    const capped = await rows(sql`with ${SETTINGS} select group_id, profile_id, caps from settings where caps is not null order by 1, 2`);
    const D = capped.flatMap((row) => {
      const id = row.profile_id as string;
      const later = profiles.filter((p) => profileKeyOf(p.id) === profileKeyOf(id) && compareVersionsDesc(versionOf(p.id), versionOf(id)) < 0);
      return Object.keys(row.caps as object).flatMap((field) => {
        const gone = later.filter((p) => !(field in (p.boundsSchema?.fields ?? {}))).map((p) => versionOf(p.id));
        return gone.length > 0 ? [{ group_id: row.group_id, profile_id: id, cap: field, gone_in: gone.join(', ') }] : [];
      });
    });
    const E = await rows(sql`with ${SETTINGS}, newest as (select distinct on (group_id, area) * from settings order by group_id, area, v desc)
      select m.group_id, m.profile_id as mandate_version, n.profile_id as newest_settings, count(*)::int as mandates_in_use
      from in_use m join newest n on n.group_id = m.group_id and n.area = m.area
      where not (n.givers = '"all"'::jsonb or n.givers ? m.created_by)
      group by 1, 2, 3 order by 1, 2`);
    return { A, B, C, D, E };
  });
}

async function cli(): Promise<void> {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());
  const counts = await countTeamSettings();
  for (const [name, rows] of Object.entries(counts)) {
    console.log(`\n${name}: ${rows.length} row(s)`);
    if (rows.length > 0) console.table(rows);
  }
}

if ((process.argv[1] ?? '').split('/').pop() === 'count-team-settings.ts') {
  cli().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => closeDb());
}
