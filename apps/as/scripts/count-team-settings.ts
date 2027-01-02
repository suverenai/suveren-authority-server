/**
 * Counts for the team settings of profile versions: whom does a change of the carry-over rules reach? READ-ONLY.
 *
 * Every query runs in one `read only` transaction. Prints which database it reached (host and name, never the credentials) and how
 * much it read, so that "0 rows" is not taken for an answer from the wrong place; stops when no profile could be loaded. Prints team
 * and profile ids and counts, no names.
 * NOBODY runs this against the production database without the owner's explicit ok.
 *
 *   A  Settings that name who may give but no approver, above older settings with an approver. Until 0.6.5 a version above them ran
 *      on the older ones.
 *   B  Settings that name nobody ("off"), above older settings that name someone. Until 0.6.5 the older ones came back.
 *   C  Mandates in use on a version without settings of its own, by the saved version they rest on. Tickets for them go on.
 *   D  Caps on a limit that a later version no longer has. New mandates under that version wait for the admin.
 *   E  Mandates in use given by someone the team's newest settings do not let give. They go on until they end; the admin can
 *      end them.
 *   F  Teams that give under the newest published version today (the rule until 0.6.5) and have to wait after the deploy, with what
 *      they wait for: kinds of difference, or `off`. Giving and extending wait; mandates in use go on.
 *
 * In use: not revoked, and a signed mandate that has not expired.
 *
 * Usage (SUVEREN_DB_URL from the environment or .env.local; D and F read the profile source the server uses):
 *   npx tsx scripts/count-team-settings.ts
 */
import { sql, type Transaction } from 'kysely';
import { closeDb, getDb, type Database } from '../src/lib/db';
import { capFieldsOf, carry, nearestOlder, planCopy, type CopyableConfig } from '../src/lib/profile-config-copy';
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
export interface Counted {
  database: { host: string; name: string; teams: number; settings: number; profiles: number };
  counts: Record<'A' | 'B' | 'C' | 'D' | 'E' | 'F', Row[]>;
}

/** Runs `fn` in a transaction in which the database refuses every write. */
export function readOnly<T>(fn: (trx: Transaction<Database>) => Promise<T>): Promise<T> {
  return getDb().transaction().execute(async (trx) => {
    await sql`set transaction read only`.execute(trx);
    return fn(trx);
  });
}

export async function countTeamSettings(): Promise<Counted> {
  const profiles = await listAllProfiles();
  if (profiles.length === 0) throw new Error('No profile could be loaded, so D and F would say "none" without having looked. Check the profile source and run this again.');
  return readOnly(async (trx) => {
    const rows = async (q: ReturnType<typeof sql>): Promise<Row[]> => (await q.execute(trx)).rows as Row[];
    const [read] = await rows(sql`select current_database() as name,
      (select count(*)::int from groups where not is_personal) as teams,
      (select count(*)::int from group_profile_configs p join groups g on g.id = p.group_id where not g.is_personal) as settings`);
    const database = { host: new URL(process.env.SUVEREN_DB_URL!).host, ...(read as { name: string; teams: number; settings: number }), profiles: profiles.length };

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
    const members = await rows(sql`select group_id, array_agg(user_id) as ids from group_members group by 1`);
    const membersOf = new Map(members.map((m) => [m.group_id as string, m.ids as string[]]));
    const all = await rows(sql`with ${SETTINGS} select group_id, profile_id, area, approvers, givers, caps from settings order by 1, 2`);
    const F: Row[] = [];
    for (const key of new Set(all.map((r) => `${r.group_id}\n${r.area}`))) {
      const [group, area] = key.split('\n');
      const own = Object.fromEntries(all.filter((r) => r.group_id === group && r.area === area).map((r) => [
        r.profile_id as string, { approvers: r.approvers, grantors: r.givers, ...(r.caps ? { caps: r.caps } : {}) } as CopyableConfig,
      ]));
      const published = profiles.filter((p) => profileKeyOf(p.id) === area).sort((a, b) => compareVersionsDesc(versionOf(a.id), versionOf(b.id)));
      const newest = published[0];
      if (!newest || own[newest.id]) continue; // with settings of its own nothing changes
      const ids = membersOf.get(group) ?? [];
      const at = (id: string | null) => published.find((p) => p.id === id);

      // Until 0.6.5: the nearest older settings with an approver, unless the new version adds a limit or none of the givers is left.
      const beforeId = nearestOlder(newest.id, Object.fromEntries(Object.entries(own).filter(([, c]) => c.approvers.length > 0)));
      const before = at(beforeId);
      if (!beforeId || !before) continue;
      const plan = planCopy(own[beforeId], capFieldsOf(before), capFieldsOf(newest), ids);
      if (plan.newFields.length > 0 || (plan.grantors !== 'all' && plan.grantors.length === 0)) continue;

      const savedId = nearestOlder(newest.id, own)!;
      const saved = at(savedId);
      const after = saved ? carry(own[savedId], saved, newest, ids) : { waits: { reason: 'no_older_config' as const, additions: undefined, newFields: undefined } };
      if ('config' in after) continue;
      const kinds = [...new Set([...(after.waits.additions ?? []).map((a) => a.kind), ...(after.waits.newFields ? ['new_limit'] : [])])];
      F.push({ group_id: group, newest_saved: savedId, newest_published: newest.id, waits_for: kinds.join(', ') || 'off' });
    }
    return { database, counts: { A, B, C, D, E, F } };
  });
}

async function cli(): Promise<void> {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());
  const { database, counts } = await countTeamSettings();
  console.log(`Database "${database.name}" on ${database.host}`);
  console.log(`Read: ${database.teams} team(s), ${database.settings} saved settings, ${database.profiles} profile versions`);
  for (const [name, rows] of Object.entries(counts)) {
    console.log(`\n${name}: ${rows.length} row(s)`);
    if (rows.length > 0) console.table(rows);
  }
}

if ((process.argv[1] ?? '').split('/').pop() === 'count-team-settings.ts') {
  cli().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => closeDb());
}
