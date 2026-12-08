/**
 * Approver backfill — the selection logic, against the real in-memory stores.
 *
 * The team approver gate refuses any team ceremony whose profile has no
 * `approvers` config. Existing teams have no such config, so the deploy locks
 * them out unless this migration runs first. What matters here is WHO the
 * migration decides to trust: the group admin, and nobody else. A migration
 * that "helpfully" re-approved every past grantor would hand the gate's own
 * decision back to the people it was written to constrain.
 *
 * Runs against the real (test) Postgres database — see src/test/global-setup.ts.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  runMigration,
  mergedApprovers,
  buildPairReports,
  type PairReport,
} from '../../scripts/migrate-team-approvers';
import {
  createGroup,
  createPersonalWorkspace,
  resetGroupStore,
  type Group,
} from '../lib/groups-store';
import {
  createAuthorization,
  mintAuthorizationId,
  resetAuthzStore,
  type AuthorizationRecord,
} from '../lib/authz-store';
import {
  getProfileConfig,
  setProfileConfig,
  resetProfileConfigStore,
} from '../lib/profile-config-store';

const PUBLISH = 'publish@0.4';
const EMAIL = 'email@0.5';

async function grant(groupId: string, profileId: string, createdBy: string): Promise<void> {
  const record: AuthorizationRecord = {
    authorizationId: mintAuthorizationId(),
    boundsHash: 'sha256:bounds',
    contextHash: 'sha256:ctx',
    gateContentHashes: { intent: 'sha256:intent' },
    profileId,
    bounds: {} as AuthorizationRecord['bounds'],
    requiredDomains: [createdBy],
    deferredCommitmentDomains: [],
    createdAt: 1_700_000_000,
    createdBy,
    groupId,
    version: 1,
  };
  const res = await createAuthorization(record);
  expect(res).toBe('created');
}

function pairFor(pairs: PairReport[], groupId: string, profileId: string): PairReport {
  const found = pairs.find((p) => p.groupId === groupId && p.profileId === profileId);
  expect(found, `no report for ${groupId}/${profileId}`).toBeDefined();
  return found!;
}

/** Silences the per-pair table; the assertions read the returned result. */
const quiet = () => {};

describe('migrate-team-approvers — selection logic', () => {
  beforeEach(async () => {
    await resetGroupStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
  });

  it('skips personal groups entirely — the gate exempts them', async () => {
    const personal = await createPersonalWorkspace('alice', 'Alice');
    await grant(personal.id, PUBLISH, 'alice');

    const result = await runMigration({ apply: false, log: quiet });

    expect(result.groupsScanned).toBe(1);
    expect(result.teamGroupsScanned).toBe(0);
    expect(result.pairs).toHaveLength(0);
    expect(result.flaggedCount).toBe(0);
  });

  it('leaves a pair alone when every creator is already an approver', async () => {
    const { group } = await createGroup('Acme', 'admin');
    await grant(group.id, PUBLISH, 'admin');
    await grant(group.id, PUBLISH, 'bob');
    await setProfileConfig(group.id, PUBLISH, {
      approvers: ['admin', 'bob'],
      caps: { post_daily_max: 5 },
    });

    const dry = await runMigration({ apply: false, log: quiet });
    const pair = pairFor(dry.pairs, group.id, PUBLISH);

    expect(pair.flagged).toBe(false);
    expect(pair.lockedOut).toEqual([]);
    expect(pair.creators).toEqual(['admin', 'bob']);
    expect(dry.flaggedCount).toBe(0);

    // --apply must not touch an unflagged pair at all.
    const applied = await runMigration({ apply: true, log: quiet });
    expect(applied.written).toBe(0);
    expect(applied.failed).toBe(0);
    expect(await getProfileConfig(group.id, PUBLISH)).toEqual({
      approvers: ['admin', 'bob'],
      approvals: 1,
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });
  });

  it('flags a missing config and adds the group creator on --apply', async () => {
    const { group } = await createGroup('Acme', 'admin');
    await grant(group.id, PUBLISH, 'admin');

    const dry = await runMigration({ apply: false, log: quiet });
    const dryPair = pairFor(dry.pairs, group.id, PUBLISH);

    expect(dryPair.configMissing).toBe(true);
    expect(dryPair.flagged).toBe(true);
    expect(dryPair.lockedOut).toEqual(['admin']);
    expect(dry.written).toBe(0);
    // Dry run changes nothing.
    expect(await getProfileConfig(group.id, PUBLISH)).toBeNull();

    const applied = await runMigration({ apply: true, log: quiet });

    expect(applied.written).toBe(1);
    expect(applied.failed).toBe(0);
    expect(await getProfileConfig(group.id, PUBLISH)).toEqual({ approvers: ['admin'], approvals: 1 });
    expect(pairFor(applied.pairs, group.id, PUBLISH).action).toBe('written');
  });

  it('treats an empty approver list like a missing one (unconfigured is not unrestricted)', async () => {
    const { group } = await createGroup('Acme', 'admin');
    await grant(group.id, EMAIL, 'admin');
    await setProfileConfig(group.id, EMAIL, { approvers: [] });

    const applied = await runMigration({ apply: true, log: quiet });

    expect(pairFor(applied.pairs, group.id, EMAIL).flagged).toBe(true);
    expect(await getProfileConfig(group.id, EMAIL)).toEqual({ approvers: ['admin'], approvals: 1 });
  });

  it('preserves existing approvers and adds ONLY the group creator, never other past grantors', async () => {
    const { group } = await createGroup('Acme', 'admin');
    // carol is a configured approver; bob granted in the past but never was one.
    await setProfileConfig(group.id, PUBLISH, { approvers: ['carol'], caps: { post_daily_max: 2 } });
    await grant(group.id, PUBLISH, 'carol');
    await grant(group.id, PUBLISH, 'bob');

    const applied = await runMigration({ apply: true, log: quiet });
    const pair = pairFor(applied.pairs, group.id, PUBLISH);

    expect(pair.flagged).toBe(true);
    expect(pair.lockedOut).toEqual(['bob']);
    // carol kept, admin added, bob NOT re-approved by the machine.
    expect(await getProfileConfig(group.id, PUBLISH)).toEqual({
      approvers: ['carol', 'admin'],
      approvals: 1,
      caps: { post_daily_max: { value: 2, kind: 'approval' } },
    });
    expect(pair.stillLockedOut).toEqual(['bob']);
  });

  it('is idempotent: a second --apply writes nothing', async () => {
    const { group } = await createGroup('Acme', 'admin');
    await grant(group.id, PUBLISH, 'admin');

    const first = await runMigration({ apply: true, log: quiet });
    expect(first.written).toBe(1);

    const second = await runMigration({ apply: true, log: quiet });
    expect(second.written).toBe(0);
    expect(second.failed).toBe(0);
    expect(await getProfileConfig(group.id, PUBLISH)).toEqual({ approvers: ['admin'], approvals: 1 });
  });

  it('reports one pair per (group, profile) that has grants, across groups', async () => {
    const { group: a } = await createGroup('Acme', 'admin-a');
    const { group: b } = await createGroup('Beta', 'admin-b');
    const personal = await createPersonalWorkspace('zoe', 'Zoe');

    await grant(a.id, PUBLISH, 'admin-a');
    await grant(a.id, EMAIL, 'dave');
    await grant(b.id, PUBLISH, 'admin-b');
    await grant(personal.id, PUBLISH, 'zoe');

    const dry = await runMigration({ apply: false, log: quiet });

    expect(dry.pairs.map((p) => `${p.groupName}/${p.profileId}`).sort()).toEqual([
      'Acme/email@0.5',
      'Acme/publish@0.4',
      'Beta/publish@0.4',
    ]);
    expect(dry.flaggedCount).toBe(3);
    // A profile with no grants in the group is never invented.
    expect(dry.pairs.find((p) => p.groupId === b.id && p.profileId === EMAIL)).toBeUndefined();
  });

  it('does not invent an approver row for a profile with no authorizations', async () => {
    const { group } = await createGroup('Acme', 'admin');

    const applied = await runMigration({ apply: true, log: quiet });

    expect(applied.pairs).toHaveLength(0);
    expect(applied.written).toBe(0);
    expect(await getProfileConfig(group.id, PUBLISH)).toBeNull();
  });
});

describe('migrate-team-approvers — pure helpers', () => {
  it('mergedApprovers never removes and never duplicates', () => {
    expect(mergedApprovers(['carol'], 'admin')).toEqual(['carol', 'admin']);
    expect(mergedApprovers(['admin', 'carol'], 'admin')).toEqual(['admin', 'carol']);
    expect(mergedApprovers([], 'admin')).toEqual(['admin']);
  });

  it('buildPairReports drops personal groups and pairs with no grants', () => {
    const team: Group = {
      id: 'g-team',
      name: 'Team',
      createdBy: 'admin',
      inviteCode: 'inv',
      inviteExpiresAt: null,
      createdAt: 0,
    };
    const personal: Group = { ...team, id: 'g-personal', isPersonal: true, ownerUserId: 'zoe' };

    const reports = buildPairReports(
      [team, personal],
      [
        { groupId: 'g-team', profileId: PUBLISH, createdBy: 'bob' },
        { groupId: 'g-personal', profileId: PUBLISH, createdBy: 'zoe' },
        { groupId: 'g-unknown', profileId: PUBLISH, createdBy: 'ghost' },
      ],
      new Map([['g-team:' + PUBLISH, { approvers: ['carol'] }]]),
    );

    expect(reports).toHaveLength(1);
    expect(reports[0]).toMatchObject({
      groupId: 'g-team',
      profileId: PUBLISH,
      approvers: ['carol'],
      configMissing: false,
      creators: ['bob'],
      lockedOut: ['bob'],
      flagged: true,
      groupCreator: 'admin',
    });
  });
});
