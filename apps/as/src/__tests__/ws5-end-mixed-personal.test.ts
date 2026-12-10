/**
 * Migration script that ends every mixed account's Personal mandates and
 * proposals — an account is Personal OR in one team (`scripts/ws5-end-mixed-personal.ts`).
 *
 * This closes the gap for accounts that were ALREADY active in a team
 * before Personal-pause existed (the join side effects only fire going
 * forward, at the moment of joining/creating). What matters here: it finds
 * every such mixed account, ends exactly their Personal mandates/proposals
 * (never a team's), dry-run changes nothing, and a second --apply run is a
 * no-op (idempotent).
 *
 * Runs against the real (test) Postgres database — see src/test/global-setup.ts.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { runMigration } from '../../scripts/ws5-end-mixed-personal';
import {
  createGroup,
  createPersonalWorkspace,
  joinGroup,
  getPersonalGroup,
  resetGroupStore,
} from '../lib/groups-store';
import {
  createAuthorization,
  mintAuthorizationId,
  indexUserAuthorization,
  addAttestedDomain,
  getAuthzRevocation,
  resetAuthzStore,
  type AuthorizationRecord,
} from '../lib/authz-store';
import { createProposal, getProposal, resetProposalStore } from '../lib/proposal-store';

const PROFILE = 'publish@0.4';

/** A live (unrevoked) Personal mandate, indexed exactly like a real ceremony leaves it. */
async function personalMandate(groupId: string, createdBy: string): Promise<string> {
  const id = mintAuthorizationId();
  const record: AuthorizationRecord = {
    authorizationId: id,
    boundsHash: 'sha256:bounds',
    contextHash: 'sha256:ctx',
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: PROFILE,
    bounds: {} as AuthorizationRecord['bounds'],
    requiredDomains: ['owner'],
    deferredCommitmentDomains: [],
    createdAt: 1_700_000_000,
    createdBy,
    groupId,
    version: 1,
  };
  const res = await createAuthorization(record);
  expect(res).toBe('created');
  await indexUserAuthorization(createdBy, id);
  // rejectGroupProposals (member-side-effects.ts) finds pending proposals via
  // the authorization's attested domains — a real ceremony sets this at
  // attest time (addAttestedDomain); this fixture bypasses the route, so set
  // it explicitly to match what a real mandate leaves behind.
  await addAttestedDomain(id, 'owner');
  return id;
}

async function pendingProposal(authorizationId: string): Promise<string> {
  const p = await createProposal({
    authorizationId,
    profileId: PROFILE,
    path: PROFILE,
    pendingDomains: ['owner'],
    tool: 'publish__post',
    toolArgs: {},
    executionContext: {},
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
  });
  return p.id;
}

describe('WS5 — ws5-end-mixed-personal.ts', () => {
  beforeEach(async () => {
    await resetGroupStore();
    await resetAuthzStore();
    await resetProposalStore();
  });

  it('dry run reports a mixed account and changes nothing', async () => {
    const personal = await createPersonalWorkspace('alice', 'Alice');
    const { group: team, inviteCode } = await createGroup('Team A', 'admin-1');
    await joinGroup(inviteCode, 'alice');

    const mandateId = await personalMandate(personal.id, 'alice');
    const proposalId = await pendingProposal(mandateId);

    const result = await runMigration({ apply: false, log: () => {} });

    expect(result.accountsScanned).toBe(2); // alice + admin-1, both active team members
    const alice = result.mixedAccounts.find((a) => a.userId === 'alice');
    expect(alice).toMatchObject({
      teamGroupId: team.id,
      personalMandates: 1,
      pendingPersonalProposals: 1,
    });
    expect(alice!.applied).toBeUndefined(); // dry run never writes

    // Nothing changed.
    expect(await getAuthzRevocation(mandateId)).toBeNull();
    expect((await getProposal(proposalId))!.status).toBe('pending');
  });

  it('--apply ends exactly the mixed account\'s Personal mandates/proposals, never the team\'s', async () => {
    const personal = await createPersonalWorkspace('bob', 'Bob');
    const { group: team, inviteCode } = await createGroup('Team B', 'admin-2');
    await joinGroup(inviteCode, 'bob');

    const personalMandateId = await personalMandate(personal.id, 'bob');
    const personalProposalId = await pendingProposal(personalMandateId);

    // A TEAM mandate bob also holds — must survive untouched.
    const teamMandateId = await personalMandate(team.id, 'bob');

    const result = await runMigration({ apply: true, log: () => {} });

    const bob = result.mixedAccounts.find((a) => a.userId === 'bob');
    expect(bob!.applied).toEqual({ mandatesRevoked: 1, proposalsRejected: 1 });

    expect(await getAuthzRevocation(personalMandateId)).not.toBeNull();
    expect((await getProposal(personalProposalId))!.status).toBe('rejected');
    expect(await getAuthzRevocation(teamMandateId)).toBeNull(); // untouched
  });

  it('is idempotent: a second --apply run finds nothing left to do', async () => {
    const personal = await createPersonalWorkspace('carl', 'Carl');
    const { inviteCode } = await createGroup('Team C', 'admin-3');
    await joinGroup(inviteCode, 'carl');
    await personalMandate(personal.id, 'carl');

    await runMigration({ apply: true, log: () => {} });
    const second = await runMigration({ apply: true, log: () => {} });

    // carl has nothing left to end on the second pass.
    const carl = second.mixedAccounts.find((a) => a.userId === 'carl');
    expect(carl).toBeUndefined();
    expect(second.totalPersonalMandates).toBe(0);
  });

  it('an account with no Personal mandates or proposals is not reported as mixed', async () => {
    await createPersonalWorkspace('dana', 'Dana');
    const { inviteCode } = await createGroup('Team D', 'admin-4');
    await joinGroup(inviteCode, 'dana');

    const result = await runMigration({ apply: false, log: () => {} });
    expect(result.mixedAccounts.find((a) => a.userId === 'dana')).toBeUndefined();
  });

  it('a Personal-only account (no active team) is never scanned at all', async () => {
    const personal = await createPersonalWorkspace('erin', 'Erin');
    await personalMandate(personal.id, 'erin');

    const result = await runMigration({ apply: false, log: () => {} });
    expect(result.mixedAccounts.find((a) => a.userId === 'erin')).toBeUndefined();
    expect(result.accountsScanned).toBe(0);
  });
});
