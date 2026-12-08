/**
 * Standalone verification for the personal group refactor (Step 1).
 *
 * This script exercises createPersonalWorkspace, getPersonalGroup, getGroup,
 * and getGroupMember against the in-memory store path (no Redis required).
 *
 * Run with:
 *   HAP_SKIP_REDIS=1 node --import tsx scripts/test-personal-group.ts
 *
 * or (from suveren-gateway which has tsx):
 *   cd suveren-as && HAP_SKIP_REDIS=1 \
 *     node /path/to/suveren-gateway/node_modules/.pnpm/tsx@4.21.0/node_modules/tsx/dist/cli.mjs \
 *     scripts/test-personal-group.ts
 */

import {
  createPersonalWorkspace,
  getPersonalGroup,
  getGroup,
  getGroupMember,
  type Group,
} from '../src/lib/groups-store';

let passed = 0;
let failed = 0;

function assert(cond: unknown, msg: string): void {
  if (cond) {
    passed++;
    console.log(`  ✓ ${msg}`);
  } else {
    failed++;
    console.log(`  ✗ ${msg}`);
  }
}

function assertEq<T>(actual: T, expected: T, msg: string): void {
  const match = JSON.stringify(actual) === JSON.stringify(expected);
  if (match) {
    passed++;
    console.log(`  ✓ ${msg}`);
  } else {
    failed++;
    console.log(`  ✗ ${msg}`);
    console.log(`      expected: ${JSON.stringify(expected)}`);
    console.log(`      actual:   ${JSON.stringify(actual)}`);
  }
}

async function main() {
  console.log('Personal Group Refactor — Step 1 verification');
  console.log('(in-memory store path, no Redis)\n');

  // ── Test 1: createPersonalWorkspace produces the expected shape ──────────
  console.log('Test 1: createPersonalWorkspace shape');
  const alice = await createPersonalWorkspace('user_alice', 'Alice');
  assert(alice.id.startsWith('grp_'), 'ID has grp_ prefix');
  assert(alice.id.length > 10, 'ID is non-trivially long');
  assert(alice.id !== 'personal-user_alice', 'ID is not the old transparent format');
  assertEq(alice.isPersonal, true, 'isPersonal flag is true');
  assertEq(alice.ownerUserId, 'user_alice', 'ownerUserId is set to the user');
  assertEq(alice.allowLazyEnable, true, 'allowLazyEnable is true');
  assertEq(alice.createdBy, 'user_alice', 'createdBy matches the user');
  assertEq(alice.name, "Alice's Workspace", 'Name is derived from user name');
  assert(typeof alice.inviteCode === 'string' && alice.inviteCode.length > 0, 'inviteCode is set');
  assertEq(alice.inviteExpiresAt, null, 'inviteExpiresAt is null');

  // ── Test 2: the member is created with domains: ["owner"] ───────────────
  console.log('\nTest 2: member has owner domain');
  const aliceMember = await getGroupMember(alice.id, 'user_alice');
  assert(aliceMember !== null, 'Member record exists');
  assertEq(aliceMember?.domains, ['owner'], 'Member domains is ["owner"]');
  assertEq(aliceMember?.userId, 'user_alice', 'Member userId matches');
  assertEq(aliceMember?.groupId, alice.id, 'Member groupId matches');

  // ── Test 3: getPersonalGroup reverse lookup works ───────────────────────
  console.log('\nTest 3: getPersonalGroup reverse lookup');
  const lookedUp = await getPersonalGroup('user_alice');
  assert(lookedUp !== null, 'getPersonalGroup returns the personal group');
  assertEq(lookedUp?.id, alice.id, 'Returned group has the same ID');
  assertEq(lookedUp?.isPersonal, true, 'Returned group has isPersonal: true');

  // ── Test 4: getPersonalGroup returns null for a user with no group ──────
  console.log('\nTest 4: getPersonalGroup returns null for unknown user');
  const unknown = await getPersonalGroup('user_unknown');
  assertEq(unknown, null, 'Unknown user has no personal group');

  // ── Test 5: createPersonalWorkspace is idempotent ───────────────────────
  console.log('\nTest 5: idempotency');
  const aliceAgain = await createPersonalWorkspace('user_alice', 'Alice');
  assertEq(aliceAgain.id, alice.id, 'Second call returns the same group ID');
  assertEq(aliceAgain.createdAt, alice.createdAt, 'Second call returns the same createdAt');

  // ── Test 6: different users get different personal groups ──────────────
  console.log('\nTest 6: isolation between users');
  const bob = await createPersonalWorkspace('user_bob', 'Bob');
  assert(bob.id !== alice.id, 'Bob gets a different group ID');
  assertEq(bob.ownerUserId, 'user_bob', 'Bob is the owner of his group');

  const bobMember = await getGroupMember(bob.id, 'user_bob');
  assertEq(bobMember?.domains, ['owner'], 'Bob holds the owner domain in his own group');

  const bobInAlice = await getGroupMember(alice.id, 'user_bob');
  assertEq(bobInAlice, null, 'Bob is NOT a member of Alice\'s personal group');

  const aliceInBob = await getGroupMember(bob.id, 'user_alice');
  assertEq(aliceInBob, null, 'Alice is NOT a member of Bob\'s personal group');

  // ── Test 7: getGroup works by group ID regardless of personal/team ─────
  console.log('\nTest 7: uniform getGroup lookup');
  const aliceByGetGroup = await getGroup(alice.id);
  assertEq(aliceByGetGroup?.id, alice.id, 'getGroup finds Alice\'s personal group by ID');
  assertEq(aliceByGetGroup?.isPersonal, true, 'Retrieved group has isPersonal: true');

  // ── Test 8: ID format — opaque UUID ──────────────────────────────────────
  console.log('\nTest 8: opaque UUID ID format');
  // grp_ + 32 hex chars (UUID without dashes)
  const idPattern = /^grp_[0-9a-f]{32}$/;
  assert(idPattern.test(alice.id), 'Alice ID matches grp_<32 hex chars>');
  assert(idPattern.test(bob.id), 'Bob ID matches grp_<32 hex chars>');
  assert(!alice.id.includes('alice'), 'ID does not leak the user ID');
  assert(!bob.id.includes('bob'), 'ID does not leak the user ID');

  // ── Summary ──────────────────────────────────────────────────────────────
  console.log('\n─────────────────────────────────────');
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log('─────────────────────────────────────');

  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Test runner crashed:', err);
  process.exit(1);
});
