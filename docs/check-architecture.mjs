#!/usr/bin/env node
/**
 * Validate docs/architecture.md against reality.
 *
 * An architecture document that drifts is worse than none: it becomes a
 * confident source of wrong assumptions, which is exactly what it exists to
 * prevent. This asserts that every file it names still exists and every symbol
 * it names is still defined.
 *
 * Symbols, not line numbers — ordinary edits must not invalidate the map, only
 * a moved responsibility should.
 *
 *   node docs/check-architecture.mjs
 *
 * Path resolution (independent of the checkout folder name — a git worktree
 * is not necessarily named `suveren-authority-server`, and this script must not assume it
 * is):
 *   - REPO_ROOT is always this repo's own root, found from the script's own
 *     location (`docs/..`) — correct whatever this checkout is named.
 *   - A path in EXPECTED/EXPECTED_DIRS starting with `suveren-authority-server/` (or equal
 *     to it) maps to REPO_ROOT directly — this repo IS "suveren-authority-server" on the
 *     protocol's sibling-repo map, whatever its checkout folder is actually
 *     called locally.
 *   - Every other sibling repo (hap-core, hap-profiles, content,
 *     suveren-gateway, hap-e2e) resolves under HAP_WORKSPACE_ROOT, an env var
 *     defaulting to REPO_ROOT's own parent — correct for a normal sibling
 *     checkout (`HAP/suveren-authority-server` + `HAP/hap-core`), and overridable when this
 *     repo is checked out somewhere that default does not reach siblings
 *     from (e.g. a worktree in another folder), so sibling symbol
 *     checks still run rather than silently skipping everywhere non-default.
 */
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACE_ROOT = process.env.HAP_WORKSPACE_ROOT || join(REPO_ROOT, '..');
const DOC = join(REPO_ROOT, 'docs', 'architecture.md');

/** This repo's own files always resolve to REPO_ROOT, not a named sibling. */
function resolvePath(rel) {
  if (rel === 'suveren-authority-server' || rel.startsWith('suveren-authority-server/')) {
    const tail = rel.slice('suveren-authority-server'.length).replace(/^\//, '');
    return tail ? join(REPO_ROOT, tail) : REPO_ROOT;
  }
  return join(WORKSPACE_ROOT, rel);
}

/** `path` → symbols that must be defined in it. */
const EXPECTED = {
  'suveren-authority-server/apps/as/src/lib/member-signin-code.ts': [
    'issueMemberSigninCode', 'memberCodeMatches', 'consumeMemberSigninCode', 'revokeMemberSigninCode', 'openMemberSigninCodes',
  ],
  'suveren-authority-server/apps/as/src/lib/admin-in-person.ts': ['adminInPerson', 'adminChange'],
  'suveren-authority-server/apps/as/src/lib/server-admins.ts': [
    'isServerAdmin', 'grantServerAdmin', 'removeServerAdmin', 'takeOutOfServiceUnlessLastAdmin', 'recentAdminEvents',
  ],
  'suveren-authority-server/apps/as/src/lib/device-keys/admin-session.ts': ['requireBrowserAdmin'],
  'suveren-authority-server/apps/as/src/lib/admin-passkey.ts': [
    'adminGate', 'hasSignInPasskey', 'startAdminPasskey', 'finishAdminPasskey', 'resetAdminPasskeys',
  ],
  'suveren-authority-server/apps/as/src/lib/admin-passkey-route.ts': ['adminPasskeyCaller'],
  'suveren-authority-server/apps/as/src/lib/admin-key.ts': ['rotateAdminKey', 'adminKeyStatus'],
  'suveren-authority-server/apps/as/src/app/admin/AdminPasskeyGate.tsx': ['AdminPasskeyGate'],
  'suveren-authority-server/apps/as/src/lib/auth.ts': ['requireAdminInPerson'],
  'suveren-authority-server/apps/as/src/lib/company-team.ts': ['addTeamMember', 'provisionWorkspace'],
  'suveren-authority-server/apps/as/src/lib/device-keys/connect-page.ts': ['connectScript', 'CONNECT_SCRIPT'],
  'hap-core/src/gatekeeper.ts': ['verify', 'boundActionTypes'],
  'hap-core/src/frame.ts': ['canonicalBounds', 'computeBoundsHash', 'computeScopeHash'],
  'hap-core/src/mandate.ts': ['decodeMandateBlob', 'verifyMandateSignature'],
  'hap-core/src/types.ts': ['GatekeeperRequest', 'ProfileBoundsField', 'BoundType'],
  'hap-core/src/content-binding.ts': ['computeContentHash'],
  'hap-core/src/identity.ts': ['deriveIdentityLine'],

  'suveren-gateway/apps/mcp-server/src/lib/tool-proxy.ts': ['createGatedToolHandler', 'denyRead'],
  'suveren-gateway/apps/mcp-server/src/lib/read-gate.ts': [
    'readToolIsGoverned', 'boundsSatisfyReadGate', 'composeReadQuery', 'detectAgeConflict', 'maxReadAgeDays',
  ],
  'suveren-gateway/apps/mcp-server/src/lib/scope-specificity.ts': ['selectAuthorization'],
  'suveren-gateway/apps/mcp-server/src/lib/gatekeeper.ts': ['verifyExecution'],
  'suveren-gateway/apps/mcp-server/src/lib/sp-client.ts': ['postReceipt', 'submitProposal'],
  'suveren-gateway/apps/mcp-server/src/lib/denial-log.ts': ['DenialReason'],
  'suveren-gateway/apps/mcp-server/src/lib/execution-log.ts': ['sumByWindow'],
  'suveren-gateway/apps/mcp-server/src/lib/integration-manager.ts': ['callTool'],

  'suveren-gateway/apps/control-plane/src/lib/vault.ts': ['UnsealProvider', 'ApiKeyUnsealProvider'],
  'suveren-gateway/apps/control-plane/src/lib/mcp-bridge.ts': ['configure'],
  'suveren-gateway/apps/control-plane/src/routes/autostart.ts': ['createAutostartRouter'],

  'suveren-authority-server/apps/as/src/app/api/as/mandate/route.ts': ['POST'],
  'suveren-authority-server/apps/as/src/app/api/as/ticket/route.ts': [
    'POST', 'checkBound', 'approvalsRequiredForTeam', 'refuseIfApprovalImpossible',
  ],
  'suveren-authority-server/apps/as/src/lib/bound-selection.ts': ['selectBound'],
  'suveren-authority-server/apps/as/src/lib/receipts-store.ts': ['getWindowedConsumption'],
  'suveren-authority-server/apps/as/src/lib/profile-config-copy.ts': ['pickCopySource', 'planCopy'],
  'suveren-authority-server/apps/as/src/lib/profile-config-inherit.ts': ['resolveProfileConfig'],
  'suveren-authority-server/apps/as/src/lib/profile-config-store.ts': [
    'isGrantor', 'effectiveGrantors', 'effectiveApprovals', 'effectiveCapKind', 'enumExceedsCap',
    'checkCaps', 'findOmittedHardCapField',
  ],
  'suveren-authority-server/apps/as/src/lib/keys.ts': [],
  'suveren-authority-server/apps/as/src/lib/schema-guard.ts': ['readSchemaState', 'assertNoUnknownMigrations'],
  'suveren-authority-server/apps/as/src/selfhost/boot.ts': ['migrateAtStart'],
  'suveren-authority-server/apps/as/src/lib/secret-files.ts': ['applySecretFiles'],
  'suveren-authority-server/apps/as/src/selfhost/scheduler.ts': ['SCHEDULER_JOBS', 'startScheduler', 'withJobLock', 'runJobOnce'],
  'suveren-authority-server/apps/as/src/selfhost/cli.ts': ['runCli', 'signingKeyFingerprint', 'writeNewSecretFile', 'checkPush'],
  'suveren-authority-server/apps/as/scripts/build-runtime.mjs': [],
  'suveren-authority-server/apps/as/src/lib/authz-store.ts': [],
  'suveren-authority-server/apps/as/src/lib/proposal-store.ts': ['getProposalsForApprover', 'refuseProposalAtomic', 'casApprove'],
  'suveren-authority-server/apps/as/src/app/api/proposals/[id]/approve/route.ts': ['POST'],
  'suveren-authority-server/apps/as/src/lib/active-workspace.ts': ['getActiveWorkspace', 'personalPausedError', 'summarizePersonalEnding'],
  'suveren-authority-server/apps/as/src/lib/group-join-requests-store.ts': [],
};

/** Directories the map claims exist. */
const EXPECTED_DIRS = [
  'hap-core', 'hap-profiles', 'content', 'suveren-gateway', 'suveren-authority-server', 'hap-e2e',
  'content/0.5',
];

const problems = [];
const skipped = [];

/**
 * Sibling repos are separate checkouts. In CI only suveren-authority-server is present, so a
 * missing sibling is "not checked here", not "wrong" — reporting it as a
 * failure would train people to ignore this check, which defeats it.
 * `suveren-authority-server` itself is never a "sibling" from its own checkout's point of
 * view — it is always present (it's the repo running this script).
 */
const siblingPresent = (rel) =>
  rel === 'suveren-authority-server' || rel.startsWith('suveren-authority-server/') || existsSync(join(WORKSPACE_ROOT, rel.split('/')[0]));

for (const dir of EXPECTED_DIRS) {
  if (!existsSync(resolvePath(dir))) {
    // Only this repo's own directories are a hard failure. `content` is the
    // spec's checkout and is as absent in a single-repo CI job as hap-core or
    // hap-profiles are — it was grouped with suveren-authority-server here, which
    // contradicted the rule stated directly above and made the check
    // impossible to pass anywhere except a full local tree.
    if (dir.startsWith('suveren-authority-server')) problems.push(`missing directory: ${dir}`);
    else skipped.push(dir);
  }
}

for (const [rel, symbols] of Object.entries(EXPECTED)) {
  if (!siblingPresent(rel)) { skipped.push(rel); continue; }
  const abs = resolvePath(rel);
  if (!existsSync(abs)) {
    problems.push(`missing file: ${rel}`);
    continue;
  }
  const src = readFileSync(abs, 'utf8');
  for (const sym of symbols) {
    // Definition, not mention: declaration keyword or object-literal key.
    const defined = new RegExp(
      `(function|const|let|class|interface|type|enum)\\s+${sym}\\b` +
      `|\\b${sym}\\s*[:(]` +
      `|export\\s+\\{[^}]*\\b${sym}\\b`,
    ).test(src);
    if (!defined) problems.push(`${rel}: symbol not found — ${sym}`);
  }
}

// Every file the prose names in backticks should be one we validate, so the map
// cannot grow references that nothing checks.
const doc = readFileSync(DOC, 'utf8');
const referenced = new Set(
  [...doc.matchAll(/`((?:hap-core|hap-profiles|suveren-gateway|suveren-authority-server|hap-e2e|content)\/[^`\s]+\.(?:ts|json|md|mjs))`/g)]
    .map(m => m[1]),
);
for (const rel of referenced) {
  const known = rel in EXPECTED || rel.includes('<') || rel.startsWith('content/');
  if (!known && siblingPresent(rel) && !existsSync(resolvePath(rel))) {
    problems.push(`referenced but missing: ${rel}`);
  }
}

if (problems.length) {
  console.error(`architecture.md is out of date (${problems.length}):\n`);
  for (const p of problems) console.error(`  ✗ ${p}`);
  console.error('\nFix the map to match the code — the code is right.');
  process.exit(1);
}

const files = Object.keys(EXPECTED).length;
const syms = Object.values(EXPECTED).reduce((n, s) => n + s.length, 0);
const note = skipped.length ? ` (${skipped.length} not checked — sibling repo not present)` : '';
console.log(`architecture.md checks out — ${files} files, ${syms} symbols${note}.`);
