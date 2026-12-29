/**
 * Text round 2026-12-31, items 12 and 72 (decided: 12 B "You left this team", 72 A "no team page after leaving").
 *
 * - "My Teams" (the dashboard) keeps a team the person left, marked "You left this team"; one the admin disabled them in is
 *   marked too. The card links nowhere.
 * - The team's page (/dashboard/groups/<id>) and GET /api/groups/<id> are refused after leaving or being disabled: no members,
 *   no email addresses, no invite code. Same 403 as for someone who was never a member.
 * - GET /api/groups (what gateways read) still lists only active memberships (left-team-listed.test.ts).
 *
 * Real routes and real server components against Postgres; only next/headers (the session cookie) is a stand-in.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { renderToStaticMarkup } from 'react-dom/server';
import { isValidElement, type ReactNode } from 'react';
import { BASE, newActor, uid, type Actor } from './harness';

const cookieJar = vi.hoisted(() => ({ token: undefined as string | undefined }));
vi.mock('next/headers', () => ({
  cookies: () => ({
    get: (name: string) => (name === 'hap-session' && cookieJar.token ? { name, value: cookieJar.token } : undefined),
    has: (name: string) => name === 'hap-session' && !!cookieJar.token,
  }),
  headers: () => new Headers(),
}));

import { GET as groupGET } from '../../app/api/groups/[id]/route';
import { POST as leavePOST } from '../../app/api/groups/[id]/leave/route';
import MyTeams from '../../app/dashboard/groups/page';
import TeamPage from '../../app/dashboard/groups/[id]/page';
import { createGroup, joinGroup, disableMember, reactivateMember } from '../../lib/groups-store';
import { createSession } from '../../lib/session';
import { LEFT_TEAM_TEXT } from '../../lib/left-team-text';

const get = (a: Actor, path: string) => new NextRequest(`${BASE}${path}`, { method: 'GET', headers: { 'X-API-Key': a.apiKey } });
const post = (a: Actor, path: string) => new NextRequest(`${BASE}${path}`, { method: 'POST', headers: { 'X-API-Key': a.apiKey, 'Content-Type': 'application/json' }, body: '{}' });

async function team(admin: Actor, members: Actor[]) {
  const name = uid('Team');
  const { group, inviteCode } = await createGroup(name, admin.user.id);
  for (const m of members) expect(await joinGroup(inviteCode, m.user.id)).toBeTruthy();
  return { id: group.id, name, inviteCode };
}
async function as(a: Actor) { cookieJar.token = await createSession(a.user.id); }
const myTeams = async () => renderToStaticMarkup(await MyTeams());
/** The team page's tree as text: its strings and the string props of its elements (nested server components are not rendered). */
function treeText(node: ReactNode): string {
  if (node === null || node === undefined || typeof node === 'boolean') return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(treeText).join(' ');
  if (!isValidElement(node)) return '';
  const props = node.props as Record<string, unknown>;
  return Object.entries(props).map(([k, v]) => (k === 'children' ? treeText(v as ReactNode) : typeof v === 'string' ? v : '')).join(' ')
    + ' ' + (props['data-testid'] ?? '');
}
const teamPage = async (id: string) => treeText(await TeamPage({ params: { id }, searchParams: {} }));

beforeEach(() => { cookieJar.token = undefined; });

describe('a team the person left', () => {
  it('stays on My Teams, marked "You left this team", not linked; its page and GET /api/groups/<id> are refused', async () => {
    const admin = await newActor('tp-admin');
    const carl = await newActor('tp-carl');
    const t = await team(admin, [carl]);

    await as(carl);
    const before = await teamPage(t.id);
    expect(before).toContain(t.name);
    expect((await groupGET(get(carl, `/api/groups/${t.id}`), { params: { id: t.id } })).status).toBe(200);

    const left = await leavePOST(post(carl, `/api/groups/${t.id}/leave`), { params: { id: t.id } });
    expect(left.status).toBe(200);

    const list = await myTeams();
    expect(list).toContain(t.name);
    expect(list).toContain(LEFT_TEAM_TEXT.left);
    expect(list).not.toContain(`href="/dashboard/groups/${t.id}"`);

    const page = await teamPage(t.id);
    expect(page).toContain('team-page-refused');
    expect(page).not.toContain(t.name);
    expect(page).not.toContain(t.inviteCode);
    expect(page).not.toContain(admin.user.email);

    const api = await groupGET(get(carl, `/api/groups/${t.id}`), { params: { id: t.id } });
    expect(api.status).toBe(403);
    const body = JSON.stringify(await api.json());
    expect(body).not.toContain(admin.user.email);
    expect(body).not.toContain(t.inviteCode);

    // The admin still sees the team as before.
    await as(admin);
    expect(await teamPage(t.id)).toContain(t.name);
  });

  it('disabled by the admin: marked, refused the same way; back once reactivated', async () => {
    const admin = await newActor('tp-admin2');
    const dora = await newActor('tp-dora');
    const t = await team(admin, [dora]);
    await disableMember(t.id, dora.user.id, admin.user.id);

    await as(dora);
    const list = await myTeams();
    expect(list).toContain(t.name);
    expect(list).toContain(LEFT_TEAM_TEXT.removed);
    expect(list).not.toContain(LEFT_TEAM_TEXT.left);
    expect(await teamPage(t.id)).toContain('team-page-refused');
    expect((await groupGET(get(dora, `/api/groups/${t.id}`), { params: { id: t.id } })).status).toBe(403);

    await reactivateMember(t.id, dora.user.id);
    expect(await teamPage(t.id)).toContain(t.name);
    expect(await myTeams()).not.toContain(LEFT_TEAM_TEXT.removed);
    expect((await groupGET(get(dora, `/api/groups/${t.id}`), { params: { id: t.id } })).status).toBe(200);
  });
});
