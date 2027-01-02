/**
 * Text round 2026-12-31, items 12 and 72 (decided: 12 B "You left this team", 72 A "no team page after leaving").
 *
 * - "My Teams" (the dashboard) keeps a team the person left, marked "You left this team"; one the admin disabled them in is
 *   marked too. The card links nowhere.
 * - The team's page (/dashboard/groups/<id>) and GET /api/groups/<id> are refused after leaving or being disabled: no members,
 *   no email addresses, no invite code. Same 403 as for someone who was never a member.
 * - GET /api/groups (what gateways read) is unchanged: it still lists the left team (left-team-listed.test.ts).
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
import { GET as limitsGET } from '../../app/api/groups/[id]/limits/route';
import { GET as pathDomainsGET } from '../../app/api/groups/[id]/path-domains/route';
import { GET as teamTicketsGET } from '../../app/api/groups/[id]/tickets/route';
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
const teamPage = async (id: string, tab?: string) => treeText(await TeamPage({ params: { id }, searchParams: tab ? { tab } : {} }));
/** Every element type in the page's tree that is not a plain HTML element or a Link: what would show the team's data. */
async function componentsOf(id: string, tab?: string): Promise<string[]> {
  const out: string[] = [];
  const walk = (n: ReactNode): void => {
    if (Array.isArray(n)) { n.forEach(walk); return; }
    if (!isValidElement(n)) return;
    const t = n.type as unknown;
    if (typeof t !== 'string') out.push((t as { name?: string; displayName?: string }).displayName ?? (t as { name?: string }).name ?? '?');
    walk((n.props as { children?: ReactNode }).children);
  };
  walk(await TeamPage({ params: { id }, searchParams: tab ? { tab } : {} }));
  return out;
}

beforeEach(() => { cookieJar.token = undefined; });

describe('a team the person left', () => {
  it('a disabled row never locks the ADMIN out of their own team (e.g. after a hand-over to someone who had left)', async () => {
    const admin = await newActor('tp-admin3');
    const t = await team(admin, []);
    await disableMember(t.id, admin.user.id, 'self');
    await as(admin);
    expect(await teamPage(t.id)).toContain(t.name);
    expect(await myTeams()).not.toContain(LEFT_TEAM_TEXT.left);
    expect((await groupGET(get(admin, `/api/groups/${t.id}`), { params: { id: t.id } })).status).toBe(200);
  });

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

    // Every tab is refused the same way: nothing but the sentence and the link back (no members, profiles, activity tab).
    for (const tab of [undefined, 'members', 'profiles', 'activity', 'delete']) {
      expect((await componentsOf(t.id, tab)).every((c) => c === 'LinkComponent' || c === 'Link' || c === '?'), String(tab)).toBe(true);
      expect(await teamPage(t.id, tab)).toContain('team-page-refused');
    }
    // The team's other routes answer as to a non-member.
    for (const [route, path] of [[limitsGET, 'limits'], [pathDomainsGET, 'path-domains'], [teamTicketsGET, 'tickets']] as const) {
      const r = await route(get(carl, `/api/groups/${t.id}/${path}`), { params: { id: t.id } });
      expect(r.status, path).toBe(403);
    }

    // The admin still sees the team as before.
    await as(admin);
    expect(await teamPage(t.id)).toContain(t.name);
    // (the component check above is not empty by construction: the admin's page has its tabs' components)
    expect((await componentsOf(t.id)).some((c) => c !== 'LinkComponent' && c !== 'Link' && c !== '?')).toBe(true);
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
    // approved wording (owner 2026-12-30, addendum 2), pinned literally on the rendered pages
    expect(list).toContain('The team admin removed you from this team');
    expect(list).not.toContain(LEFT_TEAM_TEXT.left);
    expect(await teamPage(t.id)).toContain('team-page-refused');
    expect(await teamPage(t.id)).toContain('You are no longer a member of this team, so its page is not shown.');
    expect((await groupGET(get(dora, `/api/groups/${t.id}`), { params: { id: t.id } })).status).toBe(403);

    await reactivateMember(t.id, dora.user.id);
    expect(await teamPage(t.id)).toContain(t.name);
    expect(await myTeams()).not.toContain(LEFT_TEAM_TEXT.removed);
    expect((await groupGET(get(dora, `/api/groups/${t.id}`), { params: { id: t.id } })).status).toBe(200);
  });
});
