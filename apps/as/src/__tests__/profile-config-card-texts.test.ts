/** What the admin and a member read on a card of the team's Profiles tab (ProfileConfigTab.tsx), rendered. */
import { describe, it, expect, vi } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }) }));
import { CopiedNotice, ProfileCard } from '../app/dashboard/groups/[id]/ProfileConfigTab';
import { carry, planCopy } from '../lib/profile-config-copy';
import { additionText } from '../lib/profile-additions';

const source = { id: 'x/garden@0.6', version: '0.6', ttl: { max: 86400 * 30 }, boundsSchema: { fields: { size_max: { type: 'number', displayName: 'Size' } } } };
const target = { ...source, id: 'x/garden@0.7', version: '0.7', ttl: { max: 86400 * 365 }, boundsSchema: { fields: {} } };
const config = { approvers: [], grantors: 'all' as const, caps: { size_max: { value: 5, kind: 'hard' as const } } };
const waits = carry(config, source, target, []) as { waits: { additions: Parameters<typeof additionText>[0][] } };
const additions = waits.waits.additions.map((a) => additionText(a, '0.6'));
const text = (html: string) => html.replace(/<[^>]+>/g, ' ').replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/\s+/g, ' ').trim();
const card = (over: Record<string, unknown>) => text(renderToStaticMarkup(createElement(ProfileCard, {
  profile: target, boundsFields: [], config: null, inheritedFrom: null, limitedBy: null, isAdmin: true, members: [], groupId: 'g', copySource: null, onSaved: () => undefined, ...over,
} as never)));

describe('the card of a version that waits for the admin', () => {
  it('the admin reads what the version adds and which button to press, and the button has that name', () => {
    const t = card({ copySource: { version: '0.6', config: { approvers: [], grantors: 'all' }, fields: {}, additions } });
    expect(t).toContain('Not enabled for this team yet. 0.7 adds to 0.6: a mandate can last up to 365 days (30 days in 0.6); the limit "Size" is gone. To enable it, press "Copy settings from 0.6", then Save.');
    expect(t).toMatch(/Copy settings from 0\.6 Configure/);
  });
  it('a member, and an admin with nothing to copy, read one plain sentence and no button name', () => {
    const plain = 'Not enabled for this team. Nobody can give a mandate here until an admin names who may give.';
    expect(card({ isAdmin: false })).toContain(plain);
    expect(card({})).toContain(plain);
    expect(card({})).not.toContain('Copy settings');
  });
  it('after copying: what is new, and what was left out', () => {
    const t = text(renderToStaticMarkup(createElement(CopiedNotice, { version: '0.7', copied: { version: '0.6', additions, plan: planCopy(config, source.boundsSchema.fields, {}, []) } })));
    expect(t).toContain('Copied from 0.6 — not saved yet.');
    expect(t).toContain('New in 0.7: a mandate can last up to 365 days (30 days in 0.6).');
    expect(t).toContain('size_max no longer exists in 0.7 — not copied (was 5).');
  });
});

describe('an older version while newer settings are saved', () => {
  const only = 'The newer settings of 0.9 count here too: only people named there can give, its approvers decide, and the lower cap applies. To change something, edit 0.9.';
  it('says what counts and where to change it, and cannot be edited', () => {
    const t = card({ config: { approvers: [], grantors: ['u'] }, limitedBy: 'x/garden@0.9', copySource: { version: '0.6', config: { approvers: [], grantors: 'all' }, fields: {}, additions: [] } });
    expect(t).toContain(only);
    expect(t).not.toMatch(/Edit |Remove|Configure|Copy settings/);
  });
  it('a cap it cannot keep: says so, and cannot be edited', () => {
    const t = card({ limitedBy: 'x/garden@0.9', capsNotKept: ['Per week'] });
    expect(t).toContain('Nobody can give a mandate under this version: it cannot keep the limit for "Per week" from the newer settings of 0.9. Mandates are given under 0.9.');
    expect(t).not.toMatch(/Not enabled for this team|Configure|Copy settings/);
  });
});
