/**
 * /get-started step 3 in the self-hosted edition (approved 2026-12-10): the certificate note under the npm
 * command, and the as-url command in the Windows installer steps. Hosted twins pin the old markup exactly.
 *
 * Step 3 only shows after the person picked a method and confirmed its prerequisite (state set by clicks).
 * These tests render on the server without a browser, so this file starts GetStartedFlow's first two
 * `useState` calls (install method, prerequisite ready) with the values the test sets in `nextStates`.
 * The component itself renders unchanged.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const nextStates = vi.hoisted(() => ({ queue: [] as unknown[] }));
vi.mock('react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react')>();
  return {
    ...actual,
    useState: (initial: unknown) => actual.useState(nextStates.queue.length ? nextStates.queue.shift() : initial),
  };
});

const PUBLIC_URL = 'https://as.acme.example';
const base = { userName: 'A', hasApiKey: true, isLoggedIn: true, allowRegistration: false };

async function render(method: 'npm' | 'docker' | 'windows', props: Record<string, unknown> = {}): Promise<string> {
  const { GetStartedFlow } = await import('../app/get-started/GetStartedFlow');
  nextStates.queue = [method, true];
  return renderToStaticMarkup(createElement(GetStartedFlow, { ...base, ...props }));
}

const CA_NOTE = '<p data-testid="get-started-ca-note" style="font-size:0.8rem;color:var(--text-secondary);margin-bottom:1rem">If your company&#x27;s server uses its own certificate, add <code>--ca-file &lt;path to the certificate file&gt;</code> to the start command.</p>';
const HOSTED_WINDOWS_STEPS = '<ol style="font-size:0.85rem;color:var(--text-secondary);line-height:1.6;padding-left:1.1rem;margin:0 0 1rem"><li>Download the installer from the <a href="https://github.com/suverenai/suveren-gateway/releases/latest" target="_blank" rel="noopener noreferrer">release page</a>.</li><li>Your IT checks and signs it before installing. The <a href="https://github.com/suverenai/suveren-gateway/blob/main/docs/windows-it-guide.md" target="_blank" rel="noopener noreferrer">guide for IT</a> explains how.</li><li>After installing, start “Suveren Gateway” from the Start menu.</li></ol>';

beforeEach(() => {
  nextStates.queue = [];
});

describe('certificate note under the npm command', () => {
  it('hosted twin: no note; the npm command is the old one', async () => {
    const html = await render('npm');
    expect(html).not.toContain('get-started-ca-note');
    expect(html).not.toContain('--ca-file');
    expect(html).toContain('<code>npm install -g @suveren/gateway &amp;&amp; suveren-gateway start --detach</code>');
  });

  it('self-hosted: the approved sentence, right under the npm command', async () => {
    const html = await render('npm', { oneCompany: true, companySite: true, asUrl: PUBLIC_URL });
    expect(html).toContain(`<code>npm install -g @suveren/gateway &amp;&amp; suveren-gateway start --detach --as-url ${PUBLIC_URL}</code>`);
    expect(html).toContain(CA_NOTE);
    expect(html.indexOf(CA_NOTE)).toBeGreaterThan(html.indexOf('--as-url'));
  });

  it('self-hosted: not under the Docker command (decided: not now)', async () => {
    const html = await render('docker', { oneCompany: true, companySite: true, asUrl: PUBLIC_URL });
    expect(html).toContain(`-e SUVEREN_AS_URL=${PUBLIC_URL}`);
    expect(html).not.toContain('get-started-ca-note');
  });
});

describe('Windows installer steps', () => {
  it('hosted twin: exactly the old three steps', async () => {
    const html = await render('windows');
    expect(html).toContain(HOSTED_WINDOWS_STEPS);
    expect(html).not.toContain('config set as-url');
  });

  it('self-hosted: the approved sentence and the as-url command, after the IT step', async () => {
    const html = await render('windows', { oneCompany: true, companySite: true, asUrl: PUBLIC_URL });
    expect(html).toContain('<li data-testid="get-started-windows-as-url">Your IT sets the address of this server when installing.<div');
    expect(html).toContain(`<code>suveren-gateway config set as-url ${PUBLIC_URL}</code>`);
    const it = html.indexOf('guide for IT'), step = html.indexOf('get-started-windows-as-url'), start = html.indexOf('After installing, start');
    expect(it).toBeLessThan(step);
    expect(step).toBeLessThan(start);
  });

  it('the as-url command is quoted like the install commands', async () => {
    const { windowsAsUrlCommand, installCommand } = await import('../app/get-started/install-commands');
    const odd = "https://as.example/a b'c";
    expect(windowsAsUrlCommand(odd)).toBe(`suveren-gateway config set as-url 'https://as.example/a b'\\''c'`);
    expect(installCommand('npm', odd).endsWith(windowsAsUrlCommand(odd).replace('suveren-gateway config set as-url', '--as-url'))).toBe(true);
  });
});
