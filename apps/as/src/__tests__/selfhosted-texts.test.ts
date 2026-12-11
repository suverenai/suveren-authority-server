/**
 * Self-hosted texts that named suveren.ai (approved 2026-12-10), and the install commands on /get-started.
 *
 * Every company-server case has a twin with suveren.ai's settings by name (src/test/modes.ts) that pins the old
 * output exactly: suveren.ai must not change by one byte.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createElement, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { SUVEREN_AI_SETTINGS, companySettings } from '../test/modes';

// The get-started page reads its session cookie through next/headers, which only works inside a request.
// This stand-in hands it the token a test puts here; the session and the user behind it are real rows.
const cookieJar = vi.hoisted(() => ({ token: undefined as string | undefined }));
vi.mock('next/headers', () => ({
  cookies: () => ({
    get: (name: string) => (name === 'hap-session' && cookieJar.token ? { name, value: cookieJar.token } : undefined),
    has: (name: string) => name === 'hap-session' && !!cookieJar.token,
  }),
  headers: () => new Headers(),
}));

const PUBLIC_URL = 'https://as.acme.example';

/** suveren.ai's settings by name (src/test/modes.ts). */
function hosted() {
  for (const [k, v] of Object.entries(SUVEREN_AI_SETTINGS)) vi.stubEnv(k, v);
}
/** A company's server: the defaults. */
function selfHosted() {
  for (const [k, v] of Object.entries(companySettings(PUBLIC_URL, 'Acme GmbH'))) vi.stubEnv(k, v);
}

/** Every element in a tree that a server component returned (props.children followed, nothing rendered). */
function elements(node: ReactNode): ReactElement[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement(node)) return [];
  const props = node.props as { children?: ReactNode };
  return [node, ...elements(props.children)];
}
function propsOf(tree: ReactNode, type: unknown): Record<string, unknown> {
  const found = elements(tree).find((e) => e.type === type);
  if (!found) throw new Error('element not in tree');
  const { ...props } = found.props as Record<string, unknown>;
  return props;
}

beforeEach(() => {
  vi.resetModules();
  cookieJar.token = undefined;
});
afterEach(() => {
  vi.unstubAllEnvs();
});

// ─── Install commands (bug fix: a self-hosted page must point the gateway at itself) ────────────────

const HOSTED_NPM = 'npm install -g @suveren/gateway && suveren-gateway start --detach';
const HOSTED_DOCKER =
  'docker rm -f suveren-gateway 2>/dev/null; docker ps -q --filter publish=7400 --filter publish=7430 | xargs -r docker rm -f; docker pull ghcr.io/suverenai/suveren-gateway:latest && docker run -d --name suveren-gateway -p 127.0.0.1:7400:3000 -p 127.0.0.1:7430:3030 -v $HOME/.suveren:/app/data ghcr.io/suverenai/suveren-gateway';

describe('install commands', () => {
  it('hosted twin: both commands are exactly the ones the page always showed', async () => {
    const { installCommand } = await import('../app/get-started/install-commands');
    expect(installCommand('npm', null)).toBe(HOSTED_NPM);
    expect(installCommand('docker', null)).toBe(HOSTED_DOCKER);
  });

  it('self-hosted: npm passes the gateway flag --as-url with this server\'s address', async () => {
    const { installCommand } = await import('../app/get-started/install-commands');
    expect(installCommand('npm', PUBLIC_URL)).toBe(`${HOSTED_NPM} --as-url ${PUBLIC_URL}`);
  });

  it('self-hosted: Docker sets SUVEREN_AS_URL on the container, before the image name', async () => {
    const { installCommand } = await import('../app/get-started/install-commands');
    expect(installCommand('docker', PUBLIC_URL)).toBe(
      HOSTED_DOCKER.replace(/ ghcr\.io\/suverenai\/suveren-gateway$/, ` -e SUVEREN_AS_URL=${PUBLIC_URL} ghcr.io/suverenai/suveren-gateway`),
    );
  });

  it('an address with shell characters is quoted, never pasted bare', async () => {
    const { installCommand } = await import('../app/get-started/install-commands');
    expect(installCommand('npm', "https://as.example/a b'c")).toBe(`${HOSTED_NPM} --as-url 'https://as.example/a b'\\''c'`);
  });

  it('hosted twin: the get-started page passes no address (the props sent to the browser are unchanged)', async () => {
    hosted();
    const { default: Page } = await import('../app/get-started/page');
    const { GetStartedFlow } = await import('../app/get-started/GetStartedFlow');
    const props = propsOf(await Page({ searchParams: {} }), GetStartedFlow);
    expect('asUrl' in props).toBe(false);
    expect('oneCompany' in props).toBe(false);
    expect('companySite' in props).toBe(false);
  });

  it('self-hosted: the get-started page passes SUVEREN_PUBLIC_URL to the commands', async () => {
    selfHosted();
    const { registerUser } = await import('../lib/users');
    const { createSession } = await import('../lib/session');
    const { user } = await registerUser('Selfhost Texts', `astexts-${Date.now()}@example.com`);
    cookieJar.token = await createSession(user.id);
    const { default: Page } = await import('../app/get-started/page');
    const { GetStartedFlow } = await import('../app/get-started/GetStartedFlow');
    const props = propsOf(await Page({ searchParams: {} }), GetStartedFlow);
    expect(props.asUrl).toBe(PUBLIC_URL);
  });
});

// ─── A4: the link to suveren.ai/it on /get-started ─────────────────────────────────────────────────

describe('get-started: link to Suveren\'s IT page', () => {
  const base = { userName: 'A', hasApiKey: true, isLoggedIn: true, allowRegistration: false };

  it('hosted twin: the link is there, unchanged', async () => {
    const { GetStartedFlow } = await import('../app/get-started/GetStartedFlow');
    const html = renderToStaticMarkup(createElement(GetStartedFlow, base));
    expect(html).toContain('<a class="reg-more" href="https://www.suveren.ai/it">What the Gateway is and what it does →</a>');
  });

  it('self-hosted: no link to suveren.ai/it', async () => {
    const { GetStartedFlow } = await import('../app/get-started/GetStartedFlow');
    const html = renderToStaticMarkup(createElement(GetStartedFlow, { ...base, oneCompany: true, companySite: true, asUrl: PUBLIC_URL }));
    expect(html).not.toContain('suveren.ai/it');
    expect(html).not.toContain('What the Gateway is and what it does');
  });
});

// ─── A1: passkey page intro ─────────────────────────────────────────────────────────────────────────

const HOSTED_INTRO = 'With this passkey you sign in to your suveren.ai dashboard without typing a password. It works as long as the device that approved it stays one of your devices.';
const SELF_HOSTED_INTRO = 'With this passkey you sign in to this dashboard without typing a password. It works as long as the device that approved it stays one of your devices.';

describe('passkey page intro', () => {
  it('hosted twin: the component shows the old sentence', async () => {
    const { PasskeyRegister } = await import('../app/dashboard/passkeys/PasskeyRegister');
    const html = renderToStaticMarkup(createElement(PasskeyRegister));
    expect(html).toContain(`<p class="text-secondary text-sm mb-2">${HOSTED_INTRO}</p>`);
  });

  it('self-hosted: "this dashboard"', async () => {
    const { PasskeyRegister } = await import('../app/dashboard/passkeys/PasskeyRegister');
    const html = renderToStaticMarkup(createElement(PasskeyRegister, { companySite: true }));
    expect(html).toContain(`<p class="text-secondary text-sm mb-2">${SELF_HOSTED_INTRO}</p>`);
    expect(html).not.toContain('suveren.ai');
  });

  it('hosted twin: the page passes no prop to the component', async () => {
    hosted();
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'on');
    const { default: Page } = await import('../app/dashboard/passkeys/page');
    const { PasskeyRegister } = await import('../app/dashboard/passkeys/PasskeyRegister');
    expect(propsOf(await Page(), PasskeyRegister)).toEqual({});
  });

  it('self-hosted: the page tells the component its edition', async () => {
    selfHosted();
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'on');
    const { default: Page } = await import('../app/dashboard/passkeys/page');
    const { PasskeyRegister } = await import('../app/dashboard/passkeys/PasskeyRegister');
    expect(propsOf(await Page(), PasskeyRegister)).toEqual({ companySite: true });
  });
});

// ─── A2: the CROSS_SITE refusal ─────────────────────────────────────────────────────────────────────

async function crossSiteMessages(): Promise<string[]> {
  const { refuseCrossSite } = await import('../lib/device-keys/enrolment');
  const out: string[] = [];
  const cases: Record<string, string>[] = [{ 'sec-fetch-site': 'cross-site' }, { origin: 'https://evil.example' }];
  for (const headers of cases) {
    try {
      refuseCrossSite(new NextRequest('http://localhost/api/passkeys/register/options', { method: 'POST', headers }));
      out.push('(not refused)');
    } catch (e) {
      expect((e as { code?: string }).code).toBe('CROSS_SITE');
      expect((e as { status?: number }).status).toBe(403);
      out.push((e as Error).message);
    }
  }
  return out;
}

describe('CROSS_SITE refusal text', () => {
  it('hosted twin: both refusals keep the old text', async () => {
    hosted();
    expect(await crossSiteMessages()).toEqual(['this must be sent from suveren.ai itself', 'this must be sent from suveren.ai itself']);
  });

  it('self-hosted: names the configured public address and the administrator', async () => {
    selfHosted();
    const text = `Request refused. Open this page at ${PUBLIC_URL} and try again. If it happens again, contact your administrator.`;
    expect(await crossSiteMessages()).toEqual([text, text]);
  });
});

// ─── A3: the share popup's brand line (props only here; the rendered line: selfhosted-share-brand.test.ts) ─

describe('nav: share button edition', () => {
  const base = { hasSession: false, firstName: null, brand: 'Suveren' };

  it('hosted twin: the share button gets no props', async () => {
    const { NavView } = await import('../shared/components/NavView');
    const { ShareButton } = await import('../shared/components/ShareButton');
    expect(propsOf(NavView(base), ShareButton)).toEqual({});
  });

  it('self-hosted: the share button is told its edition', async () => {
    const { NavView } = await import('../shared/components/NavView');
    const { ShareButton } = await import('../shared/components/ShareButton');
    expect(propsOf(NavView({ ...base, companySite: true }), ShareButton)).toEqual({ companySite: true });
  });
});

// ─── A5: default page metadata ──────────────────────────────────────────────────────────────────────

describe('root layout metadata', () => {
  it('hosted twin: exactly the old metadata', async () => {
    hosted();
    const { generateMetadata } = await import('../app/layout');
    const TITLE = 'Suveren - Let your people delegate their routine to AI';
    const DESCRIPTION = 'Less routine, more time for the work customers pay for. Only what your people authorise reaches your systems; a coach makes sure they delegate.';
    expect(generateMetadata()).toEqual({
      metadataBase: new URL('https://www.suveren.ai'),
      title: TITLE,
      description: DESCRIPTION,
      applicationName: 'Suveren',
      openGraph: {
        type: 'website', siteName: 'Suveren', locale: 'en_US', url: 'https://www.suveren.ai',
        title: TITLE, description: DESCRIPTION, images: ['https://www.suveren.ai/opengraph-image.png'],
      },
      twitter: { card: 'summary_large_image', title: TITLE, description: DESCRIPTION, images: ['https://www.suveren.ai/opengraph-image.png'] },
    });
  });

  it('self-hosted: "Suveren - Authority Server", no description anywhere', async () => {
    selfHosted();
    const { generateMetadata } = await import('../app/layout');
    const m = generateMetadata();
    expect(m.title).toBe('Suveren - Authority Server');
    expect(m.openGraph?.title).toBe('Suveren - Authority Server');
    expect(m.twitter?.title).toBe('Suveren - Authority Server');
    expect(JSON.stringify(m)).not.toMatch(/description/);
    expect(m.openGraph?.url).toBe(PUBLIC_URL);
  });
});

// ─── A6: Brevo sender name ──────────────────────────────────────────────────────────────────────────

async function brevoSender(): Promise<{ email: string; name: string }> {
  const { BrevoProvider } = await import('../lib/email/brevo');
  let sent: { sender: { email: string; name: string } } | undefined;
  vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
    sent = JSON.parse(init.body);
    return new Response(JSON.stringify({ messageId: 'm1' }), { status: 200 });
  });
  try {
    await new BrevoProvider().send({ to: { email: 'a@example.com', name: 'A' }, subject: 's', htmlContent: '<p>x</p>' });
  } finally {
    vi.unstubAllGlobals();
  }
  return sent!.sender;
}

describe('Brevo sender name', () => {
  beforeEach(() => {
    vi.stubEnv('BREVO_API_KEY', 'test-key');
    vi.stubEnv('BREVO_SENDER_EMAIL', 'noreply@acme.example');
  });

  it('suveren.ai twin: "Suveren", which its settings name (BREVO_SENDER_NAME)', async () => {
    hosted();
    expect((await brevoSender()).name).toBe('Suveren');
  });

  it('without BREVO_SENDER_NAME the sender is the issuer name, in both company modes', async () => {
    for (const multi of ['on', '']) {
      vi.resetModules();
      selfHosted();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      delete process.env.BREVO_SENDER_NAME;
      expect((await brevoSender()).name).toBe('Acme GmbH');
    }
  });

  it('hosted twin: an explicit BREVO_SENDER_NAME wins', async () => {
    hosted();
    vi.stubEnv('BREVO_SENDER_NAME', 'Explicit');
    expect((await brevoSender()).name).toBe('Explicit');
  });

  it('self-hosted: the issuer name by default', async () => {
    selfHosted();
    delete process.env.BREVO_SENDER_NAME;
    expect(await brevoSender()).toEqual({ email: 'noreply@acme.example', name: 'Acme GmbH' });
  });

  it('self-hosted: an explicit BREVO_SENDER_NAME still wins', async () => {
    selfHosted();
    vi.stubEnv('BREVO_SENDER_NAME', 'Explicit');
    expect((await brevoSender()).name).toBe('Explicit');
  });
});

// ─── A7: "key already generated" note ───────────────────────────────────────────────────────────────

describe('API key already generated', () => {
  it('hosted twin: the old text, unchanged', async () => {
    const { ApiKeyReveal } = await import('../components/ApiKeyReveal');
    const html = renderToStaticMarkup(createElement(ApiKeyReveal, { hasKey: true }));
    expect(html).toContain('>API key already generated. Key rotation is an enterprise feature — if you&#x27;ve lost your key, contact us at service@suveren.ai.</div>');
  });

  it('self-hosted: the approved administrator text', async () => {
    const { ApiKeyReveal } = await import('../components/ApiKeyReveal');
    const html = renderToStaticMarkup(createElement(ApiKeyReveal, { hasKey: true, contactAdmin: true }));
    expect(html).toContain('>API key already generated. Key rotation is not available here. Contact your administrator if you have lost your key.</div>');
    expect(html).not.toContain('enterprise');
  });
});
