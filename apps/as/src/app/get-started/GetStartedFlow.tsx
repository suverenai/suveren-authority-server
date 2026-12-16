'use client';

import { useState } from 'react';
import { ApiKeyReveal } from '@/components/ApiKeyReveal';
import { RegisterPanel } from '../register/RegisterPanel';
import { t } from '@/shared/i18n';
import { InstallPlatforms, itPageUrl, IT_SETUP_URL, GATEWAY_RELEASES_URL, type InstallMethod } from '@/shared/components/RegisterDoors';
import { installCommand, windowsAsUrlCommand } from './install-commands';

/** The two command-line ways (the Windows installer has no command or prerequisite). */
type DevMethod = Exclude<InstallMethod, 'windows'>;

const WINDOWS_IT_GUIDE_URL = 'https://github.com/suverenai/suveren-gateway/blob/main/docs/windows-it-guide.md';

const VERSION_CHECK: Record<DevMethod, string> = {
  npm: 'node --version',
  docker: 'docker --version',
};
const VERSION_CHECK_HINT: Record<DevMethod, string> = {
  npm: "Need v20.0.0 or higher.",
  docker: "If it prints a version and Docker Desktop is open, you're good.",
};
const PREREQ_QUESTION: Record<DevMethod, string> = {
  npm: 'Do you have Node 22 or newer?',
  docker: 'Do you have Docker Desktop installed and running?',
};
const READY_LABEL: Record<DevMethod, string> = {
  npm: 'Node is ready',
  docker: 'Docker is ready',
};
const OPEN_URL: Record<InstallMethod, string> = {
  // The Windows installer runs the same CLI on its default port.
  windows: 'http://localhost:3400',
  npm: 'http://localhost:3400',
  docker: 'http://localhost:7400',
};
const INSTALL_LINK: Record<DevMethod, { label: string; url: string }> = {
  npm: { label: 'Install Node 22 or newer', url: 'https://nodejs.org/' },
  // Docker download is OS-specific — overridden at render time.
  docker: { label: 'Install Docker Desktop', url: 'https://docs.docker.com/desktop/setup/install/mac-install/' },
};

const DOCKER_DOWNLOAD: Record<string, { label: string; url: string }> = {
  mac: { label: 'Download for Mac', url: 'https://docs.docker.com/desktop/setup/install/mac-install/' },
  windows: { label: 'Download for Windows', url: 'https://docs.docker.com/desktop/setup/install/windows-install/' },
  linux: { label: 'Download for Linux', url: 'https://docs.docker.com/desktop/setup/install/linux/' },
};

function getOS(): string {
  if (typeof navigator === 'undefined') return 'mac';
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('win')) return 'windows';
  if (ua.includes('linux')) return 'linux';
  return 'mac';
}

const FAQ = [
  {
    q: '"port is already allocated"',
    a: 'Another service is using the gateway port. Stop it first, or override the ports via SUVEREN_CP_PORT / SUVEREN_MCP_PORT (npm) or -p host:container (Docker).',
  },
  {
    q: 'The command runs but nothing happens',
    a: 'The gateway starts in the background. Check it\'s running with: suveren-gateway status (npm) or docker ps (Docker).',
  },
  {
    q: 'The page doesn\'t load',
    a: 'The gateway may still be starting — wait 10 seconds and refresh.',
  },
];

interface Props {
  userName: string | null;
  hasApiKey: boolean;
  registrationForm?: React.ReactNode;
  isLoggedIn: boolean;
  allowRegistration: boolean;
  /**
   * One company (SUVEREN_MULTI_COMPANY off): this component is only ever reached logged-in there (the page-level
   * redirect handles logged-out visitors) — default false keeps every multi-company caller byte-identical. It
   * changes the Step 1 heading, which otherwise literally says "Register for a demo" even though the person never
   * registered through this flow, and the API key step's "contact your administrator".
   */
  oneCompany?: boolean;
  /** A company's server, not Suveren's product site: the link to Suveren's IT page in Step 2 is not shown. */
  companySite?: boolean;
  /**
   * Device keys on: no API key is shown or created; the gateway connects with the person's email
   * (Connect). Default false keeps every existing caller byte-identical.
   */
  connectFlow?: boolean;
  /** The signed-in person's email, named in the Connect step. */
  userEmail?: string | null;
  /**
   * Self-hosted: this Authority Server's public address (SITE_URL), put into the install commands so the gateway
   * connects here and not to suveren.ai. Default null keeps the hosted commands byte-identical.
   */
  asUrl?: string | null;
}

function StepNumber({ number, state }: { number: number; state: 'active' | 'completed' | 'locked' }) {
  return (
    <div
      className={state === 'active' ? 'gs-step-number gs-step-pulse' : 'gs-step-number'}
      style={{
        width: '2rem',
        height: '2rem',
        borderRadius: '50%',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontSize: '0.85rem',
        fontWeight: 700,
        flexShrink: 0,
        background:
          state === 'locked' ? 'var(--border)' : 'var(--btn-primary-bg)',
        color:
          state === 'locked' ? 'var(--text-tertiary)' : 'var(--btn-primary-fg)',
      }}
    >
      {state === 'completed' ? '\u2713' : number}
    </div>
  );
}

export function GetStartedFlow({ userName, hasApiKey, registrationForm, isLoggedIn, allowRegistration, oneCompany = false, companySite = false, connectFlow = false, userEmail = null, asUrl = null }: Props) {
  // Step 2: which install method the user picked + whether they've
  // confirmed its prerequisite is in place.
  const [installMethod, setInstallMethod] = useState<InstallMethod | null>(null);
  const [prereqReady, setPrereqReady] = useState(false);
  const [showPrereqHelp, setShowPrereqHelp] = useState(false);
  // Step 3: the user has confirmed the gateway is up and reachable.
  const [gatewayConfirmed, setGatewayConfirmed] = useState(false);
  const [showFaq, setShowFaq] = useState(false);
  // Step 1
  const [keyConfirmed, setKeyConfirmed] = useState(hasApiKey || connectFlow);
  // Tiny "copied" flash on the install-command Copy button.
  const [copied, setCopied] = useState(false);

  const step1Done = isLoggedIn && keyConfirmed;
  const step2Done = step1Done && installMethod !== null && (installMethod === 'windows' || prereqReady);
  const step3Done = step2Done && gatewayConfirmed;

  /** Switching method resets the prereq + help state so the user sees a
   *  clean Yes/No for the new method (Windows has none). */
  const pickMethod = (m: InstallMethod) => {
    if (m === installMethod) return;
    setInstallMethod(m);
    setPrereqReady(false);
    setShowPrereqHelp(false);
  };

  const dockerOs = getOS();
  const dockerDownload = DOCKER_DOWNLOAD[dockerOs] ?? DOCKER_DOWNLOAD.mac;

  return (
    <div className="register-split">
      {/* LEFT: Step 1 — Create Account */}
      <div className="register-split-left" style={{ alignItems: 'center', padding: '3rem 2rem' }}>
        {isLoggedIn ? (
          <div style={{ width: '100%', maxWidth: '24rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1.5rem' }}>
              <StepNumber number={1} state={keyConfirmed ? 'completed' : 'active'} />
              <h2 style={{ fontSize: '1.5rem', fontWeight: 700, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>
                {oneCompany ? 'Your account' : 'Register for a demo'}
              </h2>
            </div>
            {userName && (
              <p style={{ fontSize: '0.9rem', marginBottom: '1rem', color: 'var(--text-secondary)' }}>
                Signed in as <strong>{userName}</strong>{connectFlow && userEmail ? <> ({userEmail})</> : null}
              </p>
            )}
            {connectFlow ? (
              // Wording approved 2026-11-27 (text 1, option A).
              <p data-testid="get-started-ready" style={{ fontSize: '0.9rem', lineHeight: 1.55, color: 'var(--text-secondary)' }}>
                Your account is ready. Install the gateway on the computer where your AI works, then connect it with this email address.
              </p>
            ) : (
              <ApiKeyReveal hasKey={hasApiKey} contactAdmin={oneCompany} onConfirmed={() => setKeyConfirmed(true)} />
            )}
          </div>
        ) : (
          <RegisterPanel
            badge={<StepNumber number={1} state="active" />}
            heading={t('reg.h_ai', 'en')}
            description={t('reg.sub_ai', 'en')}
            footText="Already have an account?"
            signInText="Sign in"
            registrationForm={registrationForm}
          />
        )}
      </div>

      {/* RIGHT: Steps 2 & 3 */}
      <div className="register-split-right">
        <div style={{ width: '100%', maxWidth: '28rem' }}>

          {/* Step 2: Install the Gateway (pick a platform) */}
          <div style={{ marginBottom: '2.5rem', pointerEvents: step1Done ? 'auto' : 'none', opacity: step1Done ? 1 : 0.45, transition: 'opacity 0.3s' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1rem' }}>
              <StepNumber number={2} state={step2Done ? 'completed' : step1Done ? 'active' : 'locked'} />
              <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: 'var(--text-primary)' }}>Install the Gateway</h2>
            </div>
            <div style={{ paddingLeft: '2.75rem' }}>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.55, marginBottom: 0 }}>
                One installer puts the Gateway on the computer where your AI works.
              </p>
              {/* A company's own server: its IT has already set it up, so the pointer to the IT setup is not shown. */}
              {!companySite && (
                <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.55, marginTop: '0.5rem', marginBottom: 0 }}>
                  {t('reg.it_setup_pre', 'en')}<a href={IT_SETUP_URL}>{t('reg.it_setup_link', 'en')}</a>{t('reg.it_setup_post', 'en')}
                </p>
              )}
              {/* Suveren's own IT page describes the hosted offer; a company's own server does not link to it. */}
              {!companySite && <a className="reg-more" href={itPageUrl('en')}>What the Gateway is and what it does →</a>}

              {/* The wrapper above already dims and blocks this step until step 1 is done. */}
              <div style={{ marginBottom: '1rem' }}>
                <InstallPlatforms lang="en" locked={false} selected={installMethod} onPick={pickMethod} />
              </div>

              {installMethod && installMethod !== 'windows' && !prereqReady && (
                <>
                  <p style={{ fontSize: '0.85rem', color: 'var(--text-primary)', fontWeight: 600, marginBottom: '0.625rem' }}>
                    {PREREQ_QUESTION[installMethod]}
                  </p>

                  <p style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', margin: '0 0 0.4rem 0' }}>
                    Check in your {getOS() === 'windows' ? 'PowerShell' : 'Terminal'}:
                  </p>
                  <div className="cmd-hint-row">
                    <pre className="cmd-hint">{VERSION_CHECK[installMethod]}</pre>
                    <button
                      type="button"
                      className="cmd-hint-copy"
                      onClick={() => navigator.clipboard.writeText(VERSION_CHECK[installMethod])}
                    >
                      Copy
                    </button>
                  </div>
                  <p style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', margin: '0 0 0.875rem 0' }}>
                    {VERSION_CHECK_HINT[installMethod]}
                  </p>

                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <button
                      type="button"
                      className="choice-btn"
                      style={{ flex: 1 }}
                      onClick={() => { setPrereqReady(true); setShowPrereqHelp(false); }}
                    >
                      <span className="choice-bullet" aria-hidden="true" />
                      <span>{installMethod === 'docker' ? "Yes, it's running" : "Yes, it's installed"}</span>
                    </button>
                    <button
                      type="button"
                      className={`choice-btn${showPrereqHelp ? ' is-selected' : ''}`}
                      style={{ flex: 1 }}
                      onClick={() => setShowPrereqHelp(!showPrereqHelp)}
                    >
                      <span className="choice-bullet" aria-hidden="true" />
                      <span>No / Not sure</span>
                    </button>
                  </div>

                  {showPrereqHelp && (
                    <div className="prereq-help">
                      {installMethod === 'npm' ? (
                        <>
                          <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.55, marginBottom: '0.75rem' }}>
                            If <code>node --version</code> printed nothing or v21 or older, install Node 22 or newer, then come back.
                          </p>
                          <a
                            href={INSTALL_LINK.npm.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-primary"
                            style={{ width: '100%', justifyContent: 'center', textDecoration: 'none', marginBottom: '0.75rem' }}
                          >
                            {INSTALL_LINK.npm.label}
                          </a>
                        </>
                      ) : (
                        <>
                          <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.55, marginBottom: '0.75rem' }}>
                            Docker Desktop is a free app. Download, install, and start it before continuing.
                          </p>
                          <a
                            href={dockerDownload.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-primary"
                            style={{ width: '100%', justifyContent: 'center', textDecoration: 'none', marginBottom: '0.75rem' }}
                          >
                            {dockerDownload.label}
                          </a>
                          <div style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)', marginBottom: '0.75rem' }}>
                            Other platforms:{' '}
                            {Object.entries(DOCKER_DOWNLOAD)
                              .filter(([k]) => k !== dockerOs)
                              .map(([key, val], i, arr) => (
                                <span key={key}>
                                  <a href={val.url} target="_blank" rel="noopener noreferrer">
                                    {val.label.replace('Download for ', '')}
                                  </a>
                                  {i < arr.length - 1 ? ' \u00b7 ' : ''}
                                </span>
                              ))}
                          </div>
                        </>
                      )}
                      <button
                        type="button"
                        className="choice-btn"
                        style={{ width: '100%' }}
                        onClick={() => { setPrereqReady(true); setShowPrereqHelp(false); }}
                      >
                        <span className="choice-bullet" aria-hidden="true" />
                        <span>I&apos;ve installed it</span>
                      </button>
                    </div>
                  )}
                </>
              )}

              {prereqReady && installMethod && installMethod !== 'windows' && (
                <div className="prereq-ok">{READY_LABEL[installMethod]}</div>
              )}
            </div>
          </div>

          {/* Step 3: Start the Gateway */}
          <div style={{ pointerEvents: step2Done ? 'auto' : 'none', opacity: step2Done ? 1 : 0.45, transition: 'opacity 0.3s' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1rem' }}>
              <StepNumber number={3} state={step3Done ? 'completed' : step2Done ? 'active' : 'locked'} />
              <h2 style={{ fontSize: '1.15rem', fontWeight: 700, color: 'var(--text-primary)' }}>Start the Gateway</h2>
            </div>
            <div style={{ paddingLeft: '2.75rem' }}>
              <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.55, marginBottom: '1rem' }}>
                This installs a local checkpoint between your AI agents and external services. Nothing executes without your authorization.
              </p>

              {step2Done && installMethod && installMethod !== 'windows' && (
                <>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>
                    Paste this into your {getOS() === 'windows' ? 'PowerShell' : 'Terminal'}:
                  </p>

                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'stretch', marginBottom: '1rem' }}>
                    <pre style={{ flex: 1, marginBottom: 0 }}>
                      <code>{installCommand(installMethod, asUrl)}</code>
                    </pre>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => { navigator.clipboard.writeText(installCommand(installMethod, asUrl)); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
                      style={{ borderRadius: '0 var(--radius) var(--radius) 0', alignSelf: 'stretch', padding: '0 1rem', whiteSpace: 'nowrap' }}
                    >
                      {copied ? 'Copied!' : 'Copy'}
                    </button>
                  </div>
                  {/* Self-hosted only (approved 2026-12-10): a company server with its own certificate authority. */}
                  {asUrl && installMethod === 'npm' && (
                    <p data-testid="get-started-ca-note" style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
                      If your company&apos;s server uses its own certificate, add <code>--ca-file &lt;path to the certificate file&gt;</code> to the start command.
                    </p>
                  )}
                </>
              )}

              {step2Done && installMethod === 'windows' && (
                <ol style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.6, paddingLeft: '1.1rem', margin: '0 0 1rem' }}>
                  <li>
                    Download the installer from the{' '}
                    <a href={GATEWAY_RELEASES_URL} target="_blank" rel="noopener noreferrer">release page</a>.
                  </li>
                  <li>
                    Your IT checks and signs it before installing. The{' '}
                    <a href={WINDOWS_IT_GUIDE_URL} target="_blank" rel="noopener noreferrer">guide for IT</a> explains how.
                  </li>
                  {/* Self-hosted only (approved 2026-12-10): the installer's default address is suveren.ai. */}
                  {asUrl && (
                    <li data-testid="get-started-windows-as-url">
                      Your IT sets the address of this server when installing.
                      <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'stretch', margin: '0.5rem 0' }}>
                        <pre style={{ flex: 1, marginBottom: 0 }}>
                          <code>{windowsAsUrlCommand(asUrl)}</code>
                        </pre>
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => { navigator.clipboard.writeText(windowsAsUrlCommand(asUrl)); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
                          style={{ borderRadius: '0 var(--radius) var(--radius) 0', alignSelf: 'stretch', padding: '0 1rem', whiteSpace: 'nowrap' }}
                        >
                          {copied ? 'Copied!' : 'Copy'}
                        </button>
                      </div>
                    </li>
                  )}
                  <li>After installing, start “Suveren Gateway” from the Start menu.</li>
                </ol>
              )}

              {!step2Done ? null : !gatewayConfirmed ? (
                <>
                  <div style={{ display: 'flex', gap: '0.75rem' }}>
                    <button
                      className="btn btn-secondary"
                      style={{ justifyContent: 'center' }}
                      onClick={() => setShowFaq(!showFaq)}
                    >
                      {showFaq ? 'Hide' : 'Having trouble?'}
                    </button>
                    <button
                      className="btn btn-primary"
                      style={{ flex: 1, justifyContent: 'center' }}
                      onClick={() => { setGatewayConfirmed(true); setShowFaq(false); }}
                    >
                      Suveren is running
                    </button>
                  </div>

                  {showFaq && (
                    <div style={{ marginTop: '1.25rem', borderTop: '1px solid var(--border)', paddingTop: '1.25rem' }}>
                      <h3 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '1rem' }}>Troubleshooting</h3>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        {FAQ.map((item, i) => (
                          <div key={i}>
                            <div style={{ fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.25rem', fontFamily: 'ui-monospace, monospace' }}>
                              {item.q}
                            </div>
                            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', lineHeight: 1.55 }}>
                              {item.a}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div
                  style={{
                    background: 'var(--accent-subtle)',
                    border: '1px solid var(--accent)',
                    borderRadius: 'var(--radius)',
                    padding: '1.25rem',
                  }}
                >
                  <p style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '0.75rem', color: 'var(--text-primary)' }}>
                    {connectFlow ? (
                      // Wording approved 2026-11-27 (text 2, option A).
                      <>Open Suveren and click Connect. Enter the email you registered with{userEmail ? <>: <strong>{userEmail}</strong></> : '.'}</>
                    ) : 'Open Suveren and enter your API key:'}
                  </p>
                  <a
                    href={installMethod ? OPEN_URL[installMethod] : OPEN_URL.docker}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-primary"
                    style={{
                      width: '100%',
                      justifyContent: 'center',
                      padding: '0.75rem',
                      textDecoration: 'none',
                      marginBottom: '0.75rem',
                    }}
                  >
                    Open Suveren
                  </a>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', lineHeight: 1.5, textAlign: 'center' }}>
                    If the page doesn&apos;t load, wait a few seconds and try again.
                  </p>
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', lineHeight: 1.5, textAlign: 'center', marginTop: '0.75rem' }}>
                    Want to use Suveren with your team? <a href="/dashboard/groups">Create a team</a> from your dashboard.
                  </p>
                </div>
              )}
            </div>
          </div>

        </div>
      </div>
    </div>
  );
}
