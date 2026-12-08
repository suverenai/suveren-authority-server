/**
 * The frame of the person-facing device-key pages (/connect, /connect/signin, /recover, /recover/link).
 *
 * Why route handlers and not React pages: each page is a few lines of static HTML. A React page would
 * ship Next's own scripts and need a script-src that allows them; here the whole page is one document
 * whose only script (Connect only) is pinned by its SHA-256 in the CSP. Recovery pages have NO script.
 *
 * Every response: never cached, never framed, no Referer sent, no third party (default-src 'none'),
 * the form may post only to this site and to the gateway's own loopback address (the redirect that
 * hands the code to the gateway).
 *
 * The look is the suveren.ai look (packages/shared/src/globals.css tokens: near-monochrome, Inter,
 * inverse primary button, light and dark), copied here as a small hashed style sheet.
 */
import { createHash } from 'crypto';
import { NextResponse } from 'next/server';

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

export const PAGE_CSS = `
@font-face{font-family:Inter;font-weight:400;font-display:swap;src:url(/fonts/Inter-Regular.woff2) format("woff2")}
@font-face{font-family:Inter;font-weight:600;font-display:swap;src:url(/fonts/Inter-SemiBold.woff2) format("woff2")}
@font-face{font-family:Inter;font-weight:700;font-display:swap;src:url(/fonts/Inter-Bold.woff2) format("woff2")}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--fg:#111;--bg:#fafafa;--card:#fff;--input:#fff;--border:#e5e5e5;--muted:#888;--danger:#dc2626;--danger-bg:#fef2f2;--ok:#16a34a;--ok-bg:#f0fdf4;--btn:#111;--btn-fg:#fff;--btn-hover:#000}
@media (prefers-color-scheme:dark){:root{--fg:#fff;--bg:#0a0a0a;--card:#1a1a1a;--input:#141414;--border:#2a2a2a;--danger-bg:#2a0a0a;--ok-bg:#0a2a0a;--btn:#fff;--btn-fg:#000;--btn-hover:#e5e5e5}}
html{font-size:17px}
body{font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg);line-height:1.5;min-height:100vh}
.wrap{max-width:32rem;margin:0 auto;padding:1.25rem 1rem 3rem}
.brand{font-weight:700;letter-spacing:-.02em;font-size:1.1rem;margin-bottom:2rem}
h1{font-size:1.75rem;font-weight:700;line-height:1.15;letter-spacing:-.03em;margin-bottom:1rem}
p,ul,form{margin-bottom:1rem}
ul{padding-left:1.25rem}
.card{background:var(--card);border:1px solid var(--border);border-radius:.5rem;padding:1.5rem}
.hint{font-size:.875rem}
label{display:block;font-size:.875rem;font-weight:600;margin-bottom:.375rem}
input[type=text],input[type=email]{width:100%;padding:.6rem .75rem;font:inherit;background:var(--input);color:var(--fg);border:1px solid var(--border);border-radius:.25rem}
input:focus-visible,button:focus-visible{outline:2px solid var(--fg);outline-offset:2px}
.field{margin-bottom:1rem}
button{font:inherit;font-weight:600;padding:.6rem 1.2rem;border-radius:.25rem;border:1px solid var(--btn);background:var(--btn);color:var(--btn-fg);cursor:pointer}
button:hover{background:var(--btn-hover)}
button:disabled{opacity:.45;cursor:not-allowed}
.code{font-size:2rem;letter-spacing:.3rem;font-weight:700;font-variant-numeric:tabular-nums}
.warn{border-left:3px solid var(--fg);padding-left:.75rem;font-weight:600}
.err{background:var(--danger-bg);border:1px solid var(--danger);border-radius:.25rem;padding:.6rem .75rem;margin-bottom:1rem}
.ok{background:var(--ok-bg);border:1px solid var(--ok);border-radius:.25rem;padding:.6rem .75rem;margin-bottom:1rem}
[hidden]{display:none!important}
@media (max-width:30rem){html{font-size:16px}.card{padding:1.1rem}}
`;

/** CSP source for an inline block: its SHA-256, so no 'unsafe-inline' is needed. */
export function cspHash(text: string): string {
  return `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;
}

export interface ShellOptions {
  status?: number;
  /** Tab title: `Suveren - <tagline>`. Not shown in the body. */
  tab: string;
  /** The inline script, if any (Connect). Pinned in the CSP by its hash. */
  script?: string;
  refreshSeconds?: number;
  headers?: Record<string, string>;
}

/** The headers every device-key page sends. Exported so a test can pin them. */
export function pageHeaders(script?: string): Record<string, string> {
  const csp = [
    "default-src 'none'",
    `script-src ${script ? cspHash(script) : "'none'"}`,
    `style-src ${cspHash(PAGE_CSS)}`,
    "font-src 'self'",
    script ? "connect-src 'self'" : "connect-src 'none'",
    // The form may leave for this site and, through the redirect, for the gateway's loopback address.
    "form-action 'self' http://127.0.0.1:*",
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ].join('; ');
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    // `same-origin`, not `no-referrer`: no referrer ever leaves this site (the token in a link's address never reaches another
    // site), and a form posted to this site carries its real Origin. Under `no-referrer` a browser sends `Origin: null` on the
    // page's own POST, which refuseCrossSite (enrolment.ts) refuses: no recovery link or Connect form could be confirmed in a
    // browser (found by the phone suite's real Chromium, run 44716715605).
    'Referrer-Policy': 'same-origin',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': csp,
  };
}

/** `inner` is trusted HTML the caller built with escapeHtml; the tab title is escaped here. */
export function shell(inner: string, opts: ShellOptions): NextResponse {
  const refresh = opts.refreshSeconds ? `<meta http-equiv="refresh" content="${Math.floor(opts.refreshSeconds)}">` : '';
  const script = opts.script ? `<script>${opts.script}</script>` : '';
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex">
<meta name="referrer" content="same-origin"><meta name="viewport" content="width=device-width, initial-scale=1">${refresh}<title>Suveren - ${escapeHtml(opts.tab)}</title>
<style>${PAGE_CSS}</style></head>
<body><div class="wrap"><div class="brand">Suveren</div>${inner}</div>${script}</body></html>`;
  return new NextResponse(html, { status: opts.status ?? 200, headers: { ...pageHeaders(opts.script), ...(opts.headers ?? {}) } });
}
