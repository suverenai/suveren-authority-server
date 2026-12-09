'use strict';
/**
 * The phone approval app's static server (self-hosted edition; docs/architecture.md, "Self-hosted image").
 *
 * Plain Node, no dependencies, not part of the Next build and not used on Vercel. It serves the built
 * `apps/approve` of the Suveren gateway (copied into the image at build time) on its own port, so the app
 * has its own origin (approve.<company> -> this port, as.<company> -> the Authority Server).
 *
 * Rules: GET and HEAD only; a path is resolved inside the app directory and nothing outside it is ever
 * read; a path without a file falls back to index.html (the app routes in the browser); index.html and
 * sw.js are never cached, hashed files under /assets are cached for good; the AS address is written into
 * `<meta name="suveren-as-url" content="">` once, when the server starts.
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const META_TAG = /<meta\b[^>]*\bname=["']suveren-as-url["'][^>]*>/i;

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

function escapeAttr(s) {
  return String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** The live CSP of app.suveren.ai with this server's AS origin. */
function contentSecurityPolicy(asOrigin) {
  return [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    `connect-src 'self' ${asOrigin}`,
    "manifest-src 'self'",
    "worker-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** Writes `asUrl` into the meta tag. Returns the html and whether a tag was there to fill. */
function fillMeta(html, asUrl) {
  if (!META_TAG.test(html)) return { html, filled: false };
  return { html: html.replace(META_TAG, `<meta name="suveren-as-url" content="${escapeAttr(asUrl)}" />`), filled: true };
}

/**
 * @param {{ dir: string, asUrl: string }} opts  dir: the built app; asUrl: the Authority Server's public address.
 * @returns {{ server: import('node:http').Server, metaFilled: boolean }}
 */
function createAppServer({ dir, asUrl }) {
  const root = fs.realpathSync(path.resolve(dir));
  const asOrigin = new URL(asUrl).origin;
  const indexRaw = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const { html, filled } = fillMeta(indexRaw, asOrigin);
  const indexBuf = Buffer.from(html, 'utf8');
  const csp = contentSecurityPolicy(asOrigin);

  const baseHeaders = {
    'Content-Security-Policy': csp,
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  };

  function send(res, req, status, headers, body) {
    res.writeHead(status, { ...baseHeaders, ...headers, 'Content-Length': body.length });
    res.end(req.method === 'HEAD' ? undefined : body);
  }

  function sendIndex(req, res) {
    send(res, req, 200, { 'Content-Type': TYPES['.html'], 'Cache-Control': 'no-cache' }, indexBuf);
  }

  const server = http.createServer((req, res) => {
    try {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        send(res, req, 405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' }, Buffer.from('Method Not Allowed'));
        return;
      }
      let pathname;
      try {
        pathname = decodeURIComponent(new URL(req.url || '/', 'http://app.invalid').pathname);
      } catch {
        send(res, req, 400, { 'Content-Type': 'text/plain; charset=utf-8' }, Buffer.from('Bad Request'));
        return;
      }
      if (pathname.includes('\0')) {
        send(res, req, 400, { 'Content-Type': 'text/plain; charset=utf-8' }, Buffer.from('Bad Request'));
        return;
      }
      if (pathname === '/' || pathname === '/index.html') return sendIndex(req, res);

      // Resolve inside the root only; a symlink out of it is refused too (realpath).
      const candidate = path.resolve(root, '.' + path.sep + pathname);
      let real = null;
      if (candidate === root || candidate.startsWith(root + path.sep)) {
        try {
          const r = fs.realpathSync(candidate);
          if ((r.startsWith(root + path.sep)) && fs.statSync(r).isFile()) real = r;
        } catch { /* no such file */ }
      }
      if (!real) {
        // A missing file under /assets is a real 404 (never an HTML page in place of a script); other paths are app routes.
        if (pathname.startsWith('/assets/') || path.extname(pathname) !== '') {
          send(res, req, 404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-cache' }, Buffer.from('Not Found'));
          return;
        }
        return sendIndex(req, res);
      }
      const body = fs.readFileSync(real);
      const rel = path.relative(root, real).split(path.sep).join('/');
      const cache = rel.startsWith('assets/') ? 'public, max-age=31536000, immutable' : 'no-cache';
      send(res, req, 200, { 'Content-Type': TYPES[path.extname(real).toLowerCase()] || 'application/octet-stream', 'Cache-Control': cache }, body);
    } catch {
      if (!res.headersSent) send(res, req, 500, { 'Content-Type': 'text/plain; charset=utf-8' }, Buffer.from('Internal Server Error'));
      else res.destroy();
    }
  });
  return { server, metaFilled: filled };
}

module.exports = { createAppServer, contentSecurityPolicy, fillMeta };
