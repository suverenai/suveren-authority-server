/**
 * The phone app's static server (apps/as/app-server.js): real files in a temp directory, real HTTP requests,
 * no mocks. Traversal requests are sent raw over a socket so nothing normalises the path on the way.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createAppServer, contentSecurityPolicy } = require('../../app-server.js') as {
  createAppServer: (o: { dir: string; asUrl: string }) => { server: Server; metaFilled: boolean };
  contentSecurityPolicy: (origin: string) => string;
};

const AS = 'https://as.firma.test';
const SECRET = 'TOP-SECRET-OUTSIDE-DIST';

let tmp: string;
let dist: string;
let server: Server;
let port: number;

function raw(requestPath: string, method = 'GET'): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(`${method} ${requestPath} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`));
    let data = '';
    s.on('data', (c) => (data += c));
    s.on('error', reject);
    s.on('close', () => {
      const [head, ...rest] = data.split('\r\n\r\n');
      const lines = head.split('\r\n');
      const headers: Record<string, string> = {};
      for (const l of lines.slice(1)) { const i = l.indexOf(':'); headers[l.slice(0, i).toLowerCase()] = l.slice(i + 1).trim(); }
      resolve({ status: Number(lines[0].split(' ')[1]), headers, body: rest.join('\r\n\r\n') });
    });
  });
}

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'app-server-'));
  dist = path.join(tmp, 'dist');
  fs.mkdirSync(path.join(dist, 'assets'), { recursive: true });
  fs.writeFileSync(path.join(dist, 'index.html'), '<html><head><meta name="suveren-as-url" content=""></head><body>app</body></html>');
  fs.writeFileSync(path.join(dist, 'sw.js'), 'self.addEventListener("fetch",()=>{});');
  fs.writeFileSync(path.join(dist, 'assets', 'index-abc123.js'), 'console.log(1)');
  fs.writeFileSync(path.join(dist, 'manifest.webmanifest'), '{}');
  fs.writeFileSync(path.join(tmp, 'secret.txt'), SECRET);
  fs.writeFileSync(path.join(tmp, 'dist-sibling.txt'), SECRET);
  fs.symlinkSync(path.join(tmp, 'secret.txt'), path.join(dist, 'link.txt'));
  const created = createAppServer({ dir: dist, asUrl: `${AS}/some/path` });
  server = created.server;
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('app-server', () => {
  it('serves index.html with the AS origin written into the meta tag, never cached', async () => {
    const r = await raw('/');
    expect(r.status).toBe(200);
    expect(r.body).toContain(`<meta name="suveren-as-url" content="${AS}" />`);
    expect(r.headers['cache-control']).toBe('no-cache');
    expect(r.headers['content-type']).toContain('text/html');
  });

  it('escapes the address it writes into the page', () => {
    const { fillMeta } = require('../../app-server.js') as { fillMeta: (h: string, u: string) => { html: string; filled: boolean } };
    const out = fillMeta('<meta name="suveren-as-url" content="">', 'https://a.test/"><script>x</script>');
    expect(out.html).not.toContain('<script>');
    expect(out.html).toContain('&quot;&gt;&lt;script&gt;');
  });

  it('reports a build without the tag and serves it unchanged', () => {
    const d = fs.mkdtempSync(path.join(tmp, 'notag-'));
    fs.writeFileSync(path.join(d, 'index.html'), '<html>no tag</html>');
    expect(createAppServer({ dir: d, asUrl: AS }).metaFilled).toBe(false);
  });

  it('sends the live CSP naming the AS origin, HSTS, nosniff and no-referrer on every answer', async () => {
    for (const p of ['/', '/assets/index-abc123.js', '/nope.js', '/some/route']) {
      const r = await raw(p);
      expect(r.headers['content-security-policy']).toBe(contentSecurityPolicy(AS));
      expect(r.headers['strict-transport-security']).toBe('max-age=63072000; includeSubDomains');
      expect(r.headers['x-content-type-options']).toBe('nosniff');
      expect(r.headers['referrer-policy']).toBe('no-referrer');
    }
    expect(contentSecurityPolicy(AS)).toBe(
      `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; font-src 'self'; connect-src 'self' ${AS}; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    );
  });

  it('sw.js is never cached; hashed assets are immutable', async () => {
    expect((await raw('/sw.js')).headers['cache-control']).toBe('no-cache');
    const a = await raw('/assets/index-abc123.js');
    expect(a.status).toBe(200);
    expect(a.headers['cache-control']).toBe('public, max-age=31536000, immutable');
    expect(a.headers['content-type']).toContain('text/javascript');
  });

  it('falls back to index.html for an app route, but a missing file with an extension is a 404', async () => {
    const r = await raw('/pair/123');
    expect(r.status).toBe(200);
    expect(r.body).toContain('app');
    expect((await raw('/assets/missing.js')).status).toBe(404);
    expect((await raw('/missing.png')).status).toBe(404);
  });

  it('answers GET and HEAD only (HEAD has no body)', async () => {
    for (const m of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
      const r = await raw('/', m);
      expect(r.status).toBe(405);
      expect(r.headers.allow).toBe('GET, HEAD');
    }
    const h = await raw('/', 'HEAD');
    expect(h.status).toBe(200);
    expect(h.body).toBe('');
    expect(Number(h.headers['content-length'])).toBeGreaterThan(0);
  });

  it('never reads a file outside the app directory', async () => {
    const attempts = [
      '/../secret.txt', '/..%2Fsecret.txt', '/%2e%2e/secret.txt', '/%2e%2e%2fsecret.txt', '/assets/../../secret.txt',
      '/../dist-sibling.txt', '/..\\secret.txt', '/%00', '/link.txt', '//etc/passwd', '/%5c..%5csecret.txt',
    ];
    for (const p of attempts) {
      const r = await raw(p);
      expect(r.body, p).not.toContain(SECRET);
      expect(r.body, p).not.toContain('root:');
    }
  });

  it('a malformed escape is a 400', async () => {
    expect((await raw('/%E0%A4%A')).status).toBe(400);
  });
});
