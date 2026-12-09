/**
 * Push through a company proxy (self-hosted phone design A4) and the VAPID key file (A3).
 *
 * The proxy path is real: a tiny node:http CONNECT proxy, a local HTTPS endpoint playing the push service (its
 * certificate signed by a throwaway CA made with openssl), and the real undici ProxyAgent in between. Nothing in the
 * send path is mocked. The test checks that the request arrived through the tunnel, and that without a proxy
 * (or with the host in NO_PROXY) nothing touches the proxy.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { createServer as createHttp, type Server as HttpServer } from 'node:http';
import { createServer as createHttps, type Server as HttpsServer } from 'node:https';
import { connect, type Socket } from 'node:net';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createECDH } from 'node:crypto';
import { isLoopbackHostname, matchesNoProxy, selectProxyUrl, pushFetch } from '../lib/device-keys/push-dispatch';
import { vapidKeys } from '../lib/device-keys/web-push';

describe('proxy decision', () => {
  it('goes direct without a proxy variable', () => {
    expect(selectProxyUrl('https://web.push.apple.com/x', {})).toBeUndefined();
  });
  it('uses HTTPS_PROXY, lower case wins, HTTP_PROXY is the fallback', () => {
    expect(selectProxyUrl('https://fcm.googleapis.com/x', { HTTPS_PROXY: 'http://p:1' })).toBe('http://p:1');
    expect(selectProxyUrl('https://fcm.googleapis.com/x', { HTTPS_PROXY: 'http://a:1', https_proxy: 'http://b:1' })).toBe('http://b:1');
    expect(selectProxyUrl('https://fcm.googleapis.com/x', { HTTP_PROXY: 'http://h:1' })).toBe('http://h:1');
  });
  it('honours NO_PROXY and never proxies loopback', () => {
    const env = { HTTPS_PROXY: 'http://p:1', NO_PROXY: '.apple.com, other.test:8443' };
    expect(selectProxyUrl('https://web.push.apple.com/x', env)).toBeUndefined();
    expect(selectProxyUrl('https://fcm.googleapis.com/x', env)).toBe('http://p:1');
    expect(matchesNoProxy('other.test', 443, 'other.test:8443')).toBe(false);
    expect(matchesNoProxy('anything.test', 443, '*')).toBe(true);
    expect(selectProxyUrl('https://127.0.0.1:9/x', { HTTPS_PROXY: 'http://p:1' })).toBeUndefined();
    expect(isLoopbackHostname('[::1]')).toBe(true);
  });
});

describe('push through a real CONNECT proxy', () => {
  let dir = '';
  let ca = '';
  let target: HttpsServer;
  let proxy: HttpServer;
  let targetPort = 0;
  let proxyUrl = '';
  const connects: string[] = [];
  const pushes: { method: string; body: string }[] = [];

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'push-proxy-'));
    const sh = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
    sh('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=test-ca');
    sh('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=push.test');
    writeFileSync(join(dir, 'ext.cnf'), 'subjectAltName=DNS:push.test\n');
    sh('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '2', '-extfile', 'ext.cnf');
    ca = readFileSync(join(dir, 'ca.pem'), 'utf8');

    target = createHttps({ key: readFileSync(join(dir, 'srv.key')), cert: readFileSync(join(dir, 'srv.pem')) }, (rq, rs) => {
      const c: Buffer[] = [];
      rq.on('data', (d) => c.push(d));
      rq.on('end', () => { pushes.push({ method: rq.method ?? '', body: Buffer.concat(c).toString() }); rs.statusCode = 201; rs.end(); });
    });
    await new Promise<void>((r) => target.listen(0, '127.0.0.1', () => r()));
    targetPort = (target.address() as { port: number }).port;

    // A CONNECT-only proxy. The name push.test is resolved by the proxy (to the local target), as a company proxy would.
    proxy = createHttp((_rq, rs) => { rs.statusCode = 405; rs.end(); });
    proxy.on('connect', (rq, client: Socket, head) => {
      connects.push(rq.url ?? '');
      const upstream = connect(targetPort, '127.0.0.1', () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      });
      upstream.on('error', () => client.destroy());
      client.on('error', () => upstream.destroy());
    });
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', () => r()));
    proxyUrl = `http://127.0.0.1:${(proxy.address() as { port: number }).port}`;
  });
  afterAll(async () => {
    proxy.closeAllConnections?.();
    await new Promise<void>((r) => proxy.close(() => r()));
    await new Promise<void>((r) => target.close(() => r()));
    rmSync(dir, { recursive: true, force: true });
  });
  beforeEach(() => { connects.length = 0; pushes.length = 0; });

  const send = (env: Record<string, string | undefined>) =>
    pushFetch('https://push.test/send/abc', { method: 'POST', body: new Uint8Array([1, 2, 3]), redirect: 'manual' }, { env, requestTls: { ca } });

  it('tunnels the request through the proxy when HTTPS_PROXY is set', async () => {
    const res = await send({ HTTPS_PROXY: proxyUrl });
    expect(res.status).toBe(201);
    expect(connects).toEqual(['push.test:443']);
    expect(pushes).toHaveLength(1);
    expect(pushes[0].method).toBe('POST');
    await res.body?.cancel();
  });

  it('does not touch the proxy when the host is in NO_PROXY (the request goes direct and cannot resolve push.test)', async () => {
    await expect(send({ HTTPS_PROXY: proxyUrl, NO_PROXY: 'push.test' })).rejects.toThrow();
    expect(connects).toEqual([]);
  });

  it('without a proxy variable the global fetch is used, as before', async () => {
    const plain = createHttp((_rq, rs) => { rs.statusCode = 201; rs.end(); });
    await new Promise<void>((r) => plain.listen(0, '127.0.0.1', () => r()));
    const url = `http://127.0.0.1:${(plain.address() as { port: number }).port}/p`;
    const res = await pushFetch(url, { method: 'POST', body: new Uint8Array([1]) }, { env: { HTTPS_PROXY: proxyUrl } });
    expect(res.status).toBe(201);
    expect(connects).toEqual([]);
    await new Promise<void>((r) => plain.close(() => r()));
  });
});

describe('VAPID key from a file', () => {
  const key = (() => { const e = createECDH('prime256v1'); e.generateKeys(); return e.getPrivateKey().toString('base64url'); })();
  const file = (content: string) => {
    const d = mkdtempSync(join(tmpdir(), 'vapid-'));
    const p = join(d, 'vapid.key');
    writeFileSync(p, content);
    return p;
  };
  it('reads the key from the file, trailing newline included', () => {
    const fromFile = vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY_FILE: file(`${key}\n`) });
    const inline = vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY: key });
    expect(fromFile?.publicKey).toBeTruthy();
    expect(fromFile?.publicKey).toBe(inline?.publicKey);
  });
  it('is off when neither is set, and null for a file with a bad key', () => {
    expect(vapidKeys({})).toBeNull();
    expect(vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY_FILE: file('not-a-key') })).toBeNull();
  });
  it('refuses both set, and an unreadable file', () => {
    expect(() => vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY: key, SUVEREN_VAPID_PRIVATE_KEY_FILE: file(key) })).toThrow(/only one/);
    expect(() => vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY_FILE: '/nonexistent/vapid.key' })).toThrow(/Could not read/);
  });
});
