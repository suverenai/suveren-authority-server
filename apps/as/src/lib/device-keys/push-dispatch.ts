/**
 * How a push request leaves the server (self-hosted phone design A4).
 *
 * Node's global fetch ignores HTTPS_PROXY, so behind a company proxy every push would fail. When a proxy applies to
 * the push host, the request goes through an undici ProxyAgent (CONNECT tunnel); otherwise through the global fetch,
 * exactly as before (the hosted suveren.ai sets no proxy). Used for web push only.
 *
 * The decision logic is copied from the gateway's control-plane proxy-env.ts. Keep the two in step.
 * NTLM/Kerberos proxies are not supported. A proxy that inspects TLS needs NODE_EXTRA_CA_CERTS.
 */
import { ProxyAgent, fetch as undiciFetch, type Dispatcher } from 'undici';

type Env = Record<string, string | undefined>;

/** A loopback target can never be reached through an external proxy, so it is never proxied. */
export function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost') return true;
  if (h === '::1' || h === '0:0:0:0:0:0:0:1') return true;
  return /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(h);
}

/** Lower-case wins over upper-case, as in curl and undici. */
export function readProxyEnv(env: Env = process.env): { http?: string; https?: string; noProxy: string } {
  const http = env.http_proxy || env.HTTP_PROXY || undefined;
  const https = env.https_proxy || env.HTTPS_PROXY || undefined;
  const noProxy = env.no_proxy ?? env.NO_PROXY ?? '';
  return { http, https, noProxy };
}

/** NO_PROXY: comma/space separated hosts, optional leading `.`/`*.` (suffix match), optional `:port`, or `*` for all. */
export function matchesNoProxy(hostname: string, port: number, noProxy: string): boolean {
  const entries = noProxy.split(/[,\s]+/).filter(Boolean);
  if (entries.length === 0) return false;
  if (entries.includes('*')) return true;
  const h = hostname.toLowerCase();
  for (const raw of entries) {
    const m = raw.match(/^(.+):(\d+)$/);
    const entryHost = (m ? m[1] : raw).replace(/^\*?\./, '').toLowerCase();
    const entryPort = m ? Number(m[2]) : 0;
    if (entryPort && entryPort !== port) continue;
    if (h === entryHost || h.endsWith(`.${entryHost}`)) return true;
  }
  return false;
}

/** The proxy URL to reach `targetUrl` through, or undefined when the call goes direct. */
export function selectProxyUrl(targetUrl: string | URL, env: Env = process.env): string | undefined {
  const url = typeof targetUrl === 'string' ? new URL(targetUrl) : targetUrl;
  if (isLoopbackHostname(url.hostname)) return undefined;
  const { http, https, noProxy } = readProxyEnv(env);
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (matchesNoProxy(url.hostname, port, noProxy)) return undefined;
  return url.protocol === 'https:' ? https ?? http : http;
}

const agents = new Map<string, ProxyAgent>();

function agentFor(proxyUrl: string, requestTls?: Record<string, unknown>): ProxyAgent {
  // A custom TLS option (tests only) is never cached under the plain key.
  if (requestTls) return new ProxyAgent({ uri: proxyUrl, requestTls });
  let a = agents.get(proxyUrl);
  if (!a) {
    a = new ProxyAgent({ uri: proxyUrl });
    agents.set(proxyUrl, a);
  }
  return a;
}

export interface PushFetchOptions {
  env?: Env;
  /** TLS options for the connection to the push service through the proxy (the test's own CA). */
  requestTls?: Record<string, unknown>;
}

/** fetch for a push request: through the company proxy when one applies, else the global fetch. */
export function pushFetch(url: string, init: RequestInit, opts: PushFetchOptions = {}): Promise<Response> {
  const proxy = selectProxyUrl(url, opts.env ?? process.env);
  if (!proxy) return fetch(url, init);
  // undici's own fetch: a dispatcher from the undici package must be used with the same undici's fetch.
  return undiciFetch(url, { ...init, dispatcher: agentFor(proxy, opts.requestTls) as Dispatcher } as never) as unknown as Promise<Response>;
}
