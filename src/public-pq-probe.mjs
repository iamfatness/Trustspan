import assert from 'node:assert/strict';
import { createHash, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { createServer } from 'node:http';
import { BlockList, isIPv4 } from 'node:net';
import { pathToFileURL } from 'node:url';
import { observeWebsiteTls } from './https-assessment.mjs';

const restricted = new BlockList();
for (const [prefix, length] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 3],
]) restricted.addSubnet(prefix, length, 'ipv4');

const hostnamePattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;
const validHostname = host => typeof host === 'string' && host.length <= 253 &&
  hostnamePattern.test(host) && !/\.(?:arpa|example|home|internal|invalid|lan|local|localhost|onion|test)$/.test(host);
const digest = value => createHash('sha256').update(value).digest();

function outcome(probe) {
  if (probe.outcome === 'http-response') return { state: 'observed', group: probe.group };
  return { state: probe.outcome === 'handshake-refused' ? 'refused' : 'unknown' };
}

const unknown = () => ({ state: 'unknown' });

export function createPublicPqProbe({ hosts, token, resolve, measure = observeWebsiteTls }) {
  assert.match(token ?? '', /^[A-Za-z0-9_-]{32,128}$/, 'Configure a dedicated base64url probe token');
  assert.ok(Array.isArray(hosts) && hosts.length >= 1 && hosts.length <= 32 && hosts.every(validHostname),
    'Configure 1–32 enrolled public hostnames');
  const enrolled = new Set(hosts);
  const auth = digest('Bearer ' + token);
  const resolveAddresses = resolve ?? (async host => (await lookup(host, { family: 4, all: true })).map(item => item.address));
  const running = new Map();
  const cache = new Map();

  async function probe(host) {
    const attempted = { schema: 'trustspan-public-pq-1', host, port: 443 };
    try {
      const addresses = await resolveAddresses(host);
      if (!addresses.length || !addresses.every(address => isIPv4(address) && !restricted.check(address, 'ipv4'))) {
        return { ...attempted, observedAt: new Date().toISOString(), hybrid: unknown(), classical: unknown() };
      }
      // Both attempts use the same IP. The original enrollment remains the TLS server name.
      const result = await measure(host, addresses[0]);
      return { ...attempted, observedAt: new Date().toISOString(),
        hybrid: outcome(result.hybrid), classical: outcome(result.classical) };
    } catch {
      return { ...attempted, observedAt: new Date().toISOString(), hybrid: unknown(), classical: unknown() };
    }
  }

  async function respond(request, response) {
    const send = (status, data) => {
      response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff' });
      response.end(JSON.stringify(data));
    };
    if (request.method !== 'GET') return send(405, { error: 'method-not-allowed' });
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    if (url.pathname === '/health' && !url.search) return send(200, { status: 'ready' });
    if (url.pathname !== '/v1/post-quantum') return send(404, { error: 'not-found' });
    if (!timingSafeEqual(auth, digest(request.headers.authorization ?? ''))) return send(401, { error: 'unauthorized' });
    const host = url.searchParams.get('host');
    if (url.searchParams.size !== 1 || !validHostname(host)) return send(400, { error: 'invalid-host' });
    if (!enrolled.has(host)) return send(404, { error: 'host-not-enrolled' });

    const saved = cache.get(host);
    if (saved && saved.until > Date.now()) return send(200, saved.result);
    if (!running.has(host)) {
      if (running.size >= 4) return send(429, { error: 'probe-busy' });
      running.set(host, probe(host).then(result => {
        const observed = [result.hybrid, result.classical].some(item => item.state === 'observed');
        cache.set(host, { result, until: Date.now() + (observed ? 300_000 : 15_000) });
        return result;
      }).finally(() => running.delete(host)));
    }
    send(200, await running.get(host));
  }

  return createServer({ headersTimeout: 5000, requestTimeout: 10000, maxHeaderSize: 4096 }, (request, response) => {
    void respond(request, response).catch(() => {
      if (!response.headersSent) response.writeHead(500);
      response.end();
    });
  });
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const server = createPublicPqProbe({
    hosts: (process.env.TRUSTSPAN_PROBE_HOSTS ?? '').split(',').map(host => host.trim().toLowerCase()),
    token: process.env.TRUSTSPAN_PROBE_TOKEN,
  });
  const port = Number(process.env.PORT ?? 8789);
  assert.ok(Number.isInteger(port) && port >= 1 && port <= 65535, 'Configure a valid listening port');
  server.listen(port, process.env.BIND_HOST ?? '127.0.0.1', () => {
    process.stdout.write('Trustspan public TLS probe listening on port ' + port + '\n');
  });
}
