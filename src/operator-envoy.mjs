import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs, promisify } from 'node:util';
import { GROUP, observedConnection } from './tls-observation.mjs';
import { authenticationAnchors, serverAuthentication } from './https-authentication.mjs';

const entries = Object.fromEntries(['endpoint', 'admin', 'gateway-ca', 'log-program'].map(key => [key, { type: 'string' }]));
entries['log-arg'] = { type: 'string', multiple: true };
entries['omit-upstream'] = { type: 'boolean' };
entries['rsa-retirement'] = { type: 'boolean' };
const { values: args } = parseArgs({ options: entries });
const run = promisify(execFile);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const challenge = process.env.TRUSTSPAN_STAGE_CHALLENGE;
assert.match(challenge, /^[0-9a-f]{32}$/);
const endpoint = new URL(args.endpoint);
const admin = new URL(args.admin);
assert.ok(endpoint.protocol === 'https:' && endpoint.port && endpoint.pathname === '/fixture' &&
  !endpoint.search && !endpoint.username && !endpoint.password && !endpoint.hash, 'Expected a dedicated HTTPS fixture route');
assert.ok(admin.protocol === 'http:' && admin.hostname === '127.0.0.1' && admin.port && admin.pathname === '/' &&
  !admin.search && !admin.username && !admin.password && !admin.hash, 'Use a loopback-only Envoy admin endpoint');
const cert = readFileSync(args['gateway-ca']);
const gatewayName = 'proxy.trustspan.test';
const originName = 'origin.trustspan.test';
const bodyHash = 'f661585ca8843bd0ed89a3a7aa4d4dd8b20ea88971d647fa59a449710bfee999';

async function adminRead(path) {
  for (let attempt = 0; ; attempt++) {
    let response;
    try {
      response = await fetch(new URL(path, admin), { redirect: 'error', signal: AbortSignal.timeout(2500) });
    } catch (error) {
      const transient = error.name === 'TimeoutError' ||
        ['ECONNREFUSED', 'ECONNRESET', 'UND_ERR_SOCKET'].includes(error.cause?.code);
      if (!transient || attempt === 2) throw error;
      await delay(150);
      continue;
    }
    assert.ok(response.ok, 'Envoy admin evidence is unavailable');
    return response.json();
  }
}

async function active() {
  const dump = await adminRead('/config_dump?resource=static_clusters');
  const record = dump.configs.flatMap(row => row.static_clusters ?? (row.cluster ? [row] : []))
    .filter(row => row.cluster?.name === 'origin');
  assert.equal(record.length, 1, 'Expected exactly one active configured origin cluster');
  const cluster = record[0].cluster;
  const route = cluster.load_assignment?.endpoints?.[0]?.lb_endpoints?.[0]?.endpoint?.address?.socket_address;
  const tls = cluster.transport_socket?.typed_config;
  const common = tls?.common_tls_context;
  const validation = common?.validation_context;
  const roots = validation?.trusted_ca?.inline_string;
  assert.ok(typeof roots === 'string' && roots.includes('BEGIN CERTIFICATE') && route?.address && route?.port_value,
    'Missing the live route or inline trust bundle');
  assert.equal(tls.sni, originName);
  assert.deepEqual(validation.match_typed_subject_alt_names, [{ san_type: 'DNS', matcher: { exact: originName } }]);
  assert.deepEqual(common.tls_params?.ecdh_curves, [GROUP]);
  assert.ok(!validation.trust_chain_verification || validation.trust_chain_verification === 'VERIFY_TRUST_CHAIN');
  return { revision: sha(route.address + '\n' + route.port_value + '\n' + roots), roots };
}

async function stats() {
  const response = await adminRead('/stats?format=json&filter=^cluster.origin.ssl.');
  return new Map(response.stats.map(row => [row.name, row.value]));
}

function request(port) {
  return new Promise((resolve, reject) => {
    const req = https.request({ host: '127.0.0.1', port, servername: gatewayName, path: '/fixture', method: 'GET',
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP, ca: cert, agent: false,
      headers: { 'x-trustspan-request': challenge }, signal: AbortSignal.timeout(5000),
    }, async res => {
      try {
        const authentication = args['rsa-retirement'] && serverAuthentication(res.socket.getPeerCertificate(true), authenticationAnchors(cert));
        const chunks = [];
        let length = 0;
        for await (const chunk of res) {
          length += chunk.length;
          if (length > 4096) throw new Error('Staging fixture response exceeded its contract');
          chunks.push(chunk);
        }
        resolve({ status: res.statusCode, receipt: res.headers['x-trustspan-request'], hash: sha(Buffer.concat(chunks)), authentication });
      } catch (error) { reject(error); }
    });
    req.on('error', reject);
    req.end();
  });
}

async function correlatedLog() {
  // Envoy's default access-log flush may take up to 10 seconds on a warm process.
  const deadline = Date.now() + 12000;
  while (Date.now() < deadline) {
    const logs = await run(args['log-program'], args['log-arg'] ?? [], {
      timeout: Math.max(1, Math.min(5000, deadline - Date.now())), maxBuffer: 512 * 1024,
    }).catch(error => {
      if (error.killed || /TLS handshake timeout|context deadline exceeded|connection reset by peer/i.test(error.stderr ?? '')) return null;
      throw error;
    });
    if (!logs) {
      await delay(150);
      continue;
    }
    const rows = logs.stdout.split('\n').flatMap(line => {
      try { return [JSON.parse(line)]; } catch { return []; }
    }).filter(row => row?.attempt === challenge);
    if (rows.length > 1) return null;
    if (rows.length === 1) return rows[0];
    await delay(150);
  }
  return null;
}

const before = await active();
const initial = await stats();
let response;
try {
  const observed = await observedConnection(Number(endpoint.port), request, { host: endpoint.hostname });
  response = observed.verdictCode;
} catch { /* Missing or failed transport is conservatively unknown. */ }
const access = response && !args['omit-upstream'] ? await correlatedLog() : null;
const final = await stats();
const after = await active();
const delta = key => (final.get('cluster.origin.ssl.' + key) ?? 0) - (initial.get('cluster.origin.ssl.' + key) ?? 0);
const check = (id, verdict, reason) => ({ id, verdict, reason });
let upstream = check('upstream-tls', 'unknown', 'missing-observation');
let upstreamAuthentication;
if (access && response.status === 502 && delta('fail_verify_error') === 1 &&
    /CERTIFICATE_VERIFY_FAILED/i.test(access.failure ?? '')) {
  upstream = check('upstream-tls', 'fail', 'untrusted-chain');
} else if (access && delta('handshake') === 1 && delta('session_reused') === 0 &&
    access.group === GROUP && ['TLSv1.3', 'TLS 1.3'].includes(access.version)) {
  try {
    const peer = new X509Certificate(decodeURIComponent(access.certificate.replaceAll('+', ' ')));
    const configured = after.roots.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
    const issuers = new Map();
    for (const pem of configured) {
      const root = new X509Certificate(pem);
      if (peer.checkIssued(root) && peer.verify(root.publicKey)) issuers.set(root.fingerprint256, root);
    }
    if (peer.checkHost(originName) === originName && issuers.size > 0) {
      upstream = check('upstream-tls', 'pass', 'verified');
      if (args['rsa-retirement'] && issuers.size === 1) {
        const [root] = issuers.values();
        upstreamAuthentication = serverAuthentication({ raw: peer.raw, issuerCertificate: { raw: root.raw } },
          authenticationAnchors(after.roots));
      }
    }
  } catch { /* Keep missing or invalid peer evidence unknown. */ }
}
const delivered = response?.status === 200 && response.receipt === challenge && response.hash === bodyHash;
const workload = delivered ? check('workload', 'pass', 'verified')
  : response ? check('workload', 'fail', response.status === 502 ? 'gateway-error' : 'unexpected-result')
    : check('workload', 'unknown', 'missing-observation');
console.log(JSON.stringify({ schemaVersion: 1, challenge, targetSha256: process.env.TRUSTSPAN_STAGE_TARGET,
  revision: before.revision === after.revision ? after.revision : null,
  ...(args['rsa-retirement'] && { authentication: { client: response?.authentication, upstream: upstreamAuthentication } }),
  checks: [check('client-tls', response ? 'pass' : 'unknown', response ? 'verified' : 'missing-observation'), upstream, workload] }));
