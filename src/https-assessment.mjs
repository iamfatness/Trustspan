import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import { performance } from 'node:perf_hooks';
import { GROUP, GROUP_ID, observedConnection } from './tls.mjs';

const modes = [
  { name: 'hybrid', curve: GROUP, group: GROUP_ID },
  { name: 'classical', curve: 'X25519', group: 29 },
];

function head(port, url, trust, mode) {
  return new Promise((resolve, reject) => {
    let handshakeCompleted = false;
    const started = performance.now();
    const request = https.request({
      host: '127.0.0.1', port, servername: url.hostname, method: 'HEAD',
      path: url.pathname + url.search, headers: { Host: url.host }, agent: false, rejectUnauthorized: true,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: mode.curve,
      signal: AbortSignal.timeout(8000), ...trust,
    }, response => {
      const peer = response.socket.getPeerCertificate();
      const tlsVersion = response.socket.getProtocol();
      response.on('error', reject);
      response.on('end', () => resolve({
        status: response.statusCode, tlsVersion, peerCertificateSha256: peer.fingerprint256,
        elapsedMs: Math.round(performance.now() - started),
      }));
      response.resume();
    });
    request.on('socket', socket => socket.once('secureConnect', () => { handshakeCompleted = true; }));
    request.on('error', err => {
      // Some TLS 1.3 certificate alerts arrive after the client reports secureConnect.
      const handshakeRefusal = /^ERR_SSL_(NO_SUITABLE_KEY_SHARE|SSLV3_ALERT_HANDSHAKE_FAILURE)$/.test(err.code ?? '')
        || (err.code === 'EPROTO' && /SSL alert number 40\b/.test(err.message));
      reject(Object.assign(err, { handshakeRefusal, handshakeCompleted }));
    });
    request.end();
  });
}

function prepare(entry, directory) {
  assert.ok(entry && typeof entry === 'object' && !Array.isArray(entry), 'Each endpoint must be an object');
  assert.match(entry.id ?? '', /^[a-z][a-z0-9-]{0,63}$/, 'Use a unique endpoint ID');
  assert.equal(typeof entry.url, 'string', 'An HTTPS endpoint URL is required');
  const url = new URL(entry.url);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash,
    'Use an HTTPS URL without credentials or fragment');
  assert.match(url.hostname, /^(?=.*[a-z])[a-z0-9.-]+$/i, 'Use a DNS hostname for TLS identity verification');
  assert.ok(['hybrid-required', 'dual-compatible'].includes(entry.policy), 'Unknown endpoint policy');
  assert.ok(Boolean(entry.clientCertFile) === Boolean(entry.clientKeyFile), 'Supply both client credential files');
  const read = path => readFileSync(new URL(path, directory));
  const trust = {
    ...(entry.caFile && { ca: read(entry.caFile) }),
    ...(entry.clientCertFile && { cert: read(entry.clientCertFile), key: read(entry.clientKeyFile) }),
  };
  const expectedStatus = entry.expectedStatus ?? 200;
  assert.ok(Number.isInteger(expectedStatus) && expectedStatus >= 200 && expectedStatus <= 599,
    'Expected HTTP status must be 200–599');
  return { id: entry.id, url, policy: entry.policy, expectedStatus, trust };
}

async function probe(endpoint, mode) {
  try {
    const observed = await observedConnection(Number(endpoint.url.port || 443),
      port => head(port, endpoint.url, endpoint.trust, mode),
      { host: endpoint.url.hostname, expectedGroup: mode.group });
    return { mode: mode.name, outcome: 'http-response', group: observed.negotiatedGroup,
      codePoint: observed.wireCodePoint, ...observed.verdictCode };
  } catch (err) {
    return { mode: mode.name,
      outcome: err.handshakeRefusal && !err.handshakeCompleted ? 'handshake-refused' : 'probe-error',
      errorCode: err.code ?? 'UNKNOWN' };
  }
}

export async function assessHttps(entries, directory) {
  assert.ok(Array.isArray(entries) && entries.length >= 1 && entries.length <= 30, 'Configure 1–30 HTTPS endpoints');
  const endpoints = entries.map(entry => prepare(entry, directory));
  assert.equal(new Set(endpoints.map(endpoint => endpoint.id)).size, endpoints.length, 'Endpoint IDs must be unique');
  const results = [];
  for (const endpoint of endpoints) {
    const [hybrid, classical] = await Promise.all(modes.map(mode => probe(endpoint, mode)));
    const expected = result => result.outcome === 'http-response' && result.status === endpoint.expectedStatus;
    const pass = expected(hybrid) && (endpoint.policy === 'hybrid-required'
      ? classical.outcome === 'handshake-refused' : expected(classical));
    results.push({ id: endpoint.id, authority: endpoint.url.host, clientCertificateConfigured: Boolean(endpoint.trust.cert),
      policy: endpoint.policy, expectedStatus: endpoint.expectedStatus, verdict: pass ? 'pass' : 'fail', hybrid, classical });
  }
  return { schema: 'trustspan-https-assessment-1', node: process.version, openssl: process.versions.openssl,
    verdict: results.every(row => row.verdict === 'pass') ? 'pass' : 'fail', endpoints: results };
}
