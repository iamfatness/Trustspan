import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';
import { runTrustProbe } from '../src/trust-probe.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-https-probe-'));
const servers = [];
const fixture = 'transaction completed';
let retiredCalls = 0;

async function serve(name, handle, options = {}, hostname = 'localhost') {
  const key = join(directory, name + '.key');
  const cert = join(directory, name + '.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
    '-subj', '/CN=' + hostname, '-addext', 'subjectAltName=DNS:' + hostname, '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const pem = readFileSync(cert);
  const identity = new X509Certificate(pem).fingerprint256.replaceAll(':', '').toLowerCase();
  const server = createServer({ key: readFileSync(key), cert: pem, ...options }, handle);
  servers.push(server);
  server.listen(0, 'localhost');
  await once(server, 'listening');
  return { url: 'https://localhost:' + server.address().port + '/transaction', key, cert, pem, identity };
}

try {
  const approved = await serve('approved', (_, response) => response.end(fixture));
  const retired = await serve('retired', (_, response) => { retiredCalls++; response.end(fixture); });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  const signingKeyFile = join(directory, 'observe.pem');
  writeFileSync(signingKeyFile, privateKey);
  const config = { url: approved.url, caFile: approved.cert, expectedStatus: 200,
    expectedIdentity: approved.identity, disallowedIdentities: [retired.identity], signingKeyFile, lane: 'live',
    targetSha256: hash('target'), workflow: 'checkout', version: hash('version'), path: hash('path'),
    policy: hash('policy'), retiredChallenge: { url: retired.url, identitySha256: retired.identity } };
  const run = async input => openSignedEnvelope(await runTrustProbe(input), 'workflow-check', [publicKey]).payload;
  const verified = await run(config);
  assert.equal(verified.trust, 'accepted');
  assert.equal(verified.operation, 'passed');
  assert.equal(verified.retirement.outcome, 'rejected');
  assert.equal((await run({ ...config, expectedBodySha256: hash('wrong') })).operation, 'failed');
  const both = join(directory, 'both.pem');
  writeFileSync(both, Buffer.concat([approved.pem, retired.pem]));
  assert.equal((await run({ ...config, caFile: both })).retirement.outcome, 'accepted');
  assert.equal((await run({ ...config, url: retired.url, retiredChallenge: null })).trust, 'rejected');
  assert.equal((await run({ ...config, retiredChallenge: { ...config.retiredChallenge, identitySha256: hash('wrong') } }))
    .retirement.outcome, 'unverified');
  const wrongHost = await serve('wrong-host', (_, response) => response.end(fixture), {}, 'other.example');
  assert.equal((await run({ ...config, retiredChallenge: { url: wrongHost.url, identitySha256: wrongHost.identity } }))
    .retirement.outcome, 'unverified', 'The wrong hostname cannot prove that a trust anchor was retired');
  assert.equal(retiredCalls, 0, 'Negative control only performs a TLS handshake');
  const internal = await serve('internal', (request, response) => {
    assert.ok(request.socket.authorized, 'Internal workload required the client identity');
    response.end(fixture);
  }, { requestCert: true, rejectUnauthorized: true, ca: approved.pem });
  const mTLS = { ...config, url: internal.url, caFile: internal.cert, expectedIdentity: internal.identity, retiredChallenge: null };
  assert.equal((await run(mTLS)).trust, 'rejected');
  assert.equal((await run({ ...mTLS, clientCertFile: approved.cert, clientKeyFile: approved.key })).operation, 'passed');
  let reply = '<S:Envelope xmlns:S="http://www.w3.org/2003/05/soap-envelope"><S:Header/><S:Body>' +
    '<IdentifyResponse xmlns="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">' +
    '<ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</ProtocolVersion><ProductVendor>Microsoft Corporation</ProductVendor>' +
    '</IdentifyResponse></S:Body></S:Envelope>';
  const management = await serve('wsman', (request, response) => {
    assert.equal(request.method, 'POST');
    assert.equal(request.url, '/wsman');
    assert.match(request.headers['content-type'], /application\/soap\+xml/i);
    const body = [];
    request.on('data', chunk => body.push(chunk));
    request.on('end', () => {
      assert.match(Buffer.concat(body).toString(), /<s:Body><i:Identify\/><\/s:Body>/);
      response.end(reply);
    });
  });
  const managementUrl = new URL('/wsman', management.url);
  const managementConfig = { ...config, url: managementUrl.href, caFile: management.cert, expectedIdentity: management.identity,
    retiredChallenge: null, operation: 'wsman-identify' };
  const identified = await run(managementConfig);
  assert.equal(identified.operation, 'passed');
  assert.deepEqual(identified.endpoint, { hostname: 'localhost', port: Number(managementUrl.port), operation: 'wsman-identify' });
  reply = '<html>IdentifyResponse</html>';
  assert.equal((await run(managementConfig)).operation, 'failed');
  console.log('Real loopback TLS and mTLS verified service identity, WS-Management Identify, workflow failure, and retirement controls.');
} finally {
  await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
  rmSync(directory, { recursive: true, force: true });
}
