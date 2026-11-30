import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkWorkflowDns } from '../src/trust-dns.mjs';
import { runTrustProbe } from '../src/trust-probe.mjs';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { hash } from '../src/release-state.mjs';

const root = mkdtempSync(join(tmpdir(), 'trustspan-dns-'));
const servers = [];
const host = 'checkout.corp.example';
const workflowResponse = 'order accepted';
const keys = generateKeyPairSync('ed25519');
const signingKeyFile = join(root, 'observer.pem');
writeFileSync(signingKeyFile, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }));

function reply(packet, flags, variant) {
  const end = packet.indexOf(0, 12) + 5;
  const key = packet.subarray(0, 2);
  const header = Buffer.from([key[0], key[1], flags >> 8, flags & 255, 0, 1, 0, variant === 'none' ? 0 : 1, 0, 0, 0, 0]);
  const question = packet.subarray(12, end);
  const record = Buffer.from([192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, variant === 'changed' ? 2 : 1]);
  return Buffer.concat(variant === 'none' ? [header, question] : [header, question, record]);
}

async function server(name, handler) {
  const key = join(root, name + '.key');
  const cert = join(root, name + '.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-days', '1', '-subj', '/CN=' + host, '-addext', 'subjectAltName=DNS:' + host, '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const instance = createServer({ cert: readFileSync(cert), key: readFileSync(key) }, handler);
  servers.push(instance);
  instance.listen(0, '127.0.0.1');
  await once(instance, 'listening');
  return { cert, url: 'https://' + host + ':' + instance.address().port + '/checkout' };
}

try {
  let requests = 0;
  const approved = await server('approved', (_, response) => { requests++; response.end(workflowResponse); });
  const other = await server('other', (_, response) => response.end(workflowResponse));
  const expectedBodySha256 = createHash('sha256').update(workflowResponse).digest('hex');
  const base = { workflow: 'checkout', version: hash('revision'), targetSha256: hash('target'), policy: hash('policy'),
    path: hash('path'), lane: 'live', url: approved.url, caFile: approved.cert, expectedBodySha256, expectedStatus: 200,
    disallowedIdentities: [], signingKeyFile };
  const config = { zone: 'corp.example', requireDnssec: false, expectedAddresses: ['127.0.0.1'] };
  const submit = async (options, networkLookup) => openSignedEnvelope(
    await runTrustProbe({ ...base, dns: config, ...options }, { networkLookup }), 'workflow-check', [keys.publicKey]).payload;
  const resolve = async () => [{ address: '127.0.0.1' }];
  const healthy = await submit({}, resolve);
  assert.equal(healthy.trust, 'accepted');
  assert.equal(healthy.operation, 'passed');
  assert.equal(healthy.dns.status, 'resolved');
  const missing = await submit({}, async () => { throw Object.assign(new Error('Fixture lookup failed'), { code: 'ENOTFOUND' }); });
  assert.equal(missing.dns.status, 'missing');
  assert.equal(missing.trust, 'unknown');
  const changed = await submit({}, async () => [{ address: '127.0.0.2' }]);
  assert.equal(changed.dns.status, 'mismatch');
  assert.equal(changed.operation, 'unverified');
  assert.equal(requests, 1, 'A missing or mismatched DNS record must not reach the HTTPS workflow');
  const tlsBreak = await submit({ url: other.url }, resolve);
  assert.equal(tlsBreak.dns.status, 'resolved');
  assert.equal(tlsBreak.trust, 'rejected');

  const doh = { ...config, requireDnssec: true, resolverUrl: 'https://resolver.fixture/dns-query' };
  const fetcher = (flags, variant) => async (url, request) => {
    assert.equal(url.pathname, '/dns-query');
    assert.equal(request.redirect, 'error');
    const packet = Buffer.from(request.body);
    assert.ok(packet.readUInt16BE(2) & 0x20);
    return new Response(reply(packet, flags, variant), { headers: { 'content-type': 'application/dns-message' } });
  };
  const secure = await checkWorkflowDns(doh, host, { fetcher: fetcher(0x81a0, 'accepted') });
  assert.equal(secure.status, 'resolved');
  assert.equal(secure.authenticated, true);
  assert.equal((await checkWorkflowDns(doh, host, { fetcher: fetcher(0x8180, 'accepted') })).status, 'unverified');
  assert.equal((await checkWorkflowDns(doh, host, { fetcher: fetcher(0x81a3, 'none') })).status, 'missing');
  assert.equal((await checkWorkflowDns(doh, host, { fetcher: fetcher(0x8182, 'none') })).status, 'unverified');
  await assert.rejects(() => checkWorkflowDns(config, 'outside.example'), /outside the enrolled zone/);
  console.log('DNS prerequisite verified pinned HTTPS, missing and changed answers, resolver-reported DNSSEC, and separate TLS rejection.');
} finally {
  await Promise.all(servers.map(instance => new Promise(resolve => instance.close(resolve))));
  rmSync(root, { force: true, recursive: true });
}
