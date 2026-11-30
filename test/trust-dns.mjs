import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkWorkflowDns, matchesDnsPolicy, validateEffectiveCaa, validateZoneAudit } from '../src/trust-dns.mjs';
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

function dnsResponse(packet, flags, answers) {
  const end = packet.indexOf(0, 12) + 5;
  const key = packet.subarray(0, 2);
  const header = Buffer.from([key[0], key[1], flags >> 8, flags & 255, 0, 1, 0, answers.length, 0, 0, 0, 0]);
  const records = answers.flatMap(([type, value]) => [
    Buffer.from([192, 12, type >> 8, type & 255, 0, 1, 0, 0, 0, 60, value.length >> 8, value.length & 255]), value,
  ]);
  return Buffer.concat([header, packet.subarray(12, end), ...records]);
}

function answer(packet, flags, value, answerType) {
  return dnsResponse(packet, flags, value ? [[answerType ?? packet.readUInt16BE(packet.indexOf(0, 12) + 1), value]] : []);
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
    const value = variant === 'none' ? null : Buffer.from([127, 0, 0, variant === 'changed' ? 2 : 1]);
    return new Response(answer(packet, flags, value), { headers: { 'content-type': 'application/dns-message' } });
  };
  const secure = await checkWorkflowDns(doh, host, { fetcher: fetcher(0x81a0, 'accepted') });
  assert.equal(secure.status, 'resolved');
  assert.equal(secure.authenticated, true);
  assert.equal((await checkWorkflowDns(doh, host, { fetcher: fetcher(0x8180, 'accepted') })).status, 'unverified');
  assert.equal((await checkWorkflowDns(doh, host, { fetcher: fetcher(0x81a3, 'none') })).status, 'missing');
  assert.equal((await checkWorkflowDns(doh, host, { fetcher: fetcher(0x8182, 'none') })).status, 'unverified');
  const wireName = name => Buffer.concat([...name.split('.').flatMap(label => [Buffer.from([label.length]), Buffer.from(label)]), Buffer.from([0])]);
  const soadata = Buffer.alloc(20);
  soadata.writeUInt32BE(2026113001);
  const zoneFetcher = ({ issuer = 'ca.example', omitDs = false, validateDs = true } = {}) => async (_, request) => {
    const packet = Buffer.from(request.body);
    const type = packet.readUInt16BE(packet.indexOf(0, 12) + 1);
    const data = {
      1: Buffer.from([127, 0, 0, 1]),
      2: wireName('ns1.corp.example'),
      6: Buffer.concat([wireName('ns1.corp.example'), wireName('domains.corp.example'), soadata]),
      43: omitDs ? null : Buffer.concat([Buffer.from([0, 16, 13, 2]), Buffer.alloc(32, 17)]),
      257: Buffer.concat([Buffer.from([0, 5]), Buffer.from('issue' + issuer)]),
    };
    return new Response(answer(packet, type === 43 && !validateDs ? 0x8180 : 0x81a0, data[type]),
      { headers: { 'content-type': 'application/dns-message' } });
  };
  const audited = { ...doh, zoneChecks: { expectedNameservers: ['NS1.CORP.EXAMPLE.'], expectedCaa: ['0 issue ca.example'], requireDs: true } };
  const verifiedZone = await checkWorkflowDns(audited, host, { fetcher: zoneFetcher() });
  assert.equal(verifiedZone.status, 'resolved', JSON.stringify(verifiedZone));
  assert.equal(verifiedZone.zoneAudit.soa.serial, 2026113001);
  assert.equal(verifiedZone.zoneAudit.delegation[0].keyTag, 16);
  assert.deepEqual(verifiedZone.zoneAudit.caa, ['0 issue ca.example']);
  const changedCaa = await runTrustProbe({ ...base, dns: audited }, { fetcher: zoneFetcher({ issuer: 'unexpected.example' }) });
  const changedZone = openSignedEnvelope(changedCaa, 'workflow-check', [keys.publicKey]).payload;
  assert.equal(changedZone.trust, 'unknown');
  assert.equal(changedZone.dns.zoneAudit.status, 'mismatch');
  assert.equal(requests, 1, 'A zone policy breach must block the positive trust assertion');
  assert.equal((await checkWorkflowDns(audited, host, { fetcher: zoneFetcher({ omitDs: true }) })).status, 'mismatch');
  assert.equal((await checkWorkflowDns(audited, host, { fetcher: zoneFetcher({ validateDs: false }) })).status, 'unverified');
  const keyPair = (algorithm, namedCurve, signatureHash) => {
    const pair = generateKeyPairSync('ec', { namedCurve });
    const { x, y } = pair.publicKey.export({ format: 'jwk' });
    const wire = Buffer.concat([Buffer.from([1, 1, 3, algorithm]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]);
    const sum = wire.reduce((total, byte, index) => total + (index % 2 ? byte : byte << 8), 0);
    const tag = (sum + (sum >>> 16)) & 0xffff;
    const digest = createHash('sha256').update(wireName(config.zone)).update(wire).digest();
    return { wire, tag, digest, ds: Buffer.concat([Buffer.from([tag >> 8, tag & 255, algorithm, 2]), digest]),
      algorithm, signatureHash, privateKey: pair.privateKey };
  };
  const prior = keyPair(13, 'prime256v1', 'sha256');
  const successor = keyPair(14, 'secp384r1', 'sha384');
  const dnskeys = [prior.wire, successor.wire].sort(Buffer.compare);
  const signedRecords = (signer, type, name, rdata, expirationOffset = 600) => {
    const signatureHeader = Buffer.from([0, type, signer.algorithm, name.split('.').length, 0, 0, 1, 44,
      0, 0, 0, 0, 0, 0, 0, 0, signer.tag >> 8, signer.tag & 255]);
    const now = Math.floor(Date.now() / 1000);
    signatureHeader.writeUInt32BE(now + expirationOffset, 8);
    signatureHeader.writeUInt32BE(now - 60, 12);
    const zone = wireName(config.zone);
    const records = rdata.flatMap(row => [wireName(name), Buffer.from([0, type, 0, 1, 0, 0, 1, 44, 0, row.length]), row]);
    const signature = sign(signer.signatureHash, Buffer.concat([signatureHeader, zone, ...records]),
      { key: signer.privateKey, dsaEncoding: 'ieee-p1363' });
    return Buffer.concat([signatureHeader, zone, signature]);
  };
  const proofResolver = (signers, { expiration = 600, authenticated = true, alter = false, answerKeys = [], wrongAnswer = false } = {}) => async (url, request) => {
    const packet = Buffer.from(request.body);
    const type = packet.readUInt16BE(packet.indexOf(0, 12) + 1);
    const signatures = signers.map(key => signedRecords(key, 48, config.zone, dnskeys, expiration));
    if (alter && signatures.length) signatures[0][signatures[0].length - 1] ^= 1;
    let records = type === 43 ? [[43, prior.ds], [43, successor.ds]] : [
      ...dnskeys.toReversed().map(key => [48, key]), ...signatures.map(signature => [46, signature]),
    ];
    if (type === 1 || type === 28) {
      const address = type === 1 ? Buffer.from([127, 0, 0, 1]) : Buffer.from('20010db8000000000000000000000001', 'hex');
      const signed = Buffer.from(address);
      if (wrongAnswer) signed[signed.length - 1] ^= 1;
      records = [[type, address], ...answerKeys.map(key => [46, signedRecords(key, type, host, [signed])])];
    } else if (![43, 48].includes(type)) return zoneFetcher()(url, request);
    return new Response(dnsResponse(packet, type === 48 && !authenticated ? 0x8180 : 0x81a0, records),
      { headers: { 'content-type': 'application/dns-message' } });
  };
  const proofPolicy = { ...audited, zoneChecks: { ...audited.zoneChecks, proveDnskey: true } };
  const auditProof = async (signers, options) => checkWorkflowDns(proofPolicy, host, { fetcher: proofResolver(signers, options) });
  const priorOnly = await auditProof([prior]);
  assert.deepEqual(priorOnly.zoneAudit.dnskey.signers.map(record => record.keyTag), [prior.tag], 'A published successor is insufficient without its signature');
  const successorOnly = await auditProof([successor]);
  assert.equal(successorOnly.status, 'resolved');
  assert.deepEqual(successorOnly.zoneAudit.dnskey.signers.map(record => record.digest), [successor.digest.toString('hex')]);
  validateZoneAudit(successorOnly.zoneAudit, config.zone, new Date().toISOString(), successorOnly);
  const forged = structuredClone(successorOnly.zoneAudit);
  forged.dnskey.signers = [forged.delegation[0]];
  assert.throws(() => validateZoneAudit(forged, config.zone, new Date().toISOString()), /verified signatures/);
  for (const options of [{ expiration: -1 }, { authenticated: false }, { alter: true }]) {
    assert.equal((await auditProof([successor], options)).status, 'unverified');
  }
  const incomplete = await auditProof([prior, successor], { answerKeys: [prior] });
  assert.equal(incomplete.zoneAudit.dnskey.signers.length, 2);
  assert.deepEqual(incomplete.zoneAudit.answerSignatures.algorithms, [13]);
  const dual = openSignedEnvelope(await runTrustProbe({ ...base, dns: proofPolicy },
    { fetcher: proofResolver([prior, successor], { answerKeys: [prior, successor] }) }), 'workflow-check', [keys.publicKey]).payload;
  assert.equal(dual.operation, 'passed');
  assert.deepEqual(dual.dns.zoneAudit.answerSignatures.algorithms, [13, 14]);
  validateZoneAudit(dual.dns.zoneAudit, config.zone, dual.observedAt, dual.dns);
  assert.throws(() => validateZoneAudit(dual.dns.zoneAudit, config.zone, dual.observedAt, { ...dual.dns, addresses: ['127.0.0.2'] }),
    /Signed addresses differ/);
  const fabricated = structuredClone(incomplete.zoneAudit);
  fabricated.answerSignatures.algorithms.push(14);
  assert.throws(() => validateZoneAudit(fabricated, config.zone, new Date().toISOString(), incomplete), /Answer algorithms differ/);
  assert.deepEqual((await auditProof([prior, successor], { answerKeys: [prior, successor], wrongAnswer: true }))
    .zoneAudit.answerSignatures.algorithms, []);
  assert.deepEqual((await auditProof([prior], { answerKeys: [prior, successor] })).zoneAudit.answerSignatures.algorithms, [13]);
  const ipv6 = await checkWorkflowDns({ ...proofPolicy, recordType: 'AAAA', expectedAddresses: ['2001:db8::1'] }, host,
    { fetcher: proofResolver([prior, successor], { answerKeys: [prior, successor] }) });
  assert.deepEqual(ipv6.zoneAudit.answerSignatures.algorithms, [13, 14]);
  validateZoneAudit(ipv6.zoneAudit, config.zone, new Date().toISOString(), ipv6);
  const aliasHost = 'checkout.edge.example';
  const effective = { ...doh, effectiveCaa: { expected: ['0 issue ca.example'] } };
  const queried = [];
  const effectiveResolver = ({ aliasIssuer = null, failed = false, parentAuthenticated = true } = {}) => async (_, request) => {
    const packet = Buffer.from(request.body);
    const end = packet.indexOf(0, 12);
    const type = packet.readUInt16BE(end + 1);
    const labels = [];
    for (let at = 12; at < end; at += 1 + packet[at]) labels.push(packet.toString('ascii', at + 1, at + 1 + packet[at]));
    const name = labels.join('.');
    queried.push([name, type]);
    const issuerValue = issuer => Buffer.concat([Buffer.from([0, 5]), Buffer.from('issue' + issuer)]);
    let result;
    if (type === 1) result = answer(packet, 0x81a0, Buffer.from([127, 0, 0, 1]));
    else if (name === host) result = answer(packet, 0x81a0, wireName(aliasHost), 5);
    else if (name === aliasHost) result = answer(packet, failed ? 0x8182 : 0x81a0, aliasIssuer ? issuerValue(aliasIssuer) : null);
    else result = answer(packet, parentAuthenticated ? 0x81a0 : 0x8180, name === 'corp.example' ? issuerValue('ca.example') : null);
    return new Response(result, { headers: { 'content-type': 'application/dns-message' } });
  };
  const inherited = await checkWorkflowDns(effective, host, { fetcher: effectiveResolver() });
  assert.equal(inherited.status, 'resolved');
  assert.deepEqual(queried, [[host, 1], [host, 257], [aliasHost, 257], ['corp.example', 257]]);
  assert.deepEqual(inherited.effectiveCaa.steps[1], { name: 'corp.example', owner: 'corp.example', status: 'authenticated', records: ['0 issue ca.example'] });
  validateEffectiveCaa(inherited.effectiveCaa, host);
  const opened = openSignedEnvelope(await runTrustProbe({ ...base, dns: effective }, { fetcher: effectiveResolver() }),
    'workflow-check', [keys.publicKey]).payload;
  assert.ok(matchesDnsPolicy({ config: { ...effective, name: host }, updatedAt: new Date(0).toISOString() }, opened));
  assert.equal(opened.operation, 'passed');
  const denied = openSignedEnvelope(await runTrustProbe({ ...base, dns: effective }, { fetcher: effectiveResolver({ aliasIssuer: 'unexpected.example' }) }),
    'workflow-check', [keys.publicKey]).payload;
  assert.equal(denied.dns.status, 'mismatch');
  assert.equal(denied.dns.effectiveCaa.steps[0].owner, aliasHost);
  assert.equal(denied.operation, 'unverified');
  assert.equal(requests, 3, 'An effective CAA mismatch must block the positive trust assertion');
  assert.equal((await checkWorkflowDns(effective, host, { fetcher: effectiveResolver({ failed: true }) })).status, 'unverified');
  assert.equal((await checkWorkflowDns(effective, host, { fetcher: effectiveResolver({ parentAuthenticated: false }) })).status, 'unverified');
  assert.throws(() => validateEffectiveCaa({ ...inherited.effectiveCaa, steps: inherited.effectiveCaa.steps.slice(0, 1) }, host), /stopped/);
  await assert.rejects(() => checkWorkflowDns(config, 'outside.example'), /outside the enrolled zone/);
  console.log('DNS evidence verified HTTPS, address and zone drift, DNSSEC delegation, effective CAA inheritance and aliases, and separate TLS rejection.');
} finally {
  await Promise.all(servers.map(instance => new Promise(resolve => instance.close(resolve))));
  rmSync(root, { force: true, recursive: true });
}
