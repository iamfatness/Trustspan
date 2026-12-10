import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { cloudflareEdgeBinding, inspectCloudflareEdgeCandidate, runCloudflareEdgeDeployment } from '../../src/trust-cloudflare-edge-deployment.mjs';
import { approveDeployment, openDeploymentReceipt, prepareDeploymentReport, proposeDeployment, sealDeploymentCheck,
  verifyDeployment } from '../../src/trust-certificate-deployment.mjs';
import { probeLinuxListener } from '../../src/trust-linux-deployment.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-cloudflare-edge-'));
const file = name => join(directory, name);
const read = name => readFileSync(file(name));
const openssl = (...args) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore', timeout: 8000 });
const accountId = 'a'.repeat(32);
const zoneId = 'b'.repeat(32);
const zoneName = 'edge.fixture';
const hostname = 'orders.' + zoneName;
const response = 'edge order lookup passed\n';
const names = ['before', 'replacement'];
const versions = names.map((name, index) => ({ name, id: String(index + 1).repeat(32), certificateFile: file(name + '.pem') }));
const writerEnv = 'TRUSTSPAN_CF_FIXTURE_WRITER';
const readerEnv = 'TRUSTSPAN_CF_FIXTURE_READER';
process.env[writerEnv] = 'fixture-writer';
process.env[readerEnv] = 'fixture-reader';

const keys = ['operator', 'approver', 'runner', 'edge-east', 'edge-west'].map(id => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  return { privateKey, identity: { id, publicKey } };
});
const [operator, approver, runner, ...observers] = keys;
let service;
let active = versions[0];
let plan = 'enterprise';
let lose = true;
let failOriginal = false;
let writes = 0;
let snapshots = 0;
let driftOn = 0;

try {
  openssl('req', '-new', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-subj',
    '/CN=Trustspan Cloudflare edge fixture CA', '-days', '4', '-keyout', 'ca.key', '-out', 'ca.pem');
  writeFileSync(file('leaf.cnf'), 'subjectAltName=DNS:' + hostname + '\nextendedKeyUsage=serverAuth\n');
  const ca = read('ca.pem');
  const staged = new Map();
  const uploads = versions.map((version, index) => {
    const { name, id } = version;
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + hostname,
      '-keyout', name + '.key', '-out', name + '.csr');
    openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial',
      String(index + 1), '-days', '3', '-extfile', 'leaf.cnf', '-out', name + '.pem');
    const cert = read(name + '.pem');
    staged.set(name, { cert, key: read(name + '.key') });
    return { id, zone_id: zoneId, hosts: [hostname], status: 'active', type: 'legacy_custom',
      expires_on: new X509Certificate(cert).validToDate.toISOString(), uploaded_on: new Date().toISOString(), priority: 10 - index };
  });
  service = createServer(staged.get(active.name), (req, res) => {
    assert.equal(req.url, '/orders');
    const fail = failOriginal && active.name === 'before';
    res.writeHead(fail ? 503 : 200).end(fail ? 'dependency unavailable' : response);
  });
  service.listen(0, '0.0.0.0');
  await once(service, 'listening');
  // Keep the signed enrollment on 443 and map the fixture's TLS requests to its own socket.
  const fixturePort = service.address().port;
  const probe = (target, address, anchor) => probeLinuxListener({ ...target, port: fixturePort }, address, anchor);
  const local = { accountId, zoneId, zoneName, caFile: file('ca.pem'), readTokenEnv: readerEnv, writeTokenEnv: writerEnv,
    stateDirectory: directory, exclusiveWriter: true, mode: 'legacy-custom-priority', versions };
  const enrollment = { schemaVersion: 1, adapter: 'cloudflare-edge', target: 'cloudflare-edge-fixture', revision: 1, hostname,
    port: 443, path: '/orders', responseSha256: digest(response), bindingSha256: cloudflareEdgeBinding(local), caSha256: digest(ca),
    deniedLeaves: [], operator: operator.identity, approver: approver.identity, runner: runner.identity,
    observers: observers.map((actor, index) => ({ ...actor.identity, address: '127.0.0.' + (index + 1) })) };

  const fetcher = async (url, request) => {
    assert.equal(url.origin, 'https://api.cloudflare.com');
    const base = '/client/v4/zones/' + zoneId;
    const body = (result, result_info) => Response.json({ success: true, result, result_info });
    if (request.method === 'PUT') {
      assert.equal(request.headers.authorization, 'Bearer fixture-writer');
      assert.equal(url.pathname, base + '/custom_certificates/prioritize');
      assert.equal(plan, 'enterprise');
      const sorted = [...uploads].sort((a, b) => b.priority - a.priority);
      const [winner, standby] = sorted;
      const intended = JSON.parse(request.body).certificates;
      assert.deepEqual(intended, [{ id: standby.id, priority: winner.priority }, { id: winner.id, priority: standby.priority }]);
      for (const item of intended) uploads.find(row => row.id === item.id).priority = item.priority;
      writes++;
      if (lose) {
        lose = false;
        throw new Error('Cloudflare committed the priority update and dropped the response');
      }
      return body(uploads);
    }
    assert.equal(request.headers.authorization, 'Bearer fixture-reader');
    assert.equal(request.method, undefined);
    if (url.pathname === base) return body({ id: zoneId, account: { id: accountId }, name: zoneName, status: 'active', plan: { legacy_id: plan } });
    assert.equal(url.pathname, base + '/custom_certificates');
    snapshots++;
    if (snapshots === driftOn) uploads[1].modified_on = new Date().toISOString();
    return body(uploads, { total_pages: 1, total_count: 2 });
  };
  const settle = () => {
    const winner = [...uploads].sort((a, b) => b.priority - a.priority)[0];
    active = versions.find(version => version.id === winner.id);
    service.setSecureContext(staged.get(active.name));
  };
  const check = document => verifyDeployment(enrollment, document);
  const [before, replacement] = await Promise.all(names.map(name => inspectCloudflareEdgeCandidate(enrollment, local, name, { fetcher })));
  const makeInput = (baseline, after, previousReport = null, predecessor = null) => {
    const proposal = proposeDeployment(enrollment, { action: predecessor ? 'rollback' : 'deploy',
      before: baseline, after, predecessor: predecessor && hash(predecessor) }, operator.privateKey);
    return { proposal, approval: approveDeployment(enrollment, proposal, approver.privateKey), predecessor, previousReport };
  };
  const run = (operation, input) => runCloudflareEdgeDeployment(operation, enrollment, local, input, runner.privateKey, { fetcher, probe });
  const payload = receipt => openDeploymentReceipt(enrollment, receipt);
  const collect = async (input, receipt) => {
    const checks = [];
    for (const [index, actor] of enrollment.observers.entries()) {
      const result = await probe(enrollment, actor.address, ca);
      await delay(2);
      checks.push(sealDeploymentCheck(enrollment, receipt, actor.id, result, observers[index].privateKey));
    }
    return prepareDeploymentReport(enrollment, input, receipt, checks);
  };

  plan = 'free';
  assert.equal(payload(await run('apply', makeInput(before, replacement))).execution, 'held');
  assert.equal(writes, 0);
  plan = 'enterprise';
  uploads[1].type = 'sni_custom';
  assert.equal(payload(await run('apply', makeInput(before, replacement))).execution, 'held');
  uploads[1].type = 'legacy_custom';
  driftOn = snapshots + 2;
  assert.equal(payload(await run('apply', makeInput(before, replacement))).execution, 'held');
  assert.equal(writes, 0);

  const first = makeInput(before, replacement);
  assert.equal(payload(await run('apply', first)).execution, 'uncertain');
  assert.equal(writes, 1);
  await assert.rejects(run('apply', first), /Resolve the most recent deployment/);
  const pending = await collect(first, await run('inspect', first));
  assert.equal(check(pending).status, 'held');
  settle();
  const verified = await collect(first, await run('inspect', first));
  assert.equal(check(verified).status, 'verified');
  assert.equal(writes, 1);

  failOriginal = true;
  const second = makeInput(replacement, before, verified);
  await run('apply', second);
  settle();
  const held = await collect(second, await run('inspect', second));
  assert.equal(check(held).status, 'held');
  assert.ok(check(held).configured && check(held).served);
  assert.ok(check(held).checks.every(row => row.outcome === 'failed'));
  const rollback = makeInput(before, replacement, null, held);
  await run('apply', rollback);
  settle();
  const restored = await collect(rollback, await run('inspect', rollback));
  assert.equal(check(restored).status, 'rollback-verified');
  assert.equal(writes, 3);
  assert.deepEqual(uploads.map(row => row.id), versions.map(row => row.id));
  if (process.argv[2]) writeFileSync(process.argv[2], JSON.stringify({ evidenceClass: 'provider-response-fixture',
    enrollment, verified, held, restored }, null, 2) + '\n');
  console.log('Verified Cloudflare entitlement guard, one priority update after a lost response, signed client hold and exact rollback');
} finally {
  delete process.env[writerEnv];
  delete process.env[readerEnv];
  if (service?.listening) await new Promise(resolve => service.close(resolve));
  rmSync(directory, { recursive: true });
}
