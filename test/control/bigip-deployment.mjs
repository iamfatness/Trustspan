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
import { bigipBinding, inspectBigipCandidate, runBigipDeployment } from '../../src/trust-bigip-deployment.mjs';
import { approveDeployment, openDeploymentReceipt, prepareDeploymentReport, proposeDeployment,
  sealDeploymentCheck, verifyDeployment } from '../../src/trust-certificate-deployment.mjs';
import { probeLinuxListener } from '../../src/trust-linux-deployment.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-bigip-'));
const file = name => join(directory, name);
const openssl = (...args) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore', timeout: 8000 });
const token = 'fixture-bigip-token';
const tokenEnv = 'TRUSTSPAN_FIXTURE_BIGIP_TOKEN';
process.env[tokenEnv] = token;
const hostname = 'orders.bigip.fixture';
const body = 'partner order read successfully\n';
const names = ['previous', 'replacement', 'failed'];
const versions = names.map(name => ({ name, cert: '/Pilot/' + name + '.crt', key: '/Pilot/' + name + '.key', chain: '/Pilot/ca-chain.crt' }));
const vserver = '/Pilot/orders';
const profile = '/Pilot/orders-clientssl';
const open = async server => {
  server.listen(0, '0.0.0.0');
  await once(server, 'listening');
  return server.address().port;
};
const actors = ['operator', 'reviewer', 'runner', 'client-east', 'client-west'].map(id => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  return { privateKey, identity: { id, publicKey } };
});
const [operator, approver, runner, ...clients] = actors;
let management;
let service;
let active = versions[0];
let loss = true;
let shared = false;
let ha = false;
let managementError;
let generation = 1;
let writes = 0;

try {
  openssl('req', '-new', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-subj', '/CN=Trustspan BIG-IP fixture CA', '-days', '3', '-keyout', 'ca.key', '-out', 'ca.pem');
  const ca = readFileSync(file('ca.pem'));
  const objects = new Map();
  const staged = new Map();
  for (const [index, name] of [...names, 'management'].entries()) {
    const identity = name === 'management' ? 'IP:127.0.0.1' : 'DNS:' + hostname;
    writeFileSync(file('leaf.cnf'), 'subjectAltName=' + identity + '\nextendedKeyUsage=serverAuth\n');
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj',
      '/CN=' + (name === 'management' ? 'management.bigip.fixture' : hostname),
      '-keyout', name + '.key', '-out', name + '.csr');
    openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', String(index + 1),
      '-days', '2', '-extfile', 'leaf.cnf', '-out', name + '.pem');
    const cert = readFileSync(file(name + '.pem'));
    const key = readFileSync(file(name + '.key'));
    staged.set(name, { key, cert });
    if (name === 'management') continue;
    const leaf = new X509Certificate(cert);
    objects.set('/Pilot/' + name + '.crt', { fullPath: '/Pilot/' + name + '.crt', checksum: digest(cert),
      fingerprint: 'SHA256:' + leaf.fingerprint256, expirationDate: String(leaf.validToDate.getTime() / 1000) });
    objects.set('/Pilot/' + name + '.key', { fullPath: '/Pilot/' + name + '.key', checksum: digest(key) });
  }
  objects.set('/Pilot/ca-chain.crt', { fullPath: '/Pilot/ca-chain.crt', checksum: digest(ca) });
  service = createServer(staged.get(active.name), (req, res) => {
    assert.equal(req.url, '/partner-order');
    res.writeHead(active.name === 'failed' ? 503 : 200).end(active.name === 'failed' ? 'downstream unavailable' : body);
  });
  const port = await open(service);
  management = createServer(staged.get('management'), async (req, res) => {
    const json = value => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(value));
    try {
      assert.equal(req.headers['x-f5-auth-token'], token);
      const path = req.url.split('?')[0];
      if (req.method === 'PATCH') {
        assert.equal(path, '/mgmt/tm/ltm/profile/client-ssl/~Pilot~orders-clientssl');
        assert.equal(shared || ha, false);
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const data = JSON.parse(Buffer.concat(chunks));
        const next = versions.find(item => item.name === data.certKeyChain[0]?.name);
        assert.deepEqual(data, { certKeyChain: [next] });
        writes++;
        generation++;
        active = next;
        service.setSecureContext(staged.get(active.name));
        if (loss) {
          loss = false;
          req.socket.destroy();
          return;
        }
        return json({ generation });
      }
      assert.equal(req.method, 'GET');
      if (path === '/mgmt/tm/cm/device') return json({ items: [{ selfDevice: 'true' }, ...(ha ? [{ selfDevice: 'false' }] : [])] });
      if (path === '/mgmt/tm/ltm/virtual') return json({ items: [{ fullPath: vserver }, { fullPath: '/Pilot/unrelated' }] });
      if (path.endsWith('/profiles')) return json({ items: [{
        fullPath: path.endsWith('~Pilot~unrelated/profiles') && !shared ? '/Common/tcp' : profile, context: 'clientside',
      }] });
      if (path === '/mgmt/tm/ltm/profile/client-ssl/~Pilot~orders-clientssl') {
        return json({ fullPath: profile, generation, serverName: hostname, sniDefault: 'false', certKeyChain: [active] });
      }
      const object = objects.get(path.split('/').at(-1).replaceAll('~', '/'));
      assert.ok(object, 'Unexpected fixture management request ' + req.url);
      return json(object);
    } catch (error) {
      managementError = error;
      res.writeHead(500).end();
    }
  });
  const local = { origin: 'https://127.0.0.1:' + await open(management), managementCaFile: file('ca.pem'),
    managementCaSha256: digest(ca), caFile: file('ca.pem'), tokenEnv, stateDirectory: directory, virtualServer: vserver,
    profile, exclusiveWriter: true, versions };
  const enrollment = { schemaVersion: 1, adapter: 'bigip', target: 'bigip-fixture', revision: 1, hostname, port,
    path: '/partner-order', bindingSha256: bigipBinding(local), caSha256: digest(ca), responseSha256: digest(body),
    deniedLeaves: [], operator: operator.identity, approver: approver.identity, runner: runner.identity,
    observers: clients.map((actor, index) => ({ ...actor.identity, address: '127.0.0.' + (index + 1) })) };
  const [before, replacement, failed] = await Promise.all(names.map(name => inspectBigipCandidate(enrollment, local, name)));
  const request = (baseline, after, previousReport = null, predecessor = null) => {
    const proposal = proposeDeployment(enrollment, { action: predecessor ? 'rollback' : 'deploy', before: baseline, after,
      predecessor: predecessor && hash(predecessor) }, operator.privateKey);
    return { proposal, approval: approveDeployment(enrollment, proposal, approver.privateKey), predecessor, previousReport };
  };
  const run = (operation, input) => runBigipDeployment(operation, enrollment, local, input, runner.privateKey);
  const receipt = document => openDeploymentReceipt(enrollment, document);
  const report = async (input, result) => {
    const checks = [];
    for (const [index, observer] of enrollment.observers.entries()) {
      const probe = await probeLinuxListener(enrollment, observer.address, ca);
      await delay(2);
      checks.push(sealDeploymentCheck(enrollment, result, observer.id, probe, clients[index].privateKey));
    }
    return prepareDeploymentReport(enrollment, input, result, checks);
  };
  const verify = document => verifyDeployment(enrollment, document);

  shared = true;
  assert.equal(receipt(await run('apply', request(before, replacement))).execution, 'held');
  assert.equal(writes, 0);
  shared = false;
  ha = true;
  assert.equal(receipt(await run('apply', request(before, replacement))).execution, 'held');
  assert.equal(writes, 0);
  ha = false;

  const nextKey = objects.get(versions[1].key);
  const checksum = nextKey.checksum;
  nextKey.checksum = '1'.repeat(64);
  assert.equal(receipt(await run('apply', request(before, replacement))).execution, 'held');
  assert.equal(writes, 0);
  nextKey.checksum = checksum;

  const first = request(before, replacement);
  const uncertain = await run('apply', first);
  assert.equal(receipt(uncertain).execution, 'uncertain');
  assert.equal(writes, 1);
  await assert.rejects(run('apply', first), /Resolve the most recent deployment/);
  const reconciled = await run('inspect', first);
  assert.equal(writes, 1);
  assert.equal(receipt(reconciled).configured.leafSha256, replacement.leafSha256);
  const verified = await report(first, reconciled);
  assert.equal(verify(verified).status, 'verified');

  const second = request(replacement, failed, verified);
  const held = await report(second, await run('apply', second));
  assert.equal(verify(held).status, 'held');
  assert.ok(verify(held).configured && verify(held).served);
  assert.ok(verify(held).checks.every(check => check.outcome === 'failed'));
  await assert.rejects(run('apply', request(failed, before, held)), /Verify or roll back/);
  await assert.rejects(run('apply', request(failed, before, null, held)));
  const rollback = request(failed, replacement, null, held);
  const restored = await report(rollback, await run('apply', rollback));
  assert.equal(verify(restored).status, 'rollback-verified');
  assert.equal(writes, 3);
  const outage = request(replacement, failed, restored);
  await run('apply', outage);
  service.setSecureContext(staged.get('management'));
  const interrupted = await report(outage, await run('inspect', outage));
  assert.equal(verify(interrupted).status, 'held');
  assert.equal(verify(interrupted).configured, true);
  assert.equal(verify(interrupted).served, false);
  const restoreUnavailable = request(failed, replacement, null, interrupted);
  assert.equal(verify(await report(restoreUnavailable, await run('apply', restoreUnavailable))).status, 'rollback-verified');
  assert.equal(writes, 5);
  assert.equal(managementError, undefined);
  if (process.argv[2]) writeFileSync(process.argv[2], JSON.stringify({ evidenceClass: 'provider-response-fixture',
    enrollment, verified, held, restored }, null, 2) + '\n');
  console.log('Verified BIG-IP fixture profile isolation, lost-response reconciliation, client hold and exact signed rollback');
} finally {
  delete process.env[tokenEnv];
  for (const server of [management, service]) if (server?.listening) await new Promise(resolve => server.close(resolve));
  rmSync(directory, { recursive: true });
}
