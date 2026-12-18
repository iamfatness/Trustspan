import assert from 'node:assert/strict';
import { once } from 'node:events';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync,
  symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { approveDeployment, openDeploymentReceipt, prepareDeploymentReport, proposeDeployment,
  sealDeploymentCheck, verifyDeployment } from '../../src/trust-certificate-deployment.mjs';
import { certificateBundle, linuxConfiguration, probeLinuxListener, runLinuxDeployment } from '../../src/trust-linux-deployment.mjs';

const [mode, output] = process.argv.slice(2);
const apache = mode === '--apache';
const adapter = apache ? 'apache' : 'nginx';
const directory = mkdtempSync('/tmp/trustspan-' + adapter + '-');
const local = { directory, upstreamPort: 18083, [adapter]: apache ? '/usr/sbin/apache2' : '/usr/sbin/nginx',
  caFile: join(directory, 'ca.pem') };
const payload = 'order-lookup-ok\n';
const actors = ['owner', 'approver', 'nginx-host', 'first-client', 'second-client'].map(id => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { keyPair: { publicKey, privateKey }, key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    identity: { id, publicKey: publicKey.export({ type: 'spki', format: 'pem' }) } };
});
const [operator, approver, runner, ...observers] = actors;
const hostname = 'portal.trustspan.test';
const enrollment = { schemaVersion: 1, target: adapter + '-fixture', revision: 1, adapter, hostname, port: 18444,
  path: '/order-lookup', responseSha256: digest(payload), bindingSha256: '', caSha256: '', deniedLeaves: [],
  operator: operator.identity, approver: approver.identity, runner: runner.identity,
  observers: observers.map((actor, index) => ({ ...actor.identity, address: '127.0.0.' + (index + 1) })) };
const config = join(directory, apache ? 'httpd.conf' : 'nginx.conf');
let rejectedVersion;
let pendingRequest;
const app = createServer(async (req, res) => {
  const pending = pendingRequest;
  if (pending) {
    pendingRequest = null;
    pending.start();
    await pending.gate;
  }
  const fail = readlinkSync(join(directory, 'current')) === rejectedVersion;
  res.writeHead(req.url === enrollment.path && !fail ? 200 : 503);
  res.end(fail ? 'order-lookup-unavailable\n' : payload);
});
let listener;
const command = (binary, args) => execFileSync(binary, args, { cwd: directory, stdio: 'pipe', timeout: 8000 });
const openssl = command.bind(null, '/usr/bin/openssl');

function issue(name, serial) {
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + hostname,
    '-keyout', name + '.key', '-out', name + '.csr']);
  openssl(['x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', String(serial),
    '-days', '3', '-extfile', 'leaf.cnf', '-out', name + '.pem']);
  const ref = certificateBundle(join(directory, name + '.pem'));
  const path = join(directory, 'versions', ref.bundleSha256);
  mkdirSync(path, { mode: 0o700 });
  copyFileSync(join(directory, name + '.pem'), join(path, 'fullchain.pem'));
  copyFileSync(join(directory, name + '.key'), join(path, 'privkey.pem'));
  chmodSync(join(path, 'privkey.pem'), 0o600);
  return ref;
}

const makeInput = (before, after, previousReport = null, predecessor = null) => {
  const proposal = proposeDeployment(enrollment, { action: predecessor ? 'rollback' : 'deploy', before, after,
    predecessor: predecessor ? hash(predecessor) : null }, operator.key);
  const approval = approveDeployment(enrollment, proposal, approver.key);
  return { proposal, approval, predecessor, previousReport };
};
const apply = input => runLinuxDeployment('apply', enrollment, local, input, runner.key);
const inspect = input => runLinuxDeployment('inspect', enrollment, local, input, runner.key);
const verify = report => verifyDeployment(enrollment, report);

try {
  mkdirSync(join(directory, 'versions'));
  mkdirSync(join(directory, 'dispatch'));
  openssl(['req', '-new', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-subj', '/CN=Trustspan ' + adapter + ' fixture CA', '-days', '4', '-keyout', 'ca.key', '-out', 'ca.pem']);
  writeFileSync(join(directory, 'leaf.cnf'), 'subjectAltName=DNS:' + hostname + '\nextendedKeyUsage=serverAuth\n');
  const ca = readFileSync(local.caFile);
  enrollment.caSha256 = digest(ca);
  const original = issue('original', 1);
  const replacement = issue('replacement', 2);
  const failed = issue('failed', 3);
  const badKey = issue('bad-key', 4);
  copyFileSync(join(directory, 'failed.key'), join(directory, 'versions', badKey.bundleSha256, 'privkey.pem'));
  const pointer = join(directory, 'current');
  symlinkSync('versions/' + original.bundleSha256, pointer);
  const configBody = linuxConfiguration(enrollment, directory, local.upstreamPort);
  enrollment.bindingSha256 = digest(configBody);
  writeFileSync(config, configBody);
  app.listen(local.upstreamPort, '127.0.0.1');
  await once(app, 'listening');
  listener = spawn(local[adapter], apache ? ['-d', directory, '-f', config, '-DFOREGROUND'] :
    ['-p', directory + '/', '-c', config, '-g', 'daemon off;'], { stdio: ['ignore', 'ignore', 'inherit'] });
  const probe = actor => probeLinuxListener(enrollment, actor.address, ca);
  let baseline;
  const startupDeadline = Date.now() + 10_000;
  do {
    baseline = await probe(enrollment.observers[0]);
    if (baseline.leafSha256 === original.leafSha256 && baseline.status === 200) break;
    await delay(100);
  } while (listener.exitCode === null && Date.now() < startupDeadline);
  assert.deepEqual(baseline, { leafSha256: original.leafSha256, responseSha256: digest(payload), status: 200 },
    adapter + ' did not serve the enrolled baseline');

  const rejected = makeInput(original, badKey);
  assert.throws(() => approveDeployment(enrollment, rejected.proposal, operator.key), /Untrusted signer/);
  assert.equal(openDeploymentReceipt(enrollment, await apply(rejected)).reason, 'candidate-rejected');
  assert.equal(readlinkSync(pointer), 'versions/' + original.bundleSha256);
  const drift = makeInput(failed, replacement);
  assert.equal(openDeploymentReceipt(enrollment, await apply(drift)).reason, 'binding-drift');
  assert.equal(readlinkSync(pointer), 'versions/' + original.bundleSha256);

  const first = makeInput(original, replacement);
  const gate = Promise.withResolvers();
  const started = Promise.withResolvers();
  pendingRequest = { start: started.resolve, gate: gate.promise };
  const inFlight = probe(enrollment.observers[0]);
  const applied = await (async () => {
    try {
      assert.equal(await Promise.race([started.promise.then(() => 'started'), inFlight.then(() => 'ended')]), 'started');
      return await apply(first);
    } finally { gate.resolve(); }
  })();
  const completed = await inFlight;
  assert.equal(completed.status, 200, 'A request in flight completed during graceful reload');
  assert.equal(completed.leafSha256, original.leafSha256);
  assert.equal(openDeploymentReceipt(enrollment, applied).served, replacement.leafSha256);
  await assert.rejects(apply(first), /Resolve the most recent deployment/);
  // Discard the first receipt and recover the configured and served state without another reload.
  const readAfterReload = async (input, leaf) => {
    let result;
    let consecutive = 0;
    const deadline = Date.now() + 5000;
    do {
      result = await inspect(input);
      const observed = openDeploymentReceipt(enrollment, result);
      const matches = observed.execution === 'read-back' && observed.configured?.leafSha256 === leaf && observed.served === leaf;
      consecutive = matches ? consecutive + 1 : 0;
      // Wait for repeated fresh connections before using this reload as the next proposal's predecessor.
      if (consecutive === 3) return result;
      await delay(100);
    } while (Date.now() < deadline);
    assert.fail('Configured and served leaves did not converge: ' + JSON.stringify(openDeploymentReceipt(enrollment, result)));
  };
  const recovered = await readAfterReload(first, replacement.leafSha256);
  assert.equal(openDeploymentReceipt(enrollment, recovered).reason, 'reconciled');
  const check = async (receipt, index) => {
    const identity = enrollment.observers[index];
    const { configured } = openDeploymentReceipt(enrollment, receipt);
    let result;
    for (let attempt = 0; attempt < 10; attempt++) {
      result = await probe(identity);
      if (result.leafSha256 === configured?.leafSha256 && result.status !== null) break;
      await delay(50);
    }
    await delay(2);
    return sealDeploymentCheck(enrollment, receipt, identity.id, result, observers[index].key);
  };
  const east = await check(recovered, 0);
  const west = await check(recovered, 1);
  const verified = prepareDeploymentReport(enrollment, first, recovered, [east, west]);
  assert.equal(verify(verified).status, 'verified', JSON.stringify(verify(verified)));
  assert.equal(verify({ ...verified, checks: [east] }).status, 'held');
  assert.throws(() => verify({ ...verified, checks: [east, east] }), /distinct enrolled observer/);
  const cross = openSignedEnvelope(west, 'certificate-deployment-check', [observers[1].keyPair.publicKey]).payload;
  assert.throws(() => verify({ ...verified, checks: [east, seal({ ...cross, receipt: '1'.repeat(64) }, observers[1].key)] }));
  const approval = openSignedEnvelope(first.approval, 'certificate-deployment-approval', [approver.keyPair.publicKey]).payload;
  assert.throws(() => verify({ ...verified, approval: seal({ ...approval, proposal: '2'.repeat(64) }, approver.key) }));

  // Inject an application policy failure for exactly the candidate under test.
  rejectedVersion = 'versions/' + failed.bundleSha256;
  const second = makeInput(replacement, failed, verified);
  const secondDispatch = openDeploymentReceipt(enrollment, await apply(second));
  assert.notEqual(secondDispatch.execution, 'held', JSON.stringify({ expectedBefore: replacement.leafSha256, ...secondDispatch }));
  const secondReceipt = await readAfterReload(second, failed.leafSha256);
  const held = prepareDeploymentReport(enrollment, second, secondReceipt,
    [await check(secondReceipt, 0), await check(secondReceipt, 1)]);
  const failedOutcome = verify(held);
  assert.equal(failedOutcome.status, 'held');
  assert.ok(failedOutcome.configured && failedOutcome.served);
  assert.ok(failedOutcome.checks.every(item => item.outcome === 'failed'));
  await assert.rejects(apply(makeInput(failed, original, held)), /Verify or roll back/);
  const rollback = makeInput(failed, replacement, null, held);
  const rollbackDispatch = openDeploymentReceipt(enrollment, await apply(rollback));
  assert.notEqual(rollbackDispatch.execution, 'held', JSON.stringify({ expectedBefore: failed.leafSha256, ...rollbackDispatch }));
  const restoredReceipt = await readAfterReload(rollback, replacement.leafSha256);
  const restored = prepareDeploymentReport(enrollment, rollback, restoredReceipt,
    [await check(restoredReceipt, 0), await check(restoredReceipt, 1)]);
  assert.equal(verify(restored).status, 'rollback-verified');
  assert.equal(readlinkSync(pointer), 'versions/' + replacement.bundleSha256);
  assert.throws(() => verify({ ...restored, predecessor: verified }));
  const file = apache ? output : mode;
  if (file) {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify({ evidenceClass: 'local-integration-fixture',
      enrollment, verified, held, restored }, null, 2) + '\n');
  }
  console.log(adapter + ' deployment, in-flight request, drift, key mismatch, read-only reconciliation, application hold and rollback verified');
} finally {
  if (listener && listener.exitCode === null) {
    const stopped = once(listener, 'exit');
    listener.kill(apache ? 'SIGWINCH' : 'SIGQUIT');
    await stopped;
  }
  if (app.listening) await new Promise(resolve => app.close(resolve));
  rmSync(directory, { recursive: true });
}
