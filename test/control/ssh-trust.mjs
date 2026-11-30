import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, connect } from 'node:net';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, openSignedEnvelope, seal, target as selection } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { inventoryCbom } from '../../src/trust-cbom.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { readSshOutcome, sshEndpoint, sshOperation } from '../../src/trust-ssh.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const real = process.env.TRUSTSPAN_TEST_SSHD === '1';
const dir = mkdtempSync(join(tmpdir(), 'trustspan-ssh-fixture-'));
const db = new DatabaseSync(':memory:');
let daemon;
let daemonOutput = '';
const file = name => join(dir, name);
const shell = (command, args) => execFileSync(command, args, { cwd: dir, stdio: 'ignore', windowsHide: true });
const publicPin = name => createHash('sha256').update(Buffer.from(readFileSync(file(name), 'utf8').trim().split(/\s+/)[1], 'base64')).digest('hex');
const keys = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

try {
  for (const handle of ['host', 'other-host', 'user', 'ca']) shell('ssh-keygen', ['-qt', 'ed25519', '-N', '', '-f', file(handle)]);
  shell('ssh-keygen', ['-qs', file('ca'), '-I', 'private-fixture-identity', '-n', 'fixture-observer', '-V', '-5m:+10m', file('user.pub')]);
  const username = real ? userInfo().username : 'fixture';
  let port = 2222;
  if (real) {
    chmodSync(dir, 0o755);
    const reserve = createServer().listen(0, '127.0.0.1');
    await once(reserve, 'listening');
    port = reserve.address().port;
    await new Promise(resolve => reserve.close(resolve));
    writeFileSync(file('principals'), 'fixture-observer\n');
    // A raw user key is allowed in the fixture so the client must prove it used a certificate.
    writeFileSync(file('authorized'), readFileSync(file('user.pub')));
    writeFileSync(file('sshd.conf'), [
      'ListenAddress 127.0.0.1', 'Port ' + port, 'HostKey ' + file('host'), 'PidFile ' + file('sshd.pid'),
      'UsePAM yes', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'AuthenticationMethods publickey',
      'PermitRootLogin no', 'AllowUsers ' + username, 'StrictModes no', 'DisableForwarding yes', 'MaxSessions 0',
      'TrustedUserCAKeys ' + file('ca.pub'), 'AuthorizedPrincipalsFile ' + file('principals'), 'AuthorizedKeysFile ' + file('authorized'),
    ].join('\n') + '\n');
    shell('sudo', ['-n', 'install', '-d', '-m', '0755', '/run/sshd']);
    daemon = spawn('sudo', ['-n', '/usr/sbin/sshd', '-D', '-e', '-f', file('sshd.conf')], { stdio: ['ignore', 'ignore', 'pipe'] });
    daemon.stderr.on('data', part => { daemonOutput = (daemonOutput + part.toString()).slice(-8000); });
    let ready = false;
    for (let i = 0; i < 40 && !ready && daemon.exitCode === null; i++) {
      ready = await new Promise(resolve => {
        const socket = connect(port, '127.0.0.1', () => { socket.destroy(); resolve(true); });
        socket.once('error', () => resolve(false));
      });
      if (!ready) await delay(100);
    }
    assert.ok(ready, 'Disposable SSH server did not start: ' + daemonOutput);
  }

  const [coordinator, approver, observer] = Array.from({ length: 3 }, keys);
  writeFileSync(file('observer.pem'), observer.privateKey);
  const manifest = { schemaVersion: 1, targetId: 'ssh-stage', environment: 'stage', topology: 'operator-runner',
    profile: 'gateway-tls', policySha256: hash('SSH test policy') };
  const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: selection(manifest).targetSha256,
      maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, approvalKeys: [approver.publicKey], evidenceKeys: [observer.publicKey] } };
  const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
  const target = manifest.targetId;
  const trust = new TrustOperations(db, new Map([[target, scope]]));
  const topology = new TrustTopology(trust, () => null);
  trust.topology = topology;
  const workflow = 'access';
  const owner = { id: 'platform', name: 'Private fixture owner' };
  const from = { id: 'entry:access', name: 'Automation observer' };
  const to = { id: 'gateway', name: 'Private fixture gateway', ci: { id: 'a'.repeat(32), owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['manual'] };
  const url = 'ssh://127.0.0.1:' + port;
  const endpoint = sshEndpoint(url, publicPin('host.pub'), publicPin('ca.pub'));
  const vantage = 'automation';
  const policy = hash('Pinned OpenSSH trust');
  trust.discover(target, { workflows: [{ id: workflow, name: 'Automation access', entry: to, edges: [path] }], unmatched: [] });
  const { version } = trust.confirm(target, workflow, 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Authenticate with the enrolled OpenSSH user CA', maxAgeSeconds: 60,
    vantages: { [path.id]: [{ id: vantage, signer: evidenceKeyId(observer.publicKey), endpoint }] } });
  trust.monitor(target, workflow, 'operator', { version, policy });
  const config = { ...endpoint, url, workflow, version, path: path.id, vantage, policy, lane: 'live',
    targetSha256: scope.selected.targetSha256, user: username, identityFile: file('user'), userCertificateFile: file('user-cert.pub'),
    hostPublicKeyFile: file('host.pub'), signingKeyFile: file('observer.pem') };
  const inspection = () => ({ report: trust.healthReport(target, workflow), cbom: inventoryCbom(trust, topology, target).bom });
  const report = record => verifyTrustExport(record.report, 'workflow-health', scope);
  const declared = inspection();
  assert.equal(report(declared).status, 'unverified');
  assert.ok(!declared.cbom.dependencies.length);
  const hostLog = 'debug1: Server host key: ssh-ed25519 SHA256:' + Buffer.from(endpoint.hostKeySha256, 'hex').toString('base64').replace(/=+$/, '') +
    '\ndebug1: Host \'trustspan-probe\' is known and matches the ED25519 host key.\n';
  const observation = async (state, options = {}) => {
    const messages = { rejectedHost: 'Host key verification failed.\n',
      rejectedUser: hostLog + 'fixture@127.0.0.1: Permission denied (publickey).\n',
      accepted: hostLog + 'Authenticated to 127.0.0.1 ([127.0.0.1]:2222) using "publickey".\n' };
    const { fixture, ...extra } = options;
    await delay(3);
    return runTrustProbe({ ...config, ...extra }, real && !fixture ? undefined :
      { sshConnection: () => readSshOutcome(messages[state], endpoint.hostKeySha256) });
  };
  assert.deepEqual(readSshOutcome('Authenticated to fixture using "publickey".', endpoint.hostKeySha256), ['unverified', 'unverified']);
  const wrongHost = real ? { hostPublicKeyFile: file('other-host.pub'), hostKeySha256: publicPin('other-host.pub') } : {};
  const rejected = await observation('rejectedHost', wrongHost);
  assert.equal(openSignedEnvelope(rejected, 'workflow-check', scope.trust.evidenceKeys).payload.trust, 'rejected');
  if (real) assert.throws(() => trust.observe(target, workflow, rejected), /enrolled SSH endpoint/);
  // Project the same declared endpoint through the fixture mismatch path.
  if (real) {
    const invalid = await observation('rejectedHost', { fixture: true });
    trust.observe(target, workflow, invalid);
  } else trust.observe(target, workflow, rejected);
  const hostRejected = inspection();
  assert.equal(report(hostRejected).status, 'broken');
  assert.ok(!hostRejected.cbom.dependencies.length);

  if (real) writeFileSync(file('principals'), 'other-principal\n');
  const denied = await observation('rejectedUser');
  assert.equal(trust.observe(target, workflow, denied).operation, 'failed', daemonOutput);
  const userRejected = inspection();
  assert.equal(report(userRejected).status, 'broken');
  assert.equal(userRejected.cbom.dependencies[0].dependsOn.some(ref => ref.includes('ssh-user-certificate')), false);
  if (real) writeFileSync(file('principals'), 'fixture-observer\n');
  const accepted = await observation('accepted');
  assert.equal(trust.observe(target, workflow, accepted).operation, 'passed', daemonOutput);
  const recovered = inspection();
  assert.equal(report(recovered).status, 'healthy');
  assert.ok(recovered.cbom.dependencies[0].dependsOn.some(ref => ref.includes('ssh-user-certificate')));
  assert.ok(recovered.cbom.components.some(component => component.cryptoProperties?.protocolProperties?.type === 'ssh'));
  assert.doesNotMatch(JSON.stringify(recovered.cbom), /fixture-observer|private-fixture|127\.0\.0\.1|ssh-ed25519-cert-v01/);
  assert.equal(topology.map(target).certificates.length, 0, 'SSH keys must not become X.509 inventory');
  const stale = inventoryCbom(trust, topology, target, Date.now() + 60_001);
  assert.deepEqual([stale.coverage.sshRequired, stale.coverage.sshHostVerified, stale.coverage.sshUserVerified], [1, 0, 0]);
  assert.equal(stale.bom.dependencies.length, 0);
  const changed = openSignedEnvelope(recovered.report, 'workflow-health', [scope.coordinator]).payload;
  changed.paths[0].locations[0].ssh.userTrust = 'rejected';
  assert.throws(() => report({ report: seal(changed, coordinator.privateKey) }), /SSH evidence differs/);
  if (process.env.TRUSTSPAN_SSH_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_SSH_EVIDENCE, JSON.stringify({
    source: real ? 'Disposable OpenSSH user certificate authentication' : 'OpenSSH keys with simulated client diagnostics',
    verification, declared, hostRejected, userRejected, recovered,
  }, null, 2) + '\n');
  console.log(real ? 'Verified isolated OpenSSH host and certificate authentication without a shell.' :
    'Verified signed SSH evidence, distinct configured and observed CBOM relationships, and offline replay.');
} finally {
  if (daemon && daemon.exitCode === null) {
    daemon.kill();
    await once(daemon, 'close');
  }
  db.close();
  rmSync(dir, { recursive: true, force: true });
}
