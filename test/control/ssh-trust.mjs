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
import { cbomReference, inventoryCbom, signCbom } from '../../src/trust-cbom.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { RiskRecommendations } from '../../src/trust-risk.mjs';
import { verifyRiskNotification } from '../../src/trust-risk-evidence.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { readSshCaOutcome, readSshOutcome, sshEndpoint, sshKeyExchangePurpose, sshOperation } from '../../src/trust-ssh.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { TrustGraph, traverseGraph } from '../../src/trust-graph.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const real = process.env.TRUSTSPAN_TEST_SSHD === '1';
const legacyKex = 'curve25519-sha256';
const kexSupport = real ? execFileSync('ssh', ['-Q', 'kex'], { encoding: 'utf8' }).trim().split(/\r?\n/) : [];
const hybridKex = kexSupport.includes('mlkem768x25519-sha256') ? 'mlkem768x25519-sha256' : 'sntrup761x25519-sha512@openssh.com';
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
  for (const handle of ['host', 'other-host', 'user', 'ca', 'host-ca', 'wrong-host-ca']) shell('ssh-keygen', ['-qt', 'ed25519', '-N', '', '-f', file(handle)]);
  shell('ssh-keygen', ['-qs', file('ca'), '-I', 'private-fixture-identity', '-n', 'fixture-observer', '-V', '-5m:+10m', file('user.pub')]);
  const username = real ? userInfo().username : 'fixture';
  for (const [variant, authority, principal, validity, serial] of [
    ['initial', 'host-ca', '127.0.0.1', '-5m:+10m', '1'],
    ['wrong-ca', 'wrong-host-ca', '127.0.0.1', '-5m:+10m', '2'],
    ['wrong-name', 'host-ca', 'other.example', '-5m:+10m', '3'],
    ['expired', 'host-ca', '127.0.0.1', '-2h:-1h', '4'],
    ['renewed', 'host-ca', '127.0.0.1', '-5m:+15m', '5'],
  ]) {
    shell('ssh-keygen', ['-qs', file(authority), '-h', '-I', 'private-host-certificate-id', '-n', principal, '-z', serial,
      '-V', validity, file('host.pub')]);
    writeFileSync(file(variant + '.pub'), readFileSync(file('host-cert.pub')));
  }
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
    shell('sudo', ['-n', 'install', '-d', '-m', '0755', '/run/sshd']);
  }
  async function stopDaemon() {
    if (!daemon || daemon.exitCode !== null || daemon.signalCode !== null) return;
    const closed = once(daemon, 'close');
    daemon.kill();
    await closed;
  }
  async function startDaemon(certificate, kex) {
    if (!real) return;
    await stopDaemon();
    daemonOutput = '';
    writeFileSync(file('sshd.conf'), [
      'ListenAddress 127.0.0.1', 'Port ' + port, 'HostKey ' + file('host'), 'PidFile ' + file('sshd.pid'),
      ...(certificate ? ['HostCertificate ' + file(certificate + '.pub')] : []),
      ...(kex ? ['KexAlgorithms ' + kex] : []),
      'UsePAM yes', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'AuthenticationMethods publickey',
      'PermitRootLogin no', 'AllowUsers ' + username, 'StrictModes no', 'DisableForwarding yes', 'MaxSessions 0',
      'TrustedUserCAKeys ' + file('ca.pub'), 'AuthorizedPrincipalsFile ' + file('principals'), 'AuthorizedKeysFile ' + file('authorized'),
    ].join('\n') + '\n');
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
  await startDaemon('initial', legacyKex);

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
  const graph = new TrustGraph(trust, topology);
  const risk = new RiskRecommendations(trust, graph);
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
  const inspect = (id, at = Date.now()) => {
    const report = trust.healthReport(target, id, at);
    const { bom: cbom } = inventoryCbom(trust, topology, target, at);
    return { report, cbom, inventory: signCbom(cbom, scope) };
  };
  const inspection = () => inspect(workflow);
  const coverage = (record, at) => verifyCbomCoverage(record.inventory, record.report, scope, at);
  const sshCoverage = (record, hostTrust, userTrust, at) => {
    const result = coverage(record, at);
    assert.deepEqual([result.requiredPairs, result.unknownPairs, result.sshRequiredPairs, result.sshHostVerifiedPairs, result.sshUserVerifiedPairs],
      [1, 0, 1, Number(hostTrust === 'verified'), Number(userTrust === 'accepted')]);
    assert.equal(result.pairs[0].tlsCoverage, 'not-applicable');
    assert.deepEqual([result.pairs[0].ssh.hostTrust, result.pairs[0].ssh.userTrust], [hostTrust, userTrust]);
  };
  const report = record => verifyTrustExport(record.report, 'workflow-health', scope);
  function trace(id, ref, confidence, { at = Date.now(), kind = 'credential' } = {}) {
    const projection = graph.view(target, id, at);
    const subject = projection.nodes.find(node => node.kind === kind && node.ref === ref);
    assert.ok(subject, 'Expected the SSH fingerprint or algorithm in the enrolment graph');
    const result = graph.report(target, id, { revision: projection.revision, subject: subject.id,
      direction: 'consumers', action: 'revoke' }, at);
    assert.ok(verifyTrustExport(result.evidence, 'trust-graph-impact', scope, new Map(), at).rootAffected);
    const service = result.matches.find(match => match.node.ref === to.id);
    assert.deepEqual([service.owner.id, service.confidence], [owner.id, confidence]);
    return result;
  }
  const declared = inspection();
  assert.equal(report(declared).status, 'unverified');
  assert.ok(!declared.cbom.dependencies.length);
  sshCoverage(declared, 'unverified', 'unverified');
  const declaredUserCa = trace(workflow, endpoint.userCaSha256, 'unknown');
  trace(workflow, endpoint.hostKeySha256, 'unknown');
  const hostLog = 'debug1: Server host key: ssh-ed25519 SHA256:' + Buffer.from(endpoint.hostKeySha256, 'hex').toString('base64').replace(/=+$/, '') +
    '\ndebug1: Host \'trustspan-probe\' is known and matches the ED25519 host key.\n';
  const observation = async (state, options = {}) => {
    const messages = { rejectedHost: 'Host key verification failed.\n',
      rejectedUser: hostLog + 'fixture@127.0.0.1: Permission denied (publickey).\n',
      accepted: hostLog + 'Authenticated to 127.0.0.1 ([127.0.0.1]:2222) using "publickey".\n' };
    const { fixture, ...extra } = options;
    await delay(3);
    return runTrustProbe({ ...config, ...extra }, real && !fixture ? undefined :
      { sshConnection: () => {
        const [hostTrust, userTrust] = readSshOutcome(messages[state], endpoint.hostKeySha256);
        const keyExchange = state === 'rejectedUser' ? legacyKex : state === 'accepted' && !fixture ? hybridKex : null;
        return [hostTrust, userTrust, null, keyExchange];
      } });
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
  sshCoverage(hostRejected, 'rejected', 'unverified');
  const rejectedHostKey = trace(workflow, endpoint.hostKeySha256, 'unknown');
  const reviewExchange = (id, algorithm, parameters = []) => risk.review(target, 'operator', {
    id, title: 'Fixture SSH exchange migration', source: 'https://security.example.invalid/ssh-migration',
    publishedOn: '2026-01-01', disposition: 'actionable', urgency: 'planned',
    rationale: 'Verify SSH exchange selection on the automation access workflow.',
    selectors: [{ purpose: sshKeyExchangePurpose, algorithm, parameters }],
    action: 'Review the observed exchange and rehearse the approved change.',
    verification: ['Repeat the signed SSH check and verify certificate authentication.'],
  });
  const legacyAdvisory = reviewExchange('legacy-ssh-exchange', legacyKex.toUpperCase());
  const legacyUnknown = risk.report(target, legacyAdvisory.advisory.id).results[0];
  assert.equal(legacyUnknown.checks[0].state, 'coverage-gap');
  assert.equal(legacyUnknown.canNotify, false);

  if (real) writeFileSync(file('principals'), 'other-principal\n');
  const denied = await observation('rejectedUser');
  assert.equal(trust.observe(target, workflow, denied).operation, 'failed', daemonOutput);
  const userRejected = inspection();
  assert.equal(report(userRejected).status, 'broken');
  const deniedCheck = openSignedEnvelope(denied, 'workflow-check', scope.trust.evidenceKeys).payload;
  assert.equal(deniedCheck.ssh.keyExchange, legacyKex, daemonOutput);
  assert.equal(coverage(userRejected).pairs[0].ssh.keyExchange, legacyKex);
  trace(workflow, sshKeyExchangePurpose + ':' + legacyKex, 'confirmed', { kind: 'algorithm' });
  const notify = record => risk.notify(target, 'operator', { advisory: record.advisory.id, revision: record.revision, workflow });
  const legacyNotice = notify(legacyAdvisory);
  assert.equal(legacyNotice.recommendation.checks[0].detail, legacyKex);
  assert.equal(userRejected.cbom.dependencies[0].dependsOn.some(ref => ref.includes('ssh-user-certificate')), false);
  sshCoverage(userRejected, 'verified', 'rejected');
  const rejectedUserCa = trace(workflow, endpoint.userCaSha256, 'unknown');
  assert.ok(rejectedUserCa.gaps.some(gap => gap.vantage === vantage && gap.source === 'ssh'));
  const verifiedHostWithDeniedUser = trace(workflow, endpoint.hostKeySha256, 'confirmed');
  const falseAcceptance = openSignedEnvelope(rejectedUserCa.evidence, 'trust-graph-impact', [scope.coordinator]).payload;
  falseAcceptance.graph.edges.find(edge => edge.to === rejectedUserCa.subject.id).sources.find(source => source.kind === 'ssh').status = 'observed';
  const { revision, at, name, configuration, evidenceSources, documents, ...projection } = falseAcceptance.graph;
  falseAcceptance.graph.revision = falseAcceptance.input.revision = hash(projection);
  falseAcceptance.result = traverseGraph(falseAcceptance.graph, falseAcceptance.input);
  assert.throws(() => verifyTrustExport(seal(falseAcceptance, coordinator.privateKey), 'trust-graph-impact', scope),
    /SSH dependency differs from the enrolled observation/);
  const claimedUserUse = structuredClone(userRejected.cbom);
  const tested = claimedUserUse.services[0].properties.find(item => item.name === 'trustspan:ssh-user-certificate-tested').value;
  claimedUserUse.dependencies[0].dependsOn.push(tested);
  assert.throws(() => coverage({ ...userRejected, inventory: signCbom(claimedUserUse, scope) }), /SSH runtime dependencies differ/);
  if (real) {
    writeFileSync(file('principals'), 'fixture-observer\n');
    await startDaemon('initial', hybridKex);
  }
  const accepted = await observation('accepted');
  assert.equal(trust.observe(target, workflow, accepted).operation, 'passed', daemonOutput);
  const recovered = inspection();
  assert.equal(report(recovered).status, 'healthy');
  assert.ok(recovered.cbom.dependencies[0].dependsOn.some(ref => ref.includes('ssh-user-certificate')));
  sshCoverage(recovered, 'verified', 'accepted');
  const recoveredUserCa = trace(workflow, endpoint.userCaSha256, 'confirmed');
  const recoveredUserAlgorithm = trace(workflow, 'ssh-user-public-key:ssh-ed25519', 'confirmed', { kind: 'algorithm' });
  trace(workflow, 'ssh-host-public-key:ssh-ed25519', 'confirmed', { kind: 'algorithm' });
  const recoveredCheck = openSignedEnvelope(accepted, 'workflow-check', scope.trust.evidenceKeys).payload;
  assert.equal(recoveredCheck.ssh.keyExchange, hybridKex, daemonOutput);
  assert.equal(coverage(recovered).pairs[0].ssh.keyExchange, hybridKex);
  const recoveredExchange = trace(workflow, sshKeyExchangePurpose + ':' + hybridKex, 'confirmed', { kind: 'algorithm' });
  trace(workflow, recoveredCheck.ssh.userCertificate.fingerprint, 'confirmed');
  const [hybridFamily, hybridParameter] = hybridKex.startsWith('mlkem') ? ['ML-KEM', '768'] : ['SNTRUP', '761'];
  const exactAdvisory = reviewExchange('named-hybrid-ssh-exchange', hybridKex.toUpperCase());
  assert.equal(risk.report(target, exactAdvisory.advisory.id).results[0].checks[0].detail, hybridKex);
  const hybridAdvisory = reviewExchange('hybrid-ssh-exchange', hybridFamily, [hybridParameter]);
  const hybridNotice = notify(hybridAdvisory);
  const sentRisk = [];
  await trust.deliver(target, { routes: [{ id: 'platform-on-call', type: 'webhook', group: owner.id,
    url: 'https://notify.example.invalid/platform' }] }, async (url, options) => {
    assert.equal(url.pathname, '/platform');
    const event = JSON.parse(options.body);
    if (event.kind === 'trust-risk-recommendation') sentRisk.push(event.id);
    return new Response(null, { status: 204 });
  });
  assert.deepEqual(sentRisk, [hybridNotice.id]);
  const heldAdvisory = risk.notificationEvidence(target, legacyNotice.id);
  const deliveredAdvisory = risk.notificationEvidence(target, hybridNotice.id);
  const heldReview = verifyRiskNotification(heldAdvisory, scope);
  assert.equal(heldReview.status, 'held');
  assert.equal(heldReview.delivery.hold.reason, 'fresh-match-required');
  assert.equal(heldReview.workflowHealth, 'broken');
  const legacyAfterChange = risk.report(target, legacyAdvisory.advisory.id);
  assert.equal(legacyAfterChange.total, 0);
  assert.deepEqual(legacyAfterChange.priorNotifications.map(row => [row.notificationId, row.workflow, row.notification, row.holdReason,
    row.notificationEvidence]), [[legacyNotice.id, workflow, 'Held', 'fresh-match-required', true]]);
  const deliveredReview = verifyRiskNotification(deliveredAdvisory, scope);
  assert.equal(deliveredReview.status, 'delivered');
  assert.equal(deliveredReview.matches[0].detail, hybridKex);
  assert.equal(deliveredReview.matches[0].parameter, hybridParameter);
  assert.deepEqual(deliveredReview.delivery.recipientGroupsConfirmed, [owner.id]);
  assert.equal(deliveredReview.delivery.dispatches[0].matches[0].evidenceSha256, hash(accepted));
  const sshWindow = { workflow, purpose: sshKeyExchangePurpose, lane: 'live', policy, to: null, includeReceipts: true,
    selections: { legacy: [legacyKex], successor: [], hybrid: [hybridKex] } };
  const sshTransition = transitionReport(trust, target, { ...sshWindow, from: trust.workflow(target, workflow).monitoringSince });
  const sshHealth = trust.healthReport(target, workflow);
  const sshCriteria = { schemaVersion: 1, purpose: sshKeyExchangePurpose, acceptedSelections: [hybridKex],
    minimumAdoptionPercent: 100, minimumAttemptsPerCohort: 1 };
  const sshReview = verifyTransitionCoverage(sshTransition.evidence, sshHealth, scope, Date.now(), sshCriteria);
  assert.deepEqual(sshReview.sshPaths, [path.id]);
  assert.deepEqual(sshReview.totals, { attempts: 3, legacy: 1, successor: 0, hybrid: 1, other: 0, unknown: 1,
    succeeded: 2, failed: 1, inconclusive: 0 });
  assert.equal(sshReview.probeReceiptsVerified, 3);
  assert.equal(sshReview.readiness.status, 'hold');
  const migrated = transitionReport(trust, target, { ...sshWindow, from: deniedCheck.observedAt });
  const migratedReview = verifyTransitionCoverage(migrated.evidence, trust.healthReport(target, workflow), scope, Date.now(), sshCriteria);
  assert.equal(migratedReview.readiness.status, 'meets-criteria');
  const changedEndpoint = openSignedEnvelope(sshTransition.evidence, 'trust-transition', [scope.coordinator]).payload;
  changedEndpoint.cohorts[0].sshEndpoint.port++;
  assert.throws(() => verifyTransitionCoverage(seal(changedEndpoint, coordinator.privateKey), sshHealth, scope),
    /Transition probe uses a different SSH endpoint/);
  const withoutKex = await observation('accepted', { fixture: true, lane: 'rehearsal' });
  trust.observe(target, workflow, withoutKex);
  const unknownNegotiation = transitionReport(trust, target, { ...sshWindow, lane: 'rehearsal',
    from: trust.workflow(target, workflow).monitoringSince });
  const unknownReview = verifyTrustExport(unknownNegotiation.evidence, 'trust-transition', scope);
  assert.equal(unknownReview.totals.unknown, 1);
  assert.equal(unknownReview.totals.inconclusive, 1);
  const tlsPurpose = 'tls-key-establishment';
  const sshOnlyTransition = transitionReport(trust, target, { workflow, purpose: tlsPurpose, lane: 'live', policy,
    from: trust.workflow(target, workflow).monitoringSince, to: null, includeReceipts: true,
    selections: { legacy: ['x25519'], successor: [], hybrid: ['x25519mlkem768'] } });
  const transitionHealth = trust.healthReport(target, workflow);
  const tlsCriteria = {
    schemaVersion: 1, purpose: tlsPurpose, acceptedSelections: ['x25519mlkem768'],
    minimumAdoptionPercent: 90, minimumAttemptsPerCohort: 1,
  };
  const sshOnlyCoverage = verifyTransitionCoverage(sshOnlyTransition.evidence, transitionHealth, scope, Date.now(), tlsCriteria);
  assert.equal(sshOnlyCoverage.readiness.status, 'not-applicable');
  assert.equal(sshOnlyCoverage.totals.attempts, 0);
  assert.deepEqual(sshOnlyCoverage.excludedSshPaths, [path.id]);
  const wrongPin = structuredClone(recovered.cbom);
  wrongPin.services[0].properties.find(item => item.name === 'trustspan:ssh-host-key-pin').value = tested;
  assert.throws(() => coverage({ ...recovered, inventory: signCbom(wrongPin, scope) }), /SSH pins, checks, or provenance differ/);
  assert.ok(recovered.cbom.components.some(component => component.cryptoProperties?.protocolProperties?.type === 'ssh'));
  assert.doesNotMatch(JSON.stringify(recovered.cbom), /fixture-observer|private-fixture|127\.0\.0\.1|ssh-ed25519-cert-v01/);
  assert.equal(topology.map(target).certificates.length, 0, 'SSH keys must not become X.509 inventory');
  const staleAt = Date.now() + 60_001;
  const stale = inventoryCbom(trust, topology, target, staleAt);
  assert.deepEqual([stale.coverage.sshRequired, stale.coverage.sshHostVerified, stale.coverage.sshUserVerified], [1, 0, 0]);
  assert.equal(stale.bom.dependencies.length, 0);
  sshCoverage(inspect(workflow, staleAt), 'unverified', 'unverified', staleAt);
  trace(workflow, endpoint.userCaSha256, 'unknown', { at: staleAt });
  trace(workflow, sshKeyExchangePurpose + ':' + hybridKex, 'unknown', { kind: 'algorithm', at: staleAt });
  trace(workflow, endpoint.hostKeySha256, 'unknown', { at: staleAt });
  const changed = openSignedEnvelope(recovered.report, 'workflow-health', [scope.coordinator]).payload;
  changed.paths[0].locations[0].ssh.userTrust = 'rejected';
  assert.throws(() => report({ report: seal(changed, coordinator.privateKey) }), /SSH evidence differs/);
  if (process.env.TRUSTSPAN_SSH_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_SSH_EVIDENCE, JSON.stringify({
    evidenceClass: 'fixture', sourceRevision: process.env.GITHUB_SHA ?? null,
    source: real ? 'Disposable OpenSSH user certificate authentication' : 'OpenSSH keys with simulated client diagnostics',
    verification, declared, hostRejected, userRejected, recovered,
    sshTransition: { report: sshTransition.evidence, health: sshHealth },
    sshAdvisory: { held: heldAdvisory, delivered: deliveredAdvisory },
    tlsTransition: { report: sshOnlyTransition.evidence, health: transitionHealth, criteria: tlsCriteria },
    graphImpact: { declaredUserCa: declaredUserCa.evidence, rejectedHostKey: rejectedHostKey.evidence, rejectedUserCa: rejectedUserCa.evidence,
      verifiedHostWithDeniedUser: verifiedHostWithDeniedUser.evidence, recoveredUserCa: recoveredUserCa.evidence,
      recoveredUserAlgorithm: recoveredUserAlgorithm.evidence, recoveredExchange: recoveredExchange.evidence },
  }, null, 2) + '\n');

  const caWorkflow = 'host-ca-access';
  const caFrom = { id: 'entry:' + caWorkflow, name: from.name };
  const caPath = { id: hash({ from: caFrom.id, to: to.id }), from: caFrom, to, sources: ['manual'] };
  trust.discover(target, { workflows: [...trust.snapshot(target).workflows,
    { id: caWorkflow, name: 'CA-backed automation access', entry: to, edges: [caPath] }], unmatched: [] });
  const caEndpoint = sshEndpoint(url, undefined, endpoint.userCaSha256, publicPin('host-ca.pub'));
  const caPolicy = hash('Pinned SSH host and user CAs');
  const caVersion = trust.confirm(target, caWorkflow, 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [caPath.id],
    successCriterion: 'Authenticate the host principal and automation user certificate', maxAgeSeconds: 60,
    vantages: { [caPath.id]: [{ id: vantage, signer: evidenceKeyId(observer.publicKey), endpoint: caEndpoint }] } }).version;
  trust.monitor(target, caWorkflow, 'operator', { version: caVersion, policy: caPolicy });
  const snapshot = () => inspect(caWorkflow);
  const caDeclared = snapshot();
  trace(caWorkflow, caEndpoint.hostCaSha256, 'unknown');
  function targetExchange(now = Date.now()) {
    const view = graph.view(target, workflow, now);
    const result = graph.report(target, workflow, { revision: view.revision, subject: recoveredExchange.subject.id,
      scope: 'target', direction: 'consumers', action: 'change-policy' }, now);
    const verified = verifyTrustExport(result.evidence, 'trust-target-graph-impact', scope, new Map(), now);
    assert.equal(verified.coverageProtocol, 'ssh');
    return { result, verified };
  }
  const missingExchange = targetExchange();
  const directExchange = () => graph.report(target, null, { algorithmRef: sshKeyExchangePurpose + ':' + hybridKex.toUpperCase(),
    direction: 'consumers', action: 'change-policy', scope: 'target' }).evidence;
  const exactMissingExchange = directExchange();
  const missingDirect = verifyTrustExport(exactMissingExchange, 'trust-target-graph-impact', scope);
  assert.equal(missingDirect.subject.ref, sshKeyExchangePurpose + ':' + hybridKex);
  assert.equal(missingDirect.affectedWorkflows, 1);
  assert.equal(missingDirect.coverageWorkflows[0].gaps[0].vantage, vantage);
  assert.equal(missingDirect.coverageWorkflows[0].gaps[0].owner.id, owner.id);
  const [missingObserver] = missingExchange.verified.coverageWorkflows;
  assert.equal(missingExchange.verified.affectedWorkflows, 1);
  assert.equal(missingObserver.workflow, caWorkflow);
  assert.deepEqual(missingObserver.owner, owner);
  assert.deepEqual(missingObserver.gaps, [{ node: hash({ kind: 'service', ref: to.id }), path: caPath.id, vantage,
    at: null, evidenceSha256: null, reason: 'No current verified SSH host observation' }]);
  assert.deepEqual(missingExchange.result.coverageWorkflows[0].gaps, missingObserver.gaps);
  const removedCoverage = openSignedEnvelope(missingExchange.result.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
  removedCoverage.coverageRecords = [];
  assert.throws(() => verifyTrustExport(seal(removedCoverage, coordinator.privateKey), 'trust-target-graph-impact', scope),
    /Query measurement differs from the signed graph scope/);
  const fp = value => Buffer.from(value, 'hex').toString('base64').replace(/=+$/, '');
  const clientLog = (serial, authority = caEndpoint.hostCaSha256) => 'debug1: Server host certificate: ssh-ed25519-cert-v01@openssh.com SHA256:' +
    fp(endpoint.hostKeySha256) + ', serial ' + serial + ' ID "private-host-certificate-id" CA ssh-ed25519 SHA256:' +
    fp(authority) + ' valid from 2026-01-01T00:00:00 to 2027-01-01T00:00:00\n' +
    "debug1: Host '127.0.0.1' is known and matches the ED25519-CERT host certificate.\n";
  assert.deepEqual(readSshCaOutcome(clientLog(1), caEndpoint.hostCaSha256, caEndpoint.hostname), ['unverified', 'unverified', null]);
  const authLog = 'Authenticated to 127.0.0.1 ([127.0.0.1]:2222) using "publickey".\n';
  assert.deepEqual(readSshCaOutcome(clientLog(2, publicPin('wrong-host-ca.pub')) + authLog, caEndpoint.hostCaSha256, caEndpoint.hostname),
    ['rejected', 'unverified', null]);
  const caProbe = async (variant, diagnostic, { kex, fixture = false } = {}) => {
    await startDaemon(variant, kex);
    await delay(5);
    const document = await runTrustProbe({ ...config, ...caEndpoint, hostKeySha256: undefined, hostPublicKeyFile: undefined,
      hostCaPublicKeyFile: file('host-ca.pub'), workflow: caWorkflow, version: caVersion, path: caPath.id, policy: caPolicy },
    real && !fixture ? undefined : { sshConnection: () => {
      const outcome = readSshCaOutcome(diagnostic, caEndpoint.hostCaSha256, caEndpoint.hostname);
      return [...outcome, outcome[0] === 'verified' ? kex : undefined];
    } });
    return trust.observe(target, caWorkflow, document);
  };
  const withoutExchange = await caProbe('initial', clientLog(1) + authLog, { fixture: true });
  assert.equal(withoutExchange.ssh.hostTrust, 'verified');
  assert.equal(withoutExchange.ssh.keyExchange, undefined);
  const unattributedExchange = targetExchange();
  assert.equal(unattributedExchange.verified.coverageWorkflows[0].gaps[0].reason, 'The signed probe did not identify the SSH key exchange');
  assert.match(unattributedExchange.verified.coverageWorkflows[0].gaps[0].evidenceSha256, /^[a-f0-9]{64}$/);
  if (real) writeFileSync(file('principals'), 'other-principal\n');
  const legacyDenied = await caProbe('initial', clientLog(1) + 'fixture@127.0.0.1: Permission denied (publickey).\n', { kex: legacyKex });
  assert.equal(legacyDenied.ssh.userTrust, 'rejected', daemonOutput);
  assert.equal(legacyDenied.ssh.keyExchange, legacyKex, daemonOutput);
  const differentExchange = targetExchange();
  assert.equal(differentExchange.verified.affectedWorkflows, 1);
  assert.deepEqual(differentExchange.verified.coverageWorkflows, []);
  if (real) writeFileSync(file('principals'), 'fixture-observer\n');
  const initial = await caProbe('initial', clientLog(1) + authLog, { kex: legacyKex });
  assert.equal(initial.operation, 'passed', daemonOutput);
  assert.equal(initial.ssh.hostCertificate.serial, '1');
  const caBaseline = snapshot();
  const baselineHostCa = trace(caWorkflow, caEndpoint.hostCaSha256, 'confirmed');
  const wrongCa = await caProbe('wrong-ca', clientLog(2, publicPin('wrong-host-ca.pub')) + 'Host key verification failed.\n');
  assert.equal(wrongCa.trust, 'rejected', daemonOutput);
  const caRejected = snapshot();
  const rejectedExchange = targetExchange();
  assert.equal(rejectedExchange.verified.coverageWorkflows[0].gaps[0].reason, 'No current verified SSH host observation');
  assert.match(rejectedExchange.verified.coverageWorkflows[0].gaps[0].evidenceSha256, /^[a-f0-9]{64}$/);
  const rejectedHostCa = trace(caWorkflow, caEndpoint.hostCaSha256, 'unknown');
  assert.ok(!graph.view(target, caWorkflow).nodes.some(node => node.ref === publicPin('wrong-host-ca.pub')));
  const wrongName = await caProbe('wrong-name', clientLog(3) + 'Certificate invalid: name is not a listed principal\nHost key verification failed.\n');
  assert.equal(wrongName.trust, 'rejected', daemonOutput);
  const principalRejected = snapshot();
  const expired = await caProbe('expired', clientLog(4) + 'Certificate invalid: expired\nHost key verification failed.\n');
  assert.equal(expired.trust, 'rejected', daemonOutput);
  const expiryRejected = snapshot();
  const bare = await caProbe(null, 'Unable to negotiate with 127.0.0.1 port 2222: no matching host key type found. Their offer: ssh-ed25519\n');
  assert.equal(bare.trust, 'rejected', daemonOutput);
  const rawRejected = snapshot();
  const renewal = await caProbe('renewed', clientLog(5) + authLog, { kex: hybridKex });
  assert.equal(renewal.operation, 'passed', daemonOutput);
  assert.equal(renewal.ssh.hostCertificate.serial, '5');
  const matchingExchange = targetExchange();
  assert.equal(matchingExchange.verified.affectedWorkflows, 2);
  assert.deepEqual(matchingExchange.verified.coverageWorkflows, []);
  const exactMatchingExchange = directExchange();
  const directMatching = verifyTrustExport(exactMatchingExchange, 'trust-target-graph-impact', scope);
  assert.equal(directMatching.affectedWorkflows, 2);
  assert.deepEqual(directMatching.coverageWorkflows, []);
  const staleExchange = targetExchange(Date.now() + 60_001);
  assert.equal(staleExchange.verified.coverageWorkflows.length, 2);
  const wrongEndpoint = openSignedEnvelope(matchingExchange.result.evidence, 'trust-target-graph-impact', [scope.coordinator]).payload;
  const caRecord = wrongEndpoint.records.find(item => item.graph.workflow === caWorkflow);
  caRecord.graph.requiredSshLocations[caPath.id][0].endpoint.port++;
  const { revision: old, at: capturedAt, name: displayName, configuration: configProof, evidenceSources: sources,
    documents: receipts, ...graphProjection } = caRecord.graph;
  caRecord.graph.revision = caRecord.input.revision = hash(graphProjection);
  assert.throws(() => verifyTrustExport(seal(wrongEndpoint, coordinator.privateKey), 'trust-target-graph-impact', scope),
    /enrolled SSH graph endpoint|SSH dependency differs from the graph enrollment/);
  assert.equal(renewal.identitySha256, initial.identitySha256, 'Host certificate renewal retains the subject key');
  const caRecovered = snapshot();
  const recoveredHostCa = trace(caWorkflow, caEndpoint.hostCaSha256, 'confirmed');
  trace(caWorkflow, renewal.identitySha256, 'confirmed');
  const across = graph.view(target, caWorkflow);
  const userCa = across.nodes.find(node => node.kind === 'credential' && node.ref === caEndpoint.userCaSha256);
  const reverse = graph.report(target, caWorkflow, { revision: across.revision, subject: userCa.id, scope: 'target',
    direction: 'consumers', action: 'rotate' });
  assert.deepEqual(reverse.workflows.map(item => item.workflow), [caWorkflow, workflow]);
  for (const item of reverse.workflows) assert.equal(item.matches.find(match => match.node.ref === 'entry:' + item.workflow)?.confidence, 'confirmed');
  assert.equal(verifyTrustExport(reverse.evidence, 'trust-target-graph-impact', scope).affectedWorkflows, 2);
  for (const [record, status] of [[caDeclared, 'unverified'], [caBaseline, 'healthy'], [caRejected, 'broken'],
    [principalRejected, 'broken'], [expiryRejected, 'broken'], [rawRejected, 'broken'], [caRecovered, 'healthy']]) {
    assert.equal(report(record).status, status);
  }
  const hostCert = record => record.cbom.components.find(item => item['bom-ref'].includes('urn:trustspan:ssh-host-certificate:'))?.['bom-ref'];
  assert.equal(hostCert(caRejected), undefined);
  assert.notEqual(hostCert(caRecovered), hostCert(caBaseline), 'The CBOM represents host certificate renewal separately from the key');
  sshCoverage(caDeclared, 'unverified', 'unverified');
  sshCoverage(caBaseline, 'verified', 'accepted');
  sshCoverage(caRejected, 'rejected', 'unverified');
  sshCoverage(caRecovered, 'verified', 'accepted');
  const wrongCertificate = structuredClone(caRecovered.cbom);
  const certificate = wrongCertificate.components.find(item => item['bom-ref'] === hostCert(caRecovered));
  certificate.cryptoProperties.certificateProperties.subjectPublicKeyRef = cbomReference(scope.selected.targetSha256, 'ssh-host-key', hash('incorrect subject'));
  assert.throws(() => coverage({ ...caRecovered, inventory: signCbom(wrongCertificate, scope) }), /SSH component details differ/);
  assert.doesNotMatch(JSON.stringify(caRecovered.cbom), /private-host-certificate-id|fixture-observer|127\.0\.0\.1|other\.example/);
  if (process.env.TRUSTSPAN_SSH_HOST_CA_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_SSH_HOST_CA_EVIDENCE, JSON.stringify({
    evidenceClass: 'fixture',
    source: real ? 'Disposable OpenSSH host and user certificate authentication' : 'OpenSSH certificates with simulated client diagnostics',
    verification, declared: caDeclared, baseline: caBaseline, caRejected, principalRejected, expiryRejected, rawRejected, recovered: caRecovered,
    graphImpact: { baselineHostCa: baselineHostCa.evidence, rejectedHostCa: rejectedHostCa.evidence, recoveredHostCa: recoveredHostCa.evidence },
    targetUserCaImpact: reverse.evidence, sourceRevision: process.env.GITHUB_SHA ?? null,
    targetExchangeImpact: { missing: missingExchange.result.evidence, unattributed: unattributedExchange.result.evidence,
      different: differentExchange.result.evidence, rejected: rejectedExchange.result.evidence, matching: matchingExchange.result.evidence },
    exactAlgorithmLookup: { unknown: exactMissingExchange, matching: exactMatchingExchange },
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
