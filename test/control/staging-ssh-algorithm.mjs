import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createCheckout } from 'node:https';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { sshEndpoint, sshKeyExchangePurpose } from '../../src/trust-ssh.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { httpsProbeAuthority, pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const workflowId = 'ssh-algorithm-checkout';
const algorithms = { legacy: 'curve25519-sha256', hybrid: 'mlkem768x25519-sha256' };
const selections = { legacy: [algorithms.legacy], successor: [], hybrid: [algorithms.hybrid] };
const authenticationCriteria = { schemaVersion: 4, purpose: sshKeyExchangePurpose, acceptedSelections: selections.hybrid,
  minimumAdoptionPercent: 100, minimumAttemptsPerCohort: 1, requireLatestAcceptedSelection: true, requireSshAuthentication: true };
const stages = ['unobserved', 'denied', 'pending', 'recovered'];
const checkoutBody = 'Checkout acknowledged';
const orderOutcome = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));
const algorithmQuery = algorithm => ({
  algorithmRef: sshKeyExchangePurpose + ':' + algorithm, scope: 'target', direction: 'consumers', action: 'change-policy',
});

function verify(packet, revision, requireAuthenticationReadiness) {
  requireShape(packet, ['verification', 'session', 'checkpoints', 'incident',
    ...(Object.hasOwn(packet, 'authenticationReadiness') ? ['authenticationReadiness'] : [])]);
  if (requireAuthenticationReadiness) assert.ok(packet.authenticationReadiness, 'Supply signed SSH authentication readiness checkpoints');
  requireShape(packet.checkpoints, stages);
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild?.sourceRevision, revision);

  const checkpoints = stages.map(stage => {
    const { health, lookups } = packet.checkpoints[stage];
    requireShape(lookups, Object.keys(algorithms));
    const verified = verifyTrustExport(health, 'workflow-health', scope);
    const { payload } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
    assert.equal(payload.workflow, workflowId);
    assert.deepEqual(payload.coordinatorBuild, session.coordinatorBuild);
    assert.equal(payload.paths.length, 2);
    const sshPath = payload.paths.find(path => pathChecks(path)[0]?.vantage === 'automation');
    const orderPath = payload.paths.find(path => path !== sshPath);
    assert.deepEqual([sshPath.owner.id, orderPath.owner.id], ['checkout-support', 'control-support']);
    const [ssh] = pathChecks(sshPath);
    const [order] = pathChecks(orderPath);
    assert.equal(ssh.vantage, 'automation');
    assert.equal(order.vantage, 'ledger');
    return { ssh, order, sshPath, orderPath, lookups, payload, verified };
  });

  for (const [index, checkpoint] of checkpoints.entries()) {
    const { ssh, sshPath, lookups, payload } = checkpoint;
    const first = checkpoints[0];
    for (const field of ['version', 'policy', 'since']) assert.equal(payload[field], first.payload[field]);
    assert.equal(sshPath.path.id, first.sshPath.path.id);
    assert.equal(checkpoint.orderPath.path.id, first.orderPath.path.id);
    for (const [kind, algorithm] of Object.entries(algorithms)) {
      const envelope = lookups[kind];
      const lookup = verifyTrustExport(envelope, 'trust-target-graph-impact', scope);
      const { payload: report } = openSignedEnvelope(envelope, 'trust-target-graph-impact', [scope.coordinator]);
      assert.deepEqual(report.input, algorithmQuery(algorithm));
      assert.equal(lookup.coverageProtocol, 'ssh');
      assert.equal(lookup.subject.ref, report.input.algorithmRef);
      assert.equal(lookup.scanned, 1);
      assert.equal(lookup.truncated, false);
      assert.deepEqual(lookup.coordinatorBuild, session.coordinatorBuild);
      assert.ok(lookup.at >= payload.at && (index === stages.length - 1 || lookup.at < checkpoints[index + 1].payload.at),
        'SSH lookup is outside its signed checkpoint window');

      const matched = ssh.ssh?.keyExchange === algorithm;
      assert.equal(lookup.matched, Number(matched));
      assert.deepEqual(lookup.workflowDependencies.map(item => [item.workflow, item.confidence]),
        matched ? [[workflowId, 'confirmed']] : []);
      const gaps = lookup.coverageWorkflows.flatMap(item =>
        item.gaps.map(gap => [item.workflow, gap.path, gap.vantage, gap.owner.id, gap.evidenceSha256]));
      assert.deepEqual(gaps, index === 0 ? [[workflowId, sshPath.path.id, ssh.vantage, sshPath.owner.id, null]] : []);
      if (!matched) continue;
      const [{ graph }] = report.records;
      assert.equal(graph.workflow, workflowId);
      assert.equal(graph.version, payload.version);
      assert.equal(graph.policy, payload.policy);
      assert.equal(graph.monitoringSince, payload.since);
      const reference = hash(ssh.evidence);
      assert.ok(ssh.probeReceivedAt);
      assert.equal(graph.workflowEvidenceReceiptTimes[reference], ssh.probeReceivedAt);
      const node = graph.nodes.find(item => item.kind === 'algorithm' && item.ref === lookup.subject.ref);
      const sources = graph.edges.filter(edge => edge.relation === 'uses-algorithm' && edge.to === node?.id)
        .flatMap(edge => edge.sources.filter(source => source.kind === 'ssh' && source.status === 'observed'));
      assert.deepEqual(sources.map(source => [source.path, source.vantage, source.reference]),
        [[sshPath.path.id, ssh.vantage, reference]]);
    }
  }

  const [unobserved, denied, pending, recovered] = checkpoints;
  assert.equal(unobserved.verified.status, 'unverified');
  assert.equal(unobserved.ssh.evidence, null);
  assert.deepEqual([denied.ssh.ssh.hostTrust, denied.ssh.ssh.userTrust, denied.ssh.ssh.keyExchange],
    ['verified', 'rejected', algorithms.legacy]);
  assert.equal(denied.verified.status, 'broken');
  assert.deepEqual([pending.ssh.ssh.hostTrust, pending.ssh.ssh.userTrust, pending.ssh.ssh.keyExchange],
    ['verified', 'accepted', algorithms.hybrid]);
  assert.equal(pending.order.trust, 'accepted');
  assert.equal(openSignedEnvelope(pending.order.evidence, 'workflow-check', scope.trust.evidenceKeys).payload.operation, 'passed');
  assert.equal(pending.order.outcome.status, 'missing');
  assert.equal(recovered.verified.status, 'healthy');
  assert.equal(recovered.order.outcome.status, 'passed');
  assert.match(recovered.order.operationSha256, sha256);
  assert.equal(recovered.order.operationSha256, pending.order.operationSha256);
  assert.deepEqual(recovered.order.evidence, pending.order.evidence);
  assert.deepEqual(recovered.ssh.evidence, pending.ssh.evidence);
  assert.ok(recovered.order.probeReceivedAt && recovered.order.outcome.receivedAt >= recovered.order.probeReceivedAt);

  const incident = verifyTrustExport(packet.incident, 'trust-incident', scope);
  const { payload: history } = openSignedEnvelope(packet.incident, 'trust-incident', [scope.coordinator]);
  assert.deepEqual(history.coordinatorBuild, session.coordinatorBuild);
  assert.equal(history.workflow, workflowId);
  assert.equal(incident.recoveryVerified, true);
  for (const checkpoint of [denied, pending, recovered]) {
    assert.deepEqual(checkpoint.verified.incident, { id: history.id, open: checkpoint !== recovered });
  }
  const firstFinding = history.events[0].findings.find(finding => finding.path === denied.sshPath.path.id);
  assert.equal(firstFinding?.status, 'broken');
  const finalPaths = history.checks.at(-1).paths;
  assert.deepEqual(pathChecks(finalPaths.find(item => item.path.id === recovered.orderPath.path.id))[0].outcome,
    recovered.order.outcome);
  if (packet.authenticationReadiness) verifyAuthenticationReadiness(packet.authenticationReadiness, scope, session, recovered);
  return { evidenceClass: 'owned-staging', sourceRevision: revision, incident: history.id, ...algorithms,
    missingObserverVerified: true, authenticatedExchangeVerified: true, applicationRecoveryVerified: true,
    ...(packet.authenticationReadiness && { authenticationReadinessVerified: true }) };
}

function verifyAuthenticationReadiness(checkpoints, scope, session, recovered) {
  requireShape(checkpoints, ['held', 'ready']);
  let prior;
  for (const [name, verdict, status, attempts] of [['held', 'rejected', 'hold', 2], ['ready', 'accepted', 'meets-criteria', 1]]) {
    const { report, health, approval } = checkpoints[name];
    requireShape(checkpoints[name], ['report', 'health', 'approval']);
    const reviewed = verifyApprovedTransitionCoverage(report, health, approval, scope);
    const { payload: transition } = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]);
    const { payload: workflow } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
    assert.deepEqual(transition.coordinatorBuild, session.coordinatorBuild);
    assert.deepEqual(workflow.coordinatorBuild, session.coordinatorBuild);
    assert.equal(reviewed.workflow, workflowId);
    assert.equal(reviewed.workflowRevision, recovered.payload.version);
    assert.equal(reviewed.monitoringSince, recovered.payload.since);
    assert.equal(reviewed.approval.evidenceClass, 'owned-staging');
    assert.ok(reviewed.from >= (prior?.to ?? recovered.payload.at));
    assert.deepEqual(reviewed.readiness.criteria, authenticationCriteria);
    assert.deepEqual(reviewed.readiness.aggregate, { attempts, successfulAcceptedAttempts: attempts, adoptionPercent: 100, meetsTarget: true });
    assert.equal(reviewed.readiness.status, status);
    assert.equal(reviewed.readiness.cohorts.length, 1);
    const [cohort] = reviewed.readiness.cohorts;
    assert.deepEqual([cohort.path, cohort.observer], [recovered.sshPath.path.id, 'automation']);
    assert.equal(cohort.latestAccepted, true);
    assert.equal(cohort.sshAuthentication, verdict);
    assert.deepEqual(cohort.reasons, name === 'held' ? ['ssh-authentication-rejected'] : []);
    const samples = transition.cohorts[0].samples.map(({ observationSha256 }) =>
      openSignedEnvelope(transition.probeReceipts[observationSha256], 'workflow-check', scope.trust.evidenceKeys).payload);
    assert.deepEqual(samples.map(sample => sample.ssh.userTrust), name === 'held' ? ['rejected', 'accepted'] : ['accepted']);
    if (prior) {
      const historical = verifyApprovedTransitionCoverage(prior.report, health, prior.approval, scope, Date.now(), { assessAtWindowEnd: true });
      assert.equal(historical.readiness.status, 'hold');
      assert.equal(historical.readiness.cohorts[0].sshAuthentication, 'rejected');
    }
    prior = { report, approval, to: reviewed.to };
  }
}

async function createSshServer() {
  const temp = mkdtempSync(join(tmpdir(), 'trustspan-staging-ssh-'));
  const file = name => join(temp, name);
  const config = file('sshd.conf');
  const root = (args, options) => process.getuid() === 0 ? ['/usr/sbin/sshd', args, options] :
    ['sudo', ['-n', '/usr/sbin/sshd', ...args], options];
  let daemon;
  let diagnostics = '';
  async function stop() {
    if (daemon && daemon.exitCode === null && daemon.signalCode === null) {
      const closed = once(daemon, 'close');
      daemon.kill();
      await closed;
    }
  }
  async function close() {
    await stop();
    rmSync(temp, { recursive: true, force: true });
  }
  try {
    chmodSync(temp, 0o755);
    for (const name of ['host', 'user', 'user-ca']) {
      execFileSync('ssh-keygen', ['-qt', 'ed25519', '-N', '', '-f', file(name)]);
    }
    execFileSync('ssh-keygen', ['-qs', file('user-ca'), '-I', 'staging-observer', '-n', 'staging-observer',
      '-V', '-5m:+15m', file('user.pub')]);
    const reserve = createServer().listen(0, '127.0.0.1');
    await once(reserve, 'listening');
    const { port } = reserve.address();
    await new Promise(resolve => reserve.close(resolve));
    const url = 'ssh://127.0.0.1:' + port;
    const pin = name => digest(Buffer.from(readFileSync(file(name), 'utf8').split(/\s+/)[1], 'base64'));
    const endpoint = sshEndpoint(url, pin('host.pub'), pin('user-ca.pub'));
    const user = 'nobody';
    const install = ['install', '-d', '-m', '0755', '/run/sshd'];
    if (process.getuid() === 0) execFileSync(install[0], install.slice(1));
    else execFileSync('sudo', ['-n', ...install]);
    async function start(algorithm, acceptUser) {
      await stop();
      diagnostics = '';
      writeFileSync(file('principals'), (acceptUser ? 'staging-observer' : 'different-principal') + '\n');
      writeFileSync(config, [
        'ListenAddress 127.0.0.1', 'Port ' + port, 'HostKey ' + file('host'), 'PidFile ' + file('sshd.pid'),
        'KexAlgorithms ' + algorithm, 'UsePAM yes', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no',
        'AuthenticationMethods publickey', 'PermitRootLogin no', 'AllowUsers ' + user, 'StrictModes no',
        'DisableForwarding yes', 'MaxSessions 0', 'AuthorizedKeysFile none', 'TrustedUserCAKeys ' + file('user-ca.pub'),
        'AuthorizedPrincipalsFile ' + file('principals'),
      ].join('\n') + '\n');
      chmodSync(file('principals'), 0o644);
      execFileSync(...root(['-t', '-f', config]));
      daemon = spawn(...root(['-D', '-e', '-f', config], { stdio: ['ignore', 'ignore', 'pipe'] }));
      daemon.stderr.on('data', part => { diagnostics = (diagnostics + part).slice(-4000); });
      for (let attempt = 0; attempt < 50 && daemon.exitCode === null; attempt++) {
        const ready = await new Promise(resolve => {
          const socket = connect(port, '127.0.0.1', () => { socket.destroy(); resolve(true); });
          socket.once('error', () => resolve(false));
        });
        if (ready) return;
        await delay(100);
      }
      assert.fail('The local SSH listener failed to start: ' + diagnostics);
    }
    return { start, close, endpoint, diagnostics: () => diagnostics, probe: { ...endpoint, url, user, identityFile: file('user'),
      userCertificateFile: file('user-cert.pub'), hostPublicKeyFile: file('host.pub') } };
  } catch (error) {
    await close();
    throw error;
  }
}

async function capture(state) {
  const read = name => readFileSync(join(state, name), 'utf8');
  const { verification } = readJSON(join(state, 'config.json')).targets[0];
  const { workflow, affected, control } = readJSON(join(state, 'ssh-workflow.json'));
  assert.equal(workflow, workflowId);
  const scope = verificationScope(verification);
  const target = scope.selected.targetId;
  const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role, read('fixture-' + role + '.token')]));
  async function request(role, path, body) {
    const response = await fetch('https://localhost:28792/api/v1' + path, {
      headers: { authorization: 'Bearer ' + tokens[role], ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    const result = await response.json();
    assert.equal(response.status, 200, result.error ?? path);
    return result;
  }
  const base = '/trust-workflows/' + target + '/' + workflowId;
  const ledger = new Set();
  const checkout = createCheckout({ key: read('coordinator.key'), cert: read('coordinator.pem') }, (req, res) => {
    const operation = req.headers['x-trustspan-operation'];
    if (req.url !== '/checkout' || typeof operation !== 'string' || !sha256.test(operation)) return res.writeHead(400).end();
    ledger.add(operation);
    res.end(checkoutBody);
  });
  const ssh = await createSshServer();
  try {
    checkout.listen(0, '127.0.0.1');
    await once(checkout, 'listening');
    const session = await request('reviewer', '/session/evidence?target=' + target);
    const endpoint = new URL('https://localhost:' + checkout.address().port + '/checkout');
    const observerKey = join(state, 'observer-signing.key');
    const application = read('application-signing.key');
    const ledgerKey = join(state, 'ssh-ledger-observer.key');
    const { snapshotHash } = await request('reviewer', '/trust-workflows/' + target);
    const { version } = await request('operator', base + '/confirm', {
      snapshot: snapshotHash, requiredPaths: [affected, control], successCriterion: 'Authenticate automation and record the checkout order',
      maxAgeSeconds: 120,
      vantages: {
        [affected]: [{ id: 'automation', signer: evidenceKeyId(read('observer-signing.key')), endpoint: ssh.endpoint }],
        [control]: [{ id: 'ledger', signer: evidenceKeyId(read('ssh-ledger-observer.key')),
          endpoint: { ...httpsProbeAuthority(endpoint), requestTargetSha256: digest(endpoint.pathname) } }],
      },
      outcomes: { [control]: { ...orderOutcome, signer: evidenceKeyId(application) } },
    });
    const policy = hash('SSH checkout algorithm migration');
    const { monitoringSince } = await request('operator', base + '/monitor', { version, policy });
    const binding = { targetSha256: scope.selected.targetSha256, workflow: workflowId, version, policy, lane: 'live' };
    const checkpoints = {};
    async function checkpoint(stage) {
      await delay(5);
      const health = await request('reviewer', base + '/health-export');
      const lookups = {};
      for (const [kind, algorithm] of Object.entries(algorithms)) {
        lookups[kind] = (await request('reviewer', '/trust-settings/' + target + '/graph-impact', algorithmQuery(algorithm))).evidence;
      }
      checkpoints[stage] = { health, lookups };
    }
    async function sampleSsh(algorithm, acceptUser) {
      const document = await runTrustProbe({ ...binding, ...ssh.probe, path: affected, vantage: 'automation', signingKeyFile: observerKey });
      const { payload } = openSignedEnvelope(document, 'workflow-check', scope.trust.evidenceKeys);
      assert.equal(payload.ssh.keyExchange, algorithm, ssh.diagnostics());
      assert.equal(payload.ssh.userTrust, acceptUser ? 'accepted' : 'rejected', ssh.diagnostics());
      await request('operator', base + '/check', document);
    }

    await checkpoint('unobserved');
    await ssh.start(algorithms.legacy, false);
    await sampleSsh(algorithms.legacy, false);
    await sampleSsh(algorithms.legacy, false);
    await checkpoint('denied');
    await ssh.start(algorithms.hybrid, true);
    await sampleSsh(algorithms.hybrid, true);
    const order = await runTrustProbe({ ...binding, path: control, vantage: 'ledger', signingKeyFile: ledgerKey, correlateOutcome: true,
      bindEndpoint: true, caFile: join(state, 'ca.pem'), url: endpoint.href, expectedStatus: 200,
      expectedBodySha256: digest(checkoutBody), disallowedIdentities: [] });
    const { payload: { operationSha256 } } = openSignedEnvelope(order, 'workflow-check', scope.trust.evidenceKeys);
    await request('operator', base + '/check', order);
    await checkpoint('pending');
    assert.ok(ledger.delete(operationSha256), 'The application must receive the exact order before signing');
    await request('operator', base + '/outcome', signWorkflowOutcome({ ...binding, ...orderOutcome, path: control, vantage: 'ledger',
      operationSha256, eventSha256: hash({ operationSha256, source: orderOutcome.source }), observedAt: new Date().toISOString(),
      result: 'passed' }, application));
    await checkpoint('recovered');
    const { payload: { incident } } = openSignedEnvelope(checkpoints.denied.health, 'workflow-health', [scope.coordinator]);
    assert.ok(incident?.open, 'Two independently received SSH authentication failures must open an incident');
    const recoveredIncident = await request('reviewer', base + '/incident-export?id=' + incident.id);

    async function assessAuthentication(rejectLatest) {
      await ssh.start(algorithms.hybrid, true);
      const start = Date.now() + 50;
      const end = start + 6500;
      const [from, to] = [start, end].map(value => new Date(value).toISOString());
      const approval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'owned-staging', workflow: workflowId, version,
        policy, monitoringSince, from, to, selections, criteria: authenticationCriteria }, scope, read('ssh-transition-approver.key'));
      await delay(Math.max(0, start - Date.now()) + 5);
      await sampleSsh(algorithms.hybrid, true);
      if (rejectLatest) {
        await ssh.start(algorithms.hybrid, false);
        await sampleSsh(algorithms.hybrid, false);
      }
      assert.ok(Date.now() < end, 'The SSH observations must reach the coordinator before the approved window closes');
      await delay(end - Date.now() + 5);
      const { evidence: report } = await request('reviewer', '/trust-settings/' + target + '/transitions', {
        workflow: workflowId, purpose: sshKeyExchangePurpose, lane: 'live', policy, from, to, selections, includeReceipts: true,
      });
      return { approval, report, health: await request('reviewer', base + '/health-export') };
    }
    const held = await assessAuthentication(true);
    const ready = await assessAuthentication(false);
    return { verification, session, checkpoints, incident: recoveredIncident, authenticationReadiness: { held, ready } };
  } finally {
    checkout.close();
    await ssh.close();
  }
}

const [mode, input, revision, flag, ...extra] = process.argv.slice(2);
assert.ok(['capture', 'verify'].includes(mode) && input && gitCommit.test(revision) && !extra.length &&
  (flag === undefined || mode === 'verify' && flag === '--require-authentication-readiness'),
  'Use capture <install state> <source revision> or verify <packet> <source revision> [--require-authentication-readiness]');
const packet = mode === 'capture' ? await capture(input) : readJSON(input);
const verified = verify(packet, revision, mode === 'capture' || flag !== undefined);
console.log(JSON.stringify(mode === 'capture' ? packet : verified, null, 2));
