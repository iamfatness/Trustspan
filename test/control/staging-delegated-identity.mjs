import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { digest, evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { httpsProbeAuthority, pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const workflowId = 'delegated-checkout';
const sources = { affected: 'delegated-gateway', control: 'control-gateway' };
const outcome = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
const responseBody = 'Checkout order recorded';
const at = () => new Date().toISOString();
const readJson = file => JSON.parse(readFileSync(file, 'utf8'));

function verify(packet, revision) {
  requireShape(packet, ['verification', 'session', 'baseline', 'mismatch', 'pending', 'recoveredHealth', 'incident', 'lookups']);
  requireShape(packet.lookups, ['mismatch', 'control', 'pending', 'recovered', 'actor', 'recoveredActor']);
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild?.sourceRevision, revision);
  const checkpoints = [packet.baseline, packet.mismatch, packet.pending, packet.recoveredHealth].map(document => {
    verifyTrustExport(document, 'workflow-health', scope);
    const report = signed(document, 'workflow-health');
    assert.deepEqual(report.coordinatorBuild, session.coordinatorBuild);
    assert.equal(report.workflow, workflowId);
    return report;
  });
  const [baseline, mismatch, pending, recovered] = checkpoints;
  const [[affected], [control]] = Object.values(sources).map(source => {
    const paths = Object.entries(baseline.requiredDecisions).filter(([, rule]) => rule.source === source);
    assert.equal(paths.length, 1);
    return paths[0];
  });
  const { actorSha256, principalSha256 } = baseline.requiredDecisions[affected];
  const controlPrincipal = baseline.requiredDecisions[control].principalSha256;
  assert.notEqual(controlPrincipal, principalSha256);
  const check = (snapshot, path) => pathChecks(snapshot.paths.find(item => item.path.id === path))[0];
  const decision = item => item.decisions.find(row => row.purpose === 'operation');
  for (const checkpoint of checkpoints) {
    for (const field of ['version', 'policy', 'since']) assert.equal(checkpoint[field], baseline[field]);
    assert.deepEqual(checkpoint.requiredDecisions, baseline.requiredDecisions);
    const healthy = check(checkpoint, control);
    assert.equal(healthy.status, 'healthy');
    assert.equal(healthy.outcome.status, 'passed');
    assert.equal(decision(healthy).status, 'accepted');
    assert.equal(decision(healthy).decision.principalSha256, controlPrincipal);
    assert.deepEqual(healthy.evidence, check(baseline, control).evidence);
  }
  assert.ok(session.at <= baseline.at && baseline.at <= mismatch.at && mismatch.at <= pending.at && pending.at <= recovered.at);
  assert.ok(!baseline.incident?.open);
  const missed = check(mismatch, affected);
  assert.equal(check(baseline, affected).status, 'healthy');
  assert.equal(missed.trust, 'accepted');
  assert.equal(missed.outcome.status, 'passed');
  assert.equal(decision(missed).status, 'policy-violation');
  assert.equal(decision(missed).decision.result, 'accepted');
  assert.equal(decision(missed).decision.actorSha256, actorSha256);
  assert.equal(decision(missed).decision.principalSha256, controlPrincipal);
  const waiting = check(pending, affected);
  assert.equal(decision(waiting).status, 'accepted');
  assert.equal(decision(waiting).decision.principalSha256, principalSha256);
  assert.equal(waiting.outcome.status, 'missing');
  assert.notEqual(waiting.operationSha256, missed.operationSha256);
  const final = check(recovered, affected);
  assert.equal(final.status, 'healthy');
  assert.equal(final.outcome.status, 'passed');
  assert.equal(final.operationSha256, waiting.operationSha256);
  assert.deepEqual(final.evidence, waiting.evidence);
  assert.deepEqual(decision(final).evidence, decision(waiting).evidence);
  const incident = signed(packet.incident, 'trust-incident');
  assert.deepEqual(incident.coordinatorBuild, session.coordinatorBuild);
  assert.equal(incident.workflow, workflowId);
  assert.equal(verifyTrustExport(packet.incident, 'trust-incident', scope).recoveryVerified, true);
  assert.deepEqual(mismatch.incident, { id: incident.id, open: true });
  assert.deepEqual(pending.incident, mismatch.incident);
  assert.ok(!recovered.incident?.open);
  const recovery = check(incident.checks.at(-1), affected);
  assert.equal(recovery.operationSha256, final.operationSha256);
  assert.deepEqual(recovery.outcome.evidence, final.outcome.evidence);

  for (const [name, field, fingerprint, checkpoint, cutoff, paths] of [
    ['mismatch', 'principalSha256', principalSha256, mismatch, pending.at, [affected]],
    ['control', 'principalSha256', controlPrincipal, mismatch, pending.at, [affected, control]],
    ['pending', 'principalSha256', principalSha256, pending, recovered.at, [affected]],
    ['recovered', 'principalSha256', principalSha256, recovered, null, [affected]],
    ['actor', 'actorSha256', actorSha256, mismatch, pending.at, [affected, control]],
    ['recoveredActor', 'actorSha256', actorSha256, recovered, null, [affected, control]],
  ]) {
    const envelope = packet.lookups[name];
    const payload = signed(envelope, 'trust-target-graph-impact');
    const result = verifyTrustExport(envelope, 'trust-target-graph-impact', scope);
    assert.deepEqual(payload.input, { [field]: fingerprint, direction: 'consumers', scope: 'target', action: 'revoke' });
    assert.equal(result.subject.ref, fingerprint);
    assert.equal(result.subject.kind, field === 'actorSha256' ? 'workload' : 'service-account');
    assert.equal(result.coverageProtocol, 'delegated-identity');
    assert.equal(result.scanned, 1);
    assert.equal(result.matched, 1);
    assert.equal(result.truncated, false);
    assert.deepEqual(result.coordinatorBuild, checkpoint.coordinatorBuild);
    assert.ok(result.at >= checkpoint.at && (!cutoff || result.at <= cutoff), 'Identity lookup is outside the signed checkpoint window');
    const [{ graph }] = payload.records;
    assert.equal(graph.workflow, workflowId);
    assert.equal(graph.version, checkpoint.version);
    assert.equal(graph.policy, checkpoint.policy);
    assert.equal(graph.monitoringSince, checkpoint.since);
    const [{ bindings }] = result.delegation;
    assert.deepEqual(bindings.map(row => row.path).sort(), [...paths].sort());
    for (const row of bindings) {
      const current = check(checkpoint, row.path);
      const rule = baseline.requiredDecisions[row.path];
      const observed = decision(current);
      const verified = observed.status === 'accepted';
      assert.equal(row.status, verified ? 'verified' : 'unknown');
      assert.equal(row.vantage, current.vantage);
      const pathOwner = checkpoint.paths.find(item => item.path.id === row.path).owner;
      assert.deepEqual(row.owner, pathOwner);
      assert.equal(row.owner.id, row.path === control ? 'control-support' : 'checkout-support');
      assert.equal(row.verifier, rule.source);
      assert.equal(row.enrolledActorSha256, rule.actorSha256);
      assert.equal(row.enrolledPrincipalSha256, rule.principalSha256);
      assert.equal(row.actorSha256, verified ? rule.actorSha256 : null);
      assert.equal(row.principalSha256, verified ? rule.principalSha256 : null);
      assert.equal(row.operationSha256, verified ? current.operationSha256 : null);
      assert.equal(row.evidenceSha256, hash(observed.evidence));
      assert.equal(row.probeSha256, hash(current.evidence));
      assert.equal(graph.workflowEvidenceReceiptTimes[row.probeSha256], current.probeReceivedAt);
    }
    const gaps = result.coverageWorkflows.flatMap(item => item.gaps);
    assert.deepEqual(gaps.map(gap => gap.path), checkpoint === mismatch ? [affected] : []);
    if (checkpoint === mismatch) assert.equal(gaps[0].evidenceSha256, hash(decision(missed).evidence));
  }
  return { evidenceClass: 'owned-staging', sourceRevision: revision, workflow: workflowId, incident: incident.id,
    heldOnWrongPrincipal: true, healthyControlVerified: true, signedIdentityLookupVerified: true,
    heldWithoutAcknowledgment: true, sameOperationRecoveryVerified: true };
}

async function capture(state) {
  const read = file => readFileSync(join(state, file), 'utf8');
  const { verification } = readJson(join(state, 'config.json')).targets[0];
  const { workflow, affected, control } = readJson(join(state, 'delegated-workflow.json'));
  assert.equal(workflow, workflowId);
  const scope = verificationScope(verification);
  const target = scope.selected.targetId;
  const base = '/trust-workflows/' + target + '/' + workflow;
  const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role, read('fixture-' + role + '.token')]));
  const verifier = read('delegated-verifier.key');
  const application = read('application-signing.key');
  const observers = { affected: 'observer-signing.key', control: 'delegated-control-observer.key' };
  const actorSha256 = hash('Installed acting agent');
  const principalSha256 = hash('Installed checkout principal');
  const controlPrincipal = hash('Installed ledger principal');
  const principals = { affected: principalSha256, control: controlPrincipal };
  const paths = { affected, control };
  const locations = { affected: 'checkout-client', control: 'ledger-client' };
  const recorded = new Map();
  const server = createServer({ cert: read('coordinator.pem'), key: read('coordinator.key') }, (req, res) => {
    const side = req.url === '/checkout' ? 'affected' : req.url === '/control' ? 'control' : null;
    const operation = req.headers['x-trustspan-operation'];
    if (!side || typeof operation !== 'string' || !sha256.test(operation)) return res.writeHead(400).end();
    recorded.set(operation, { side, principal: principals[side] });
    res.end(responseBody);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'https://localhost:' + server.address().port;
  const endpoints = { affected: new URL(origin + '/checkout'), control: new URL(origin + '/control') };
  async function request(role, route, body) {
    const response = await fetch('https://localhost:28797/api/v1' + route, {
      headers: { authorization: 'Bearer ' + tokens[role], ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    const data = await response.json();
    assert.ok(response.ok, data.error ?? route);
    return data;
  }

  try {
    const session = await request('reviewer', '/session/evidence?target=' + target);
    const { snapshotHash } = await request('reviewer', '/trust-workflows/' + target);
    const policy = hash('Installed delegated checkout policy');
    const rule = { profile: 'delegated-action', action: 'record-order', signer: evidenceKeyId(verifier),
      issuerSha256: null, audienceSha256: null, retiredCredentialSha256: null, actorSha256 };
    const ledger = { ...outcome, signer: evidenceKeyId(application) };
    const enrollment = await request('operator', base + '/confirm', {
      snapshot: snapshotHash, requiredPaths: [affected, control], successCriterion: 'Record the delegated checkout order', maxAgeSeconds: 120,
      outcomes: { [affected]: ledger, [control]: ledger },
      decisions: {
        [affected]: { ...rule, source: sources.affected, principalSha256 },
        [control]: { ...rule, source: sources.control, principalSha256: controlPrincipal },
      },
      vantages: Object.fromEntries(Object.entries(paths).map(([side, path]) => [path, [{ id: locations[side],
        signer: evidenceKeyId(read(observers[side])), endpoint: { ...httpsProbeAuthority(endpoints[side]),
          requestTargetSha256: digest(endpoints[side].pathname) } }]])),
    });
    await request('operator', base + '/monitor', { version: enrollment.version, policy });
    const observe = (action, document) => request('operator', base + '/' + action, document);
    const health = () => request('reviewer', base + '/health-export');
    const lookup = async (field, fingerprint) => (await request('reviewer', '/trust-settings/' + target + '/graph-impact',
      { [field]: fingerprint, direction: 'consumers', scope: 'target', action: 'revoke' })).evidence;
    const probe = async side => {
      const binding = { targetSha256: scope.selected.targetSha256, workflow, version: enrollment.version,
        path: paths[side], policy, lane: 'live', vantage: locations[side], operationSha256: hash(randomUUID()) };
      const document = await runTrustProbe({ ...binding, url: endpoints[side].href, signingKeyFile: join(state, observers[side]), bindEndpoint: true,
        caFile: join(state, 'ca.pem'), expectedStatus: 200, expectedBodySha256: digest(responseBody), disallowedIdentities: [] });
      await observe('check', document);
      const event = recorded.get(binding.operationSha256);
      assert.equal(event?.side, side, 'The downstream gateway must receive the operation before reporting a decision');
      await observe('verifier', signDecision({ ...binding, profile: rule.profile, action: rule.action, source: sources[side], purpose: 'operation',
        observedAt: at(), eventSha256: hash({ operation: binding.operationSha256, principal: event.principal }), result: 'accepted',
        reason: 'authorized', credentialSha256: hash('Installed delegated grant ' + side), issuerSha256: null, audienceSha256: null,
        actorSha256, principalSha256: event.principal }, verifier));
      return binding;
    };
    const acknowledge = async binding => {
      assert.ok(recorded.delete(binding.operationSha256), 'The application must record the same operation before it acknowledges it');
      await observe('outcome', signWorkflowOutcome({ ...binding, ...outcome, observedAt: at(), result: 'passed',
        eventSha256: hash({ outcome: outcome.assertion, operation: binding.operationSha256 }) }, application));
    };

    await acknowledge(await probe('control'));
    await acknowledge(await probe('affected'));
    const baseline = await health();
    principals.affected = controlPrincipal;
    await acknowledge(await probe('affected'));
    const mismatch = await health();
    const lookups = { mismatch: await lookup('principalSha256', principalSha256), control: await lookup('principalSha256', controlPrincipal),
      actor: await lookup('actorSha256', actorSha256) };
    const incidentId = signedIncidentId(mismatch, scope);
    principals.affected = principalSha256;
    const binding = await probe('affected');
    const pending = await health();
    lookups.pending = await lookup('principalSha256', principalSha256);
    await acknowledge(binding);
    const recoveredHealth = await health();
    lookups.recovered = await lookup('principalSha256', principalSha256);
    lookups.recoveredActor = await lookup('actorSha256', actorSha256);
    const incident = await request('reviewer', base + '/incident-export?id=' + incidentId);
    return { verification, session, baseline, mismatch, pending, recoveredHealth, incident, lookups };
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

function signedIncidentId(document, scope) {
  const { payload: { incident } } = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]);
  assert.ok(incident?.open, 'The out-of-scope decision must open an incident');
  return incident.id;
}

const [mode, input, revision, ...extra] = process.argv.slice(2);
assert.ok(['capture', 'verify'].includes(mode) && input && !extra.length);
assert.match(revision, gitCommit);
if (mode === 'capture') {
  const packet = await capture(input);
  verify(packet, revision);
  console.log(JSON.stringify(packet));
} else {
  console.log(JSON.stringify(verify(readJson(input), revision)));
}
