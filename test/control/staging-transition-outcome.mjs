import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { digest, evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { httpsProbeAuthority, pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { businessOutcomeRule, captureBusinessTransition, captureLatestTransition, hybridGroup, transitionResponse, verifyBusinessTransition,
  verifyLatestTransition } from './business-transition.mjs';

const [mode, input, revision, ...extra] = process.argv.slice(2);
const requireLatest = extra.includes('--require-latest-selection');
const requireAlgorithmLookup = extra.includes('--require-algorithm-lookup');
const requirePolicyLookup = extra.includes('--require-policy-lookup');
assert.ok(input && (mode === 'capture' && !extra.length || mode === 'verify' &&
  extra.every(flag => ['--require-latest-selection', '--require-algorithm-lookup', '--require-policy-lookup'].includes(flag))));
assert.match(revision, gitCommit);
const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));

function verify(packet) {
  const hasLatest = Object.hasOwn(packet, 'latestSelection');
  const hasAlgorithms = Object.hasOwn(packet, 'algorithmLookups');
  const hasPolicies = Object.hasOwn(packet, 'policyLookups');
  requireShape(packet, ['verification', 'transition', 'session', ...(hasLatest ? ['latestSelection'] : []),
    ...(hasAlgorithms ? ['algorithmLookups'] : []), ...(hasPolicies ? ['policyLookups'] : [])]);
  assert.ok(!requireLatest || hasLatest, 'Supply the staged latest selection rehearsal');
  assert.ok(!requireAlgorithmLookup || hasAlgorithms, 'Supply the staged algorithm lookup reports');
  assert.ok(!requirePolicyLookup || hasPolicies, 'Supply the staged monitoring policy lookup reports');
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild?.sourceRevision, revision);
  const options = { evidenceClass: 'owned-staging', sourceRevision: revision };
  const result = verifyBusinessTransition(packet.transition, scope, options);
  const latestSelection = hasLatest && verifyLatestTransition(packet.latestSelection, scope, options);
  const algorithmLookup = hasAlgorithms && verifyAlgorithmLookups(packet, scope, session);
  const policyLookup = hasPolicies && verifyPolicyLookups(packet, scope, session);
  return { ...options, target: scope.selected.targetId, ...result, ...(latestSelection && { latestSelection }),
    ...(algorithmLookup && { algorithmLookup }), ...(policyLookup && { policyLookup }) };
}

function verifyAlgorithmLookups({ algorithmLookups, transition, latestSelection }, scope, session) {
  requireShape(algorithmLookups, ['initialHealth', 'unobserved', 'failed', 'pending', 'recovered', 'regressed', 'legacy']);
  const health = document => openSignedEnvelope(document, 'workflow-health', [scope.coordinator]).payload;
  verifyTrustExport(algorithmLookups.initialHealth, 'workflow-health', scope);
  const initial = health(algorithmLookups.initialHealth);
  const failed = health(transition.failedHealth);
  const pending = health(transition.pendingHealth);
  const recovered = health(transition.recoveredHealth);
  const regressed = health(latestSelection.regressed.health);
  const windowOrder = [initial, failed, pending, recovered, regressed, health(latestSelection.pending.health)];
  const algorithmPrefix = 'key-establishment:';
  for (const [name, group, index] of [
    ['unobserved', hybridGroup, 0], ['failed', hybridGroup, 1], ['pending', hybridGroup, 2], ['recovered', hybridGroup, 3],
    ['regressed', hybridGroup, 4], ['legacy', 'X25519', 4],
  ]) {
    const { payload } = openSignedEnvelope(algorithmLookups[name], 'trust-target-graph-impact', [scope.coordinator]);
    const result = verifyTrustExport(algorithmLookups[name], 'trust-target-graph-impact', scope);
    const checkpoint = windowOrder[index];
    const algorithmRef = algorithmPrefix + group;
    assert.deepEqual(payload.input, { algorithmRef, direction: 'consumers', scope: 'target', action: 'change-policy' });
    assert.equal(result.subject.ref, algorithmRef.toLowerCase());
    assert.equal(result.scanned, 1);
    assert.equal(result.truncated, false);
    assert.deepEqual(result.coordinatorBuild, session.coordinatorBuild);
    assert.deepEqual(result.coordinatorBuild, checkpoint.coordinatorBuild);
    assert.ok(result.at >= checkpoint.at && result.at <= windowOrder[index + 1].at,
      'Algorithm report is outside the workflow checkpoint');
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    assert.equal(graph.workflow, checkpoint.workflow);
    assert.equal(graph.version, checkpoint.version);
    assert.equal(graph.policy, checkpoint.policy);
    assert.equal(graph.monitoringSince, checkpoint.since);
    const paths = checkpoint.paths.flatMap(item => pathChecks(item).map(check => ({ path: item.path.id, check, owner: item.owner })));
    if (name === 'unobserved') {
      assert.equal(result.matched, 0);
      const gaps = result.coverageWorkflows.flatMap(item => item.gaps.map(gap => [gap.path, gap.vantage, gap.owner.id, gap.evidenceSha256]));
      assert.deepEqual(gaps.sort(), paths.map(({ path, check, owner }) => {
        assert.equal(check.evidence, null);
        return [path, check.vantage, owner.id, null];
      }).sort());
      assert.deepEqual(gaps.map(gap => gap[1]), ['settlement', 'storefront']);
      continue;
    }

    assert.equal(result.matched, 1);
    assert.deepEqual(result.workflowDependencies.map(item => [item.workflow, item.confidence]), [[checkpoint.workflow, 'confirmed']]);
    assert.deepEqual(result.coverageWorkflows, []);
    for (const { path, check } of paths) {
      const reference = hash(check.evidence);
      assert.equal(graph.workflowEvidenceReceiptTimes[reference], check.probeReceivedAt);
      assert.ok(graph.edges.some(edge => edge.relation === 'calls' && edge.sources.some(source =>
        source.kind === 'probe' && source.status === 'observed' && source.reference === reference &&
        source.path === path && source.vantage === check.vantage)));
    }
    const expected = paths.filter(({ check }) => check.transport.keyExchange.toLowerCase() === group.toLowerCase());
    const nodes = new Set(graph.nodes.filter(node => node.kind === 'algorithm' && node.ref.toLowerCase() === result.subject.ref)
      .map(node => node.id));
    const observations = graph.edges.filter(edge => edge.relation === 'uses-algorithm' && nodes.has(edge.to))
      .flatMap(edge => edge.sources.filter(source => source.kind === 'probe' && source.status === 'observed'));
    assert.deepEqual(observations.map(source => [source.path, source.vantage, source.reference]).sort(),
      expected.map(({ path, check }) => [path, check.vantage, hash(check.evidence)]).sort());
    assert.deepEqual(expected.map(({ check }) => check.vantage).sort(), name === 'legacy' ? ['settlement'] :
      name === 'regressed' ? ['storefront'] : ['settlement', 'storefront']);
  }
  return { hybridAndLegacyVerified: true, unobservedCohortsVerified: true, businessHoldAndRecoveryVerified: true };
}

function policyImpact(policySha256) {
  return { policySha256, direction: 'consumers', scope: 'target', action: 'change-policy' };
}

function verifyPolicyLookups({ policyLookups, algorithmLookups, transition, latestSelection }, scope, session) {
  requireShape(policyLookups, ['inactive', 'unobserved', 'pending', 'recovered', 'replaced', 'successor', 'successorHealth']);
  const health = document => openSignedEnvelope(document, 'workflow-health', [scope.coordinator]).payload;
  verifyTrustExport(policyLookups.successorHealth, 'workflow-health', scope);
  const initial = health(algorithmLookups.initialHealth);
  const pending = health(transition.pendingHealth);
  const recovered = health(transition.recoveredHealth);
  const restored = health(latestSelection.restoredHealth);
  const successor = health(policyLookups.successorHealth);
  assert.notEqual(successor.policy, initial.policy);
  assert.ok(successor.since >= restored.at && successor.since > initial.since);
  const owner = 'checkout-support';
  const noProbe = 'No current signed policy evaluation';
  const pendingOutcome = 'Workflow outcome lacks complete current evidence under this policy';
  const checks = snapshot => snapshot.paths.flatMap(item => pathChecks(item));
  const pendingOrder = checks(pending).find(check => check.vantage === 'settlement');
  const recoveredOrder = checks(recovered).find(check => check.vantage === 'settlement');
  assert.match(pendingOrder.operationSha256, sha256);
  assert.equal(pendingOrder.operationSha256, recoveredOrder.operationSha256);
  assert.equal(pendingOrder.transport.keyExchange.toLowerCase(), hybridGroup.toLowerCase());
  assert.ok(pendingOrder.probeReceivedAt && !pendingOrder.outcome.evidence);
  assert.equal(recoveredOrder.outcome.status, 'passed');
  assert.ok(recoveredOrder.outcome.receivedAt >= pending.at);

  for (const [name, policy, checkpoint, from, until, counts, reason, observers] of [
    ['inactive', initial.policy, null, session.at, initial.since, null, 'No active monitoring policy is recorded', [null]],
    ['unobserved', initial.policy, initial, initial.at, health(transition.failedHealth).at, [0, 0], noProbe, ['settlement', 'storefront']],
    ['pending', initial.policy, pending, pending.at, recoveredOrder.outcome.receivedAt, [2, 1], pendingOutcome, ['settlement']],
    ['recovered', initial.policy, recovered, recovered.at, health(transition.laterHealth).at, [2, 2], null, []],
    ['replaced', initial.policy, successor, successor.at, null, null, null, []],
    ['successor', successor.policy, successor, successor.at, null, [0, 0], noProbe, ['settlement', 'storefront']],
  ]) {
    const envelope = policyLookups[name];
    const result = verifyTrustExport(envelope, 'trust-target-graph-impact', scope);
    const { payload } = openSignedEnvelope(envelope, 'trust-target-graph-impact', [scope.coordinator]);
    assert.deepEqual(payload.input, policyImpact(policy));
    assert.equal(result.subject.ref, policy);
    assert.equal(result.coverageProtocol, 'monitoring-policy');
    assert.deepEqual([result.scanned, result.matched, result.truncated], [1, counts ? 1 : 0, false]);
    assert.deepEqual(result.coordinatorBuild, session.coordinatorBuild);
    assert.ok(result.at >= from && (!until || result.at <= until), 'Policy lookup is outside its installed checkpoint');
    const [{ graph }] = [...payload.records, ...payload.coverageRecords];
    assert.equal(graph.workflow, initial.workflow);
    assert.equal(graph.version, initial.version);
    assert.equal(graph.owner.id, owner);
    assert.equal(graph.policy, checkpoint?.policy ?? null);
    assert.equal(graph.monitoringSince, checkpoint?.since ?? null);
    assert.deepEqual(result.workflowDependencies.map(item => [item.workflow, item.owner.id, item.confidence]),
      counts ? [[graph.workflow, owner, 'potential']] : []);
    const path = initial.paths[0].path.id;
    assert.deepEqual(result.coverageWorkflows.flatMap(item => item.gaps.map(gap =>
      [item.workflow, gap.path, gap.vantage, gap.owner.id, gap.reason])).sort(),
      observers.map(observer => [graph.workflow, observer ? path : null, observer, owner, reason]).sort());
    if (!counts) {
      assert.equal(result.policyEvaluations, undefined);
      assert.equal(graph.policyLookup.evidenceSha256, null);
      continue;
    }
    const [evaluation] = result.policyEvaluations;
    assert.deepEqual([evaluation.requiredPairs, evaluation.evaluatedPairs, evaluation.coveredPairs], [2, ...counts]);
    assert.equal(evaluation.status, name === 'recovered' ? 'healthy' : 'unverified');
    const signedHealth = health(graph.documents[evaluation.evidenceSha256]);
    assert.equal(signedHealth.at, result.at);
    assert.deepEqual(signedHealth.coordinatorBuild, session.coordinatorBuild);
    const witness = snapshot => checks(snapshot).map(check => ({
      observer: check.vantage, operation: check.operationSha256, probe: check.evidence, probeReceivedAt: check.probeReceivedAt,
      outcome: check.outcome?.evidence, outcomeReceivedAt: check.outcome?.receivedAt,
    }));
    assert.deepEqual(witness(signedHealth), witness(checkpoint), 'Policy lookup uses different probe or outcome receipts');
  }
  return { inactivePolicyUnknown: true, awaitingProbeVerified: true, pendingOrderVerified: true,
    sameOrderRecoveryVerified: true, replacedPolicyExcluded: true };
}

async function capture(state) {
  const read = name => readFileSync(join(state, name), 'utf8');
  const { verification } = readJSON(join(state, 'config.json')).targets[0];
  const { workflow: workflowId, path } = readJSON(join(state, 'transition-workflow.json'));
  const scope = verificationScope(verification);
  const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role, read('fixture-' + role + '.token')]));
  const accepted = new Set();
  const checkout = createServer({ cert: read('coordinator.pem'), key: read('coordinator.key'), ecdhCurve: [hybridGroup, 'MLKEM768', 'X25519'].join(':'),
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, (req, res) => {
    const operation = req.headers['x-trustspan-operation'];
    if (req.url !== '/checkout' || typeof operation !== 'string' || !sha256.test(operation)) return res.writeHead(400).end();
    accepted.add(operation);
    res.end(transitionResponse);
  });
  checkout.listen(0, '127.0.0.1');
  await once(checkout, 'listening');
  const target = scope.selected.targetId;
  const workflow = '/trust-workflows/' + target + '/' + workflowId;
  async function request(role, path, body, status = 200) {
    const response = await fetch('https://localhost:28790/api/v1' + path, {
      headers: { authorization: 'Bearer ' + tokens[role], ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    const data = await response.json();
    assert.equal(response.status, status, data.error ?? path);
    return data;
  }
  try {
    const session = await request('reviewer', '/session/evidence?target=' + target);
    const endpoint = new URL('https://localhost:' + checkout.address().port + '/checkout');
    const observerFiles = { storefront: join(state, 'observer-signing.key'), settlement: join(state, 'transition-observer.key') };
    const application = read('application-signing.key');
    const { snapshotHash } = await request('reviewer', '/trust-workflows/' + target);
    const authority = { ...httpsProbeAuthority(endpoint), requestTargetSha256: digest(endpoint.pathname) };
    const enrollment = await request('operator', workflow + '/confirm', { snapshot: snapshotHash, requiredPaths: [path],
      successCriterion: 'Record the checkout order', maxAgeSeconds: 120,
      vantages: { [path]: Object.entries(observerFiles).map(([id, file]) => ({ id, signer: evidenceKeyId(readFileSync(file, 'utf8')),
        endpoint: authority })) },
      outcomes: { [path]: { ...businessOutcomeRule, signer: evidenceKeyId(application) } } });
    const policy = hash('Installed checkout hybrid policy');
    const lookupPolicy = async fingerprint => (await request('reviewer', '/trust-settings/' + target + '/graph-impact',
      policyImpact(fingerprint))).evidence;
    const policyLookups = { inactive: await lookupPolicy(policy) };
    const { monitoringSince } = await request('operator', workflow + '/monitor', { version: enrollment.version, policy });
    const binding = { targetSha256: scope.selected.targetSha256, workflow: workflowId, path,
      version: enrollment.version, policy, lane: 'live' };
    const algorithmLookups = {};
    const lookup = async group => (await request('reviewer', '/trust-settings/' + target + '/graph-impact',
      { algorithmRef: 'key-establishment:' + group, direction: 'consumers', scope: 'target', action: 'change-policy' })).evidence;
    const io = {
      probe: document => request('operator', workflow + '/check', document),
      outcome: document => {
        const { payload } = openSignedEnvelope(document, 'workflow-outcome', scope.trust.evidenceKeys);
        assert.ok(accepted.delete(payload.operationSha256), 'The application must have received the order before it signs a result');
        return request('operator', workflow + '/outcome', document);
      },
      transition: async criteria => (await request('reviewer', '/trust-settings/' + target + '/transitions', criteria)).evidence,
      health: () => request('reviewer', workflow + '/health-export'),
      captureImpactLookups: async name => {
        algorithmLookups[name] = await lookup(hybridGroup);
        if (name === 'regressed') algorithmLookups.legacy = await lookup('X25519');
        if (['pending', 'recovered'].includes(name)) policyLookups[name] = await lookupPolicy(policy);
      },
    };
    algorithmLookups.initialHealth = await io.health();
    algorithmLookups.unobserved = await lookup(hybridGroup);
    policyLookups.unobserved = await lookupPolicy(policy);
    const context = { scope, binding, monitoringSince, approver: read('transition-approver.key'), application, observerFiles,
      endpoint: endpoint.href, bindEndpoint: true, caFile: join(state, 'ca.pem'), io, evidenceClass: 'owned-staging', windowMs: 10_000 };
    const transition = await captureBusinessTransition(context);
    const latestSelection = await captureLatestTransition(context);
    const successor = hash('Successor installed checkout monitoring policy');
    await request('operator', workflow + '/monitor', { version: enrollment.version, policy: successor });
    policyLookups.successorHealth = await io.health();
    policyLookups.replaced = await lookupPolicy(policy);
    policyLookups.successor = await lookupPolicy(successor);
    const packet = { verification, transition, latestSelection, session, algorithmLookups, policyLookups };
    assert.equal(verify(packet).outcomeProvenance?.status, 'meets-criteria', 'Installed evidence requires the signed application provenance gate');
    return packet;
  } finally {
    checkout.closeAllConnections();
    await new Promise(resolve => checkout.close(resolve));
  }
}

console.log(JSON.stringify(mode === 'capture' ? await capture(input) : verify(readJSON(input))));
