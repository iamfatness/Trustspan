import assert from 'node:assert/strict';
import { randomUUID, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { evidenceKeyId, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { verifyFederatedCache } from '../../src/trust-federated-cache.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const workflowId = 'federated-checkout';
const sources = { affected: 'federated-order-gateway', control: 'control-order-gateway' };
const outcome = { assertion: 'order-recorded', source: 'order-ledger', provenance: 'application' };
const keyCacheSeconds = 5;
const telemetrySource = 'checkout-oauth-runtime';
const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));

function verify(packet, revision, requireGatewayTelemetry) {
  const hasTelemetry = Object.hasOwn(packet, 'runtimeTelemetry');
  if (requireGatewayTelemetry) assert.ok(hasTelemetry, 'Missing owned-staging gateway telemetry');
  requireShape(packet, ['verification', 'session', 'baseline', 'stale', 'pending', 'acknowledged', 'recovered', 'staleCache', 'refreshedCache', ...(hasTelemetry ? ['runtimeTelemetry'] : [])]);
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild?.sourceRevision, revision);
  const checkpoints = [packet.baseline, packet.stale, packet.pending, packet.acknowledged].map(document => {
    verifyTrustExport(document, 'workflow-health', scope);
    const report = signed(document, 'workflow-health');
    assert.equal(report.coordinatorBuild?.sourceRevision, revision);
    return report;
  });
  const [baseline, stale, pending, acknowledged] = checkpoints;
  const incident = signed(packet.recovered, 'trust-incident');
  assert.equal(incident.coordinatorBuild?.sourceRevision, revision);
  assert.equal(verifyTrustExport(packet.recovered, 'trust-incident', scope).recoveryVerified, true);
  const recovery = { ...incident.checks.at(-1), workflow: incident.workflow, at: incident.events.at(-1).at };
  const [[affected], [control]] = Object.values(sources).map(source => {
    const paths = Object.entries(baseline.requiredDecisions).filter(([, rule]) => rule.source === source);
    assert.equal(paths.length, 1);
    return paths[0];
  });
  const path = (checkpoint, id) => checkpoint.paths.find(item => item.path.id === id);
  const controlCredential = path(baseline, control).decisions[0].decision.credentialSha256;
  for (const checkpoint of [...checkpoints, recovery]) {
    assert.equal(checkpoint.workflow, workflowId);
    for (const field of ['version', 'policy', 'since']) assert.equal(checkpoint[field], baseline[field]);
    assert.deepEqual(checkpoint.paths.map(item => item.path.id).sort(), [affected, control].sort());
    const healthy = path(checkpoint, control);
    assert.equal(healthy.status, 'healthy');
    assert.equal(healthy.outcome.status, 'passed');
    assert.equal(healthy.decisions[0].status, 'accepted');
    assert.equal(healthy.decisions[0].decision.credentialSha256, controlCredential);
  }
  assert.ok(!baseline.incident?.open);
  const before = path(baseline, affected);
  const failed = path(stale, affected);
  const waiting = path(pending, affected);
  const recorded = path(acknowledged, affected);
  const recovered = path(recovery, affected);
  assert.equal(before.status, 'healthy');
  assert.equal(failed.trust, 'accepted');
  assert.equal(failed.status, 'broken');
  assert.equal(failed.decisions[0].status, 'unverified');
  assert.equal(failed.decisions[0].decision.reason, 'source-unavailable');
  assert.equal(failed.decisions[0].decision.tokenSignatureAlgorithm, null);
  assert.equal(failed.outcome.status, 'failed');
  assert.equal(waiting.decisions[0].status, 'accepted');
  assert.equal(waiting.decisions[0].decision.tokenSignatureAlgorithm, 'ES256');
  assert.equal(waiting.outcome.status, 'missing');
  assert.equal(recorded.outcome.status, 'passed');
  assert.equal(recorded.decisions[1].status, 'missing');
  assert.equal(recovered.decisions[1].status, 'rejected');
  const { retiredCredentialSha256 } = baseline.requiredDecisions[affected];
  assert.equal(recovered.decisions[1].decision.credentialSha256, retiredCredentialSha256);
  assert.equal(recovered.decisions[1].decision.reason, 'retired-credential');
  assert.equal(recovered.outcome.status, 'passed');
  assert.equal(recovered.status, 'healthy');
  const active = before.decisions[0].decision.credentialSha256;
  const successor = waiting.decisions[0].decision.credentialSha256;
  assert.equal(new Set([active, successor, retiredCredentialSha256, controlCredential]).size, 4);
  assert.notEqual(failed.operationSha256, waiting.operationSha256);
  for (const item of [recorded, recovered]) {
    assert.equal(item.operationSha256, waiting.operationSha256);
    assert.equal(item.decisions[0].decision.credentialSha256, successor);
  }
  for (const checkpoint of [stale, pending, acknowledged]) assert.deepEqual(checkpoint.incident, { id: incident.id, open: true });
  assert.ok(incident.events[0].findings.some(item => item.path === affected && item.status === 'broken'));
  assert.ok(incident.events.every(event => event.findings.every(item => item.path !== control)));
  const cachedBefore = verifyFederatedCache(packet.staleCache, packet.stale, scope);
  const cachedAfter = verifyFederatedCache(packet.refreshedCache, packet.pending, scope);
  assert.deepEqual(cachedBefore.credentials, [active, retiredCredentialSha256].sort());
  assert.deepEqual(cachedAfter.credentials, [successor, retiredCredentialSha256].sort());
  assert.equal(cachedBefore.path, affected);
  assert.equal(cachedAfter.path, affected);
  assert.ok(session.at <= baseline.at && baseline.at <= cachedBefore.observedAt && cachedBefore.observedAt <= failed.observedAt &&
    stale.at < cachedAfter.observedAt && cachedAfter.observedAt <= pending.at && pending.at <= acknowledged.at && acknowledged.at <= recovery.at);
  if (hasTelemetry) {
    requireShape(packet.runtimeTelemetry, ['baseline', 'stale', 'recovered']);
    function runtime(checkpoint, item) {
      const evidence = packet.runtimeTelemetry[checkpoint];
      const proof = verifyTrustExport(evidence, 'trust-runtime-report', scope);
      const report = signed(evidence, 'trust-runtime-report');
      assert.equal(report.coordinatorBuild?.sourceRevision, revision);
      assert.equal(report.workflow, workflowId);
      assert.equal(report.version, baseline.version);
      assert.equal(report.policy, baseline.policy);
      assert.equal(report.since, baseline.since);
      assert.equal(proof.windowCoverage.find(row => row.source === telemetrySource).status, 'receipt-verified');
      assert.equal(proof.heartbeatCoverage.find(row => row.source === telemetrySource).status, 'receipt-verified');
      const source = report.sources.find(row => row.rule.source === telemetrySource);
      assert.equal(source.rule.path, affected);
      assert.equal(source.rule.profile, 'federation');
      const event = source.recent.find(row => row.event.operationSha256 === item.operationSha256);
      const link = proof.operationLinks.find(row => row.operationSha256 === item.operationSha256);
      return { source, event, link };
    }
    const drift = runtime('baseline', before);
    assert.equal(drift.source.status, 'degraded');
    assert.equal(drift.event.reason, 'unexpected-lifetime');
    assert.equal(drift.event.event.algorithm, 'es256');
    assert.equal(drift.event.event.lifetimeSeconds, 45);
    assert.equal(drift.link.verifierResult, 'accepted');
    assert.equal(drift.link.outcomeResult, 'passed');
    const unavailable = runtime('stale', failed);
    assert.deepEqual([unavailable.event.result, unavailable.event.event.algorithm, unavailable.event.event.lifetimeSeconds], ['unknown', null, null]);
    assert.equal(unavailable.link.verifierResult, null);
    assert.equal(unavailable.link.outcomeResult, 'failed');
    const replacement = runtime('recovered', recovered);
    assert.equal(replacement.event.result, 'passed');
    assert.equal(replacement.event.event.algorithm, 'es256');
    assert.equal(replacement.event.event.lifetimeSeconds, 20);
    assert.equal(replacement.link.verifierResult, 'accepted');
    assert.equal(replacement.link.outcomeResult, 'passed');
  }
  return { evidenceClass: 'owned-staging', sourceRevision: revision, workflow: workflowId, incident: incident.id,
    staleVerifierVerified: true, pendingOutcomeVerified: true, retiredCredentialRejected: true, recoveryVerified: true,
    ...(hasTelemetry && { gatewayTelemetryVerified: true }) };
}

async function capture(state) {
  const { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } = await import('jose');
  const { createFederatedAccessVerifier } = await import('../../src/trust-federated-access.mjs');
  const read = name => readFileSync(join(state, name), 'utf8');
  const { verification } = readJSON(join(state, 'config.json')).targets[0];
  const { workflow, affected, control } = readJSON(join(state, 'federation-workflow.json'));
  assert.equal(workflow, workflowId);
  const scope = verificationScope(verification);
  const verifierKey = read('federation-verifier.key');
  const telemetryKey = read('federation-telemetry.key');
  const applicationKey = read('application-signing.key');
  const probeKey = read('observer-signing.key');
  const tokens = Object.fromEntries(['operator', 'reviewer', 'collector'].map(role => [role, read('fixture-' + role + '.token')]));
  const generate = async kid => {
    const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
    const jwk = { ...await exportJWK(publicKey), kid, alg: 'ES256', use: 'sig' };
    return { privateKey, jwk, id: Buffer.from(await calculateJwkThumbprint(jwk), 'base64url').toString('hex') };
  };
  const [active, retired, successor, healthy] = await Promise.all(['active', 'retired', 'successor', 'control'].map(generate));
  let keys = [active.jwk, retired.jwk];
  let jwksReads = 0;
  const completed = new Map();
  const decisions = new Map();
  const verifiers = {};
  const cert = read('coordinator.pem');
  const identitySha256 = new X509Certificate(cert).fingerprint256.replaceAll(':', '').toLowerCase();
  const app = createServer({ cert, key: read('coordinator.key') }, async (req, res) => {
    if (req.method === 'GET' && req.url === '/keys') {
      jwksReads++;
      return res.setHeader('content-type', 'application/json').end(JSON.stringify({ keys }));
    }
    if (req.method === 'GET' && req.url === '/control-keys') {
      return res.setHeader('content-type', 'application/json').end(JSON.stringify({ keys: [healthy.jwk] }));
    }
    const side = { '/order': 'affected', '/control': 'control' }[req.url];
    const operation = req.headers['x-trustspan-operation'];
    const purpose = req.headers['x-trustspan-purpose'];
    if (req.method !== 'POST' || !side || !sha256.test(operation) || !['operation', 'retirement'].includes(purpose)) {
      return res.writeHead(400).end();
    }
    try {
      const decision = await verifiers[side](req.headers.authorization, operation, purpose);
      decisions.set(operation, decision);
      if (decision.authorized) completed.set(operation, side);
      return res.writeHead(decision.authorized ? 202 : 403).end();
    } catch {
      return res.writeHead(500).end();
    }
  });
  app.listen(0, '127.0.0.1');
  await once(app, 'listening');
  const issuer = 'https://localhost:' + app.address().port;
  const audience = 'urn:trustspan:stage-order';
  const target = scope.selected.targetId;
  const base = '/trust-workflows/' + target + '/' + workflow;
  async function request(role, path, body) {
    const response = await fetch('https://localhost:28794/api/v1' + path, {
      headers: { authorization: 'Bearer ' + tokens[role], ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    const data = await response.json();
    assert.ok(response.ok, data.error ?? path);
    return data;
  }
  try {
    const session = await request('reviewer', '/session/evidence?target=' + target);
    const { snapshot, snapshotHash } = await request('reviewer', '/trust-workflows/' + target);
    assert.deepEqual(snapshot.workflows.find(draft => draft.id === workflow)?.edges.map(edge => edge.id).sort(),
      [affected, control].sort());
    const rule = { profile: 'federated-session', action: 'submit-order', source: sources.affected,
      signer: evidenceKeyId(verifierKey), issuerSha256: hash(issuer), audienceSha256: hash(audience), retiredCredentialSha256: retired.id };
    const ledger = { ...outcome, signer: evidenceKeyId(applicationKey) };
    const runtimeRule = { source: telemetrySource, path: affected, vantage: null, profile: 'federation',
      signer: evidenceKeyId(telemetryKey), heartbeatSeconds: 30, windowSeconds: 60, minSamples: 1, maxFailurePercent: 0,
      allowedAlgorithms: ['es256'], maxLifetimeSeconds: 30 };
    const enrollment = await request('operator', base + '/confirm', { snapshot: snapshotHash, requiredPaths: [affected, control],
      successCriterion: 'Record the checkout order', maxAgeSeconds: 60, outcomes: { [affected]: ledger, [control]: ledger },
      telemetry: [runtimeRule], decisions: { [affected]: rule, [control]: { ...rule, source: sources.control, retiredCredentialSha256: null } } });
    const policy = hash('Installed federated checkout policy');
    await request('operator', base + '/monitor', { version: enrollment.version, policy });
    const binding = side => ({ targetSha256: scope.selected.targetSha256, workflow, version: enrollment.version, policy,
      path: side === 'affected' ? affected : control, lane: 'live' });
    for (const side of Object.keys(sources)) {
      verifiers[side] = createFederatedAccessVerifier({ oidc: { issuer, audience, algorithm: 'ES256', jwksCacheSeconds: keyCacheSeconds,
        jwksURL: issuer + (side === 'affected' ? '/keys' : '/control-keys') }, binding: { ...binding(side), source: sources[side], action: rule.action },
        ...(side === 'affected' && { telemetrySource }), requiredScopes: ['orders:submit'], maxLifetimeSeconds: 60,
        retiredCredentialSha256: side === 'affected' ? retired.id : null }, verifierKey,
      side === 'affected' ? { telemetrySigningKey: telemetryKey } : undefined);
    }
    const observeTelemetry = document => request('collector', base + '/telemetry', document);
    const runtimeReport = async () => (await request('reviewer', base + '/runtime-report?includeWindowReceipts=true')).evidence;
    await observeTelemetry(verifiers.affected.telemetryHeartbeat());
    const health = () => request('reviewer', base + '/health-export');
    const observe = (route, document) => request('operator', base + '/' + route, document);
    const acknowledge = (side, operationSha256, expected) => {
      assert.equal(completed.get(operationSha256) === side, expected, 'The ledger must attest the result of this exact operation');
      return observe('outcome', signWorkflowOutcome({ ...binding(side), ...outcome, operationSha256,
        eventSha256: hash({ operationSha256, event: 'ledger' }), observedAt: new Date().toISOString(),
        result: expected ? 'passed' : 'failed' }, applicationKey));
    };
    async function attempt(side, key, expected, { operation = hash(randomUUID()), purpose = 'operation', report = true, lifetime = 45 } = {}) {
      const issuedAt = Math.floor(Date.now() / 1000);
      const jwt = await new SignJWT({ client_id: 'checkout-client', scope: 'orders:submit' })
        .setIssuer(issuer).setAudience(audience).setSubject('checkout-workload').setJti(randomUUID()).setIssuedAt(issuedAt).setExpirationTime(issuedAt + lifetime)
        .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid: key.jwk.kid }).sign(key.privateKey);
      const response = await fetch(issuer + (side === 'affected' ? '/order' : '/control'), { method: 'POST',
        headers: { authorization: 'Bearer ' + jwt, 'x-trustspan-operation': operation, 'x-trustspan-purpose': purpose },
        redirect: 'error', signal: AbortSignal.timeout(10_000) });
      assert.equal(response.status, expected);
      const { evidence, telemetry } = decisions.get(operation);
      assert.ok(decisions.delete(operation), 'The gateway must sign the observed verifier decision');
      if (!report) return evidence;
      if (purpose === 'operation') {
        await observe('check', seal({ ...binding(side), schemaVersion: 1, kind: 'workflow-check', operationSha256: operation,
          observedAt: new Date().toISOString(), identitySha256, trust: 'accepted',
          operation: response.ok ? 'passed' : 'failed', detail: 'Observed the staging gateway HTTP response after HTTPS verification' }, probeKey));
      }
      await observe('verifier', evidence);
      if (telemetry) await observeTelemetry(telemetry);
      return operation;
    }
    const updateControl = async () => acknowledge('control', await attempt('control', healthy, 202), true);
    await updateControl();
    const initial = await attempt('affected', active, 202);
    await attempt('affected', retired, 403, { operation: initial, purpose: 'retirement' });
    await acknowledge('affected', initial, true);
    const baseline = await health();
    const baselineRuntime = await runtimeReport();
    assert.equal(jwksReads, 1);
    keys = [successor.jwk, retired.jwk];
    const staleCache = await verifiers.affected.cacheObservation();
    await acknowledge('affected', await attempt('affected', successor, 403), false);
    assert.equal(jwksReads, 1, 'The stale gateway cache must have served the failed decision');
    const stale = await health();
    const staleRuntime = await runtimeReport();

    await delay(keyCacheSeconds * 1000);
    // This previously cached kid must trigger a refresh once the configured cache lifetime expires.
    await attempt('affected', active, 403, { report: false });
    assert.equal(jwksReads, 2, 'The previously cached key must have caused an HTTPS refresh after expiry');
    const refreshedCache = await verifiers.affected.cacheObservation();
    await updateControl();
    const replacement = await attempt('affected', successor, 202, { lifetime: 20 });
    const pending = await health();
    await acknowledge('affected', replacement, true);
    const acknowledged = await health();
    await attempt('affected', retired, 403, { operation: replacement, purpose: 'retirement' });
    const { incident } = openSignedEnvelope(stale, 'workflow-health', [scope.coordinator]).payload;
    const recovered = await request('reviewer', base + '/incident-export?id=' + incident.id);
    const recoveredRuntime = await runtimeReport();
    return { verification, session, baseline, stale, pending, acknowledged, recovered, staleCache, refreshedCache,
      runtimeTelemetry: { baseline: baselineRuntime, stale: staleRuntime, recovered: recoveredRuntime } };
  } finally {
    app.closeAllConnections();
    await new Promise(resolve => app.close(resolve));
  }
}

const [mode, input, revision, flag, ...extra] = process.argv.slice(2);
assert.ok(['capture', 'verify'].includes(mode) && input && !extra.length &&
  (!flag || mode === 'verify' && flag === '--require-gateway-telemetry'));
assert.match(revision, gitCommit);
console.log(JSON.stringify(mode === 'capture' ? await capture(input) : verify(readJSON(input), revision, Boolean(flag))));
