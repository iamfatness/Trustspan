import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal, target as enrolledTarget } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { signDecision } from '../src/trust-decisions.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { TrustOperations } from '../src/trust-operations.mjs';
import { signTelemetry, telemetryProfiles } from '../src/trust-telemetry.mjs';
import { telemetryBatch, readTelemetrySource } from '../src/trust-telemetry-collector.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { inventoryCbom, signCbom } from '../src/trust-cbom.mjs';
import { verifyCbomCoverage } from '../src/trust-cbom-coverage.mjs';
import { currentImpactSubjects, impactReport } from '../src/trust-impact.mjs';
import { TrustGraph, traverseGraph } from '../src/trust-graph.mjs';
import { runEnvoyMtls } from './control/envoy-mtls.mjs';
import { exerciseGrailOAuth } from './control/grail-runtime-oauth.mjs';

const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [observer, adapter, verifier, business, coordinator] = Array.from({ length: 5 }, key);
const target = 'east-telemetry';
const encode = key => key.export({ format: 'pem', type: 'spki' });
const manifest = { schemaVersion: 1, targetId: target, environment: 'isolated-east', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('east telemetry fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: encode(coordinator.publicKey), trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrolledTarget(manifest).targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [encode(key().publicKey)],
  evidenceKeys: [observer, adapter, verifier, business].map(pair => encode(pair.publicKey)),
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, new Map([[target, scope]]));
const start = Date.now() - 240_000;
const at = offset => new Date(start + offset).toISOString();
const from = { id: 'entry:checkout', name: 'Customer' };
const group = { id: 'payments-support', name: 'Payments support' };
const entry = { id: 'checkout', name: 'Checkout gateway', ci: { id: 'checkout', support: group, owner: group } };
const path = hash({ from: from.id, to: entry.id });
const graph = trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry,
  edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] }] }, start);
const rules = telemetryProfiles.map(profile => ({ path, source: profile + '-east', profile, vantage: 'storefront',
  signer: evidenceKeyId(adapter.publicKey), heartbeatSeconds: 30, windowSeconds: 60, minSamples: 1, maxFailurePercent: 25,
  allowedAlgorithms: profile === 'token' ? ['es256'] : [], maxLifetimeSeconds: profile === 'token' ? 900 : null,
  ...(profile === 'token' && { allowCompromiseReports: true }) }));
const input = { snapshot: hash(graph), requiredPaths: [path], successCriterion: 'Order accepted and settled', maxAgeSeconds: 120,
  vantages: { [path]: [{ id: 'storefront', signer: evidenceKeyId(observer.publicKey) }] },
  decisions: { [path]: { profile: 'signed-webhook', action: 'settle-order', source: 'settlement-verifier', signer: evidenceKeyId(verifier.publicKey),
    issuerSha256: null, audienceSha256: null, retiredCredentialSha256: null } },
  outcomes: { [path]: { source: 'settlement', assertion: 'order-settled', signer: evidenceKeyId(business.publicKey), provenance: 'application' } },
  telemetry: rules };
assert.throws(() => trust.confirm(target, 'checkout', 'operator', { ...input,
  telemetry: [{ ...rules[0], signer: evidenceKeyId(observer.publicKey) }] }, start), /distinct enrolled signing key/);
const workflow = trust.confirm(target, 'checkout', 'operator', input, start);
const policy = hash('live candidate');
trust.monitor(target, workflow.id, 'operator', { version: workflow.version, policy }, start);
const awaiting = trust.runtimeReport(target, workflow.id, start);
assert.ok(awaiting.sources.every(row => row.status === 'awaiting-source' && row.coverageEvidence.latest === null));
const verifiedAwaiting = verifyTrustExport(awaiting.evidence, 'trust-runtime-report', scope);
assert.equal(verifiedAwaiting.sourcesWithReceipts, 0);
assert.deepEqual(verifiedAwaiting.signalLatency, []);
const shared = { targetSha256: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version, path, policy,
  lane: 'live', vantage: 'storefront' };
const operationSha256 = hash('settlement request');
const binding = { ...shared, operationSha256 };
const signedProbe = { schemaVersion: 1, kind: 'workflow-check', ...binding, observedAt: at(5),
  identitySha256: hash('certificate'), trust: 'accepted', operation: 'passed', detail: 'Transport accepted' };
assert.throws(() => trust.observe(target, workflow.id, seal(signedProbe, adapter.privateKey), start + 5), /enrolled observer/);
trust.observe(target, workflow.id, seal(signedProbe, observer.privateKey), start + 5);
trust.observeDecision(target, workflow.id, signDecision({ ...binding, profile: 'signed-webhook', action: 'settle-order',
  source: 'settlement-verifier', eventSha256: hash('verifier accepted'), observedAt: at(6), purpose: 'operation', result: 'accepted',
  reason: 'authorized', credentialSha256: hash('webhook key'), issuerSha256: null, audienceSha256: null }, verifier.privateKey), start + 6);
trust.observeOutcome(target, workflow.id, signWorkflowOutcome({ ...binding, source: 'settlement', assertion: 'order-settled',
  provenance: 'application', eventSha256: hash('application received'), observedAt: at(7), result: 'passed' }, business.privateKey), start + 7);

const item = (name, properties = {}) => ({ id: hash(name), at: at(8), outcome: 'passed', reason: 'accepted', algorithm: null,
  lifetimeSeconds: null, operationSha256: null, ...properties });
const config = profile => ({ ...shared, profile, source: profile + '-east' });
const ingest = (profile, events, offset, coverage = 'complete', overrides = {}) => {
  const body = telemetryBatch({ ...config(profile), ...overrides }, events, 'normalized', at(offset), coverage);
  return trust.observeTelemetry(target, workflow.id, signTelemetry(body, adapter.privateKey), start + offset);
};
const digest = hash('legacy same record');
const gateway = telemetryBatch(config('tls'), [
  { id: 'failed-client-1', at: at(8), tlsVersion: '-', transportFailure: 'private raw certificate details', authorization: 'Bearer private-body' },
  { id: 'good-client-2', at: at(9), tlsVersion: 'TLSv1.3', transportFailure: '-' },
], 'envoy', at(10));
assert.doesNotMatch(JSON.stringify(gateway), /private|authorization/);
assert.equal(trust.observeTelemetry(target, workflow.id, signTelemetry(gateway, adapter.privateKey), start + 10).accepted, 2);
assert.equal(trust.observeTelemetry(target, workflow.id, signTelemetry(gateway, adapter.privateKey), start + 11).accepted, 0);
assert.throws(() => trust.observeTelemetry(target, workflow.id, signTelemetry(gateway, observer.privateKey), start + 11), /source.*signer/);
assert.equal(ingest('tls', gateway.events, 11).accepted, 0, 'A new batch can overlap without double counting');
const certificateSha256 = hash('mesh client leaf');
const verifiedIssuerSha256 = hash('mesh verified issuer');
const meshPeer = { peerFingerprint: certificateSha256.toUpperCase(), verifiedIssuerFingerprint: verifiedIssuerSha256 };
const meshGateway = telemetryBatch(config('tls'), [
  { id: 'verified-peer', at: at(8), tlsVersion: 'TLSv1.3', ...meshPeer },
  { id: 'unverified-issuer', at: at(9), tlsVersion: 'TLSv1.3', ...meshPeer, verifiedIssuerFingerprint: '-' },
  { id: 'rejected-peer', at: at(9), tlsVersion: 'TLSv1.3', ...meshPeer, transportFailure: 'certificate verify failed' },
], 'envoy-mtls', at(10));
const meshEvents = Object.fromEntries(meshGateway.events.map(event => [event.outcome, event]));
assert.equal(meshGateway.events.length, 3);
assert.deepEqual(meshEvents.passed.tlsPeer, { certificateSha256, verifiedIssuerSha256 });
assert.equal(meshEvents.unknown.tlsPeer, undefined);
assert.equal(meshEvents.failed.tlsPeer, undefined);
signTelemetry(meshGateway, adapter.privateKey);
const invalidMeshGateway = structuredClone(meshGateway);
invalidMeshGateway.events.find(event => event.outcome === 'failed').tlsPeer = meshEvents.passed.tlsPeer;
assert.throws(() => signTelemetry(invalidMeshGateway, adapter.privateKey), /verified TLS peer requires an accepted TLS event/);
const tokens = [item('long-lived', { algorithm: 'es256', lifetimeSeconds: 1200, operationSha256 }),
  item('unexpected-rsa', { id: digest, algorithm: 'rs256', lifetimeSeconds: null }), item('unknown-lifetime', { algorithm: 'es256', operationSha256: hash('unobserved settlement') })];
ingest('token', tokens, 12);
assert.throws(() => ingest('token', [{ ...tokens[1], lifetimeSeconds: 10 }], 13), /Conflicting reuse of telemetry event ID/);
ingest('token', [item('shadow result', { algorithm: 'es256', lifetimeSeconds: 30 })], 13, 'complete', { lane: 'rehearsal' });
for (const [profile, reason] of [['artifact', 'provenance-rejected'], ['federation', 'issuer-denied'], ['webhook', 'invalid-signature']]) {
  ingest(profile, [item(reason, { outcome: 'failed', reason })], 13);
}
const report = trust.runtimeReport(target, workflow.id, start + 14, { includeWindowReceipts: true });
const tokenRow = report.sources.find(item => item.rule.profile === 'token');
assert.deepEqual(tokenRow.counts, { passed: 0, failed: 2, unknown: 1 });
assert.equal(tokenRow.status, 'degraded');
assert.equal(tokenRow.recent.find(item => item.event.operationSha256 === operationSha256).correlated.outcome.result, 'passed');
assert.equal(tokenRow.recent.find(item => item.event.operationSha256 === operationSha256).correlated.verifier.result, 'accepted');
const verifiedRuntime = verifyTrustExport(report.evidence, 'trust-runtime-report', scope, new Map(), start + 14);
assert.equal(verifiedRuntime.degraded, 5);
assert.deepEqual(verifiedRuntime.sourceCompromises, [], 'A high failure rate does not establish compromise');
assert.equal(verifiedRuntime.sourcesWithReceipts, 5);
assert.equal(verifiedRuntime.signalLatency.length, 5);
assert.ok(verifiedRuntime.windowCoverage.every(row => row.status === 'receipt-verified'));
assert.equal(verifiedRuntime.operationLinks.length, 1);
assert.equal(verifiedRuntime.unavailableOperationLinks, 1);
const [link] = verifiedRuntime.operationLinks;
assert.equal(link.operationSha256, operationSha256);
assert.equal(link.probeResult, 'passed');
assert.equal(link.verifierResult, 'accepted');
assert.equal(link.verifierPolicyStatus, 'accepted');
assert.equal(link.outcomeResult, 'passed');
assert.equal(link.outcomeProvenance, 'application');
assert.deepEqual(link.receivedAt, { probe: at(5), verifier: at(6), outcome: at(7) });
assert.match(link.outcomeReceiptSha256, /^[a-f0-9]{64}$/);
const falseVerdict = openSignedEnvelope(report.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
falseVerdict.sources.find(row => row.rule.profile === 'token').recent.find(item => item.correlated).correlated.outcome.result = 'failed';
assert.throws(() => verifyTrustExport(seal(falseVerdict, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime operation correlation differs from the role-signed receipts/);
const unrelated = openSignedEnvelope(report.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const [receipts] = Object.values(unrelated.correlationEvidence.receipts);
const originalOutcome = openSignedEnvelope(receipts.outcome, 'workflow-outcome', [business.publicKey]).payload;
receipts.outcome = seal({ ...originalOutcome, operationSha256: hash('unrelated settlement') }, business.privateKey);
assert.throws(() => verifyTrustExport(seal(unrelated, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime operation receipt belongs to another operation or workflow scope/);
const tokenLatency = verifiedRuntime.signalLatency.find(item => item.source === 'token-east');
assert.equal(tokenLatency.sourceEventAt, at(8));
assert.equal(tokenLatency.queuedAt, at(12));
assert.equal(tokenLatency.elapsedMs, 4);
const wrongLatency = openSignedEnvelope(report.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const signal = wrongLatency.sources.find(row => row.rule.profile === 'token').latestAnomaly;
assert.equal(signal.supportGroup, group.id);
signal.measurement.elapsedMs++;
assert.throws(() => verifyTrustExport(seal(wrongLatency, coordinator.privateKey), 'trust-runtime-report', scope),
  /Signal latency differs from its signed timestamps/);
const modified = openSignedEnvelope(report.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
modified.sources.find(item => item.rule.profile === 'token').failurePercent = 0;
assert.throws(() => verifyTrustExport(seal(modified, coordinator.privateKey), 'trust-runtime-report', scope, new Map(), start + 14));
const wrongCoverage = openSignedEnvelope(report.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const wrongTls = wrongCoverage.sources.find(row => row.rule.profile === 'tls');
wrongTls.status = 'within-threshold';
assert.throws(() => verifyTrustExport(seal(wrongCoverage, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime coverage status differs from the receipts/);
wrongTls.status = 'degraded';
wrongTls.coverageEvidence.latest = tokenRow.coverageEvidence.latest;
assert.throws(() => verifyTrustExport(seal(wrongCoverage, coordinator.privateKey), 'trust-runtime-report', scope),
  /outside the report scope/);
const legacy = openSignedEnvelope(report.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
delete legacy.windowEvidenceVersion;
delete legacy.heartbeatEvidenceVersion;
delete legacy.correlationEvidence;
delete legacy.sourceEvidenceVersion;
delete legacy.signalEvidenceVersion;
for (const row of legacy.sources) {
  delete row.coverageEvidence;
  delete row.windowReceipts;
  delete row.latestAnomaly;
  delete row.compromises;
  delete row.compromiseCount;
  delete row.rule.allowCompromiseReports;
}
assert.equal(verifyTrustExport(seal(legacy, coordinator.privateKey), 'trust-runtime-report', scope).sourcesWithReceipts, undefined);
assert.equal(trust.view(target, start + 14).workflows[0].health.state, 'healthy', 'Passive anomalies are separate from verified workflow outcomes');
const inputDirectory = mkdtempSync(join(tmpdir(), 'trustspan-runtime-source-'));
const fileSource = { type: 'file', filename: join(inputDirectory, 'telemetry.json'), format: 'normalized', coverage: 'complete' };
try {
  const missing = await readTelemetrySource(fileSource);
  const unavailableInput = coverageReason => ({ rows: [], coverage: 'unavailable', coverageReason });
  assert.deepEqual(missing, unavailableInput('input-file-unavailable'));
  const missingBatch = telemetryBatch(config('tls'), missing.rows, 'normalized', at(15), missing.coverage, missing.coverageReason);
  trust.observeTelemetry(target, workflow.id, signTelemetry(missingBatch, adapter.privateKey), start + 15);
  const unavailable = trust.runtimeReport(target, workflow.id, start + 16);
  const unavailableTls = unavailable.sources.find(row => row.rule.profile === 'tls');
  assert.equal(unavailableTls.status, 'unavailable');
  assert.equal(unavailableTls.lastHeartbeat, at(15));
  assert.equal(unavailableTls.coverageEvidence.incomplete, null, 'The latest incomplete receipt is included once');
  assert.equal(verifyTrustExport(unavailable.evidence, 'trust-runtime-report', scope).sourcesWithReceipts, 5);

  for (const contents of ['[', '{}']) {
    writeFileSync(fileSource.filename, contents);
    assert.deepEqual(await readTelemetrySource(fileSource), unavailableInput('invalid-input-file'));
  }
  const signingKeyFile = join(inputDirectory, 'adapter.pem');
  const collectorConfigFile = join(inputDirectory, 'collector.json');
  writeFileSync(signingKeyFile, adapter.privateKey);
  const capture = source => {
    writeFileSync(collectorConfigFile, JSON.stringify({ binding: config('tls'), source, signingKeyFile }));
    const document = JSON.parse(execFileSync(process.execPath, ['src/trust-telemetry-collector.mjs', collectorConfigFile], { encoding: 'utf8' }));
    return openSignedEnvelope(document, 'workflow-telemetry', scope.trust.evidenceKeys).payload;
  };
  writeFileSync(fileSource.filename, JSON.stringify([item('retained local event')]));
  const deliberatelyUnavailable = { ...fileSource, coverage: 'unavailable' };
  assert.deepEqual(await readTelemetrySource(deliberatelyUnavailable), unavailableInput('source-reported-unavailable'));
  const unavailableFromFile = capture(deliberatelyUnavailable);
  assert.equal(unavailableFromFile.coverage, 'unavailable');
  assert.equal(unavailableFromFile.coverageReason, 'source-reported-unavailable');
  assert.deepEqual(unavailableFromFile.events, []);
  assert.equal(capture(fileSource).events.length, 1);
  for (const [format, broken] of [['envoy', [{ id: 'missing-time' }]], ['normalized', [item('bad-projection', { reason: 'invalid' })]]]) {
    writeFileSync(fileSource.filename, JSON.stringify(broken));
    const heartbeat = capture({ ...fileSource, format });
    assert.equal(heartbeat.coverage, 'unavailable');
    assert.equal(heartbeat.coverageReason, 'invalid-projection');
    assert.deepEqual(heartbeat.events, []);
  }
  truncateSync(fileSource.filename, 8 * 1024 * 1024 + 1);
  assert.deepEqual(await readTelemetrySource(fileSource), unavailableInput('invalid-input-file'));
  writeFileSync(fileSource.filename, '[]');
  const restored = await readTelemetrySource(fileSource);
  assert.deepEqual(restored, { rows: [], coverage: 'complete' });
  ingest('tls', restored.rows, 17, restored.coverage);
  const partial = trust.runtimeReport(target, workflow.id, start + 17);
  const partialTls = partial.sources.find(row => row.rule.profile === 'tls');
  assert.equal(partialTls.status, 'partial');
  assert.deepEqual(partialTls.coverageEvidence.incomplete, unavailableTls.coverageEvidence.latest);
  assert.equal(verifyTrustExport(partial.evidence, 'trust-runtime-report', scope).sourcesWithReceipts, 5);
} finally {
  rmSync(inputDirectory, { recursive: true, force: true });
}
trust.tick(target, start + 30_020);
const sourceOutage = trust.runtimeReport(target, workflow.id, start + 30_020, { includeWindowReceipts: true });
const expiredToken = sourceOutage.sources.find(row => row.rule.profile === 'token');
assert.equal(expiredToken.status, 'stale');
assert.deepEqual(expiredToken.coverageEvidence.latest, tokenRow.coverageEvidence.latest);
const verifiedOutage = verifyTrustExport(sourceOutage.evidence, 'trust-runtime-report', scope);
assert.equal(verifiedOutage.sourcesWithReceipts, 5);
assert.deepEqual(verifiedOutage.signalLatency.find(item => item.source === 'token-east'), tokenLatency);
ingest('tls', [], 30_021);
const resumed = trust.runtimeReport(target, workflow.id, start + 30_021, { includeWindowReceipts: true });
const resumedTls = resumed.sources.find(row => row.rule.profile === 'tls');
assert.equal(resumedTls.status, 'partial');
assert.deepEqual(resumedTls.coverageEvidence.gap, { previousAt: at(17), nextAt: at(30_021) });
assert.equal(verifyTrustExport(resumed.evidence, 'trust-runtime-report', scope).sourcesWithReceipts, 5);
const wrongGap = openSignedEnvelope(resumed.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
wrongGap.sources.find(row => row.rule.profile === 'tls').coverageEvidence.gap.previousAt = at(21);
assert.throws(() => verifyTrustExport(seal(wrongGap, coordinator.privateKey), 'trust-runtime-report', scope), /Invalid runtime heartbeat gap/);
const hiddenGap = openSignedEnvelope(resumed.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
hiddenGap.sources.find(row => row.rule.profile === 'tls').coverageEvidence.gap = null;
assert.throws(() => verifyTrustExport(seal(hiddenGap, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime heartbeat gap differs from the signed window/);
const queued = db.prepare('SELECT document FROM trust_notifications ORDER BY rowid').all().map(row => JSON.parse(row.document));
assert.equal(queued.filter(item => item.kind === 'trust-runtime-anomaly').length, 5);
assert.ok(queued.some(item => item.kind === 'trust-runtime-coverage-gap' && item.findings[0].status === 'stale'));
assert.ok(queued.every(message => message.recipients.includes(group.id)));
const notifications = [];
await trust.deliver(target, { routes: [{ id: 'ops', group: group.id, type: 'teams', url: 'https://fixture.invalid/teams' }] },
  async (_, options) => { notifications.push(JSON.parse(options.body)); return new Response(null, { status: 204 }); }, start + 30_030);
assert.ok(notifications[0].attachments[0].content.body.some(block => block.text.includes('trust-runtime-anomaly')));

const compromise = item('security provider reported signing key compromise', { at: at(30_031),
  outcome: 'compromise-reported', reason: 'source-report',
  compromise: { subjectKind: 'key', subjectSha256: hash('affected signing key'), assessment: 'confirmed' },
});
const unauthorized = telemetryBatch(config('artifact'), [compromise], 'normalized', at(30_032));
assert.throws(() => trust.observeTelemetry(target, workflow.id, signTelemetry(unauthorized, adapter.privateKey), start + 30_032),
  /not enrolled to report compromise/);
const wrongKind = { ...compromise, compromise: { ...compromise.compromise, subjectKind: 'unrecognized' } };
assert.throws(() => signTelemetry(telemetryBatch(config('token'), [wrongKind], 'normalized', at(30_032)), adapter.privateKey),
  /supported compromise subject/);
const compromisedBatch = telemetryBatch(config('token'), [compromise], 'normalized', at(30_032));
assert.equal(trust.observeTelemetry(target, workflow.id, signTelemetry(compromisedBatch, adapter.privateKey), start + 30_032).accepted, 1);
assert.equal(ingest('token', [compromise], 30_033).accepted, 0, 'Repeated source reports do not queue another notice');
const reported = trust.runtimeReport(target, workflow.id, start + 30_034, { includeWindowReceipts: true });
const afterCompromise = reported.sources.find(row => row.rule.profile === 'token');
assert.deepEqual(afterCompromise.counts, tokenRow.counts);
assert.equal(afterCompromise.failurePercent, tokenRow.failurePercent);
assert.equal(trust.view(target, start + 30_034).workflows[0].runtimeStatus.find(row => row.rule.profile === 'token').compromiseCount, 1);
assert.deepEqual(afterCompromise.compromises.reports[0].event, compromise);
assert.equal(trust.view(target, start + 30_034).workflows[0].health.state, 'healthy');
const verifiedCompromise = verifyTrustExport(reported.evidence, 'trust-runtime-report', scope);
assert.equal(verifiedCompromise.sourceCompromises.length, 1);
assert.equal(verifiedCompromise.windowCoverage.find(row => row.source === 'token-east').status, 'receipt-verified');
const inflated = openSignedEnvelope(reported.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const inflatedToken = inflated.sources.find(row => row.rule.source === 'token-east');
inflatedToken.counts.passed++;
inflatedToken.failurePercent = inflatedToken.counts.failed * 100 / (inflatedToken.counts.failed + inflatedToken.counts.passed);
assert.throws(() => verifyTrustExport(seal(inflated, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime counts differ from signed window receipts/);
assert.equal(verifiedCompromise.sourceCompromises[0].subjectSha256, compromise.compromise.subjectSha256);
assert.equal(verifiedCompromise.sourceCompromises[0].path, path);
const forged = openSignedEnvelope(reported.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
forged.sources.find(row => row.rule.profile === 'token').compromises.reports[0].event.compromise.assessment = 'suspected';
assert.throws(() => verifyTrustExport(seal(forged, coordinator.privateKey), 'trust-runtime-report', scope),
  /Compromise claim differs from the signed source report/);
const routed = db.prepare("SELECT id,document FROM trust_notifications WHERE json_extract(document,'$.kind')='trust-runtime-compromise-reported'").all();
assert.equal(routed.length, 1);
assert.deepEqual(JSON.parse(routed[0].document).recipients, [group.id]);
await trust.deliver(target, { routes: [{ id: 'ops', group: group.id, type: 'teams', url: 'https://fixture.invalid/teams' }] },
  async (_, options) => { notifications.push(JSON.parse(options.body)); return new Response(null, { status: 204 }); }, start + 30_034);
assert.ok(notifications.some(item => item.attachments[0].content.body.some(block => block.text.includes('trust-runtime-compromise-reported'))));
const compromiseHealth = trust.healthReport(target, workflow.id, start + 30_034);

const delayedOperation = hash('operation with delayed coordinator receipts');
const delayedBinding = { ...shared, operationSha256: delayedOperation };
const delayedProbe = seal({ ...signedProbe, ...delayedBinding, observedAt: at(50_001) }, observer.privateKey);
const delayedVerifier = signDecision({ ...delayedBinding, profile: 'signed-webhook', action: 'settle-order',
  source: 'settlement-verifier', eventSha256: hash('delayed signed verifier decision'), observedAt: at(50_004),
  purpose: 'operation', result: 'accepted', reason: 'authorized', credentialSha256: hash('webhook key'),
  issuerSha256: null, audienceSha256: null }, verifier.privateKey);
const delayedOutcome = signWorkflowOutcome({ ...delayedBinding, source: 'settlement', assertion: 'order-settled',
  provenance: 'application', eventSha256: hash('delayed signed application outcome'), observedAt: at(50_005), result: 'passed' },
business.privateKey);
ingest('webhook', [item('runtime event for delayed operation', { operationSha256: delayedOperation, at: at(50_002) })], 50_010);
trust.observe(target, workflow.id, delayedProbe, start + 50_020);
trust.observeDecision(target, workflow.id, delayedVerifier, start + 50_030);
trust.observeOutcome(target, workflow.id, delayedOutcome, start + 50_040);

const exportOperation = offset => trust.runtimeReport(target, workflow.id, start + offset, { includeWindowReceipts: true });
const verifyOperation = packet => verifyTrustExport(packet.evidence, 'trust-runtime-report', scope);
const operationLink = packet => verifyOperation(packet).operationLinks.find(row => row.operationSha256 === delayedOperation);
const beforeProbeReceipt = exportOperation(50_019);
const afterProbeReceipt = exportOperation(50_020);
const afterVerifierReceipt = exportOperation(50_030);
const afterOutcomeReceipt = exportOperation(50_040);
const beforeProbe = verifyOperation(beforeProbeReceipt);
assert.ok(beforeProbe.unavailableOperationLinks > 0);
assert.equal(operationLink(beforeProbeReceipt), undefined, 'A signed probe is unavailable until it has reached the coordinator');
const probeOnly = operationLink(afterProbeReceipt);
assert.equal(probeOnly.probeResult, 'passed');
assert.equal(probeOnly.verifierResult, null);
assert.equal(probeOnly.outcomeResult, 'missing');
assert.deepEqual(probeOnly.receivedAt, { probe: at(50_020), verifier: null, outcome: null });
const beforeAcknowledgment = operationLink(afterVerifierReceipt);
assert.equal(beforeAcknowledgment.verifierResult, 'accepted');
assert.equal(beforeAcknowledgment.outcomeResult, 'missing');
assert.deepEqual(beforeAcknowledgment.receivedAt, { probe: at(50_020), verifier: at(50_030), outcome: null });
const acknowledged = operationLink(afterOutcomeReceipt);
assert.equal(acknowledged.outcomeResult, 'passed');
assert.deepEqual(acknowledged.receivedAt, { probe: at(50_020), verifier: at(50_030), outcome: at(50_040) });
assert.equal(acknowledged.outcomeReceiptSha256, hash(delayedOutcome));

const setProbeReceiptTime = db.prepare('UPDATE trust_checks SET received_at=? WHERE document=?');
assert.equal(setProbeReceiptTime.run(null, JSON.stringify(delayedProbe)).changes, 1);
const unknownProbeReceipt = exportOperation(50_040);
const unknownTiming = verifyOperation(unknownProbeReceipt);
assert.equal(operationLink(unknownProbeReceipt), undefined);
assert.deepEqual(unknownTiming.operationReceiptTimingGaps.map(gap => [gap.operationSha256, gap.probeReceiptSha256]),
  [[delayedOperation, hash(delayedProbe)]]);
assert.ok(unknownProbeReceipt.sources.find(row => row.rule.source === 'webhook-east').recent
  .some(row => row.event.operationSha256 === delayedOperation && row.correlated.probeResult === 'unverified' &&
    row.correlated.receivedAt.probe === null && row.correlated.outcome === null));
assert.equal(setProbeReceiptTime.run(at(50_020), JSON.stringify(delayedProbe)).changes, 1);

for (const role of ['probe', 'verifier', 'outcome']) {
  const tooLate = openSignedEnvelope(afterOutcomeReceipt.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
  const receipt = Object.values(tooLate.correlationEvidence.receipts).find(entry => hash(entry.probe) === hash(delayedProbe));
  receipt.receivedAt[role] = at(50_041);
  assert.throws(() => verifyOperation({ evidence: seal(tooLate, coordinator.privateKey) }), /receipt is outside the reporting cutoff/);
}

const livePeer = { ...meshEvents.passed, at: at(30_031) };
ingest('tls', [livePeer], 30_031);
const rehearsalCertificate = hash('rehearsal client leaf');
ingest('tls', [{ ...livePeer, id: hash('rehearsal peer'), tlsPeer: {
  ...livePeer.tlsPeer, certificateSha256: rehearsalCertificate,
} }], 30_032, 'complete', { lane: 'rehearsal' });
const emptyInventory = { map: () => ({ certificates: [] }) };
const inventoryAt = (offset, includePeerReceipts) =>
  inventoryCbom(trust, emptyInventory, target, start + offset, undefined, undefined, includePeerReceipts);
const currentInventory = inventoryAt(30_032);
const storefront = currentInventory.rows.find(row => row.vantage === 'storefront');
assert.deepEqual(storefront.peerEvidence[0].peers, [{ certificateSha256, verifiedIssuerSha256, observedAt: livePeer.at }]);
const peerComponents = currentInventory.bom.components.filter(item => item.hashes?.some(
  digest => [certificateSha256, verifiedIssuerSha256].includes(digest.content)));
assert.equal(peerComponents.length, 2);
const pathService = currentInventory.bom.services.find(item => item.properties.some(property => property.name === 'trustspan:mtls-source'));
assert.ok(peerComponents.every(item => currentInventory.bom.dependencies.some(edge =>
  edge.ref === pathService['bom-ref'] && edge.dependsOn.includes(item['bom-ref']))));
assert.doesNotMatch(JSON.stringify(currentInventory), new RegExp(rehearsalCertificate));
assert.equal(inventoryAt(30_030).rows.some(row => row.peerEvidence), false, 'Exclude evidence received after export time');
assert.equal(inventoryAt(60_032).rows.some(row => row.peerEvidence), false, 'Exclude stale evidence');
const signedInventory = inventoryAt(30_032, true);
const inventoryHealth = trust.healthReport(target, workflow.id, start + 30_032);
const cbom = signCbom(signedInventory.bom, scope, signedInventory.mtlsReceipts);
const covered = verifyCbomCoverage(cbom, inventoryHealth, scope);
assert.equal(covered.pairs[0].tlsCoverage, 'unknown', 'Passive mTLS evidence cannot fill active TLS probe coverage');
assert.equal(covered.pairs[0].mtls.peersVerified, 1);
assert.equal(covered.pairs[0].mtls.sources[0].status, 'verified-observations');
assert.equal(covered.pairs[0].mtls.sources[0].reportedStatus, 'partial');
const scopedInventory = inventoryCbom(trust, emptyInventory, target, start + 30_032, undefined, [], true, { workflowId: workflow.id });
const scopedCoverage = verifyCbomCoverage(signCbom(scopedInventory.bom, scope, scopedInventory.mtlsReceipts), inventoryHealth, scope);
assert.equal(scopedCoverage.workflowScoped, true);
assert.deepEqual(scopedCoverage.pairs[0].mtls, covered.pairs[0].mtls);
const legacyCbom = signCbom(currentInventory.bom, scope);
assert.deepEqual(verifyCbomCoverage(legacyCbom, inventoryHealth, scope).pairs[0].mtls, { peersVerified: 0, status: 'unverified' });
const staleInventory = inventoryAt(60_032, true);
const staleHealth = trust.healthReport(target, workflow.id, start + 60_032);
assert.deepEqual(verifyCbomCoverage(signCbom(staleInventory.bom, scope, staleInventory.mtlsReceipts), staleHealth, scope)
  .pairs[0].mtls.sources, [{ source: 'tls-east', status: 'unknown', peersVerified: 0 }]);

function rejectCbom(change, reason) {
  const payload = openSignedEnvelope(cbom, 'trust-cbom', [coordinator.publicKey]).payload;
  change(payload);
  assert.throws(() => verifyCbomCoverage(seal(payload, coordinator.privateKey), inventoryHealth, scope), reason);
}
rejectCbom(payload => { payload.mtlsReceipts = []; }, /mTLS source receipts differ/);
rejectCbom(payload => { payload.mtlsReceipts[0].source = 'another-collector'; }, /source is unenrolled/);
rejectCbom(payload => { payload.mtlsReceipts[0].batches[0].events = [hash('different event')]; }, /lacks an accepted peer/);
const replaceReceipt = (payload, change) => {
  const batch = payload.mtlsReceipts[0].batches[0];
  const statement = openSignedEnvelope(batch.receipt, 'workflow-telemetry', [adapter.publicKey]).payload;
  change(statement);
  batch.receipt = signTelemetry(statement, adapter.privateKey);
};
rejectCbom(payload => replaceReceipt(payload, statement => { statement.lane = 'rehearsal'; }), /outside the report scope/);
rejectCbom(payload => replaceReceipt(payload, statement => { statement.vantage = 'another-observer'; }), /outside the report scope/);
rejectCbom(payload => replaceReceipt(payload, statement => { statement.events[0].at = at(1); }), /outside the current monitoring window/);
rejectCbom(payload => {
  const property = payload.bom.services[0].properties.find(item => item.name === 'trustspan:mtls-verified-peer');
  const pair = JSON.parse(property.value);
  property.value = JSON.stringify({ ...pair, client: pair.verifiedIssuer, verifiedIssuer: pair.client });
}, /peer pairs differ from signed telemetry/);
rejectCbom(payload => {
  const edge = payload.bom.dependencies[0];
  edge.dependsOn = edge.dependsOn.filter(ref => !ref.startsWith('urn:trustspan:certificate:'));
}, /certificate dependencies differ/);
const topology = { map: () => ({ revision: hash('mesh fixture topology'), certificates: [], corrections: [], services: [], workflows: graph.workflows }) };
const dependencies = new TrustGraph(trust, topology);
const subject = id => ({ kind: 'certificate', id });
const impactAt = (id, now) => impactReport(trust, topology, target, subject(id), now);
const assertImpact = (id, role, now) => {
  const result = impactAt(id, now);
  const match = result.workflows[0].matches[0];
  assert.equal(match.confidence, 'runtime-observed');
  assert.equal(match.owner.id, group.id);
  assert.equal(match.vantage, 'storefront');
  assert.equal(match.runtimeAssociations[0].role, role);
  const checked = verifyTrustExport(result.evidence, 'trust-impact', scope);
  assert.equal(checked.observed, 0);
  assert.equal(checked.runtimeObserved, 1);
  return result;
};
assert.deepEqual(currentImpactSubjects(trust, topology, target, start + 30_032).filter(item => item.kind === 'certificate').map(item => item.id).sort(),
  [certificateSha256, verifiedIssuerSha256].sort());
const fixtureImpact = assertImpact(certificateSha256, 'client', start + 30_032);
assertImpact(verifiedIssuerSha256, 'verified-issuer', start + 30_032);
assert.throws(() => impactAt(rehearsalCertificate, start + 30_032), /outside the current target inventory/);
assert.throws(() => impactAt(certificateSha256, start + 60_032), /outside the current target inventory/);
const modifiedImpact = openSignedEnvelope(fixtureImpact.evidence, 'trust-impact', [coordinator.publicKey]).payload;
modifiedImpact.workflows[0].matches[0].vantage = 'other-location';
assert.throws(() => verifyTrustExport(seal(modifiedImpact, coordinator.privateKey), 'trust-impact', scope), /outside the impact scope/);

function tracePeer(fingerprint, now, hops) {
  const view = dependencies.view(target, workflow.id, now);
  const subject = view.nodes.find(node => node.kind === 'certificate' && node.ref === fingerprint);
  assert.ok(subject);
  const result = dependencies.report(target, workflow.id, { revision: view.revision, subject: subject.id,
    direction: 'consumers', action: 'revoke' }, now);
  assert.ok(verifyTrustExport(result.evidence, 'trust-graph-impact', scope).rootAffected);
  const owner = result.matches.find(item => item.node.ref === entry.id);
  assert.deepEqual([owner.owner.id, owner.confidence, owner.route.length], [group.id, 'confirmed', hops]);
  return result;
}
tracePeer(certificateSha256, start + 30_032, 1);
const issuerGraph = tracePeer(verifiedIssuerSha256, start + 30_032, 2);
assert.ok(issuerGraph.gaps.some(gap => gap.source === 'tls-east' && gap.reason.includes('partial')));
const issuerTarget = dependencies.report(target, workflow.id, { revision: issuerGraph.revision, subject: issuerGraph.subject.id,
  direction: 'consumers', action: 'revoke', scope: 'target' }, start + 30_032);
const issuerTargetReview = verifyTrustExport(issuerTarget.evidence, 'trust-target-graph-impact', scope);
assert.equal(issuerTargetReview.affectedWorkflows, 1);
assert.ok(Array.isArray(issuerTargetReview.coverageWorkflows));
assert.ok(!dependencies.view(target, workflow.id, start + 30_032).nodes.some(node => node.ref === rehearsalCertificate));
const expiredGraph = dependencies.view(target, workflow.id, start + 60_032);
assert.ok(!expiredGraph.nodes.some(node => [certificateSha256, verifiedIssuerSha256].includes(node.ref)));
assert.ok(expiredGraph.gaps.some(gap => gap.source === 'tls-east' && gap.reason.includes('stale')));
const substituted = openSignedEnvelope(issuerGraph.evidence, 'trust-graph-impact', [coordinator.publicKey]).payload;
const issue = substituted.graph.edges.find(edge => edge.to === issuerGraph.subject.id && edge.relation === 'issued-by');
const another = substituted.graph.nodes.find(node => node.kind === 'certificate' && node.ref === signedProbe.identitySha256);
assert.ok(another);
issue.from = another.id;
issue.id = hash({ from: issue.from, to: issue.to, relation: issue.relation });
const { revision, at: graphAt, name, configuration, evidenceSources, documents, ...projection } = substituted.graph;
substituted.input.revision = substituted.graph.revision = hash(projection);
substituted.result = traverseGraph(substituted.graph, substituted.input);
assert.throws(() => verifyTrustExport(seal(substituted, coordinator.privateKey), 'trust-graph-impact', scope), /mTLS issuer edge has a different client/);

let tlsEventWindowEnd = 0;
if (process.argv.includes('--envoy')) {
  const { version, image, accepted, rejected } = await runEnvoyMtls();
  const now = Date.now();
  const { windowSeconds } = rules.find(rule => rule.profile === 'tls');
  tlsEventWindowEnd = now - start + windowSeconds * 1000;
  const observed = telemetryBatch(config('tls'), [accepted, rejected].map(row => ({
    ...row, id: hash({ fixture: 'envoy-mtls', startedAt: row.at, connectionId: row.id }),
  })), 'envoy-mtls', new Date(now).toISOString());
  const receipt = signTelemetry(observed, adapter.privateKey);
  assert.equal(trust.observeTelemetry(target, workflow.id, receipt, now).accepted, 2);
  assert.equal(observed.events.find(item => item.outcome === 'failed').reason, 'handshake-rejected');
  assert.equal(observed.events.find(item => item.outcome === 'failed').tlsPeer, undefined);
  const leaf = assertImpact(accepted.peerFingerprint, 'client', now);
  const issuer = assertImpact(accepted.verifiedIssuerFingerprint, 'verified-issuer', now);
  const leafGraphImpact = tracePeer(accepted.peerFingerprint, now, 1);
  const issuerGraphImpact = tracePeer(accepted.verifiedIssuerFingerprint, now, 2);
  const exactEnvoy = [accepted.peerFingerprint, accepted.verifiedIssuerFingerprint].map(certificateSha256 => {
    const exact = dependencies.report(target, undefined, { scope: 'target', direction: 'consumers', action: 'revoke', certificateSha256 }, now);
    const reviewed = verifyTrustExport(exact.evidence, 'trust-target-graph-impact', scope, new Map(), now);
    assert.deepEqual([reviewed.matched, reviewed.affectedWorkflows, reviewed.coverageWorkflows.length], [1, 1, 0]);
    assert.equal(reviewed.workflowDependencies[0].owner.id, group.id);
    return exact.evidence;
  });
  const inventory = inventoryAt(now - start, true);
  const inventoryProof = signCbom(inventory.bom, scope, inventory.mtlsReceipts);
  const health = trust.healthReport(target, workflow.id, now);
  assert.equal(verifyCbomCoverage(inventoryProof, health, scope).pairs[0].mtls.peersVerified, 1);
  if (process.env.TRUSTSPAN_MTLS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_MTLS_EVIDENCE, JSON.stringify({
    scope: 'Disposable loopback Envoy listener with fixture certificates and a scoped checkout workflow',
    evidenceClass: 'fixture', sourceCommit: process.env.GITHUB_SHA ?? null,
    envoy: { version, image }, verification, leafImpact: leaf.evidence, issuerImpact: issuer.evidence, inventory: inventoryProof, health,
    leafGraphImpact: leafGraphImpact.evidence, issuerGraphImpact: issuerGraphImpact.evidence, exactEnvoy,
  }, null, 2) + '\n');
  console.log('Verified live Envoy client and issuer fingerprints, reported handshake rejection, and signed workflow ownership.');
}

const grail = { type: 'grail', origin: 'https://tenant.apps.dynatrace.com',
  tokenEnv: 'GRAIL_FIXTURE_TOKEN', query: 'fetch logs | fields id', format: 'envoy' };
const grailEnv = { GRAIL_FIXTURE_TOKEN: 'isolated-token' };
const settledRow = { id: 'verified-checkout', at: at(65_002), tlsVersion: 'TLSv1.3' };
const requests = [];
const read = await readTelemetrySource(grail, { env: grailEnv, fetcher: async (url, request) => {
  requests.push(url);
  assert.ok(url.startsWith('https://tenant.apps.dynatrace.com/platform/storage/query/v1/query:'));
  assert.equal(request.headers.authorization, 'Bearer isolated-token');
  assert.equal(request.method ?? 'GET', requests.length === 1 ? 'POST' : 'GET');
  if (requests.length > 1) assert.equal(new URL(url).searchParams.get('request-token'), 'isolated-query');
  if (requests.length < 3) return Response.json({ state: 'RUNNING',
    ...(requests.length === 1 && { requestToken: 'isolated-query' }),
    result: { records: [{ ...settledRow, id: 'preview', transportFailure: 'Fixture failure from interim rows' }] } });
  return Response.json({ state: 'SUCCEEDED', result: { records: [settledRow] } });
} });
assert.equal(requests.length, 3);
assert.deepEqual(read, { rows: [settledRow], coverage: 'complete' });
const sampled = await readTelemetrySource(grail, { env: grailEnv, fetcher: async () =>
  Response.json({ state: 'SUCCEEDED', result: { records: [settledRow], metadata: { grail: { sampled: true } } } }) });
assert.deepEqual(sampled, { rows: [], coverage: 'unavailable', coverageReason: 'grail-sampled' });
const incompleteQuery = await readTelemetrySource(grail, { env: grailEnv, fetcher: async () =>
  Response.json({ state: 'SUCCEEDED', result: { records: [settledRow], metadata: { grail: {
    notifications: [{ severity: 'ERROR', notificationType: 'EXECUTION_WARNING', message: 'A segment did not finish' }],
  } } } }) });
assert.deepEqual(incompleteQuery, { rows: [], coverage: 'unavailable', coverageReason: 'grail-partial' });
const denied = await readTelemetrySource(grail, { env: grailEnv, fetcher: async () => Response.json({}, { status: 403 }) });
assert.deepEqual(denied, { rows: [], coverage: 'unavailable', coverageReason: 'grail-access-denied' });
const failedQuery = await readTelemetrySource(grail, { env: grailEnv, fetcher: async () =>
  Response.json({ state: 'FAILED', result: { records: [settledRow] } }) });
assert.deepEqual(failedQuery, { rows: [], coverage: 'unavailable', coverageReason: 'grail-unavailable' });
const issueScope = config('tls');
const fullProjection = Array.from({ length: 250 }, (_, index) => ({ ...settledRow, id: 'grail-' + index }));
const atLimit = await readTelemetrySource(grail, { env: grailEnv, fetcher: async () =>
  Response.json({ state: 'SUCCEEDED', result: { records: fullProjection } }) });
assert.equal(atLimit.coverage, 'partial');
assert.equal(atLimit.coverageReason, 'record-limit');
const invalidTime = telemetryBatch(issueScope, [{ ...settledRow, at: at(65_004) }], grail.format, at(65_003));
assert.equal(invalidTime.coverage, 'partial');
assert.equal(invalidTime.coverageReason, 'event-outside-window');
assert.deepEqual(invalidTime.events, []);
const collect = (input, offset) => {
  const batch = telemetryBatch(issueScope, input.rows, grail.format, at(offset), input.coverage, input.coverageReason);
  return trust.observeTelemetry(target, workflow.id, signTelemetry(batch, adapter.privateKey), start + offset);
};
collect(sampled, 65_001);
const grailSampled = trust.runtimeReport(target, workflow.id, start + 65_001, { includeWindowReceipts: true });
collect(denied, 65_002);
const grailOutage = trust.runtimeReport(target, workflow.id, start + 65_002, { includeWindowReceipts: true });
const grailReview = report => verifyTrustExport(report.evidence, 'trust-runtime-report', scope).sourceCoverage
  .find(row => row.source === 'tls-east');
assert.equal(grailReview(grailOutage).status, 'unavailable');
assert.deepEqual(grailReview(grailOutage).collectionIssues, [
  { checkpoint: 'latest', at: at(65_002), coverage: 'unavailable', reason: 'grail-access-denied',
    receiptSha256: hash(grailOutage.sources.find(row => row.rule.source === 'tls-east').coverageEvidence.latest) },
]);
const restoredGrail = collect(read, 65_003);
assert.equal(restoredGrail.accepted, 1);
const grailRestored = trust.runtimeReport(target, workflow.id, start + 65_003, { includeWindowReceipts: true });
const restoredTls = grailRestored.sources.find(row => row.rule.source === 'tls-east');
const previousCounts = grailOutage.sources.find(row => row.rule.source === 'tls-east').counts;
assert.deepEqual(restoredTls.counts, { ...previousCounts, passed: previousCounts.passed + 1 });
assert.equal(restoredTls.recent[0].event.id, hash({ binding: issueScope, record: settledRow.id }));
assert.deepEqual(grailReview(grailRestored).collectionIssues, [
  { ...grailReview(grailOutage).collectionIssues[0], checkpoint: 'incomplete' },
]);
const alteredIssues = openSignedEnvelope(grailRestored.evidence, 'trust-runtime-report', [scope.coordinator]).payload;
alteredIssues.sources.find(row => row.rule.source === 'tls-east').collectionIssues[0].reason = 'grail-sampled';
assert.throws(() => verifyTrustExport(seal(alteredIssues, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime collection issues differ from the signed collector receipts/);
const completeFixture = telemetryBatch(issueScope, [], 'normalized', at(65_004));
assert.throws(() => signTelemetry({ ...completeFixture, coverageReason: 'grail-sampled' }, adapter.privateKey),
  /Invalid runtime collection reason for the reported coverage/);
ingest('artifact', [], 70_000, 'partial');
ingest('artifact', [], 70_001);
ingest('artifact', [item('failed during coverage gap', {
  at: at(70_008), outcome: 'failed', reason: 'provenance-rejected',
})], 70_010);
ingest('artifact', [], 100_000);
ingest('artifact', [], 130_000);
trust.tick(target, start + 130_001);
ingest('federation', [], 38_000);
ingest('federation', [], 71_000);
ingest('federation', [], 100_000);
ingest('federation', [item('federation ready after a late heartbeat', { at: at(129_000) })], 129_000);
const afterGap = trust.runtimeReport(target, workflow.id, start + 130_001, { includeWindowReceipts: true });
const artifactAfterGap = afterGap.sources.find(row => row.rule.profile === 'artifact');
assert.equal(artifactAfterGap.status, 'degraded');
assert.equal(artifactAfterGap.latestAnomaly.queuedAt, at(130_001));
assert.equal(artifactAfterGap.latestAnomaly.measurement, null, 'A timer-triggered anomaly has no newly received failed event');
const verifiedAfterGap = verifyTrustExport(afterGap.evidence, 'trust-runtime-report', scope, new Map(), start + 130_001);
assert.ok(!verifiedAfterGap.signalLatency.some(item => item.source === 'artifact-east'));
assert.equal(verifiedAfterGap.unmeasuredAnomalies, 1);
const boundary = afterGap.sources.find(row => row.rule.profile === 'federation');
assert.equal(boundary.status, 'partial');
assert.deepEqual(boundary.coverageEvidence.gap, { previousAt: at(38_000), nextAt: at(71_000) });
assert.deepEqual(verifiedAfterGap.heartbeatCoverage.find(row => row.source === 'federation-east'),
  { source: 'federation-east', status: 'receipt-verified', receipts: 4 });
const omittedHeartbeat = openSignedEnvelope(afterGap.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const heartbeats = omittedHeartbeat.sources.find(row => row.rule.profile === 'artifact').coverageEvidence.heartbeatWindow.batches;
const receiptIndex = heartbeats.findIndex(receipt =>
  openSignedEnvelope(receipt, 'workflow-telemetry', [adapter.publicKey]).payload.observedAt === at(100_000));
assert.ok(receiptIndex >= 0);
heartbeats.splice(receiptIndex, 1);
assert.throws(() => verifyTrustExport(seal(omittedHeartbeat, coordinator.privateKey), 'trust-runtime-report', scope, new Map(), start + 130_001),
  /Runtime heartbeat gap differs from the signed window/);
const overlapping = item('overlapping runtime event', { at: at(130_010) });
ingest('webhook', [overlapping], 130_010);
ingest('webhook', [overlapping, item('second accepted event', { at: at(130_011) })], 130_011);
const replayed = trust.runtimeReport(target, workflow.id, start + 130_011, { includeWindowReceipts: true });
assert.equal(replayed.sources.find(row => row.rule.source === 'webhook-east').counts.passed, 2);
assert.deepEqual(verifyTrustExport(replayed.evidence, 'trust-runtime-report', scope, new Map(), start + 130_011)
  .windowCoverage.find(row => row.source === 'webhook-east'), { source: 'webhook-east', status: 'receipt-verified', receipts: 2 });
for (let offset = 130_012; offset <= 130_030; offset++) {
  ingest('webhook', [item('bounded batch ' + offset, { at: at(offset) })], offset);
}
const truncated = trust.runtimeReport(target, workflow.id, start + 130_031, { includeWindowReceipts: true });
assert.equal(truncated.sources.find(row => row.rule.source === 'webhook-east').counts.passed, 21);
assert.deepEqual(verifyTrustExport(truncated.evidence, 'trust-runtime-report', scope, new Map(), start + 130_031)
  .windowCoverage.find(row => row.source === 'webhook-east'), { source: 'webhook-east', status: 'truncated' });
const firstEmptyTlsBatch = Math.max(130_033, tlsEventWindowEnd + 1);
for (let offset = firstEmptyTlsBatch; offset < firstEmptyTlsBatch + 130; offset++) ingest('tls', [], offset);
const cappedAt = start + firstEmptyTlsBatch + 130;
const capped = trust.runtimeReport(target, workflow.id, cappedAt, { includeWindowReceipts: true });
const verifiedCapped = verifyTrustExport(capped.evidence, 'trust-runtime-report', scope, new Map(), cappedAt);
assert.deepEqual(verifiedCapped.heartbeatCoverage.find(row => row.source === 'tls-east'), { source: 'tls-east', status: 'truncated' });
assert.deepEqual(verifiedCapped.windowCoverage.find(row => row.source === 'tls-east'), { source: 'tls-east', status: 'no-receipts' });
const boundaryBase = cappedAt - start + 1_000;
ingest('tls', [], boundaryBase, 'unavailable');
ingest('tls', [item('TLS result collected after the source resumed', { at: at(boundaryBase + 3_000) })], boundaryBase + 4_000);
ingest('tls', [], boundaryBase + 24_000);
ingest('tls', [item('TLS result after restored coverage', { at: at(boundaryBase + 48_000) })], boundaryBase + 48_000);
const windowReport = offset => trust.runtimeReport(target, workflow.id, start + offset, { includeWindowReceipts: true });
const replayRuntimeWindow = packet => verifyTrustExport(packet.evidence, 'trust-runtime-report', scope, new Map(), Date.parse(packet.at));
const coverageRow = (review, source) => review.sourceCoverage.find(item => item.source === source);
const tlsRow = packet => packet.sources.find(row => row.rule.source === 'tls-east');
const webhookRow = packet => packet.sources.find(row => row.rule.source === 'webhook-east');
const beforeWindowResume = windowReport(boundaryBase + 62_000);
const replayedCarryIn = replayRuntimeWindow(beforeWindowResume);
const carriedInTls = tlsRow(beforeWindowResume);
assert.equal(carriedInTls.start, at(boundaryBase + 2_000));
assert.equal(carriedInTls.coverageEvidence.incomplete, null);
assert.equal(carriedInTls.coverageEvidence.gap, null);
assert.deepEqual(coverageRow(replayedCarryIn, 'tls-east'), { source: 'tls-east', path, observer: 'storefront', status: 'partial',
  carryIn: { at: at(boundaryBase), coverage: 'unavailable', receiptSha256: hash(carriedInTls.coverageEvidence.carryIn) } });
const atWindowResume = windowReport(boundaryBase + 64_000);
const replayedBoundary = replayRuntimeWindow(atWindowResume);
assert.equal(tlsRow(atWindowResume).start, at(boundaryBase + 4_000));
assert.equal(coverageRow(replayedBoundary, 'tls-east').status, 'within-threshold');
assert.equal(coverageRow(replayedBoundary, 'tls-east').carryIn, null);
const omittedCarryIn = openSignedEnvelope(beforeWindowResume.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const omittedTls = tlsRow(omittedCarryIn);
omittedTls.coverageEvidence.heartbeatWindow.batches.push(omittedTls.coverageEvidence.carryIn);
omittedTls.coverageEvidence.carryIn = null;
omittedTls.status = 'within-threshold';
assert.throws(() => replayRuntimeWindow({ ...omittedCarryIn, evidence: seal(omittedCarryIn, coordinator.privateKey) }),
  /Carry-in coverage differs from the signed heartbeat window/);

ingest('webhook', [], boundaryBase);
ingest('webhook', [], boundaryBase + 20_000);
ingest('webhook', [], boundaryBase + 45_000);
ingest('webhook', [item('Webhook pass available at the cutoff', { at: at(boundaryBase + 70_000) })], boundaryBase + 70_000);
const futureReceipt = boundaryBase + 80_000;
const futureObservation = boundaryBase + 82_000;
const failure = item('Webhook result in a heartbeat ahead of the coordinator', {
  at: at(boundaryBase + 79_500), outcome: 'failed', reason: 'invalid-signature',
});
function observeAtCutoff(event, observedAt, receivedAt) {
  const batch = telemetryBatch(config('webhook'), [event], 'normalized', at(observedAt));
  return trust.observeTelemetry(target, workflow.id, signTelemetry(batch, adapter.privateKey), start + receivedAt);
}
observeAtCutoff(failure, futureObservation, futureReceipt);
const earlyBatch = db.prepare('SELECT batch, received_at AS receivedAt FROM trust_runtime_batches WHERE scope=? AND workflow=? AND source=? AND observed_at=?')
  .get(scope.selected.targetSha256, workflow.id, 'webhook-east', at(futureObservation));
assert.equal(earlyBatch.receivedAt, at(futureReceipt));
const beforeFutureBatch = windowReport(futureReceipt);
assert.deepEqual(webhookRow(beforeFutureBatch).counts, { passed: 1, failed: 0, unknown: 0 });
assert.equal(webhookRow(beforeFutureBatch).status, 'within-threshold');
assert.ok(!webhookRow(beforeFutureBatch).recent.some(row => row.event.id === failure.id));
const beforeFutureVerified = replayRuntimeWindow(beforeFutureBatch);
assert.ok(!beforeFutureVerified.runtimeEventReceipts.some(row => row.eventSha256 === failure.id));
assert.deepEqual(beforeFutureVerified.windowCoverage.find(row => row.source === 'webhook-east'),
  { source: 'webhook-east', status: 'receipt-verified', receipts: 1 });
trust.tick(target, start + futureObservation);
const afterFutureBatch = windowReport(futureObservation);
assert.deepEqual(webhookRow(afterFutureBatch).counts, { passed: 1, failed: 1, unknown: 0 });
assert.equal(webhookRow(afterFutureBatch).status, 'degraded');
assert.equal(webhookRow(afterFutureBatch).latestAnomaly.queuedAt, at(futureObservation));
assert.equal(webhookRow(afterFutureBatch).latestAnomaly.measurement, null);
const provedEarlyBatch = replayRuntimeWindow(afterFutureBatch).runtimeEventReceipts.find(row => row.eventSha256 === failure.id);
assert.equal(provedEarlyBatch.batchSha256, earlyBatch.batch);
assert.equal(provedEarlyBatch.receivedAt, at(futureReceipt));
assert.equal(provedEarlyBatch.availableAt, at(futureObservation));
assert.deepEqual(replayRuntimeWindow(afterFutureBatch).windowCoverage.find(row => row.source === 'webhook-east'),
  { source: 'webhook-east', status: 'receipt-verified', receipts: 2 });

const repeated = item('Event repeated in an earlier available source receipt', {
  at: at(boundaryBase + 82_500), outcome: 'failed', reason: 'invalid-signature',
});
observeAtCutoff(repeated, boundaryBase + 84_000, boundaryBase + 83_000);
assert.equal(webhookRow(windowReport(boundaryBase + 83_000)).counts.failed, 1);
assert.equal(observeAtCutoff(repeated, boundaryBase + 83_500, boundaryBase + 83_500).accepted, 0);
const overlappingCutoff = windowReport(boundaryBase + 83_500);
assert.equal(webhookRow(overlappingCutoff).counts.failed, 2);
assert.ok(replayRuntimeWindow(overlappingCutoff)
  .windowCoverage.some(row => row.source === 'webhook-east' && row.status === 'receipt-verified'));
assert.equal(webhookRow(windowReport(boundaryBase + 84_000)).counts.failed, 2);
assert.equal(webhookRow(windowReport(boundaryBase + 83_000)).counts.failed, 1);

const firstReplay = verifyTrustExport(replayed.evidence, 'trust-runtime-report', scope).runtimeEventReceipts.find(item => item.eventSha256 === overlapping.id);
assert.equal(firstReplay.receivedAt, at(130_010));
const wrongOccurrence = openSignedEnvelope(replayed.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
const alternateBatch = Object.keys(webhookRow(wrongOccurrence).windowReceipts.receiptTimes).find(id => id !== firstReplay.batchSha256);
webhookRow(wrongOccurrence).recent.find(item => item.event.id === overlapping.id).batchSha256 = alternateBatch;
assert.throws(() => verifyTrustExport(seal(wrongOccurrence, coordinator.privateKey), 'trust-runtime-report', scope),
  /earliest available batch receipt/);

const delayed = item('Webhook decision delivered to the coordinator after the cutoff', {
  at: at(boundaryBase + 84_500), outcome: 'failed', reason: 'invalid-signature',
});
const delayedObservedAt = boundaryBase + 85_000;
const delayedReceivedAt = boundaryBase + 89_000;
observeAtCutoff(delayed, delayedObservedAt, delayedReceivedAt);
const beforeDelayedBatch = windowReport(delayedReceivedAt - 1);
const afterDelayedBatch = windowReport(delayedReceivedAt);
const beforeDelayedReceipts = replayRuntimeWindow(beforeDelayedBatch).runtimeEventReceipts;
const afterDelayedReceipts = replayRuntimeWindow(afterDelayedBatch).runtimeEventReceipts;
assert.ok(!beforeDelayedReceipts.some(receipt => receipt.eventSha256 === delayed.id));
assert.deepEqual(webhookRow(beforeDelayedBatch).counts, { passed: 1, failed: 2, unknown: 0 });
assert.deepEqual(webhookRow(afterDelayedBatch).counts, { passed: 1, failed: 3, unknown: 0 });
const delayedReceipt = afterDelayedReceipts.find(receipt => receipt.eventSha256 === delayed.id);
assert.equal(delayedReceipt.observedAt, at(delayedObservedAt));
assert.equal(delayedReceipt.receivedAt, at(delayedReceivedAt));
assert.equal(delayedReceipt.availableAt, delayedReceipt.receivedAt);

const movedReceipt = openSignedEnvelope(afterDelayedBatch.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
webhookRow(movedReceipt).windowReceipts.receiptTimes[delayedReceipt.batchSha256] = at(delayedReceivedAt + 1);
assert.throws(() => replayRuntimeWindow({ ...movedReceipt, evidence: seal(movedReceipt, coordinator.privateKey) }),
  /Runtime batch receipt time is missing or outside the verified cutoff/);

const legacyWindow = openSignedEnvelope(afterDelayedBatch.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
legacyWindow.windowEvidenceVersion = 1;
for (const row of legacyWindow.sources) {
  delete row.windowReceipts.receiptTimes;
  for (const recent of row.recent) delete recent.batchSha256;
}
const legacyWindowReview = replayRuntimeWindow({ ...legacyWindow, evidence: seal(legacyWindow, coordinator.privateKey) });
assert.equal(legacyWindowReview.runtimeEventReceipts, undefined);
assert.equal(legacyWindowReview.windowCoverage.find(row => row.source === 'webhook-east').status, 'receipt-verified');

const firstFederationAfterOutage = boundaryBase + 100_000;
ingest('federation', [item('Federation resumes exactly at the window opening', { at: at(firstFederationAfterOutage) })],
  firstFederationAfterOutage);
for (const offset of [20_000, 40_000, 59_000]) ingest('federation', [], firstFederationAfterOutage + offset);
const reopenedWindow = windowReport(firstFederationAfterOutage + 60_000);
const reopenedSource = reopenedWindow.sources.find(row => row.rule.source === 'federation-east');
assert.equal(reopenedSource.start, at(firstFederationAfterOutage));
assert.equal(reopenedSource.coverageEvidence.gap, null);
assert.equal(coverageRow(replayRuntimeWindow(reopenedWindow), 'federation-east').status, 'within-threshold');

const routingDb = new DatabaseSync(':memory:');
const routingTrust = new TrustOperations(routingDb, new Map([[target, scope]]));
const routingSince = start + 51_000;
const routingDraft = graph.workflows[0];
const routingDiscovery = routingTrust.discover(target, { workflows: [routingDraft], unmatched: [] }, routingSince);
const routingWorkflow = routingTrust.confirm(target, 'checkout', 'operator', { ...input, snapshot: hash(routingDiscovery),
  telemetry: [rules.find(rule => rule.source === 'token-east')] }, routingSince);
routingTrust.monitor(target, routingWorkflow.id, 'operator', { version: routingWorkflow.version, policy }, routingSince);
const routingBinding = { ...config('token'), version: routingWorkflow.version };
const routeEventAt = new Date(routingSince + 4).toISOString();
const routingCompromise = { ...compromise, at: routeEventAt, id: hash('queued compromise before ownership changes') };
const routingAnomaly = item('queue a runtime failure before ownership changes', { at: routeEventAt, algorithm: 'rs256' });
const queueRuntimeBatch = (events, now) => routingTrust.observeTelemetry(target, routingWorkflow.id,
  signTelemetry(telemetryBatch(routingBinding, events, 'normalized', new Date(now).toISOString()), adapter.privateKey), now);
queueRuntimeBatch([routingAnomaly, routingCompromise], routingSince + 4);
const ownerDestination = 'https://notify.fixture.invalid/owner';
const newOwnerDestination = 'https://notify.fixture.invalid/new-owner';
const auditDestination = 'https://notify.fixture.invalid/archive';
const dispatches = [];
const inspectDispatch = rejectOwner => async (url, options) => {
  dispatches.push({ url: url.href, recipients: JSON.parse(options.body).recipients, id: options.headers['idempotency-key'] });
  return new Response(null, { status: rejectOwner && url.href === ownerDestination ? 503 : 204 });
};
await routingTrust.deliver(target, { routes: [
  { id: 'owner-route', type: 'webhook', group: group.id, url: ownerDestination },
  { id: 'audit-route', type: 'webhook', url: auditDestination },
] }, inspectDispatch(true), routingSince + 5);
const routingBefore = routingTrust.runtimeReport(target, routingWorkflow.id, routingSince + 5, { includeWindowReceipts: true });
assert.equal(dispatches.length, 4);
assert.ok(dispatches.every(item => item.recipients[0] === group.id));

const replacementOwner = { id: 'commerce-response', name: 'Commerce response' };
const reassignedEntry = { ...entry, ci: { ...entry.ci, support: replacementOwner } };
routingTrust.discover(target, { workflows: [{ ...routingDraft, entry: reassignedEntry,
  edges: routingDraft.edges.map(edge => ({ ...edge, to: reassignedEntry })) }], unmatched: [] }, routingSince + 6);
assert.equal(routingTrust.workflow(target, 'checkout').version, routingWorkflow.version);
const retryAt = routingSince + 30_005;
const replacementRoutes = { routes: [
  { id: 'previous-owner', type: 'webhook', group: group.id, url: ownerDestination },
  { id: 'owner-route', type: 'webhook', group: replacementOwner.id, url: newOwnerDestination },
  { id: 'audit-route', type: 'webhook', url: auditDestination },
] };
await routingTrust.deliver(target, replacementRoutes, inspectDispatch(false), retryAt);
assert.equal(dispatches.length, 6);
assert.ok(dispatches.slice(4).every(item => item.url === newOwnerDestination && item.recipients[0] === replacementOwner.id));
assert.equal(new Set(dispatches.filter(item => item.url === auditDestination).map(item => item.id)).size, 2);
const routingAfter = routingTrust.runtimeReport(target, routingWorkflow.id, retryAt, { includeWindowReceipts: true });
const routedReview = verifyTrustExport(routingAfter.evidence, 'trust-runtime-report', scope).notificationRouting;
assert.deepEqual(routedReview.notices.map(row => row.kind).sort(), ['trust-runtime-anomaly', 'trust-runtime-compromise-reported']);
for (const notice of routedReview.notices) {
  assert.equal(notice.queuedSupportGroup, group.id);
  assert.equal(notice.deliveries.length, 2);
  assert.equal(notice.deliveries.find(item => item.group === null).owner.id, group.id);
  assert.equal(notice.deliveries.find(item => item.group === replacementOwner.id).owner.id, replacementOwner.id);
}
const substitutedRoute = openSignedEnvelope(routingAfter.evidence, 'trust-runtime-report', [coordinator.publicKey]).payload;
substitutedRoute.notificationRouting.notices[0].deliveries.find(delivery => delivery.group === replacementOwner.id).group = group.id;
assert.throws(() => verifyTrustExport(seal(substitutedRoute, coordinator.privateKey), 'trust-runtime-report', scope),
  /Runtime delivery differs from the dispatch support group/);

const obsolete = { ...routingCompromise, id: hash('runtime notice queued under the prior policy'), at: new Date(retryAt + 1).toISOString() };
queueRuntimeBatch([obsolete], retryAt + 1);
const unavailableBatch = telemetryBatch(routingBinding, [], 'normalized', new Date(retryAt + 2).toISOString(), 'unavailable');
routingTrust.observeTelemetry(target, routingWorkflow.id, signTelemetry(unavailableBatch, adapter.privateKey), retryAt + 2);
const replacementPolicy = hash('changed live policy');
routingTrust.monitor(target, routingWorkflow.id, 'operator', { version: routingWorkflow.version, policy: replacementPolicy }, retryAt + 3);
await routingTrust.deliver(target, replacementRoutes, inspectDispatch(false), retryAt + 4);
const held = routingDb.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.deliveryHold.reason')=?")
  .all('runtime-workflow-scope-changed').map(row => JSON.parse(row.document));
assert.deepEqual(held.map(row => row.kind).sort(), ['trust-runtime-compromise-reported', 'trust-runtime-coverage-gap']);
assert.ok(held.every(row => row.runtime.policy === policy));
assert.equal(dispatches.length, 6);

const replacementBatch = telemetryBatch({ ...routingBinding, policy: replacementPolicy },
  [{ ...routingAnomaly, id: hash('current policy anomaly'), at: new Date(retryAt + 5).toISOString() }], 'normalized', new Date(retryAt + 5).toISOString());
routingTrust.observeTelemetry(target, routingWorkflow.id, signTelemetry(replacementBatch, adapter.privateKey), retryAt + 5);
await routingTrust.deliver(target, replacementRoutes, inspectDispatch(false), retryAt + 6);
await routingTrust.deliver(target, replacementRoutes, inspectDispatch(false), retryAt + 7);
assert.equal(dispatches.length, 8, 'Held alerts from a previous policy do not block current delivery');
routingDb.close();

const oauthDocuments = await exerciseGrailOAuth(config('tls'), adapter.privateKey);
const oauthReports = oauthDocuments.map((document, index) => {
  const { payload } = openSignedEnvelope(document, 'workflow-telemetry', scope.trust.evidenceKeys);
  const failed = index === 1;
  assert.equal(payload.coverage, failed ? 'unavailable' : 'complete');
  assert.equal(payload.coverageReason, failed ? 'grail-authentication-unavailable' : undefined);
  assert.equal(payload.events.length, failed ? 0 : 1);
  const cutoff = Date.parse(payload.observedAt);
  assert.equal(trust.observeTelemetry(target, workflow.id, document, cutoff).accepted, failed ? 0 : 1);
  const report = trust.runtimeReport(target, workflow.id, cutoff, { includeWindowReceipts: true });
  assert.deepEqual(report.sources.find(row => row.rule.source === 'tls-east').coverageEvidence.latest, document);
  return report;
});
const oauthDenied = grailReview(oauthReports[1]);
assert.equal(oauthDenied.status, 'unavailable');
assert.equal(oauthDenied.collectionIssues[0].reason, 'grail-authentication-unavailable');
const oauthResumed = grailReview(oauthReports[2]);
assert.equal(oauthResumed.status, 'partial');
assert.deepEqual(oauthResumed.collectionIssues[0], { ...oauthDenied.collectionIssues[0], checkpoint: 'incomplete' });

const lookupAt = 30_060;
const returnsGroup = { id: 'returns-support', name: 'Returns support' };
const returns = { id: 'returns', name: 'Returns gateway', ci: { id: 'returns', owner: returnsGroup, support: returnsGroup } };
const returnsEntry = { id: 'entry:returns', name: 'Returns customer' };
const returnsPath = { id: hash({ from: returnsEntry.id, to: returns.id }), from: returnsEntry, to: returns, sources: ['configured-entry'] };
const extra = { id: 'returns', name: 'Returns', entry: returns, edges: [returnsPath] };
const twoWorkflows = trust.discover(target, { workflows: [...graph.workflows, extra] }, start + lookupAt - 5);
const returnsRule = { ...rules[0], path: returnsPath.id, source: 'tls-returns', vantage: 'returns-client' };
const returnsWorkflow = trust.confirm(target, extra.id, 'operator', { snapshot: hash(twoWorkflows), requiredPaths: [returnsPath.id],
  successCriterion: 'Return acknowledged', maxAgeSeconds: 120,
  vantages: { [returnsPath.id]: [{ id: returnsRule.vantage, signer: evidenceKeyId(observer.publicKey) }] },
  telemetry: [returnsRule] }, start + lookupAt - 4);
trust.monitor(target, extra.id, 'operator', { version: returnsWorkflow.version, policy }, start + lookupAt - 3);

const otherPeers = Array.from({ length: 21 }, (_, index) => ({ ...livePeer, id: hash('new mTLS peer ' + index), at: at(lookupAt - 2),
  tlsPeer: { certificateSha256: hash('another client ' + index), verifiedIssuerSha256: hash('another issuer ' + index) } }));
ingest('tls', otherPeers, lookupAt - 1);
assert.ok(!dependencies.view(target, workflow.id, start + lookupAt).nodes.some(node => node.ref === certificateSha256),
  'The workflow graph peer sample can omit an older still-current match');

const search = (fingerprint, offset = lookupAt) => dependencies.report(target, undefined, {
  scope: 'target', direction: 'consumers', action: 'revoke', certificateSha256: fingerprint,
}, start + offset);
const replaySearch = (report, offset = lookupAt) => verifyTrustExport(report.evidence, 'trust-target-graph-impact', scope, new Map(), start + offset);
const leafLookup = search(certificateSha256);
const issuerLookup = search(verifiedIssuerSha256);
const unknownDigest = hash('unseen certificate fingerprint');
const unknownLookup = search(unknownDigest);
for (const report of [leafLookup, issuerLookup]) {
  const verified = replaySearch(report);
  assert.deepEqual([verified.matched, verified.affectedWorkflows, verified.truncated], [1, 1, false]);
  assert.equal(verified.workflowDependencies[0].owner.id, group.id);
  const [unknown] = verified.coverageWorkflows;
  assert.equal(unknown.workflow, 'returns');
  assert.deepEqual(unknown.gaps.map(gap => [gap.path, gap.vantage, gap.source, gap.owner.id, gap.certificateRole]),
    [[returnsPath.id, returnsRule.vantage, returnsRule.source, returnsGroup.id, 'mtls-peer']]);
  assert.deepEqual(report.coverageWorkflows.map(({ nodes, ...workflow }) => workflow), verified.coverageWorkflows);
}
const verifiedUnknown = replaySearch(unknownLookup);
assert.equal(verifiedUnknown.matched, 0);
assert.deepEqual(verifiedUnknown.coverageWorkflows.map(row => [row.workflow, row.gaps[0].source]),
  [['checkout', 'tls-east'], ['returns', 'tls-returns']]);
const expiredLookup = search(certificateSha256, 60_032);
assert.equal(replaySearch(expiredLookup, 60_032).matched, 0);
assert.ok(expiredLookup.coverageWorkflows.some(row => row.workflow === 'checkout' &&
  row.gaps.some(gap => gap.certificateRole === 'mtls-peer')));

const changedLookup = openSignedEnvelope(leafLookup.evidence, 'trust-target-graph-impact', [coordinator.publicKey]).payload;
const changedRecord = changedLookup.records[0];
const changedPeer = changedRecord.graph.edges.flatMap(edge => edge.sources).find(source => source.kind === 'mtls');
changedPeer.receivedAt = at(lookupAt + 1);
const { revision: oldRevision, at: queryAt, name: graphName, configuration: graphConfiguration, evidenceSources: graphSources,
  documents: graphDocuments, ...queryProjection } = changedRecord.graph;
changedRecord.input.revision = changedRecord.graph.revision = hash(queryProjection);
changedRecord.result = traverseGraph(changedRecord.graph, changedRecord.input);
assert.throws(() => replaySearch({ evidence: seal(changedLookup, coordinator.privateKey) }), /mTLS receipt is outside the certificate query cutoff/);

const sessionStart = 200_000;
const sessionCases = ['probe', 'verifier', 'outcome', 'current'].map((role, index) => {
  const operationSha256 = hash('monitoring session receipt fixture ' + role);
  const binding = { ...shared, operationSha256 };
  const observedAt = at(sessionStart + index + 1);
  const documents = {
    probe: seal({ ...signedProbe, ...binding, observedAt }, observer.privateKey),
    verifier: signDecision({ ...binding, profile: 'signed-webhook', action: 'settle-order', source: 'settlement-verifier',
      eventSha256: hash('session verifier ' + role), observedAt, purpose: 'operation', result: 'accepted', reason: 'authorized',
      credentialSha256: hash('webhook key'), issuerSha256: null, audienceSha256: null }, verifier.privateKey),
    outcome: signWorkflowOutcome({ ...binding, source: 'settlement', assertion: 'order-settled', provenance: 'application',
      eventSha256: hash('session application ' + role), observedAt, result: 'passed' }, business.privateKey),
  };
  return { role, operationSha256, documents };
});
const receiptMethods = { probe: 'observe', verifier: 'observeDecision', outcome: 'observeOutcome' };
for (const { role, documents } of sessionCases.filter(entry => entry.role !== 'current')) {
  trust[receiptMethods[role]](target, workflow.id, documents[role], start + sessionStart - 2);
}
trust.monitor(target, workflow.id, 'operator', { version: workflow.version, policy: hash('intervening monitoring policy') }, start + sessionStart - 1);
trust.monitor(target, workflow.id, 'operator', { version: workflow.version, policy }, start + sessionStart);
for (const { role, documents } of sessionCases) {
  for (const [name, method] of Object.entries(receiptMethods)) {
    if (name !== role) trust[method](target, workflow.id, documents[name], start + sessionStart);
  }
}
ingest('webhook', [], sessionStart);
ingest('webhook', sessionCases.map(({ role, operationSha256 }) =>
  item('new-session runtime event ' + role, { operationSha256, at: at(sessionStart + 5) })), sessionStart + 6);
const sessionRuntime = exportOperation(sessionStart + 6);
const sessionOperations = Object.fromEntries(sessionCases.map(({ role, operationSha256 }) => [role, operationSha256]));
const sessionReview = verifyOperation(sessionRuntime);
const sessionLink = role => sessionReview.operationLinks.find(row => row.operationSha256 === sessionOperations[role]);
assert.equal(sessionRuntime.since, at(sessionStart));
assert.equal(sessionLink('probe'), undefined);
assert.equal(sessionLink('verifier').verifierResult, null);
assert.equal(sessionLink('verifier').outcomeResult, 'passed');
assert.equal(sessionLink('outcome').verifierResult, 'accepted');
assert.equal(sessionLink('outcome').outcomeResult, 'missing');
assert.equal(sessionLink('current').outcomeResult, 'passed');
assert.deepEqual(sessionLink('current').receivedAt, { probe: at(sessionStart), verifier: at(sessionStart), outcome: at(sessionStart) });
for (const role of Object.keys(receiptMethods)) {
  const { payload } = openSignedEnvelope(sessionRuntime.evidence, 'trust-runtime-report', [coordinator.publicKey]);
  const current = payload.sources.find(row => row.rule.source === 'webhook-east').recent
    .find(row => row.event.operationSha256 === sessionOperations.current);
  const receipts = Object.values(payload.correlationEvidence.receipts).find(row => hash(row.probe) === sessionLink('current').probeReceiptSha256);
  current.correlated.receivedAt[role] = receipts.receivedAt[role] = at(sessionStart - 1);
  assert.throws(() => verifyOperation({ evidence: seal(payload, coordinator.privateKey) }), /receipt predates this monitoring session/);
  payload.correlationEvidence.schemaVersion = 2;
  assert.equal(verifyOperation({ evidence: seal(payload, coordinator.privateKey) }).operationLinks
    .find(row => row.operationSha256 === sessionOperations.current).outcomeResult, 'passed');
}

if (process.env.TRUSTSPAN_MTLS_QUERY_EVIDENCE) {
  const sourceRevision = process.env.GITHUB_SHA;
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  writeFileSync(process.env.TRUSTSPAN_MTLS_QUERY_EVIDENCE, JSON.stringify({
    evidenceClass: 'fixture', sourceRevision, verification, leaf: leafLookup.evidence, issuer: issuerLookup.evidence,
    unresolved: unknownLookup.evidence, expired: expiredLookup.evidence,
  }, null, 2) + '\n');
}

if (process.env.TRUSTSPAN_COMPROMISE_EVIDENCE) {
  const sourceRevision = process.env.GITHUB_SHA;
  assert.match(sourceRevision, /^[a-f0-9]{40}$/);
  const evidence = seal({ schemaVersion: 1, kind: 'runtime-compromise-fixture', evidenceClass: 'fixture', sourceRevision,
    anomaly: report.evidence, compromise: reported.evidence, health: compromiseHealth,
    outage: sourceOutage.evidence, resumed: resumed.evidence,
    collectorCoverage: { sampled: grailSampled.evidence, outage: grailOutage.evidence, restored: grailRestored.evidence },
    collectorOAuth: oauthReports.map(item => item.evidence),
    notificationRouting: { before: routingBefore.evidence, after: routingAfter.evidence },
    operationCutoffs: { beforeProbe: beforeProbeReceipt.evidence, afterProbe: afterProbeReceipt.evidence,
      afterVerifier: afterVerifierReceipt.evidence, afterOutcome: afterOutcomeReceipt.evidence, unknownProbe: unknownProbeReceipt.evidence },
    operationSession: { report: sessionRuntime.evidence, operations: sessionOperations },
    delayedBatchCutoff: { before: beforeDelayedBatch.evidence, after: afterDelayedBatch.evidence, eventSha256: delayed.id },
    windowBoundaries: { beforeWindowResume: beforeWindowResume.evidence, atWindowResume: atWindowResume.evidence,
      beforeFutureBatch: beforeFutureBatch.evidence, afterFutureBatch: afterFutureBatch.evidence, earlyBatch },
  }, coordinator.privateKey);
  writeFileSync(process.env.TRUSTSPAN_COMPROMISE_EVIDENCE, JSON.stringify({ verification, evidence }) + '\n');
}
if (process.env.TRUSTSPAN_RUNTIME_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_RUNTIME_EVIDENCE, JSON.stringify({
  scope: 'Synthetic checkout activity, fixture Grail queries, and isolated Teams receiver',
  verification, anomaly: report.evidence, sourceOutage: sourceOutage.evidence, inventory: cbom, health: inventoryHealth,
}, null, 2) + '\n');
db.close();
console.log('Verified normalized runtime signals, scoped operation correlation, heartbeat and threshold rules, deduplication, Grail collection, and Teams routing.');
