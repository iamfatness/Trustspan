import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, sha256 } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, revision, flag, ...extra] = process.argv.slice(2);
assert.ok(file && revision && !extra.length && (!flag || flag === '--require-owned-staging'),
  'Usage: node test/control/verify-webhook-runtime.mjs evidence.json source-commit [--require-owned-staging]');
assert.match(revision, /^[a-f0-9]{40}$/);
const { verification, evidence, checkpoints, session } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const ownedStaging = Boolean(session);
if (flag) assert.ok(ownedStaging, 'Missing signed owned-staging session');
if (ownedStaging) {
  assert.equal(scope.selected.environment, 'staging');
  const verified = verifyTrustExport(session, accessSessionKind, scope);
  assert.equal(verified.role, 'reviewer');
  assert.equal(verified.coordinatorBuild?.sourceRevision, revision);
}
const fixture = ownedStaging ? checkpoints : signed(evidence, 'webhook-runtime-recovery');
assert.equal(fixture.schemaVersion, 1);
if (!ownedStaging) {
  assert.equal(fixture.evidenceClass, 'fixture');
  assert.equal(fixture.sourceRevision, revision);
}
const { workflow, version, policy, path, telemetrySource } = fixture;
for (const digest of [version, policy, path]) assert.match(digest, sha256);

function snapshot(document) {
  verifyTrustExport(document, 'workflow-health', scope);
  const health = signed(document, 'workflow-health');
  if (ownedStaging) assert.equal(health.coordinatorBuild?.sourceRevision, revision);
  assert.equal(health.workflow, workflow);
  assert.equal(health.version, version);
  assert.equal(health.policy, policy);
  assert.deepEqual(health.paths.map(item => item.path.id), [path]);
  return health;
}

function verifyRuntime(document, expected) {
  const verified = verifyTrustExport(document, 'trust-runtime-report', scope);
  const report = signed(document, 'trust-runtime-report');
  if (ownedStaging) assert.equal(report.coordinatorBuild?.sourceRevision, revision);
  assert.equal(report.workflow, workflow);
  assert.equal(report.version, version);
  assert.equal(report.policy, policy);
  assert.equal(report.sources.length, 1);
  const [row] = report.sources;
  assert.equal(row.rule.source, telemetrySource);
  assert.equal(row.rule.profile, 'webhook');
  assert.equal(row.rule.path, path);
  assert.equal(row.status, 'degraded');
  assert.equal(verified.windowCoverage[0].status, 'receipt-verified');
  assert.equal(verified.heartbeatCoverage[0].status, 'receipt-verified');
  assert.equal(row.recent.length, expected.length);
  assert.equal(verified.operationLinks.length, expected.length);
  const outcomes = new Map();
  for (const [operation, result, reason, algorithm, verifier, outcome] of expected) {
    const operationSha256 = hash(operation);
    const item = row.recent.find(candidate => candidate.event.operationSha256 === operationSha256);
    assert.deepEqual([item.result, item.reason, item.event.algorithm, item.event.lifetimeSeconds], [result, reason, algorithm, null]);
    const link = verified.operationLinks.find(candidate => candidate.eventSha256 === item.event.id);
    assert.equal(link.operationSha256, operationSha256);
    assert.equal(link.probeResult, result === 'passed' ? 'passed' : 'failed');
    assert.equal(link.verifierResult, verifier);
    assert.equal(link.outcomeResult, outcome);
    outcomes.set(operation, link);
  }
  return outcomes;
}

const baseline = snapshot(fixture.baseline);
assert.equal(baseline.paths[0].status, 'healthy');
assert.equal(baseline.paths[0].outcome.status, 'passed');
assert.equal(baseline.paths[0].decisions[1].decision.reason, 'retired-credential');
const activeSigner = baseline.paths[0].decisions[0].decision.credentialSha256;
const retiredSigner = baseline.requiredDecisions[path].retiredCredentialSha256;
assert.match(activeSigner, sha256);
assert.match(retiredSigner, sha256);
assert.notEqual(activeSigner, retiredSigner);
const attemptResults = [
  ['before', 'passed', 'accepted', 'ed25519', 'accepted', 'passed'],
  ['repeat', 'failed', 'replay-denied', 'ed25519', 'denied', 'failed'],
  ['other_endpoint', 'failed', 'invalid-signature', null, 'denied', 'failed'],
  ['changed_body', 'failed', 'invalid-signature', null, 'denied', 'failed'],
  ['expired', 'failed', 'expired', 'ed25519', 'denied', 'failed'],
  ['future', 'failed', 'expired', 'ed25519', 'denied', 'failed'],
  ['retired', 'failed', 'signer-denied', 'ed25519', 'denied', 'failed'],
  ['inbox_unavailable', 'unknown', 'unobserved', 'ed25519', null, 'missing'],
];
const degraded = verifyRuntime(fixture.degraded, attemptResults);
assert.equal(degraded.get('before').probeReceiptSha256, hash(baseline.paths[0].evidence));
const recovered = verifyRuntime(fixture.recovered, [...attemptResults, ['recovered', 'passed', 'accepted', 'ed25519', 'accepted', 'passed']]);
const unverified = snapshot(fixture.unverifiedRetirement);
assert.equal(unverified.paths[0].decisions[1].status, 'unverified');
assert.equal(unverified.paths[0].decisions[1].decision.reason, 'challenge-inconclusive');
assert.equal(unverified.paths[0].decisions[1].decision.credentialSha256, retiredSigner);
const pending = snapshot(fixture.pending);
assert.ok(unverified.at < pending.at);
assert.deepEqual(unverified.incident, pending.incident);
assert.equal(unverified.paths[0].operationSha256, pending.paths[0].operationSha256);
assert.equal(pending.paths[0].decisions[0].status, 'accepted');
assert.equal(pending.paths[0].decisions[1].status, 'rejected');
assert.equal(pending.paths[0].outcome.status, 'missing');
assert.ok(pending.incident.open);

assert.equal(verifyTrustExport(fixture.recovery, 'trust-incident', scope).recoveryVerified, true);
const incident = signed(fixture.recovery, 'trust-incident');
if (ownedStaging) assert.equal(incident.coordinatorBuild?.sourceRevision, revision);
assert.equal(incident.workflow, workflow);
assert.equal(incident.id, pending.incident.id);
const closed = incident.checks.at(-1).paths[0];
const link = recovered.get('recovered');
assert.equal(closed.operationSha256, link.operationSha256);
assert.equal(closed.operationSha256, pending.paths[0].operationSha256);
assert.equal(closed.decisions[0].decision.credentialSha256, activeSigner);
assert.equal(closed.decisions[1].decision.credentialSha256, retiredSigner);
assert.equal(closed.decisions[1].decision.reason, 'retired-credential');
assert.equal(hash(closed.outcome.evidence), link.outcomeReceiptSha256);
assert.equal(hash(closed.decisions[0].evidence), link.verifierReceiptSha256);
assert.equal(hash(closed.evidence), link.probeReceiptSha256);
console.log(JSON.stringify({ evidenceClass: ownedStaging ? 'owned-staging' : 'fixture', sourceRevision: revision, workflow, webhookRuntimeVerified: true,
  duplicateDenialVerified: true, expiredRetirementWasUnknown: true, retiredPublisherDenialVerified: true, pendingOutcomeVerified: true, recoveryVerified: true }));
