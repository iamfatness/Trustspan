import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { sha256 } from '../../src/release-state.mjs';
import { verifyFederatedCache } from '../../src/trust-federated-cache.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, mode, ...extra] = process.argv.slice(2);
assert.ok(file && !extra.length && (mode === undefined || mode === '--require-cache-evidence'),
  'Usage: node test/control/verify-federated-refresh.mjs evidence.json source-commit [--require-cache-evidence]');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const fixture = signed(evidence, 'federated-verifier-refresh');
assert.equal(fixture.schemaVersion, 1);
assert.equal(fixture.evidenceClass, 'fixture');
assert.equal(fixture.sourceRevision, sourceRevision);
const { affected, control, staleCache, refreshedCache, retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256 } = fixture;
const credentials = [retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256];
for (const digest of [affected, control, ...credentials]) assert.match(digest, sha256);
assert.notEqual(affected, control);
assert.equal(new Set(credentials).size, 3);
assert.deepEqual(staleCache.credentials, [retiredCredentialSha256]);
assert.deepEqual(refreshedCache.credentials, [retiredCredentialSha256, successorCredentialSha256]);
const includesCacheEvidence = Boolean(fixture.staleCacheEvidence || fixture.refreshedCacheEvidence);
if (mode === '--require-cache-evidence') assert.ok(includesCacheEvidence, 'Missing signed verifier cache observations');
if (includesCacheEvidence) {
  for (const [document, health, expected] of [
    [fixture.staleCacheEvidence, fixture.stale, staleCache],
    [fixture.refreshedCacheEvidence, fixture.awaitingOutcome, refreshedCache],
  ]) {
    const verified = verifyFederatedCache(document, health, scope);
    assert.equal(verified.path, affected);
    assert.equal(verified.observedAt, expected.at);
    assert.deepEqual(verified.credentials, [...expected.credentials].sort());
  }
}

function paths(snapshot) {
  assert.equal(snapshot.version, fixture.version);
  assert.equal(snapshot.policy, fixture.policy);
  assert.deepEqual(snapshot.paths.map(item => item.path.id).sort(), [affected, control].sort());
  assert.equal(snapshot.requiredDecisions[affected].retiredCredentialSha256, retiredCredentialSha256);
  assert.equal(snapshot.requiredDecisions[control].retiredCredentialSha256, null);
  return [snapshot.paths.find(item => item.path.id === affected), snapshot.paths.find(item => item.path.id === control)];
}

function checkControl(item) {
  assert.equal(item.status, 'healthy');
  assert.equal(item.outcome.status, 'passed');
  assert.equal(item.decisions[0].status, 'accepted');
  assert.equal(item.decisions[0].decision.credentialSha256, controlCredentialSha256);
}

const [baseline, stale, awaitingOutcome, awaitingRetirement] = [
  fixture.baseline, fixture.stale, fixture.awaitingOutcome, fixture.awaitingRetirement,
].map(document => {
  verifyTrustExport(document, 'workflow-health', scope);
  const snapshot = signed(document, 'workflow-health');
  assert.equal(snapshot.workflow, fixture.workflow);
  checkControl(paths(snapshot)[1]);
  return snapshot;
});
const [before] = paths(baseline);
assert.equal(before.status, 'healthy');
assert.ok(!baseline.incident?.open);
assert.equal(before.outcome.status, 'passed');
assert.equal(before.decisions[0].status, 'accepted');
assert.equal(before.decisions[0].decision.credentialSha256, successorCredentialSha256);
const [failed, during] = paths(stale);
assert.equal(failed.trust, 'accepted');
assert.equal(failed.outcome.status, 'failed');
assert.equal(failed.decisions[0].status, 'unverified');
assert.equal(failed.decisions[0].decision.reason, 'source-unavailable');
assert.equal(failed.status, 'broken');
assert.ok(baseline.at <= staleCache.at && staleCache.at < failed.observedAt && failed.observedAt <= stale.at);
assert.ok(staleCache.at < during.observedAt && during.observedAt <= stale.at);
assert.ok(stale.at < refreshedCache.at && refreshedCache.at < awaitingOutcome.at && awaitingOutcome.at <= awaitingRetirement.at);

const [waiting] = paths(awaitingOutcome);
assert.ok(refreshedCache.at < waiting.observedAt && waiting.observedAt <= awaitingOutcome.at);
assert.equal(waiting.trust, 'accepted');
assert.equal(waiting.decisions[0].status, 'accepted');
assert.equal(waiting.decisions[0].decision.credentialSha256, successorCredentialSha256);
assert.equal(waiting.outcome.status, 'missing');
const [acknowledged] = paths(awaitingRetirement);
assert.equal(acknowledged.operationSha256, waiting.operationSha256);
assert.equal(acknowledged.outcome.status, 'passed');
assert.equal(acknowledged.decisions[1].status, 'missing');

assert.equal(verifyTrustExport(fixture.recovered, 'trust-incident', scope).recoveryVerified, true);
const incident = signed(fixture.recovered, 'trust-incident');
assert.equal(incident.workflow, fixture.workflow);
for (const state of [stale, awaitingOutcome, awaitingRetirement]) {
  assert.deepEqual(state.incident, { id: incident.id, open: true });
}
assert.ok(incident.events[0].findings.some(item => item.path === affected && item.status === 'broken'));
assert.ok(incident.events.every(event => event.findings.every(item => item.path !== control)));
assert.ok(awaitingRetirement.at <= incident.events.at(-1).at);
const [recovered, healthy] = paths(incident.checks.at(-1));
checkControl(healthy);
assert.equal(recovered.operationSha256, waiting.operationSha256);
assert.equal(recovered.outcome.status, 'passed');
assert.equal(recovered.status, 'healthy');
assert.equal(recovered.decisions[0].status, 'accepted');
assert.equal(recovered.decisions[0].decision.credentialSha256, successorCredentialSha256);
assert.equal(recovered.decisions[1].status, 'rejected');
assert.equal(recovered.decisions[1].decision.reason, 'retired-credential');
assert.equal(recovered.decisions[1].decision.credentialSha256, retiredCredentialSha256);
console.log(JSON.stringify({ workflow: fixture.workflow, evidenceClass: fixture.evidenceClass, staleVerifierVerified: true,
  healthyControlVerified: true, businessRecoveryVerified: true, predecessorRejectionVerified: true,
  ...(includesCacheEvidence && { verifierCacheReceiptsVerified: 2 }) }));
