import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { sha256 } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, flag, ...extra] = process.argv.slice(2);
assert.ok(file && (!flag || flag === '--require-window-replay') && !extra.length,
  'Usage: node test/control/verify-runtime-compromise.mjs evidence.json source-commit [--require-window-replay]');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const { payload } = openSignedEnvelope(evidence, 'runtime-compromise-fixture', [scope.coordinator]);
assert.equal(payload.schemaVersion, 1);
assert.equal(payload.evidenceClass, 'fixture');
assert.equal(payload.sourceRevision, sourceRevision);

const runtime = document => {
  const result = verifyTrustExport(document, 'trust-runtime-report', scope);
  const { payload: report } = openSignedEnvelope(document, 'trust-runtime-report', [scope.coordinator]);
  return { result, report };
};
const { result: anomaly, report: before } = runtime(payload.anomaly);
const { result: observed, report: after } = runtime(payload.compromise);
assert.ok(anomaly.degraded > 0);
assert.deepEqual(anomaly.sourceCompromises, []);
assert.equal(observed.sourceCompromises.length, 1);
const requireWindowReplay = flag === '--require-window-replay';
if (requireWindowReplay) {
  assert.equal(anomaly.windowCoverage?.length, 5);
  assert.ok(anomaly.windowCoverage.every(row => row.status === 'receipt-verified'));
  assert.equal(observed.windowCoverage?.find(row => row.source === 'token-east')?.status, 'receipt-verified');
}
const [compromise] = observed.sourceCompromises;
assert.equal(compromise.subjectKind, 'key');
assert.equal(compromise.assessment, 'confirmed');
assert.equal(compromise.source, 'token-east');
assert.match(compromise.subjectSha256, sha256);
assert.ok(before.at < compromise.observedAt && compromise.observedAt <= after.at);
for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(after[field], before[field]);
const tokenBefore = before.sources.find(item => item.rule.source === compromise.source);
const tokenAfter = after.sources.find(item => item.rule.source === compromise.source);
assert.deepEqual(tokenAfter.counts, tokenBefore.counts);
assert.equal(tokenAfter.failurePercent, tokenBefore.failurePercent);
assert.deepEqual(tokenAfter.latestAnomaly, tokenBefore.latestAnomaly);

const health = verifyTrustExport(payload.health, 'workflow-health', scope);
assert.equal(health.status, 'healthy');
const { payload: snapshot } = openSignedEnvelope(payload.health, 'workflow-health', [scope.coordinator]);
for (const field of ['workflow', 'version', 'policy', 'since', 'at']) assert.equal(after[field], snapshot[field]);
assert.deepEqual(snapshot.requiredTelemetry.find(rule => rule.source === compromise.source), tokenAfter.rule);
assert.ok(snapshot.paths.some(item => item.path.id === compromise.path && item.locations?.some(row => row.vantage === compromise.observer)));
console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision, workflow: after.workflow,
  sourceCompromiseVerified: true, independentAnomalyVerified: true, workflowHealth: health.status,
  ...(requireWindowReplay && { replayedAnomalySources: anomaly.windowCoverage.length }) }));
