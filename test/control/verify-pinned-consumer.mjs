import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { requireShape } from '../../src/release-state.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';

const [file, expectedSource, flag, ...extra] = process.argv.slice(2);
assert.ok(file && expectedSource && !extra.length && (flag === undefined || flag === '--require-timing-expiry'),
  'Usage: node test/control/verify-pinned-consumer.mjs report.json source-commit [--require-timing-expiry]');
assert.match(expectedSource, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const { payload } = openSignedEnvelope(evidence, 'pinned-consumer-reload', [scope.coordinator]);
requireShape(payload, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'plan', 'evidence',
  ...(Object.hasOwn(payload, 'expiryImpact') ? ['expiryImpact'] : [])]);
assert.equal(payload.schemaVersion, 1);
assert.equal(payload.evidenceClass, 'fixture');
assert.equal(payload.sourceRevision, expectedSource);
const report = verifyReloadReview(payload.plan, payload.evidence, scope);
assert.equal(report.consumerReadiness, 'held');
const progress = new Map(report.consumerProgress.map(row => [row.id, row]));
const primary = progress.get('application-pin');
const pinned = progress.get('settlement-pin');
const external = progress.get('external-pin');
for (const row of [primary, pinned, external]) {
  assert.equal(row.store, 'certificate-pin');
  assert.equal(row.refresh, 'manual');
}
assert.equal(primary.after.status, 'replacement-verified');
assert.equal(pinned.after.status, 'previous-material-observed');
assert.deepEqual(pinned.after.previousStages, ['loaded', 'exercised']);
assert.equal(pinned.after.exercised.digest, payload.plan.previousDigest);
assert.equal(external.after.status, 'runtime-unknown');
assert.equal(external.after.declaredPrevious, true);
assert.equal(external.after.exercised, null);
assert.deepEqual([primary.after.replacementTiming.distributionMs, primary.after.replacementTiming.reloadMs,
  primary.after.replacementTiming.firstUseMs], [report.distributionMs, report.reloadMs, report.firstUseMs]);
assert.equal(pinned.after.replacementTiming.distributionMs, report.distributionMs);
assert.equal(pinned.after.replacementTiming.reloadMs, null);
assert.equal(pinned.after.replacementTiming.firstUseMs, null);
assert.ok(Object.values(external.after.replacementTiming).every(value => value === null));
if (flag === '--require-timing-expiry') assert.ok(payload.expiryImpact, 'Current pinned consumer proof must include issuance evidence expiry');
if (payload.expiryImpact) {
  const { payload: after } = openSignedEnvelope(payload.evidence.after, 'trust-consumer-report', [scope.coordinator]);
  const issued = after.consumers.find(row => row.rule.id === primary.id).stages.issued.event;
  const expiryAt = Date.parse(issued.observedAt) + after.maxAgeSeconds * 1000;
  const { payload: impact } = openSignedEnvelope(payload.expiryImpact, 'trust-impact', [scope.coordinator]);
  assert.equal(impact.at, new Date(expiryAt).toISOString(), 'Expiry rehearsal must replay at the signed issuance freshness deadline');
  const expiry = verifyReloadReview(payload.plan, { ...payload.evidence, afterImpact: payload.expiryImpact }, scope, expiryAt);
  const current = expiry.consumerProgress.find(row => row.id === primary.id).after;
  assert.equal(current.status, 'replacement-unverified');
  assert.equal(current.replacementTiming.issuedAt, null);
  assert.equal(current.replacementTiming.distributionMs, null);
  assert.equal(current.replacementTiming.firstUseMs, report.firstUseMs);
  assert.equal(expiry.assessedAt, impact.at);
  assert.equal(expiry.distributionMs, null);
  assert.equal(expiry.reloadMs, current.replacementTiming.reloadMs);
  assert.equal(expiry.firstUseMs, current.replacementTiming.firstUseMs);
}
console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision: payload.sourceRevision,
  ...(payload.expiryImpact && { timingExpiryVerified: true }), ...report }));
