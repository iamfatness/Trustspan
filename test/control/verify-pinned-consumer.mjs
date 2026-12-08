import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { requireShape } from '../../src/release-state.mjs';
import { verifyReloadReview } from '../../src/trust-reload-review.mjs';

const [file, expectedSource, ...extra] = process.argv.slice(2);
assert.ok(file && expectedSource && !extra.length, 'Usage: node test/control/verify-pinned-consumer.mjs report.json source-commit');
assert.match(expectedSource, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const { payload } = openSignedEnvelope(evidence, 'pinned-consumer-reload', [scope.coordinator]);
requireShape(payload, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'plan', 'evidence']);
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
console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision: payload.sourceRevision, ...report }));
