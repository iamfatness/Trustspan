import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit } from '../../src/release-state.mjs';
import { verifyAlternativeRehearsal } from '../../src/trust-graph-alternative-review.mjs';

const [file, revision, ...extra] = process.argv.slice(2);
assert.ok(file && !extra.length, 'Usage: node test/control/verify-graph-alternative.mjs graph-alternative.json source-commit');
assert.match(revision, gitCommit);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const { payload } = openSignedEnvelope(evidence, 'graph-alternative-fixture', [scope.coordinator]);
assert.equal(payload.schemaVersion, 1);
assert.equal(payload.sourceRevision, revision);
for (const [name, reason] of [['unrelatedOrder', 'different-operation'], ['wrongKey', 'candidate-use-unverified'],
  ['pending', 'application-unverified'], ['expired', 'alternative-unobserved']]) {
  const held = verifyAlternativeRehearsal(payload[name], scope);
  assert.equal(held.status, 'held');
  assert.equal(held.checks[0].reason, reason);
}
const confirmed = verifyAlternativeRehearsal(payload.confirmed, scope);
assert.equal(confirmed.status, 'verified');
assert.equal(confirmed.approval.evidenceClass, 'fixture');
assert.equal(confirmed.checks[0].previousTrust, 'rejected');
assert.ok(confirmed.unresolved.unknownConsumers > 0);
console.log(JSON.stringify({ sourceRevision: revision, evidenceClass: 'fixture', workflow: confirmed.workflow,
  confirmedAlternatives: confirmed.checks.length, unknownConsumers: confirmed.unresolved.unknownConsumers, holdsVerified: 4 }));
