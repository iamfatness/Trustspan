import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit } from '../../src/release-state.mjs';
import { verifyAlternativeRehearsal } from '../../src/trust-graph-alternative-review.mjs';

const [file, revision, requirement, ...extra] = process.argv.slice(2);
assert.ok(file && !extra.length && (!requirement || requirement === '--require-receipt-holds'),
  'Usage: node test/control/verify-graph-alternative.mjs graph-alternative.json source-commit [--require-receipt-holds]');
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
const hasReceiptHolds = Object.hasOwn(payload, 'approvedReceiptUnknown');
if (requirement) assert.ok(hasReceiptHolds, 'Current alternative fixture requires signed receipt holds');
if (hasReceiptHolds) {
  const [approved, control, recovered] = ['approvedReceiptUnknown', 'controlReceiptUnknown', 'recovered'].map(name => {
    const checkpoint = payload[name];
    const { payload: plan } = openSignedEnvelope(checkpoint.approval, 'trust-alternative-rehearsal-approval', scope.trust.approvalKeys);
    assert.equal(plan.requireReceiptTiming, true);
    const result = verifyAlternativeRehearsal(checkpoint, scope);
    assert.equal(result.workflow, confirmed.workflow);
    assert.equal(result.workflowHealthy, true);
    assert.equal(result.approval.evidenceClass, confirmed.approval.evidenceClass);
    assert.equal(result.checks[0].edge, confirmed.checks[0].edge);
    assert.equal(result.checks[0].owner.id, confirmed.checks[0].owner.id);
    return result;
  });
  for (const [hold, observer] of [[approved, 'ingress'], [control, 'recovery-control']]) {
    assert.equal(hold.status, 'held');
    assert.equal(hold.approval.sha256, confirmed.approval.sha256);
    assert.deepEqual(hold.receiptHolds, [{ path: confirmed.checks[0].path, observer, owner: confirmed.checks[0].owner,
      probeReceivedAt: null, reason: 'probe-receipt-time-unknown' }]);
    assert.ok(confirmed.at < hold.at && hold.at < recovered.at);
  }
  assert.equal(approved.checks[0].reason, 'probe-receipt-time-unknown');
  assert.equal(control.checks[0].status, 'verified');
  assert.equal(recovered.status, 'verified');
  assert.deepEqual(recovered.receiptHolds, []);
  assert.notEqual(recovered.checks[0].operationSha256, confirmed.checks[0].operationSha256);
  assert.ok(recovered.checks[0].probeReceivedAt > approved.at && recovered.checks[0].probeReceivedAt <= recovered.at);
  assert.equal(recovered.checks[0].previousTrust, 'rejected');
}
console.log(JSON.stringify({ sourceRevision: revision, evidenceClass: 'fixture', workflow: confirmed.workflow,
  confirmedAlternatives: confirmed.checks.length, unknownConsumers: confirmed.unresolved.unknownConsumers,
  holdsVerified: hasReceiptHolds ? 6 : 4, ...(hasReceiptHolds && { receiptHoldsVerified: true }) }));
