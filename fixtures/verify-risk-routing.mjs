import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { validateCoordinatorBuild } from '../src/coordinator-build.mjs';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyRiskNotification } from '../src/trust-risk-evidence.mjs';

const [directory, source, ...requirements] = process.argv.slice(2);
assert.ok(directory && requirements.every(flag => ['--require-dispatch-evidence', '--require-probe-receipts',
  '--require-runtime-signatures', '--require-webhook-signature'].includes(flag)),
  'Usage: node fixtures/verify-risk-routing.mjs evidence-directory [source-commit] [--require-dispatch-evidence] [--require-probe-receipts] [--require-runtime-signatures] [--require-webhook-signature]');
const read = name => JSON.parse(readFileSync(join(directory, name + '.json'), 'utf8'));
const scope = verificationScope(read('verification'));

function checkpoint(name, status, routes = [], holdReason) {
  const evidence = read(name);
  const result = verifyRiskNotification(evidence, scope);
  const { payload } = openSignedEnvelope(evidence, 'trust-risk-notification', [scope.coordinator]);
  const { payload: health } = openSignedEnvelope(payload.workflowHealth, 'workflow-health', [scope.coordinator]);
  const build = validateCoordinatorBuild(health.coordinatorBuild);
  if (source) assert.equal(build.sourceRevision, source, 'Advisory checkpoint is from another source revision');
  assert.equal(result.status, status);
  assert.equal(result.advisory, 'fixture-legacy-rsa');
  assert.equal(result.workflow, 'legacy-gateway');
  assert.equal(result.delivery.hold?.reason, holdReason);
  assert.deepEqual(result.delivery.routes.map(item => [item.name, item.status]), routes);
  for (const proof of Object.values(payload.delivery.dispatchProofs ?? {})) {
    const { payload: dispatch } = openSignedEnvelope(proof, 'workflow-health', [scope.coordinator]);
    assert.deepEqual(validateCoordinatorBuild(dispatch.coordinatorBuild), build);
  }
  return result;
}

const pending = checkpoint('pending', 'pending');
const delivered = checkpoint('delivered', 'delivered', [['owner', 'delivered']]);
const oldRoute = checkpoint('former-route-held', 'held', undefined, 'routing-changed');
const rerouted = checkpoint('rerouted', 'delivered', [['gateway', 'delivered']]);
const expired = checkpoint('expired-match-held', 'held', undefined, 'fresh-match-required');
const retryEvidence = read('retry-delivered');
const { payload: retry } = openSignedEnvelope(retryEvidence, 'trust-risk-notification', [scope.coordinator]);
const hasDispatch = Boolean(retry.delivery.dispatchProofs);
if (requirements.includes('--require-dispatch-evidence')) assert.ok(hasDispatch, 'Current advisory fixtures require signed dispatch evidence');
const retryRoutes = hasDispatch ? [['gateway', 'delivered'], ['shared-review', 'delivered']] : [['gateway', 'delivered']];
const recovered = checkpoint('retry-delivered', 'delivered', retryRoutes);
assert.equal(pending.notification, delivered.notification);
assert.equal(oldRoute.workflowRevision, rerouted.workflowRevision);
assert.equal(oldRoute.monitoringSince, rerouted.monitoringSince);
assert.notEqual(oldRoute.notification, rerouted.notification);
assert.deepEqual(oldRoute.recipients.map(owner => owner.id), ['payments']);
assert.deepEqual(rerouted.recipients.map(owner => owner.id), ['gateway']);
assert.equal(expired.notification, recovered.notification);
assert.ok(oldRoute.delivery.hold.at < rerouted.delivery.deliveredAt && expired.delivery.hold.at < recovered.delivery.deliveredAt);
if (hasDispatch) {
  const partial = checkpoint('retry-partial', 'pending', [['gateway', 'delivered'], ['shared-review', 'destination-rejected']]);
  assert.equal(partial.notification, recovered.notification);
  const [prior] = partial.delivery.acceptedDestinations;
  assert.deepEqual(recovered.delivery.acceptedDestinations.find(item => item.deliveryId === prior.deliveryId), prior);
  assert.deepEqual(delivered.delivery.recipientGroupsConfirmed, ['payments']);
  assert.deepEqual(rerouted.delivery.recipientGroupsConfirmed, ['gateway']);
  assert.deepEqual(recovered.delivery.recipientGroupsConfirmed, ['gateway']);
  assert.equal(recovered.delivery.acceptedDestinations.find(item => item.route === 'shared-review').group, null);
  const [first, last] = recovered.delivery.dispatches.sort((a, b) => a.at.localeCompare(b.at));
  assert.ok(expired.delivery.hold.at < first.matches[0].observedAt && first.at < last.matches[0].observedAt);
}
const hasReceiptHold = existsSync(join(directory, 'unknown-receipt-held.json'));
if (requirements.includes('--require-probe-receipts')) assert.ok(hasReceiptHold, 'Current advisory fixtures require the signed receipt hold');
if (hasReceiptHold) {
  const unknown = checkpoint('unknown-receipt-held', 'held', undefined, 'fresh-match-required');
  assert.equal(unknown.notification, recovered.notification);
  assert.equal(unknown.approvalProbeReceiptsVerified, true);
  assert.equal(unknown.delivery.hold.probeReceiptsChecked, true);
  const [gap] = unknown.delivery.hold.receiptGaps;
  assert.equal(unknown.delivery.hold.receiptGaps.length, 1);
  assert.equal(gap.path, recovered.matches[0].path);
  assert.equal(gap.owner.id, 'gateway');
  assert.equal(gap.algorithm, 'RSA');
  assert.equal(gap.probeReceiptStatus, 'unknown');
  assert.equal(gap.probeReceivedAt, null);
  assert.ok(unknown.delivery.hold.at < expired.delivery.hold.at);
  assert.ok(recovered.delivery.dispatches.every(item => item.probeReceiptsVerified && item.matches.every(check =>
    check.probeReceiptStatus === 'verified' && check.probeReceivedAt > unknown.delivery.hold.at && check.probeReceivedAt <= item.at)));
}
const signingWorkflows = [
  ['artifact-publisher', 'artifact-signature', 'ED25519', 'artifact-support'],
  ['federated-checkout', 'token-signature', 'RS256', 'identity-support'],
];
const hasSigning = signingWorkflows.some(([id]) => existsSync(join(directory, id + '-advisory-held.json')));
if (requirements.includes('--require-runtime-signatures')) assert.ok(hasSigning, 'Current fixtures require runtime signature advisory evidence');
const hasWebhook = existsSync(join(directory, 'order-webhook-advisory-held.json'));
if (requirements.includes('--require-webhook-signature')) assert.ok(hasWebhook, 'Current fixtures require webhook signature advisory evidence');
const webhookWorkflows = hasWebhook ? [['order-webhook', 'webhook-signature', 'ED25519', 'webhook-support']] : [];
for (const [workflow, purpose, algorithm, team] of [...(hasSigning ? signingWorkflows : []), ...webhookWorkflows]) {
  const held = verifyRiskNotification(read(workflow + '-advisory-held'), scope);
  const deliveredDocument = read(workflow + '-advisory-delivered');
  const delivered = verifyRiskNotification(deliveredDocument, scope);
  const { payload } = openSignedEnvelope(deliveredDocument, 'trust-risk-notification', [scope.coordinator]);
  const { payload: health } = openSignedEnvelope(payload.workflowHealth, 'workflow-health', [scope.coordinator]);
  const build = validateCoordinatorBuild(health.coordinatorBuild);
  if (source) assert.equal(build.sourceRevision, source);
  assert.deepEqual([held.workflow, delivered.workflow, held.status, delivered.status], [workflow, workflow, 'held', 'delivered']);
  assert.equal(held.notification, delivered.notification);
  assert.equal(held.delivery.hold.reason, 'fresh-match-required');
  assert.deepEqual(held.delivery.hold.verifierReceiptGaps.map(gap => [gap.purpose, gap.probeReceiptStatus, gap.verifierReceiptStatus]),
    [[purpose, 'verified', 'missing']]);
  assert.deepEqual(delivered.delivery.recipientGroupsConfirmed, [team]);
  assert.equal(delivered.delivery.dispatches.length, 1);
  const [dispatch] = delivered.delivery.dispatches;
  const [match] = dispatch.matches;
  assert.deepEqual([match.purpose, match.algorithm, match.owner.id, match.probeReceiptStatus, match.verifierReceiptStatus],
    [purpose, algorithm, team, 'verified', 'verified']);
  assert.ok(match.verifierReceiptSha256 && match.verifierReceivedAt > held.delivery.hold.at && match.verifierReceivedAt <= dispatch.at);
  assert.notEqual(match.verifierReceiptSha256, delivered.matches[0].verifierReceiptSha256);
}
console.log(JSON.stringify({ evidenceClass: 'fixture', formerRouteHeld: true, rerouteVerified: true, expiredMatchHeld: true, retryVerified: true,
  ...(hasDispatch && { dispatchEvidenceVerified: true }), ...(hasReceiptHold && { unknownReceiptHoldVerified: true }),
  ...(hasSigning && { runtimeSignatureRoutingVerified: true }), ...(hasWebhook && { webhookSignatureRoutingVerified: true }) }));
