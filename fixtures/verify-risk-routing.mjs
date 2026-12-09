import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { validateCoordinatorBuild } from '../src/coordinator-build.mjs';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyRiskNotification } from '../src/trust-risk-evidence.mjs';

const [directory, source, requirement, ...extra] = process.argv.slice(2);
assert.ok(directory && !extra.length && (requirement === undefined || requirement === '--require-dispatch-evidence'),
  'Usage: node fixtures/verify-risk-routing.mjs evidence-directory [source-commit] [--require-dispatch-evidence]');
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
if (requirement) assert.ok(hasDispatch, 'Current advisory fixtures require signed dispatch evidence');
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
console.log(JSON.stringify({ evidenceClass: 'fixture', formerRouteHeld: true, rerouteVerified: true, expiredMatchHeld: true, retryVerified: true,
  ...(hasDispatch && { dispatchEvidenceVerified: true }) }));
