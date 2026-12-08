import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { validateCoordinatorBuild } from '../src/coordinator-build.mjs';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyRiskNotification } from '../src/trust-risk-evidence.mjs';

const [directory, source, ...extra] = process.argv.slice(2);
assert.ok(directory && !extra.length, 'Usage: node fixtures/verify-risk-routing.mjs evidence-directory [source-commit]');
const read = name => JSON.parse(readFileSync(join(directory, name + '.json'), 'utf8'));
const scope = verificationScope(read('verification'));

function checkpoint(name, status, route, holdReason) {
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
  assert.deepEqual(result.delivery.routes.map(item => [item.name, item.status]), route ? [[route, 'delivered']] : []);
  return result;
}

const pending = checkpoint('pending', 'pending');
const delivered = checkpoint('delivered', 'delivered', 'owner');
const oldRoute = checkpoint('former-route-held', 'held', undefined, 'routing-changed');
const rerouted = checkpoint('rerouted', 'delivered', 'gateway');
const expired = checkpoint('expired-match-held', 'held', undefined, 'fresh-match-required');
const recovered = checkpoint('retry-delivered', 'delivered', 'gateway');
assert.equal(pending.notification, delivered.notification);
assert.equal(oldRoute.workflowRevision, rerouted.workflowRevision);
assert.equal(oldRoute.monitoringSince, rerouted.monitoringSince);
assert.notEqual(oldRoute.notification, rerouted.notification);
assert.deepEqual(oldRoute.recipients.map(owner => owner.id), ['payments']);
assert.deepEqual(rerouted.recipients.map(owner => owner.id), ['gateway']);
assert.equal(expired.notification, recovered.notification);
assert.ok(oldRoute.delivery.hold.at < rerouted.delivery.deliveredAt && expired.delivery.hold.at < recovered.delivery.deliveredAt);
console.log(JSON.stringify({ evidenceClass: 'fixture', formerRouteHeld: true, rerouteVerified: true, expiredMatchHeld: true, retryVerified: true }));
