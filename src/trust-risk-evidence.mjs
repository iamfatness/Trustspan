import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, requireShape } from './release-state.mjs';
import { advisoryChecks, riskNotificationId, validateAdvisory } from './trust-risk.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const iso = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
const holdReasons = new Set(['workflow-changed', 'fresh-match-required', 'routing-changed']);
const routeStates = new Set(['delivered', 'route-removed', 'sending', 'route-unavailable', 'destination-rejected', 'confirmation-missing']);

export function verifyRiskNotification(document, scope, now = Date.now()) {
  const { payload } = openSignedEnvelope(document, 'trust-risk-notification', [scope.coordinator]);
  const { record, decision, workflowHealth, delivery } = payload;
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.ok(iso(payload.at) && Date.parse(payload.at) <= now + 5000, 'Notification export time is invalid');
  assert.ok(iso(record.reviewedAt) && iso(decision.at) && record.reviewedAt <= decision.at && decision.at <= payload.at,
    'Advisory review, decision, and export times are out of order');
  const advisory = validateAdvisory(record.advisory, Date.parse(record.reviewedAt));
  assert.deepEqual(advisory, record.advisory);
  assert.equal(advisory.disposition, 'actionable', 'An actionable advisory is required');
  assert.equal(decision.advisory, advisory.id);
  assert.equal(decision.revision, hash(advisory));
  assert.equal(record.revision, decision.revision);

  const workflow = verifyTrustExport(workflowHealth, 'workflow-health', scope, new Map(), now);
  const { payload: health } = openSignedEnvelope(workflowHealth, 'workflow-health', [scope.coordinator]);
  const recommendation = decision.recommendation;
  assert.equal(health.at, decision.at, 'Workflow health belongs to a different decision time');
  assert.equal(health.workflow, recommendation.workflow);
  assert.equal(health.version, decision.workflowRevision);
  assert.equal(health.version, recommendation.version);
  assert.equal(health.policy, decision.policy);
  assert.equal(health.since, decision.monitoringSince);
  assert.equal(health.successCriterion, recommendation.operation);
  assert.equal(recommendation.action, advisory.action);
  assert.deepEqual(recommendation.verification, advisory.verification);
  const { checks, recipients } = advisoryChecks(health.paths, advisory.selectors, Date.parse(health.at), health.maxAgeSeconds);
  assert.ok(recipients.length, 'No responsible team has a current signed match');
  assert.deepEqual(recommendation.checks, checks, 'Recommendation checks differ from the signed workflow');
  assert.deepEqual(recommendation.recipients, recipients, 'Notification recipients differ from the signed workflow');
  assert.equal(recommendation.notificationId, decision.id);
  assert.equal(decision.id, riskNotificationId(payload.targetSha256, record.revision, health.workflow, health.version,
    health.policy, health.since, recipients));

  requireShape(delivery, ['deliveredAt', 'confirmedAt', 'routes', ...(Object.hasOwn(delivery, 'hold') ? ['hold'] : [])]);
  assert.ok(Array.isArray(delivery.routes));
  const inDecisionWindow = value => iso(value) && value >= decision.at && value <= payload.at;
  if (Object.hasOwn(delivery, 'hold')) {
    const { at, reason, workflowHealth: currentProof } = delivery.hold;
    requireShape(delivery.hold, ['at', 'reason', 'workflowHealth']);
    assert.ok(delivery.deliveredAt === null && inDecisionWindow(at) && holdReasons.has(reason),
      'Notification hold is invalid');
    if (currentProof) {
      verifyTrustExport(currentProof, 'workflow-health', scope, new Map(), now);
      const { payload: current } = openSignedEnvelope(currentProof, 'workflow-health', [scope.coordinator]);
      assert.equal(current.workflow, health.workflow);
      assert.equal(current.at, at);
      const sameSession = current.version === health.version && current.policy === health.policy && current.since === health.since;
      if (sameSession) {
        const { recipients: currentRecipients } = advisoryChecks(current.paths, advisory.selectors, Date.parse(at), current.maxAgeSeconds);
        const currentId = riskNotificationId(payload.targetSha256, record.revision, current.workflow, current.version,
          current.policy, current.since, currentRecipients);
        assert.ok(currentRecipients.length === 0 ? reason === 'fresh-match-required' :
          reason === 'routing-changed' && currentId !== decision.id, 'Notification hold does not match the current evidence');
      } else {
        assert.equal(reason, 'workflow-changed');
      }
    } else {
      assert.equal(reason, 'workflow-changed', 'Notification hold requires current signed workflow evidence');
    }
  }
  if (delivery.deliveredAt !== null) {
    assert.ok(inDecisionWindow(delivery.deliveredAt) && inDecisionWindow(delivery.confirmedAt) &&
      delivery.confirmedAt >= delivery.deliveredAt, 'Delivery confirmation time is invalid');
    assert.ok(delivery.routes.some(route => route.status === 'delivered') &&
      delivery.routes.every(route => ['delivered', 'route-removed'].includes(route.status)), 'Delivery lacks recorded route acceptance');
  } else {
    assert.equal(delivery.confirmedAt, null);
  }
  for (const route of delivery.routes) {
    requireShape(route, ['kind', 'name', 'attempts', 'lastAttemptAt', 'deliveredAt', 'status']);
    assert.ok(['webhook', 'slack', 'teams'].includes(route.kind) && routeStates.has(route.status));
    assert.ok(route.name === null || /^[a-z0-9][a-z0-9-]{0,49}$/.test(route.name), 'Invalid route name');
    assert.ok(Number.isSafeInteger(route.attempts) && route.attempts >= 0 &&
      (route.lastAttemptAt !== null ? inDecisionWindow(route.lastAttemptAt) : route.attempts === 0));
    if (route.status === 'delivered') {
      assert.ok(inDecisionWindow(route.deliveredAt) && (delivery.deliveredAt === null || route.deliveredAt <= delivery.deliveredAt));
    } else {
      assert.equal(route.deliveredAt, null);
    }
  }
  return {
    kind: payload.kind, notification: decision.id, advisory: advisory.id, source: advisory.source, reviewedBy: record.reviewer,
    authorizedBy: decision.actor, at: decision.at, environment: scope.selected.environment,
    workflow: health.workflow, workflowRevision: health.version, policy: health.policy, monitoringSince: health.since,
    operation: health.successCriterion, workflowHealth: workflow.status, action: recommendation.action,
    verification: recommendation.verification, recipients, matches: checks.filter(check => check.state === 'observed'),
    delivery: { deliveredAt: delivery.deliveredAt, confirmedAt: delivery.confirmedAt, routes: delivery.routes,
      ...(delivery.hold && { hold: { at: delivery.hold.at, reason: delivery.hold.reason } }) },
    status: delivery.deliveredAt ? 'delivered' : delivery.hold ? 'held' : 'pending',
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [evidence, verification, ...extra] = process.argv.slice(2);
    assert.ok(evidence && verification && !extra.length, 'Usage: node src/trust-risk-evidence.mjs evidence.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyRiskNotification(read(evidence), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
