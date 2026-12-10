import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { advisoryChecks, riskNotificationId, validateAdvisory } from './trust-risk.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const iso = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
const holdReasons = new Set(['workflow-changed', 'fresh-match-required', 'routing-changed']);
const routeStates = new Set(['delivered', 'route-removed', 'sending', 'route-unavailable', 'destination-rejected', 'confirmation-missing']);

function reviewAdvisoryChecks(health, selectors, requireReceiptTiming = false) {
  const hasReceiptTiming = Object.hasOwn(health, 'advisoryReceiptTiming');
  if (requireReceiptTiming || hasReceiptTiming) {
    assert.equal(health.advisoryReceiptTiming, true, 'Advisory checkpoint omits the signed receipt policy');
    assert.equal(health.probeReceiptCutoff, true, 'Advisory checkpoint omits signed probe receipts');
  }
  return { ...advisoryChecks(health.paths, selectors, Date.parse(health.at), health.maxAgeSeconds, health.requiredLocations,
    hasReceiptTiming ? health.since : undefined, health.requiredDecisions), hasReceiptTiming };
}

function reviewDispatches(delivery, { advisory, decision, health, recipients, exportedAt, inDecisionWindow }, scope, now) {
  const { dispatchProofs, acceptedDestinations } = delivery;
  assert.ok(dispatchProofs && typeof dispatchProofs === 'object' && !Array.isArray(dispatchProofs) &&
    Array.isArray(acceptedDestinations) && acceptedDestinations.length > 0, 'Advisory dispatch evidence requires destination acceptances');
  const routes = new Map(delivery.routes.map(route => [route.deliveryId, route]));
  assert.equal(routes.size, delivery.routes.length, 'Advisory notification repeats a delivery route');
  const recipientsById = new Set(recipients.map(owner => owner.id));
  const covered = new Set();
  const seen = new Set();
  const dispatches = new Map();
  const destinations = acceptedDestinations.map(receipt => {
    requireShape(receipt, ['deliveryId', 'endpointSha256', 'group', 'attemptedAt', 'acceptedAt', 'dispatchSha256']);
    const { deliveryId, endpointSha256, group, attemptedAt, acceptedAt, dispatchSha256 } = receipt;
    assert.match(deliveryId, sha256);
    assert.match(endpointSha256, sha256);
    assert.match(dispatchSha256, sha256);
    assert.ok(!seen.has(deliveryId), 'Advisory notification repeats a destination receipt');
    seen.add(deliveryId);
    const route = routes.get(deliveryId);
    assert.ok(route?.status === 'delivered' && route.deliveredAt === attemptedAt,
      'Advisory acceptance differs from the signed route delivery');
    assert.ok(group === null || recipientsById.has(group), 'Advisory acceptance refers to an unapproved support group');
    if (group !== null) covered.add(group);
    assert.ok(inDecisionWindow(attemptedAt) && inDecisionWindow(acceptedAt) && attemptedAt <= acceptedAt &&
      acceptedAt <= (delivery.confirmedAt ?? exportedAt), 'Advisory acceptance is outside the delivery window');
    if (!dispatches.has(dispatchSha256)) {
      const proof = dispatchProofs[dispatchSha256];
      assert.ok(proof && hash(proof) === dispatchSha256, 'Advisory acceptance is missing its signed dispatch evidence');
      verifyTrustExport(proof, 'workflow-health', scope, new Map(), now);
      const { payload: dispatch } = openSignedEnvelope(proof, 'workflow-health', [scope.coordinator]);
      for (const field of ['workflow', 'version', 'policy', 'since']) {
        assert.equal(dispatch[field], health[field], 'Advisory dispatch changed the approved workflow scope');
      }
      const current = reviewAdvisoryChecks(dispatch, advisory.selectors, health.advisoryReceiptTiming);
      assert.ok(current.recipients.length && riskNotificationId(scope.selected.targetSha256, decision.revision,
        dispatch.workflow, dispatch.version, dispatch.policy, dispatch.since, current.recipients) === decision.id,
      'Advisory dispatch requires a fresh match for the approved support groups');
      dispatches.set(dispatchSha256, { at: dispatch.at, evidenceSha256: dispatchSha256,
        ...(current.hasReceiptTiming && { probeReceiptsVerified: true }),
        matches: current.checks.filter(check => check.state === 'observed') });
    }
    assert.equal(dispatches.get(dispatchSha256).at, attemptedAt, 'Advisory dispatch evidence is for another attempt');
    return { ...receipt, route: route.name, type: route.kind };
  });
  assert.equal(dispatches.size, Object.keys(dispatchProofs).length, 'Advisory evidence contains an unused dispatch proof');
  return { acceptedDestinations: destinations, dispatches: [...dispatches.values()],
    recipientGroupsConfirmed: [...covered].sort(), recipientGroupsUnverified: [...recipientsById].filter(group => !covered.has(group)).sort() };
}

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
  const { checks, recipients, hasReceiptTiming } = reviewAdvisoryChecks(health, advisory.selectors);
  assert.ok(recipients.length, 'No responsible team has a current signed match');
  assert.deepEqual(recommendation.checks, checks, 'Recommendation checks differ from the signed workflow');
  assert.deepEqual(recommendation.recipients, recipients, 'Notification recipients differ from the signed workflow');
  assert.equal(recommendation.notificationId, decision.id);
  assert.equal(decision.id, riskNotificationId(payload.targetSha256, record.revision, health.workflow, health.version,
    health.policy, health.since, recipients));

  const hasDispatchProofs = Object.hasOwn(delivery, 'dispatchProofs');
  requireShape(delivery, ['deliveredAt', 'confirmedAt', 'routes', ...(Object.hasOwn(delivery, 'hold') ? ['hold'] : []),
    ...(hasDispatchProofs ? ['dispatchProofs', 'acceptedDestinations'] : [])]);
  assert.ok(Array.isArray(delivery.routes));
  if (hasReceiptTiming && delivery.routes.some(route => route.status === 'delivered')) {
    assert.ok(hasDispatchProofs, 'Advisory delivery requires signed dispatch receipt evidence');
  }
  const inDecisionWindow = value => iso(value) && value >= decision.at && value <= payload.at;
  let hold;
  if (Object.hasOwn(delivery, 'hold')) {
    const { at, reason, workflowHealth: currentProof } = delivery.hold;
    requireShape(delivery.hold, ['at', 'reason', 'workflowHealth']);
    hold = { at, reason };
    assert.ok(delivery.deliveredAt === null && inDecisionWindow(at) && holdReasons.has(reason),
      'Notification hold is invalid');
    if (currentProof) {
      verifyTrustExport(currentProof, 'workflow-health', scope, new Map(), now);
      const { payload: current } = openSignedEnvelope(currentProof, 'workflow-health', [scope.coordinator]);
      assert.equal(current.workflow, health.workflow);
      assert.equal(current.at, at);
      const sameSession = current.version === health.version && current.policy === health.policy && current.since === health.since;
      if (sameSession) {
        const currentReview = reviewAdvisoryChecks(current, advisory.selectors, hasReceiptTiming);
        const { recipients: currentRecipients } = currentReview;
        if (currentReview.hasReceiptTiming) {
          hold.probeReceiptsChecked = true;
          hold.receiptGaps = currentReview.checks.filter(check => ['unknown', 'outside-window'].includes(check.probeReceiptStatus));
          const verifierReceiptGaps = currentReview.checks.filter(check => ['missing', 'unknown', 'outside-window'].includes(check.verifierReceiptStatus));
          if (verifierReceiptGaps.length) hold.verifierReceiptGaps = verifierReceiptGaps;
        }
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
    requireShape(route, ['kind', 'name', 'attempts', 'lastAttemptAt', 'deliveredAt', 'status',
      ...(hasDispatchProofs ? ['deliveryId'] : [])]);
    assert.ok(['webhook', 'slack', 'teams'].includes(route.kind) && routeStates.has(route.status));
    assert.ok(route.name === null || /^[a-z0-9][a-z0-9-]{0,49}$/.test(route.name), 'Invalid route name');
    if (hasDispatchProofs) {
      assert.match(route.deliveryId, sha256);
      if (route.name !== null) assert.equal(route.deliveryId, hash({ event: decision.id, destination: route.kind + ':' + route.name }),
        'Advisory route is bound to another notification or destination');
    }
    assert.ok(Number.isSafeInteger(route.attempts) && route.attempts >= 0 &&
      (route.lastAttemptAt !== null ? inDecisionWindow(route.lastAttemptAt) : route.attempts === 0));
    if (route.status === 'delivered') {
      assert.ok(inDecisionWindow(route.deliveredAt) && (delivery.deliveredAt === null || route.deliveredAt <= delivery.deliveredAt));
    } else {
      assert.equal(route.deliveredAt, null);
    }
  }
  const dispatch = hasDispatchProofs && reviewDispatches(delivery,
    { advisory, decision, health, recipients, exportedAt: payload.at, inDecisionWindow }, scope, now);
  return {
    kind: payload.kind, notification: decision.id, advisory: advisory.id, source: advisory.source, reviewedBy: record.reviewer,
    authorizedBy: decision.actor, at: decision.at, environment: scope.selected.environment,
    workflow: health.workflow, workflowRevision: health.version, policy: health.policy, monitoringSince: health.since,
    operation: health.successCriterion, workflowHealth: workflow.status, action: recommendation.action,
    verification: recommendation.verification, recipients, matches: checks.filter(check => check.state === 'observed'),
    ...(hasReceiptTiming && { approvalProbeReceiptsVerified: true }),
    delivery: { deliveredAt: delivery.deliveredAt, confirmedAt: delivery.confirmedAt, routes: delivery.routes,
      ...dispatch,
      ...(hold && { hold }) },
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
