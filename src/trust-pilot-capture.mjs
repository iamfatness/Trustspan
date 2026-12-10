import assert from 'node:assert/strict';
import { linkSync, lstatSync, mkdtempSync, readFileSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { assertCoordinatorBuildContinuity } from './coordinator-build.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { verifyWorkflowCbomEvidence } from './trust-cbom-coverage.mjs';
import { currentDiscoveryCoverage, discoveryHealthKind } from './trust-discovery-health.mjs';
import { verifyRetainedIncidentResponse } from './trust-incident-metrics.mjs';
import { incidentWindowKind } from './trust-incident-window.mjs';
import { assertPilotDiscoveryContinuity, assertPilotRecoveryCertificate, createPilotReviewBundle, pilotBaselineWindowRange,
  pilotDestinationReceipts, pilotPathCheck, pilotRecoveryCertificate, pilotWorkflowRoute,
  verifyPilotBaselineGraph, verifyPilotBaselineIncidentWindow, verifyPilotCheckpointOwnership, verifyPilotConnectorPaths, verifyPilotControlCheckpoint, verifyPilotEnrollment,
  verifyPilotGraphEndpoints, verifyPilotOrderReceipts, verifyPilotPendingGraph, verifyPilotPendingIncident, verifyPilotWebhookBaseline,
  verifyPilotWebhookCheckpoint } from './trust-pilot-review.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { assertPilotRoutingReady, verifyPilotRoutingPreflight } from './trust-pilot-routing.mjs';

const captureKind = 'trust-pilot-capture';
const inspectionKind = 'trust-pilot-baseline-inspection';
const inspectionDocuments = {
  discovery: discoveryHealthKind, health: 'workflow-health', graph: 'trust-graph-impact',
  routing: 'trust-pilot-routing-preflight', webhookRuntime: 'trust-runtime-report',
};
const captureFields = ['schemaVersion', 'kind', 'enrollmentSha256', 'baseline'];
const modes = ['baseline', 'pending', 'recovery', 'complete', 'inspect-baseline'];

function captureOrigin(value) {
  const url = new URL(value);
  assert.ok(url.href === url.origin + '/' && (url.protocol === 'https:' ||
    url.protocol === 'http:' && url.hostname === '127.0.0.1'),
  'Use the HTTPS coordinator origin or loopback HTTP');
  return url;
}

function captureChecks(reviewed, scope) {
  const { enrollment, approvedAt, approvedOrder, coordinatorBuild, enrollmentSha256, requireCoordinatorBuildContinuity } = reviewed;
  const signed = (document, kind) => {
    verifyTrustExport(document, kind, scope);
    return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  };

  function signedCheckpoint(document) {
    const health = signed(document, 'workflow-health');
    for (const field of ['workflow', 'version', 'policy']) {
      assert.equal(health[field], enrollment[field], 'Workflow health differs from the approved pilot ' + field);
    }
    if (coordinatorBuild) assert.deepEqual(health.coordinatorBuild, coordinatorBuild, 'Workflow health differs from the approved coordinator build');
    return health;
  }

  function checkpoint(document, name) {
    const health = signedCheckpoint(document);
    const route = pilotWorkflowRoute(health, enrollment);
    const { pathOwnership } = verifyPilotConnectorPaths(route, enrollment, reviewed.connectorReview, reviewed.evidenceClass);
    verifyPilotCheckpointOwnership(health, enrollment, pathOwnership, reviewed.requireCurrentOwnership);
    verifyPilotControlCheckpoint({ snapshot: health, at: health.at, checkpoint: name }, enrollment,
      approvedOrder?.operationSha256, approvedOrder?.failureOperationSha256);
    return health;
  }

  function baselineHealth(document) {
    const health = checkpoint(document, 'baseline');
    assert.ok(approvedAt <= health.at && (!approvedOrder || health.at <= approvedOrder.to) &&
      health.state === 'healthy' && !health.incident?.open, 'Capture a healthy signed baseline before opening the pilot incident');
    return health;
  }

  function verifyBaselineRouting(document, initial) {
    if (reviewed.requireRoutingPreflight) assert.ok(document, 'Supply the signed pilot routing preflight');
    if (!document) return null;
    const review = verifyPilotRoutingPreflight(document, reviewed, enrollmentSha256, scope, initial);
    assertPilotRoutingReady(review);
    return review;
  }

  function pendingHealth(document, initial) {
    const health = checkpoint(document, 'order-pending');
    if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(health, initial, 'Pending workflow health');
    assert.ok(health.at >= initial.at && health.since === initial.since && health.incident?.open,
      'Capture the pending order while the baseline monitoring session has an open incident');
    assert.match(health.incident.id, sha256, 'Pilot health does not identify its open incident');
    const partner = pilotPathCheck(health, enrollment.paths.partner);
    assert.ok(partner.evidence && partner.trust === 'accepted' && partner.outcome?.status === 'missing' &&
      partner.outcome.assertion === enrollment.outcome && partner.outcome.provenance === 'application' &&
      partner.supportGroup === enrollment.supportGroup &&
      partner.decisions?.some(decision => decision.purpose === 'operation' && decision.status === 'accepted' && decision.evidence),
    'The pending order needs accepted trust and verifier evidence while its acknowledgment is missing');
    if (approvedOrder) {
      assert.equal(partner.operationSha256, approvedOrder.operationSha256, 'Pending health refers to another approved order');
      assert.ok(partner.observedAt >= approvedOrder.from && health.at <= approvedOrder.to, 'Pending health is outside the approved order window');
      if (reviewed.requireOrderReceiptWindow) verifyPilotOrderReceipts(approvedOrder, partner, 'Pending');
    }
    return health;
  }

  function verifyPendingCaptureGraph(query, initial, health, baselineDependencies) {
    if (coordinatorBuild) assert.deepEqual(query.coordinatorBuild, coordinatorBuild, 'Graph differs from the approved coordinator build');
    const dependencies = verifyPilotPendingGraph(query, initial, health, reviewed, approvedOrder?.to);
    assertPilotDiscoveryContinuity(baselineDependencies?.discovery, dependencies.dependencies.discovery);
    if (enrollment.manualDependency && baselineDependencies) {
      assert.equal(dependencies.declarationSha256, baselineDependencies.declarationSha256,
        'The same signed partner declaration must cover the pending order and baseline');
    }
    return dependencies;
  }

  function verifyPendingResponse(document, initial, waiting, baselineDependencies, pendingDependencies, routingPreflight, baselineWebhook, baselineWindow) {
    const verified = verifyPilotPendingIncident(document, { initial, waiting, ...reviewed }, scope);
    const { incident } = verified;
    if (routingPreflight) assert.ok(routingPreflight.at <= verified.firstFailureAt, 'Pilot routing preflight must precede the opening failure');
    if (baselineWebhook) assert.ok(baselineWebhook.at <= verified.firstFailureAt, 'Capture the webhook source baseline before the opening failure');
    if (baselineWindow) assert.ok(baselineWindow.at <= verified.firstFailureAt, 'Capture the signed baseline incident window before the opening failure');
    if (baselineDependencies) {
      const openingProbe = pilotPathCheck(incident.checks[0], enrollment.paths.partner);
      const firstFailureAt = [incident.events[0].at, openingProbe.observedAt].filter(Boolean).sort()[0];
      assert.ok(baselineDependencies.at <= firstFailureAt, 'The baseline dependency graph must precede the signed opening failure');
    }
    assert.ok(pendingDependencies.traceCoverage.graphAt <= incident.at,
      'The pending dependency graph must be captured by the signed pending incident response');
    return verified;
  }

  function verifyRecoveredIncident(document, waiting) {
    const recovered = verifyTrustExport(document, 'trust-incident', scope);
    assert.ok(recovered.recoveryVerified && recovered.incident === waiting.incident.id && recovered.workflow === enrollment.workflow,
      'Wait for verified recovery of the recorded pilot incident');
    if (reviewed.requireNoticeSequence) assert.equal(recovered.noticeSequence?.firstRecorded, 1,
      'Recovered pilot evidence requires a complete signed incident notice sequence');
    const incident = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]).payload;
    if (requireCoordinatorBuildContinuity) {
      assertCoordinatorBuildContinuity(incident, waiting, 'Recovery incident');
      for (const check of incident.checks) assertCoordinatorBuildContinuity(check, waiting, 'Recovery incident checkpoint');
    }
    return incident;
  }

  function reviewRecovery(incident, { waiting, pending, pendingWebhook, recoveredWebhookRuntime }) {
    const closure = incident.events.at(-1);
    const check = incident.checks.at(-1);
    assert.ok(check && check.version === enrollment.version && check.policy === enrollment.policy && check.since === waiting.since &&
      check.maxAgeSeconds === waiting.maxAgeSeconds && waiting.at <= closure.at, 'Recovery belongs to another monitoring session or interval');
    if (coordinatorBuild) {
      assert.deepEqual(incident.coordinatorBuild, coordinatorBuild, 'Recovery incident differs from the approved coordinator build');
      assert.deepEqual(check.coordinatorBuild, coordinatorBuild, 'Recovery checkpoint differs from the approved coordinator build');
    }
    const { paths } = enrollment;
    const partner = pilotPathCheck(check, paths.partner);
    const waitingOrder = pilotPathCheck(waiting, paths.partner);
    assert.match(waitingOrder.operationSha256 ?? '', sha256, 'Pending health must identify the approved order');
    assert.equal(partner.operationSha256, waitingOrder.operationSha256, 'Recovered order differs from the pending order');
    assert.deepEqual(check.requiredOutcomes?.[paths.partner.path], waiting.requiredOutcomes?.[paths.partner.path],
      'Recovery changed the approved application acknowledgment requirement');
    assert.deepEqual(check.requiredDecisions?.[paths.partner.path], waiting.requiredDecisions?.[paths.partner.path],
      'Recovery changed the approved verifier requirement');
    assert.ok(partner.supportGroup === enrollment.supportGroup && partner.trust === 'accepted' && partner.evidence &&
      partner.decisions?.some(decision => decision.purpose === 'operation' && decision.status === 'accepted' && decision.evidence) &&
      partner.outcome?.status === 'passed' && partner.outcome.assertion === enrollment.outcome && partner.outcome.evidence &&
      partner.outcome.provenance === 'application' && partner.outcome.observedAt >= waiting.at && partner.outcome.observedAt <= closure.at &&
      (!approvedOrder || partner.outcome.observedAt <= approvedOrder.to), 'Recovery requires the approved signed application acknowledgment');
    const route = pilotWorkflowRoute(check, enrollment);
    const { pathOwnership } = verifyPilotConnectorPaths(route, enrollment, reviewed.connectorReview, reviewed.evidenceClass);
    verifyPilotCheckpointOwnership(check, enrollment, pathOwnership, reviewed.requireCurrentOwnership);
    verifyPilotControlCheckpoint({ snapshot: check, at: closure.at, checkpoint: 'incident-recovered' }, enrollment,
      waitingOrder.operationSha256, approvedOrder?.failureOperationSha256);
    const application = reviewed.requireOrderReceiptWindow ?
      verifyPilotOrderReceipts(approvedOrder, partner, 'Recovery', waiting.at).application :
      { observedAt: partner.outcome.observedAt, receivedAt: partner.outcome.receivedAt ?? null,
        receiptSha256: hash(partner.outcome.evidence) };
    if (pending) {
      assert.ok(pending.at <= application.observedAt && (!reviewed.requireOrderReceiptWindow || pending.at <= application.receivedAt),
        'Capture the signed pending response before the order acknowledgment');
      verifyRetainedIncidentResponse(pending, incident);
    }
    const result = { incident: incident.id, recoveryVerifiedAt: closure.at, operationSha256: partner.operationSha256,
      closureSha256: hash({ closure, check }), application,
      ...(reviewed.requireRecoveryCertificateContinuity && { recoveryCertificate: pilotRecoveryCertificate(partner) }) };
    if (reviewed.webhookRuntimeSource) {
      assert.ok(pendingWebhook && recoveredWebhookRuntime, 'Recovery requires the signed pending and recovered webhook runtime');
      assert.ok(pendingWebhook.at <= application.receivedAt && pendingWebhook.at < closure.at,
        'Capture the pending webhook runtime before the order acknowledgment and recovery');
      const proof = verifyPilotWebhookCheckpoint(recoveredWebhookRuntime, reviewed,
        { check: partner, at: closure.at, since: waiting.since, outcome: 'passed', baseline: waiting }, scope);
      assert.deepEqual(pendingWebhook.receipt, proof.receipt, 'Pending and recovered reports disagree on the retained pilot webhook batch receipt');
      result.webhookRuntime = proof;
    }
    return result;
  }

  function verifySaved(prior, stage) {
    assert.ok([1, 2, 3, 4].includes(prior?.schemaVersion), 'Unsupported pilot capture version');
    const hasBaselineGraph = prior.schemaVersion >= 2;
    const hasBaselineWindow = prior.schemaVersion >= 4 || Object.hasOwn(prior, 'baselineIncidentWindow');
    const hasPendingIncident = stage === 'pending' && (prior.schemaVersion >= 3 || Object.hasOwn(prior, 'pendingIncident'));
    if (hasBaselineWindow) assert.ok(prior.baselineIncidentWindow, 'Supply the signed baseline incident window');
    requireShape(prior, [...captureFields, ...(hasBaselineGraph ? ['baselineGraph'] : []),
      ...(hasBaselineWindow ? ['baselineIncidentWindow'] : []),
      ...(Object.hasOwn(prior, 'baselineRouting') ? ['baselineRouting'] : []),
      ...(reviewed.webhookRuntimeSource && Object.hasOwn(prior, 'baselineWebhookRuntime') ? ['baselineWebhookRuntime'] : []),
      ...(stage === 'pending' ? ['pending', 'pendingGraph'] : []), ...(hasPendingIncident ? ['pendingIncident'] : []),
      ...(stage === 'pending' && Object.hasOwn(prior, 'recoveredIncident') ? ['recoveredIncident'] : []),
      ...(stage === 'pending' && reviewed.webhookRuntimeSource ? ['pendingWebhookRuntime',
        ...(Object.hasOwn(prior, 'recoveredWebhookRuntime') ? ['recoveredWebhookRuntime'] : [])] : [])]);
    assert.equal(prior.kind, captureKind);
    assert.equal(prior.enrollmentSha256, enrollmentSha256, 'Capture belongs to another signed pilot approval');
    if (reviewed.evidenceClass === 'live-customer') {
      assert.ok(hasBaselineGraph && prior.baselineGraph, 'Live pilot capture requires the signed baseline dependency graph');
      if (stage === 'pending') assert.ok(hasPendingIncident && prior.pendingIncident,
        'Live pilot capture requires the signed pending incident response');
    }
    const initial = baselineHealth(prior.baseline);
    const baselineDependencies = hasBaselineGraph &&
      verifyPilotBaselineGraph(signed(prior.baselineGraph, 'trust-graph-impact'), initial, reviewed, approvedOrder?.to);
    const routingPreflight = verifyBaselineRouting(prior.baselineRouting, initial);
    const baselineWindow = hasBaselineWindow && verifyPilotBaselineIncidentWindow(prior.baselineIncidentWindow, initial, scope);
    const baselineWebhook = Object.hasOwn(prior, 'baselineWebhookRuntime') &&
      verifyPilotWebhookBaseline(prior.baselineWebhookRuntime, reviewed, initial, scope);
    if (stage === 'baseline') return { initial, baselineDependencies, hasBaselineGraph, routingPreflight, baselineWebhook, baselineWindow };
    const waiting = pendingHealth(prior.pending, initial);
    const pendingDependencies = verifyPendingCaptureGraph(
      signed(prior.pendingGraph, 'trust-graph-impact'), initial, waiting, baselineDependencies);
    const pendingIncident = hasPendingIncident &&
      verifyPendingResponse(prior.pendingIncident, initial, waiting, baselineDependencies, pendingDependencies, routingPreflight, baselineWebhook, baselineWindow);
    const pendingWebhook = reviewed.webhookRuntimeSource && verifyPilotWebhookCheckpoint(prior.pendingWebhookRuntime, reviewed,
      { check: pilotPathCheck(waiting, enrollment.paths.partner), at: waiting.at, since: initial.since, outcome: 'missing', baseline: initial }, scope);
    return { initial, baselineDependencies, hasBaselineGraph, waiting, pendingDependencies, hasPendingIncident, pendingIncident,
      routingPreflight, baselineWebhook, baselineWindow, pendingWebhook };
  }

  return { signed, signedCheckpoint, checkpoint, baselineHealth, verifyBaselineRouting, pendingHealth, verifyPendingCaptureGraph, verifyPendingResponse,
    verifyRecoveredIncident, reviewRecovery, verifySaved };
}

function verifyCheckpoint(stage, prior, { enrollment, authorization, preflights }, scope, requireLive) {
  const reviewed = verifyPilotEnrollment(enrollment, authorization, preflights, scope, requireLive);
  const { verifySaved, verifyRecoveredIncident, reviewRecovery } = captureChecks(reviewed, scope);
  const { initial, waiting, baselineDependencies, pendingDependencies, pendingIncident, routingPreflight, baselineWebhook, baselineWindow, pendingWebhook } =
    verifySaved(prior, stage === 'recovery' ? 'pending' : stage);
  assert.ok(baselineDependencies, 'Checkpoint review requires the signed baseline dependency graph');
  if (stage !== 'baseline') assert.ok(pendingIncident, 'Checkpoint review requires the signed pending incident response');
  let recovery;
  if (stage === 'recovery') {
    assert.ok(prior.recoveredIncident, 'Recovery checkpoint review requires the signed recovered incident');
    recovery = reviewRecovery(verifyRecoveredIncident(prior.recoveredIncident, waiting),
      { waiting, pending: pendingIncident.incident, pendingWebhook, recoveredWebhookRuntime: prior.recoveredWebhookRuntime });
  }
  return {
    schemaVersion: 1, kind: 'trust-pilot-checkpoint-review', stage, evidenceClass: reviewed.evidenceClass,
    targetSha256: reviewed.enrollment.targetSha256, workflow: initial.workflow, workflowRevision: initial.version,
    policy: initial.policy, monitoringSince: initial.since, enrollmentSha256: reviewed.enrollmentSha256,
    checkpointSha256: hash(prior), baseline: { at: initial.at, dependencies: baselineDependencies, ...(routingPreflight && { routingPreflight }),
      ...(baselineWebhook && { webhookRuntime: baselineWebhook }), ...(baselineWindow && { incidentWindow: baselineWindow }) },
    approval: { at: reviewed.approvedAt, signer: reviewed.approver, workflowOwner: reviewed.workflowOwner,
      authorizationSha256: reviewed.authorizationSha256,
      ...(reviewed.replacesBaselineSha256 && { replacesBaselineSha256: reviewed.replacesBaselineSha256 }) },
    ...(reviewed.coordinatorBuild && { coordinatorBuild: reviewed.coordinatorBuild }),
    ...(reviewed.requireCurrentOwnership && { currentOwnershipVerified: true }),
    ...(waiting && { pending: { at: waiting.at, incident: waiting.incident.id, applicationOutcome: 'missing',
      ...(reviewed.approvedOrder && { operationSha256: reviewed.approvedOrder.operationSha256 }),
      response: pendingIncident.response, traceCoverage: pendingDependencies.traceCoverage,
      ...(pendingWebhook && { webhookRuntime: pendingWebhook }),
      ...(pendingDependencies.dependencies.pathReview && { pathReview: pendingDependencies.dependencies.pathReview }) } }),
    ...(recovery && { recovery }),
  };
}

function reviewedPaths(capture, coordinator) {
  const { payload: { graph } } = openSignedEnvelope(capture.baselineGraph, 'trust-graph-impact', [coordinator]);
  const { reviewed, required } = graph.workflowPathReview;
  const requiredSet = new Set(required);
  const paths = new Map(reviewed.map(path => [path, { role: requiredSet.has(path) ? 'required' : 'optional' }]));
  for (const { path, status, ...provenance } of graph.reviewedGraphPathStates ?? []) {
    Object.assign(paths.get(path), { from: provenance.from.id, to: provenance.to.id, coverage: status, provenance });
  }
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  for (const edge of graph.edges) {
    if (edge.relation !== 'calls') continue;
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (from?.kind !== 'service' || to?.kind !== 'service') continue;
    const path = paths.get(hash({ from: from.ref, to: to.ref }));
    if (path) Object.assign(path, { from: from.ref, to: to.ref });
  }
  return paths;
}

export function verifyPilotReapproval(previous, replacement, scope, requireLive = false) {
  const first = verifyCheckpoint('baseline', previous.capture, previous.input, scope, requireLive);
  const next = verifyCheckpoint('baseline', replacement.capture, replacement.input, scope, requireLive);
  assert.ok(first.workflow === next.workflow && first.targetSha256 === next.targetSha256 && first.evidenceClass === next.evidenceClass,
    'Scope reapproval requires the same target, workflow, and evidence class');
  assert.equal(next.approval.replacesBaselineSha256, first.checkpointSha256,
    'The replacement approval does not name the supplied previous baseline checkpoint');
  assert.ok(first.baseline.dependencies.at < next.approval.at && first.baseline.dependencies.at < next.monitoringSince &&
    first.workflowRevision !== next.workflowRevision, 'Scope reapproval requires a later approval and a new workflow monitoring revision');
  for (const checkpoint of [first, next]) {
    assert.equal(checkpoint.baseline.dependencies.pathReview?.status, 'reviewed',
      'Scope reapproval requires signed and reviewed paths on both baseline checkpoints');
  }
  const before = reviewedPaths(previous.capture, scope.coordinator);
  const after = reviewedPaths(replacement.capture, scope.coordinator);
  const changes = [];
  for (const path of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const previousRole = before.get(path)?.role ?? null;
    const replacementRole = after.get(path)?.role ?? null;
    const previousProvenance = before.get(path)?.provenance ?? null;
    const replacementProvenance = after.get(path)?.provenance ?? null;
    const provenanceChanged = previousRole && replacementRole && hash(previousProvenance) !== hash(replacementProvenance);
    if (previousRole === replacementRole && !provenanceChanged) continue;
    const { from, to } = after.get(path)?.from ? after.get(path) : before.get(path) ?? {};
    const previousCoverage = before.get(path)?.coverage;
    changes.push({ path, previousRole, replacementRole, ...(from && { from, to }),
      ...(replacementRole === null && previousCoverage && { previousCoverage }),
      ...(provenanceChanged && { previousProvenance, replacementProvenance }) });
  }
  assert.ok(changes.length, 'The signed workflow path scopes are identical');
  return { schemaVersion: 1, kind: 'trust-pilot-scope-reapproval', evidenceClass: first.evidenceClass,
    targetSha256: first.targetSha256, workflow: first.workflow, previous: first, replacement: next, changes };
}

function reviewBaselineInspection(evidence, reviewed, scope, includeIncidentWindow) {
  requireShape(evidence, [...Object.keys(inspectionDocuments), ...(includeIncidentWindow ? ['incidentWindow'] : [])]);
  const { enrollment, enrollmentSha256, approvedOrder, coordinatorBuild } = reviewed;
  const { signed, signedCheckpoint, baselineHealth } = captureChecks(reviewed, scope);
  function assess(document, required, review) {
    if (!required) {
      assert.equal(document, null, 'Unexpected evidence for a check outside the approved inspection');
      return { status: 'not-required' };
    }
    if (!document) return { status: 'unavailable', reason: 'A signed coordinator response was unavailable' };
    const evidenceSha256 = hash(document);
    try {
      return { status: 'ready', evidenceSha256, ...review(document) };
    } catch (error) {
      return { status: 'hold', evidenceSha256, reason: error.message.split('\n')[0] };
    }
  }

  let initial;
  const healthCheck = assess(evidence.health, true, document => {
    initial = signedCheckpoint(document);
    baselineHealth(document);
    return { at: initial.at, monitoringSince: initial.since };
  });
  let discovery;
  const discoveryCheck = assess(evidence.discovery, reviewed.requireDiscoveryCheckpoints, document => {
    discovery = signed(document, discoveryHealthKind);
    if (coordinatorBuild) assert.deepEqual(discovery.coordinatorBuild, coordinatorBuild, 'Discovery differs from the approved coordinator build');
    if (reviewed.requireCoordinatorBuildContinuity && initial) assertCoordinatorBuildContinuity(discovery, initial, 'Discovery');
    assert.ok(discovery.configurationSha256, 'Discovery lacks a signed connector configuration');
    const { coverage, snapshotAt } = discovery;
    assert.ok(!approvedOrder || discovery.at <= approvedOrder.to, 'Discovery was captured after the approved order window');
    const eligible = currentDiscoveryCoverage(discovery);
    return { status: eligible ? 'ready' : 'hold', coverage, snapshotAt,
      ...(coverage.reason === 'refresh-failed' && discovery.failure?.issues && { issues: discovery.failure.issues }) };
  });
  function requireHealth() {
    assert.ok(initial, 'Supply signed workflow health for the approved revision and policy');
    return initial;
  }
  const graphCheck = assess(evidence.graph, true, document => {
    const query = signed(document, 'trust-graph-impact');
    assert.equal(query.input.action, 'rotate', 'Baseline graph must use the rotate impact query');
    const baseline = requireHealth();
    const result = verifyPilotBaselineGraph(query, baseline, reviewed, approvedOrder?.to);
    if (discovery && result.discovery) {
      assert.ok(discovery.at >= baseline.at && Date.parse(discovery.at) < Date.parse(baseline.at) + baseline.maxAgeSeconds * 1000,
        'Discovery was captured outside the signed baseline health window');
      const separate = { configurationSha256: discovery.configurationSha256, snapshotAt: discovery.snapshotAt,
        snapshotSha256: discovery.success?.snapshotSha256 };
      const [earlier, later] = discovery.at <= result.at ? [separate, result.discovery] : [result.discovery, separate];
      assertPilotDiscoveryContinuity(earlier, later);
    }
    return { at: result.at, graphRevision: result.graphRevision };
  });
  const routingCheck = assess(evidence.routing, reviewed.requireRoutingPreflight, document => {
    const result = verifyPilotRoutingPreflight(document, reviewed, enrollmentSha256, scope, requireHealth());
    return { status: result.status === 'matched' ? 'ready' : 'hold', at: result.at, routes: result.checks };
  });
  const webhookCheck = assess(evidence.webhookRuntime, Boolean(reviewed.webhookRuntimeSource), document =>
    verifyPilotWebhookBaseline(document, reviewed, requireHealth(), scope));
  const checks = { discovery: discoveryCheck, health: healthCheck, graph: graphCheck, routing: routingCheck, webhookRuntime: webhookCheck,
    ...(includeIncidentWindow && { incidentWindow: assess(evidence.incidentWindow, reviewed.requireIncidentWindowCheckpoints,
      document => verifyPilotBaselineIncidentWindow(document, requireHealth(), scope)) }) };
  const ready = Object.values(checks).every(check => ['ready', 'not-required'].includes(check.status));
  return { schemaVersion: 1, kind: 'trust-pilot-baseline-inspection-review', status: ready ? 'ready' : 'hold',
    evidenceClass: reviewed.evidenceClass, targetSha256: enrollment.targetSha256,
    workflow: enrollment.workflow, workflowRevision: enrollment.version, policy: enrollment.policy, enrollmentSha256,
    ...(coordinatorBuild && { coordinatorBuild }), checks };
}

export function verifyPilotBaselineInspection(packet, { enrollment, authorization, preflights }, scope, requireLive = false) {
  requireShape(packet, ['schemaVersion', 'kind', 'evidence', 'review']);
  assert.ok([1, 2].includes(packet.schemaVersion), 'Unsupported pilot baseline inspection version');
  assert.equal(packet.kind, inspectionKind, 'Supply a pilot baseline inspection');
  const reviewed = verifyPilotEnrollment(enrollment, authorization, preflights, scope, requireLive);
  if (requireLive && reviewed.requireIncidentWindowCheckpoints) assert.equal(packet.schemaVersion, 2,
    'Live baseline inspection must retain the signed incident window check');
  const result = reviewBaselineInspection(packet.evidence, reviewed, scope, packet.schemaVersion === 2);
  assert.deepEqual(result, packet.review, 'Pilot inspection differs from the signed evidence and approved enrollment');
  return result;
}

export async function capturePilot(mode, { origin, token, enrollment: approval, authorization, preflights }, scope,
  { prior, requireLive = false, fetcher = fetch, cbomImports } = {}) {
  assert.ok(modes.includes(mode), 'Choose inspect-baseline, baseline, pending, recovery, or complete');
  assert.ok(cbomImports === undefined || mode === 'complete', 'Include CycloneDX imports with the completed pilot bundle');
  const site = captureOrigin(origin);
  assert.ok(typeof token === 'string' && /^[\x21-\x7e]+$/.test(token), 'Use a scoped reviewer token');
  assert.ok(authorization && preflights?.dynatrace && preflights.serviceNow, 'Supply the authorization and both connector preflights');
  const reviewed = verifyPilotEnrollment(approval, authorization, preflights, scope, requireLive);
  const { enrollment, approvedOrder, approvedDestinations, coordinatorBuild, enrollmentSha256, requireNoticeSequence,
    requireIncidentWindowCheckpoints } = reviewed;
  const target = scope.selected.targetId;
  const workflow = '/api/v1/trust-workflows/' + target + '/' + enrollment.workflow;
  const settings = '/api/v1/trust-settings/' + target;
  const query = new URLSearchParams({ workflow: enrollment.workflow });
  const { signed, signedCheckpoint, checkpoint, baselineHealth, verifyBaselineRouting, pendingHealth, verifyPendingCaptureGraph, verifyPendingResponse,
    verifyRecoveredIncident, reviewRecovery, verifySaved } = captureChecks(reviewed, scope);

  async function request(endpoint, label, body) {
    const response = await fetcher(new URL(endpoint, site), { redirect: 'error', signal: AbortSignal.timeout(15_000),
      headers: { authorization: 'Bearer ' + token, ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }) });
    if (!response.ok) {
      const error = new Error('Could not capture ' + label + ' (HTTP ' + response.status + ')');
      error.status = response.status;
      throw error;
    }
    return response.json();
  }

  async function captureGraph(direction, selectSubject, inspect = false) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const view = await request(settings + '/graph?' + query, 'current graph revision');
      const subject = selectSubject(view);
      assert.match(subject, sha256, 'The approved subject is missing from the current trust graph');
      try {
        const report = await request(settings + '/graph-impact?' + query, 'signed ' + direction + ' query',
          { revision: view.revision, subject, direction, action: 'rotate' });
        const signedQuery = signed(report.evidence, 'trust-graph-impact');
        if (inspect) return { document: report.evidence };
        const { graph, input, result, coordinatorBuild: build } = signedQuery;
        assert.ok(graph.workflow === enrollment.workflow && graph.version === enrollment.version && graph.policy === enrollment.policy &&
          graph.revision === view.revision && input.direction === direction && input.subject === subject && input.action === 'rotate' &&
          !graph.truncated && !result.truncated,
        'The signed graph query is incomplete or differs from the approved pilot scope');
        if (coordinatorBuild) assert.deepEqual(build, coordinatorBuild, 'Graph differs from the approved coordinator build');
        verifyPilotGraphEndpoints(graph, enrollment);
        return { document: report.evidence, signedQuery };
      } catch (error) {
        if (error.status !== 409 || attempt !== 0) throw error;
      }
    }
  }

  const captureIncidentWindow = ({ from, to }) => request(workflow + '/incident-window?' + new URLSearchParams({
    from, to, includeCarryIn: 'true', includeCheckpoints: 'true',
  }), 'signed incident window');
  const captureWebhookRuntime = async (includeWindowReceipts = true) => (await request(
    workflow + '/runtime-report' + (includeWindowReceipts ? '?includeWindowReceipts=true' : ''), 'signed pilot webhook runtime report')).evidence;
  if (mode === 'inspect-baseline') {
    assert.equal(prior, undefined, 'Baseline inspection uses a fresh set of signed documents');
    const retain = async (kind, collect) => {
      try {
        const document = await collect();
        openSignedEnvelope(document, kind, [scope.coordinator]);
        return document;
      } catch {
        return null;
      }
    };
    const health = await retain(inspectionDocuments.health, () => request(workflow + '/health-export', 'signed workflow health'));
    const [discovery, graph, routing, webhookRuntime, incidentWindow] = await Promise.all([
      reviewed.requireDiscoveryCheckpoints ? retain(inspectionDocuments.discovery, () =>
        request('/api/v1/trust-workflows/' + target + '/discovery-health', 'signed discovery health')) : null,
      retain(inspectionDocuments.graph, async () => (await captureGraph('dependencies', view => view.root, true)).document),
      reviewed.requireRoutingPreflight ? retain(inspectionDocuments.routing, () =>
        request(workflow + '/pilot-routing-preflight', 'signed pilot routing preflight', approval)) : null,
      reviewed.webhookRuntimeSource ? retain(inspectionDocuments.webhookRuntime, () => captureWebhookRuntime(false)) : null,
      requireIncidentWindowCheckpoints && health ? retain(incidentWindowKind, () =>
        captureIncidentWindow(pilotBaselineWindowRange(signedCheckpoint(health)))) : null,
    ]);
    const evidence = { discovery, health, graph, routing, webhookRuntime, ...(requireIncidentWindowCheckpoints && { incidentWindow }) };
    return { schemaVersion: requireIncidentWindowCheckpoints ? 2 : 1, kind: inspectionKind, evidence,
      review: reviewBaselineInspection(evidence, reviewed, scope, Boolean(requireIncidentWindowCheckpoints)) };
  }
  if (mode === 'baseline') {
    assert.equal(prior, undefined, 'Baseline capture starts a new evidence packet');
    const baseline = await request(workflow + '/health-export', 'signed baseline health');
    const initial = baselineHealth(baseline);
    const baselineIncidentWindow = requireIncidentWindowCheckpoints ?
      await captureIncidentWindow(pilotBaselineWindowRange(initial)) : null;
    if (baselineIncidentWindow) verifyPilotBaselineIncidentWindow(baselineIncidentWindow, initial, scope);
    const { document: baselineGraph, signedQuery } = await captureGraph('dependencies', view => view.root);
    verifyPilotBaselineGraph(signedQuery, initial, reviewed, approvedOrder?.to);
    const baselineRouting = reviewed.requireRoutingPreflight ?
      await request(workflow + '/pilot-routing-preflight', 'signed pilot routing preflight', approval) : null;
    verifyBaselineRouting(baselineRouting, initial);
    const baselineWebhookRuntime = reviewed.webhookRuntimeSource ? await captureWebhookRuntime(false) : null;
    if (reviewed.webhookRuntimeSource) verifyPilotWebhookBaseline(baselineWebhookRuntime, reviewed, initial, scope);
    return { schemaVersion: requireIncidentWindowCheckpoints ? 4 : 3, kind: captureKind, enrollmentSha256, baseline, baselineGraph,
      ...(baselineIncidentWindow && { baselineIncidentWindow }),
      ...(baselineRouting && { baselineRouting }), ...(baselineWebhookRuntime && { baselineWebhookRuntime }) };
  }
  const { initial, baselineDependencies, hasBaselineGraph, waiting, hasPendingIncident, routingPreflight, baselineWebhook, baselineWindow, pendingIncident,
    pendingWebhook } = verifySaved(prior, mode === 'pending' ? 'baseline' : 'pending');
  if (reviewed.webhookRuntimeSource) assert.ok(baselineWebhook, 'Capture the signed webhook source baseline before continuing the pilot');
  const incidentExport = (id, label) => request(workflow + '/incident-export?' + new URLSearchParams({ id }), label);

  if (mode === 'pending') {
    const pending = await request(workflow + '/health-export', 'signed pending health');
    const health = pendingHealth(pending, initial);
    const { signedQuery, document: pendingGraph } = await captureGraph('dependencies', view => view.root);
    const pendingDependencies = verifyPendingCaptureGraph(signedQuery, initial, health, baselineDependencies);
    const pendingIncident = await incidentExport(health.incident.id, 'signed pending incident response');
    verifyPendingResponse(pendingIncident, initial, health, baselineDependencies, pendingDependencies, routingPreflight, baselineWebhook, baselineWindow);
    const pendingWebhookRuntime = reviewed.webhookRuntimeSource ? await captureWebhookRuntime() : null;
    if (reviewed.webhookRuntimeSource) verifyPilotWebhookCheckpoint(pendingWebhookRuntime, reviewed,
      { check: pilotPathCheck(health, enrollment.paths.partner), at: health.at, since: initial.since, outcome: 'missing', baseline: initial }, scope);
    return { ...prior, pending, pendingGraph, pendingIncident, ...(pendingWebhookRuntime && { pendingWebhookRuntime }) };
  }

  if (mode === 'recovery' || Object.hasOwn(prior, 'recoveredIncident')) {
    assert.ok(hasPendingIncident && hasBaselineGraph, 'Recovery capture requires the signed baseline graph and pending incident response');
  }
  if (mode === 'recovery') assert.ok(!Object.hasOwn(prior, 'recoveredIncident') && !prior.recoveredWebhookRuntime,
    'The pilot checkpoint already contains signed recovery evidence');
  if (requireNoticeSequence) assert.ok(hasPendingIncident, 'Sequenced pilot capture requires the signed pending incident response');
  const recovery = await incidentExport(waiting.incident.id, 'signed recovered incident');
  const incident = verifyRecoveredIncident(recovery, waiting);
  const closure = incident.events.at(-1);
  const recoveredWebhookRuntime = reviewed.webhookRuntimeSource ? prior.recoveredWebhookRuntime ?? await captureWebhookRuntime() : null;
  if (mode === 'recovery' || Object.hasOwn(prior, 'recoveredIncident') || reviewed.webhookRuntimeSource) {
    const context = { waiting, pending: pendingIncident?.incident, pendingWebhook, recoveredWebhookRuntime };
    const current = reviewRecovery(incident, context);
    if (Object.hasOwn(prior, 'recoveredIncident')) {
      const savedIncident = verifyRecoveredIncident(prior.recoveredIncident, waiting);
      assert.deepEqual(current, reviewRecovery(savedIncident, context), 'The final pilot incident differs from the saved recovery checkpoint');
      verifyRetainedIncidentResponse(savedIncident, incident);
    }
  } else if (reviewed.requireOrderReceiptWindow) {
    verifyPilotOrderReceipts(approvedOrder, pilotPathCheck(incident.checks.at(-1), enrollment.paths.partner), 'Recovery', waiting.at);
  }
  if (mode === 'recovery') return { ...prior, recoveredIncident: recovery, ...(recoveredWebhookRuntime && { recoveredWebhookRuntime }) };
  if (approvedDestinations) {
    const deliveries = pilotDestinationReceipts(incident, approvedDestinations, enrollment.supportGroup);
    assert.ok(deliveries.recovery.length, 'Wait for an approved destination to accept the recovery notice');
    if (approvedDestinations.handoff) assert.ok(deliveries.handoffRecovery.length,
      'Wait for the approved assigned team to accept the recovery notice');
  }
  const cbomEvidence = await request(settings + '/cbom?' + new URLSearchParams({ workflow: enrollment.workflow, format: 'evidence' }),
    'signed post-recovery workflow CBOM');
  const coverage = verifyWorkflowCbomEvidence(cbomEvidence, scope);
  const postRecovery = checkpoint(cbomEvidence.health, 'post-recovery-cbom');
  if (reviewed.requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(postRecovery, initial, 'Post-recovery workflow health');
  assert.ok(postRecovery.at >= closure.at && postRecovery.since === initial.since,
    'The post-recovery CBOM must use the recovered workflow monitoring session');
  assert.equal(pilotPathCheck(postRecovery, enrollment.paths.internal).status, 'unverified',
    'Capture the completed pilot when the internal observer coverage gap is visible');
  const partner = coverage.pairs.find(pair => pair.path === enrollment.paths.partner.path && pair.observer === enrollment.paths.partner.observer);
  assert.match(partner?.certificateSha256, sha256, 'Post-recovery CBOM is missing the certificate on the approved partner path and observer');
  if (reviewed.requireRecoveryCertificateContinuity) {
    const recovered = pilotPathCheck(incident.checks.at(-1), enrollment.paths.partner);
    assertPilotRecoveryCertificate(pilotRecoveryCertificate(recovered), partner.certificateSha256);
  }
  const { document: graph } = await captureGraph('dependencies', view => view.root);
  const { document: consumerImpact } = await captureGraph('consumers', view =>
    view.nodes.find(node => node.kind === 'certificate' && node.ref === partner.certificateSha256)?.id);
  const incidentWindow = await captureIncidentWindow({ from: initial.at, to: closure.at });
  return createPilotReviewBundle(approval, { baseline: prior.baseline, pending: prior.pending, pendingGraph: prior.pendingGraph,
    ...(hasBaselineGraph && { baselineGraph: prior.baselineGraph }),
    ...(prior.baselineRouting && { baselineRouting: prior.baselineRouting }),
    ...(prior.baselineIncidentWindow && { baselineIncidentWindow: prior.baselineIncidentWindow }),
    ...(hasPendingIncident && { pendingIncident: prior.pendingIncident }),
    ...(prior.baselineWebhookRuntime && { baselineWebhookRuntime: prior.baselineWebhookRuntime }),
    ...(reviewed.webhookRuntimeSource && { pendingWebhookRuntime: prior.pendingWebhookRuntime, recoveredWebhookRuntime }),
    recovery, graph, cbomEvidence, ...(cbomImports !== undefined && { cbomImports }),
    consumerImpact, incidentWindow, authorization, preflights }, scope, requireLive);
}

function publishCapture(destination, content) {
  const directory = mkdtempSync(join(dirname(destination), '.trustspan-pilot-'));
  const staged = join(directory, 'capture.json');
  try {
    writeFileSync(staged, content, { flag: 'wx', mode: 0o600, flush: true });
    linkSync(staged, destination);
  } finally {
    rmSync(staged, { force: true });
    rmdirSync(directory);
  }
}

function readPilotConfig(filename, offline) {
  const configPath = resolve(filename);
  const config = readJSON(configPath);
  const connectionFields = ['origin', 'tokenEnv'];
  requireShape(config, ['schemaVersion', 'verification', 'enrollment', 'authorization', 'dynatrace', 'serviceNow',
    ...connectionFields.filter(field => !offline || Object.hasOwn(config, field))]);
  assert.equal(config.schemaVersion, 1, 'Unsupported pilot capture configuration version');
  if (!offline) assert.match(config.tokenEnv, /^[A-Z_][A-Z0-9_]*$/, 'Use an environment variable for the scoped reviewer token');
  const local = file => resolve(dirname(configPath), file);
  const scope = verificationScope(readJSON(local(config.verification)));
  const input = { enrollment: readJSON(local(config.enrollment)), authorization: readFileSync(local(config.authorization)),
    preflights: { dynatrace: readJSON(local(config.dynatrace)), serviceNow: readJSON(local(config.serviceNow)) } };
  return { config, scope, input };
}

const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const { positionals: [mode, filename, checkpoint, ...extra], values } = parseArgs({ allowPositionals: true,
      options: { 'require-live-evidence': { type: 'boolean' }, 'cbom-imports': { type: 'string' }, output: { type: 'string' } } });
    const offlineStage = ['verify-baseline', 'verify-pending', 'verify-recovery'].includes(mode) ? mode.slice(7) : undefined;
    const reapproval = mode === 'verify-reapproval';
    const verifyInspection = mode === 'verify-inspection';
    assert.ok((modes.includes(mode) || offlineStage || reapproval || verifyInspection) && filename &&
      Boolean(checkpoint) === !['baseline', 'inspect-baseline'].includes(mode) && extra.length === (reapproval ? 2 : 0),
      'Usage: node src/trust-pilot-capture.mjs inspect-baseline|baseline|pending|recovery|complete capture-config.json [prior-capture.json] ' +
      '[--require-live-evidence] [--cbom-imports FILE for complete] [--output new-capture.json]\n' +
      '       node src/trust-pilot-capture.mjs verify-baseline|verify-pending|verify-recovery review-config.json saved-capture.json ' +
      '[--require-live-evidence] [--output review.json]\n' +
      '       node src/trust-pilot-capture.mjs verify-inspection review-config.json inspection.json [--require-live-evidence]\n' +
      '       node src/trust-pilot-capture.mjs verify-reapproval previous-config.json previous-baseline.json ' +
      'replacement-config.json replacement-baseline.json [--require-live-evidence] [--output review.json]');
    const cbomImportsFile = values['cbom-imports'];
    assert.ok(cbomImportsFile === undefined || mode === 'complete', 'Use --cbom-imports with complete');
    const destination = values.output === undefined ? undefined : resolve(values.output);
    if (destination !== undefined) assert.ok(!lstatSync(destination, { throwIfNoEntry: false }), 'Pilot capture output already exists');
    const { config, scope, input } = readPilotConfig(filename, Boolean(offlineStage || reapproval || verifyInspection));
    const prior = checkpoint && readJSON(checkpoint);
    const requireLive = values['require-live-evidence'];
    let artifact;
    if (reapproval) {
      const next = readPilotConfig(extra[0], true);
      assert.equal(hash(next.scope.verification), hash(scope.verification), 'Use the same independently trusted verification file for both baselines');
      artifact = verifyPilotReapproval({ capture: prior, input }, { capture: readJSON(extra[1]), input: next.input }, scope, requireLive);
    } else if (verifyInspection) {
      artifact = verifyPilotBaselineInspection(prior, input, scope, requireLive);
    } else if (offlineStage) {
      artifact = verifyCheckpoint(offlineStage, prior, input, scope, requireLive);
    } else {
      artifact = await capturePilot(mode, { origin: config.origin, token: process.env[config.tokenEnv], ...input }, scope,
        { prior, requireLive, cbomImports: cbomImportsFile === undefined ? undefined : readJSON(cbomImportsFile) });
    }
    const content = JSON.stringify(artifact) + '\n';
    if (destination === undefined) process.stdout.write(content);
    else publishCapture(destination, content);
    const inspection = verifyInspection ? artifact : mode === 'inspect-baseline' ? artifact.review : null;
    if (inspection?.status === 'hold') process.exitCode = 1;
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
