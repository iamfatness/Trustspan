import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { assertCoordinatorBuildContinuity, validateCoordinatorBuild } from './coordinator-build.mjs';
import { digest, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, releaseId, requireShape, sha256 } from './release-state.mjs';
import { graphPathReviewGaps } from './trust-graph.mjs';
import { workflowCbomEvidenceKind } from './trust-cbom.mjs';
import { verifyCbomCoverage, verifyWorkflowCbomEvidence } from './trust-cbom-coverage.mjs';
import { importCbomDeclarations } from './trust-cbom-import.mjs';
import { reviewPilotConnectors, verifyPilotConnectorEntry } from './trust-discovery.mjs';
import { currentDiscoveryCoverage } from './trust-discovery-health.mjs';
import { incidentSupportGroup } from './trust-incident-assignment.mjs';
import { assertPilotIncidentResponse, verifyIncidentMetrics, verifyRetainedIncidentResponse } from './trust-incident-metrics.mjs';
import { incidentWindowKind, verifyIncidentWindowCheckpoints } from './trust-incident-window.mjs';
import { incidentDestinationFingerprint, validateIncidentDestination } from './trust-notification-status.mjs';
import { validateOutcomeRequirements } from './trust-outcomes.mjs';
import { pathChecks, validateHttpsEndpointPin, validateVantages } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { assertPilotRoutingReady, verifyPilotRoutingPreflight } from './trust-pilot-routing.mjs';
import { measureWorkflowCoverage } from './trust-workflow-coverage.mjs';

export function pilotPathCheck(snapshot, pair) {
  const path = snapshot.paths.find(item => item.path.id === pair.path);
  assert.ok(path, 'Pilot path is outside the signed workflow');
  const check = pathChecks(path).find(row => (row.vantage ?? null) === pair.observer);
  assert.ok(check, 'Pilot observer is outside the signed workflow');
  if (pair.httpsObserver) {
    verifyPilotHttpsLocation(snapshot.requiredLocations, pair);
    if (check.evidence) assert.deepEqual(check.endpoint, pair.httpsObserver.endpoint,
      'Signed pilot probe differs from the approved HTTPS endpoint');
  }
  return { ...check, supportGroup: path.owner?.id ?? null, ownerSource: path.ownerSource, ownershipIssue: path.ownershipIssue,
    currentOwnership: path.currentOwnership, path: path.path };
}

function verifyPilotHttpsLocation(locations, pair) {
  if (!pair.httpsObserver) return;
  const location = locations?.[pair.path]?.find(item => item.id === pair.observer);
  assert.deepEqual(location, { id: pair.observer, ...pair.httpsObserver },
    'Pilot evidence differs from the approved HTTPS observer and endpoint');
}

export function verifyPilotGraphEndpoints(graph, enrollment) {
  for (const pair of Object.values(enrollment.paths)) verifyPilotHttpsLocation(graph.requiredHttpsLocations, pair);
}

export function verifyPilotControlCheckpoint({ snapshot, at, checkpoint }, enrollment, orderOperation, failureOperation) {
  const { paths } = enrollment;
  const control = pilotPathCheck(snapshot, paths.control);
  assert.ok(control.status === 'healthy' && control.evidence && control.observedAt <= at &&
    (!control.outcome || control.outcome.observedAt <= at), 'Healthy control evidence is missing at ' + checkpoint);
  if (enrollment.controlOutcome) {
    assert.deepEqual(snapshot.requiredOutcomes?.[paths.control.path], enrollment.controlOutcome,
      'Signed control outcome requirement differs from the approved application outcome at ' + checkpoint);
    assert.ok(control.outcome?.evidence && control.outcome.status === 'passed',
      'Signed passing control application outcome is missing at ' + checkpoint);
    assert.notEqual(control.operationSha256, orderOperation, 'Use a distinct control operation from the pilot order');
    assert.notEqual(control.operationSha256, failureOperation,
      'Use a distinct control operation from the approved failure');
  }
  return { checkpoint, at, observedAt: control.observedAt, probeSha256: hash(control.evidence),
    ...(control.outcome?.evidence && { outcomeSha256: hash(control.outcome.evidence) }) };
}

export function pilotWorkflowRoute(snapshot, enrollment) {
  const route = Object.fromEntries(Object.entries(enrollment.paths).map(([role, pair]) => [role, pilotPathCheck(snapshot, pair).path]));
  assert.ok(route.ingress.from.id === 'entry:' + enrollment.workflow &&
    route.ingress.to.id === route.partner.from.id && route.ingress.to.id === route.control.from.id &&
    route.partner.to.id === route.internal.from.id, 'The approved pilot paths must connect ingress, partner, control, and order intake');
  return route;
}

export function verifyPilotConnectorPaths(route, enrollment, connectorReview, evidenceClass) {
  const connectorEntry = connectorReview && verifyPilotConnectorEntry(connectorReview, route.ingress, evidenceClass);
  const pathOwnership = connectorReview?.ciOwnership && Object.fromEntries(Object.entries(route).map(([role, path]) => {
    const ciId = path.to.ci?.id?.toLowerCase();
    const row = connectorReview.ciOwnership.find(item => item.id === ciId);
    assert.ok(row?.visible && row.ownerId && row.supportGroupId, 'ServiceNow ownership is missing for the approved ' + role + ' path');
    assert.equal(path.to.ci.owner?.id?.toLowerCase(), row.ownerId, 'Enrolled CI owner differs from ServiceNow for the ' + role + ' path');
    assert.equal(path.to.ci.support?.id?.toLowerCase(), row.supportGroupId, 'Enrolled CI support group differs from ServiceNow for the ' + role + ' path');
    return [role, { path: path.id, observer: enrollment.paths[role].observer, ciId, ownerId: row.ownerId, supportGroupId: row.supportGroupId }];
  }));
  const partnerRelationship = connectorReview?.partnerRelationship;
  if (partnerRelationship) {
    assert.ok(partnerRelationship.from === route.partner.from.ci?.id?.toLowerCase() &&
      partnerRelationship.to === route.partner.to.ci?.id?.toLowerCase(),
    'The approved ServiceNow relationship does not connect the enrolled partner CIs');
  }
  return { connectorEntry, pathOwnership, partnerRelationship };
}

function verifyCurrentPilotOwnership(current, expected, role) {
  assert.ok(current?.ciId && current.ownerId && current.supportGroupId,
    'Current ServiceNow ownership is unresolved for the ' + role + ' path');
  for (const field of ['ciId', 'ownerId', 'supportGroupId']) {
    assert.equal(current[field].toLowerCase(), expected[field], 'Current ServiceNow ownership differs for the ' + role + ' path (' + field + ')');
  }
}

export function verifyPilotCheckpointOwnership(snapshot, enrollment, pathOwnership, requireCurrentOwnership) {
  if (requireCurrentOwnership) assert.ok(pathOwnership, 'Current pilot ownership requires per-CI ServiceNow ownership records');
  if (!pathOwnership) return;
  for (const [role, pair] of Object.entries(enrollment.paths)) {
    const check = pilotPathCheck(snapshot, pair);
    const expected = pathOwnership[role];
    const { ci } = check.path.to;
    assert.equal(ci?.id?.toLowerCase(), expected.ciId, 'Pilot checkpoint changed the enrolled CI for the ' + role + ' path');
    assert.equal(ci.owner?.id?.toLowerCase(), expected.ownerId, 'Pilot checkpoint CI owner differs from ServiceNow for the ' + role + ' path');
    assert.ok(!check.ownershipIssue, 'Current ServiceNow ownership is unresolved for the ' + role + ' path (' + check.ownershipIssue + ')');
    assert.ok(ci.support?.id?.toLowerCase() === expected.supportGroupId && check.ownerSource === 'path' &&
      check.supportGroup?.toLowerCase() === expected.supportGroupId,
    'Pilot checkpoint routing differs from ServiceNow for the ' + role + ' path');
    if (requireCurrentOwnership || check.currentOwnership !== undefined) verifyCurrentPilotOwnership(check.currentOwnership, expected, role);
  }
}

const service = (graph, ref) => graph.nodes.find(item => item.kind === 'service' && item.ref === ref);

export function assertPilotDiscoveryContinuity(previous, current) {
  if (!previous || !current) return;
  assert.equal(current.configurationSha256, previous.configurationSha256,
    'Connector discovery configuration changed after the approved baseline');
  assert.ok(current.snapshotAt >= previous.snapshotAt, 'Connector discovery snapshot moved backwards during the pilot');
  if (current.snapshotAt === previous.snapshotAt) assert.equal(current.snapshotSha256, previous.snapshotSha256,
    'Connector discovery snapshot changed at an existing capture time');
}

function verifyPilotGraphRoute(graph, { route, enrollment, connectorReview, evidenceClass, pathOwnership, partnerRelationship,
  requireCurrentOwnership, requireDiscoveryCheckpoints }) {
  const { discoveryHealth } = graph;
  if (requireCurrentOwnership && discoveryHealth) assert.ok(currentDiscoveryCoverage(discoveryHealth),
    'Refresh unverified connector discovery before capturing current pilot ownership');
  let discovery;
  if (requireDiscoveryCheckpoints) {
    assert.ok(currentDiscoveryCoverage(discoveryHealth) && discoveryHealth.configurationSha256,
      'Pilot graph requires a signed current connector discovery checkpoint');
    discovery = { configurationSha256: discoveryHealth.configurationSha256, snapshotAt: discoveryHealth.snapshotAt,
      snapshotSha256: discoveryHealth.success.snapshotSha256, coverage: discoveryHealth.coverage };
  }
  verifyPilotGraphEndpoints(graph, enrollment);
  const origins = connectorReview?.connectorOriginSha256;
  if (requireDiscoveryCheckpoints) assert.ok(origins, 'Pilot discovery review requires both reviewed connector origins');
  if (evidenceClass === 'live-customer' || requireDiscoveryCheckpoints) assert.ok(graph.connectorOriginSha256,
    'The signed pilot graph is missing connector origin digests');
  const connectorOriginsMatched = Boolean(origins && graph.connectorOriginSha256);
  if (connectorOriginsMatched) assert.deepEqual(graph.connectorOriginSha256, origins,
    'Signed pilot graph connector origins differ from the reviewed preflights');
  assert.equal(graph.root, service(graph, route.ingress.from.id)?.id, 'The signed graph must start at the approved workflow entry');
  const edges = Object.fromEntries(Object.entries(route).map(([role, path]) => {
    const from = service(graph, path.from.id);
    const to = service(graph, path.to.id);
    const edge = graph.edges.find(item => item.from === from?.id && item.to === to?.id && item.relation === 'calls');
    assert.ok(edge, 'The signed graph is missing the approved ' + role + ' path');
    if (pathOwnership) {
      assert.equal(to.owner?.id?.toLowerCase(), pathOwnership[role].supportGroupId, 'Pilot graph routing differs from ServiceNow for the ' + role + ' path');
      if (requireCurrentOwnership || Object.hasOwn(to, 'currentOwnership')) verifyCurrentPilotOwnership(to.currentOwnership, pathOwnership[role], role);
    }
    return [role, edge];
  }));
  assert.equal(service(graph, route.partner.to.id).owner?.id, enrollment.supportGroup);
  if (partnerRelationship && !enrollment.manualDependency) {
    const { from, to, typeId } = partnerRelationship;
    const relationshipSha256 = hash({ from, to, typeId });
    assert.ok(edges.partner.sources.some(source => source.kind === 'cmdb' && source.relationshipSha256?.includes(relationshipSha256)),
      'The signed graph is missing ServiceNow provenance for the approved partner relationship');
  }
  return { edges, connectorOriginsMatched, discovery,
    declaration: edges.partner.sources.find(source => source.kind === 'manual' && source.status === 'declared' && source.reference) };
}

function reviewedPathSourceGaps(graph, details) {
  if (!details) return [];
  const approved = new Map(details);
  const sources = new Map(graph.sources.map(source => [source.id, source]));
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const gaps = [];
  for (const edge of graph.edges) {
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (edge.relation !== 'calls' || from?.kind !== 'service' || to?.kind !== 'service') continue;
    const path = hash({ from: from.ref, to: to.ref });
    const provenance = approved.get(path);
    if (!provenance) continue;
    for (const evidence of edge.sources) {
      const source = sources.get(evidence.name);
      if (!evidence.reference || source?.status !== 'current' || source.kind !== evidence.kind ||
        !['observed', 'declared'].includes(evidence.status) ||
        provenance.origins.some(origin => origin.id === source.id && origin.signer === source.signer)) continue;
      gaps.push({ node: to.id, edge: edge.id, path, source: 'workflow-path-review', status: 'unknown',
        reason: 'Current adapter source needs workflow review', from: from.ref, to: to.ref,
        adapter: source.id, signer: source.signer, supportGroup: to.owner ?? graph.owner ?? null,
        ownerSource: to.owner ? 'path' : graph.owner ? 'workflow-fallback' : null });
    }
  }
  return gaps;
}

function reviewPilotGraphPaths(graph, health, requireReviewedPaths) {
  const scope = graph.workflowPathReview;
  if (requireReviewedPaths) assert.ok(scope && health?.reviewedPathsSha256, 'Pilot requires signed workflow path review at each checkpoint');
  if (!scope) return null;
  if (health?.reviewedPathsSha256) {
    assert.equal(hash(scope.reviewed), health.reviewedPathsSha256, 'Graph path review differs from signed workflow enrollment');
    assert.deepEqual(scope.required, health.paths.map(item => item.path.id).sort(), 'Graph required paths differ from signed workflow health');
  }
  const details = graph.reviewedGraphPathStates?.map(({ path, status, ...definition }) => [path, definition]);
  assert.equal(details && hash(Object.fromEntries(details)), health?.reviewedGraphPathDetailsSha256,
    'Graph path provenance differs from signed workflow enrollment');
  const gaps = [...graphPathReviewGaps(graph), ...reviewedPathSourceGaps(graph, details)];
  const status = gaps.length ? 'hold' : health?.reviewedPathsSha256 ? 'reviewed' : 'unverified';
  return { status, graphRevision: graph.revision, at: graph.at, gaps };
}

function verifyPilotPathScopeContinuity(initial, current) {
  if (initial.reviewedPathsSha256) assert.equal(current.reviewedPathsSha256, initial.reviewedPathsSha256,
    'Reviewed paths changed after the signed pilot baseline');
  assert.equal(current.reviewedGraphPathDetailsSha256, initial.reviewedGraphPathDetailsSha256,
    'Reviewed dependency provenance changed after the signed pilot baseline');
}

export function assertReviewedPilotPaths(review) {
  assert.equal(review?.status, 'reviewed', 'Review discovered and hidden required paths before qualifying the pilot');
}

function reviewDependencyPaths(query, edges) {
  const matches = new Map(query.result.matches.map(match => [match.node.id, match]));
  const paths = Object.fromEntries(Object.entries(edges).map(([role, edge]) => {
    const match = matches.get(edge.to);
    assert.ok(match, 'The signed dependency query did not return the approved ' + role + ' service');
    return [role, { service: match.node.ref, confidence: match.confidence }];
  }));
  return { at: query.graph.at, graphRevision: query.graph.revision, paths };
}

export function verifyPilotBaselineGraph(query, initial, { enrollment, connectorReview, evidenceClass, coordinatorBuild, requireCurrentOwnership,
  requireReviewedPaths, requireDiscoveryCheckpoints, requireCoordinatorBuildContinuity }, deadline) {
  const { graph, input, result } = query;
  if (coordinatorBuild) assert.deepEqual(query.coordinatorBuild, coordinatorBuild, 'Baseline graph differs from the approved coordinator build');
  if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(query, initial, 'Baseline graph');
  for (const field of ['workflow', 'version', 'policy', 'maxAgeSeconds']) {
    assert.equal(graph[field], initial[field], 'Baseline graph differs from signed workflow health ' + field);
  }
  assert.equal(graph.monitoringSince, initial.since, 'Baseline graph belongs to another monitoring session');
  assert.ok(graph.at >= initial.at && (!deadline || graph.at <= deadline) && input.subject === graph.root &&
    input.direction === 'dependencies' && !graph.truncated && !result.truncated,
  'Supply a complete baseline dependency graph captured from the workflow entry before the pilot failure');
  for (const pair of Object.values(enrollment.paths)) {
    const check = pilotPathCheck(initial, pair);
    assert.ok(check.evidence && check.status === 'healthy' && Date.parse(graph.at) < Date.parse(check.observedAt) + initial.maxAgeSeconds * 1000,
      'Baseline graph requires current evidence for every approved observer');
  }
  const route = pilotWorkflowRoute(initial, enrollment);
  const ownership = verifyPilotConnectorPaths(route, enrollment, connectorReview, evidenceClass);
  verifyPilotCheckpointOwnership(initial, enrollment, ownership.pathOwnership, requireCurrentOwnership);
  const { edges, declaration, connectorOriginsMatched, discovery } = verifyPilotGraphRoute(graph,
    { route, enrollment, connectorReview, evidenceClass, requireCurrentOwnership, requireDiscoveryCheckpoints, ...ownership });
  if (enrollment.manualDependency) assert.ok(declaration && declaration.at <= initial.at,
    'Capture the approved partner declaration before the signed baseline');
  const pathReview = reviewPilotGraphPaths(graph, initial, requireReviewedPaths);
  if (requireReviewedPaths || pathReview?.status === 'hold') assertReviewedPilotPaths(pathReview);
  return { ...reviewDependencyPaths(query, edges), connectorOriginsMatched,
    ...(discovery && { discovery }), ...(pathReview && { pathReview }), ...(declaration && { declarationSha256: declaration.reference }) };
}

export function verifyPilotPendingGraph(query, initial, waiting, { enrollment, connectorReview, evidenceClass, requireCurrentOwnership,
  requireReviewedPaths, requireDiscoveryCheckpoints, requireCoordinatorBuildContinuity }, deadline) {
  const { graph, input, result } = query;
  if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(query, initial, 'Pending graph');
  for (const field of ['workflow', 'version', 'policy']) {
    assert.equal(graph[field], enrollment[field], 'Evidence belongs to another pilot workflow revision or policy');
  }
  assert.equal(graph.monitoringSince, initial.since, 'Pending graph belongs to another monitoring session');
  assert.equal(graph.maxAgeSeconds, initial.maxAgeSeconds, 'Pending graph uses a different observer freshness window');
  assert.ok(waiting.at <= graph.at && (!deadline || graph.at <= deadline) && input.subject === graph.root &&
    input.direction === 'dependencies' && !graph.truncated && !result.truncated,
  'Supply a complete dependency graph captured while the pilot order was awaiting acknowledgment');
  assert.equal(graph.traceCoverage?.status, 'unknown', 'The pending dependency graph is missing incomplete trace coverage');
  assert.ok(Date.parse(graph.traceCoverage.at) + graph.maxAgeSeconds * 1000 > Date.parse(graph.at),
    'The pending trace coverage observation is stale');
  const route = pilotWorkflowRoute(initial, enrollment);
  const ownership = verifyPilotConnectorPaths(route, enrollment, connectorReview, evidenceClass);
  verifyPilotCheckpointOwnership(waiting, enrollment, ownership.pathOwnership, requireCurrentOwnership);
  const { edges, declaration, connectorOriginsMatched, discovery } = verifyPilotGraphRoute(graph,
    { route, enrollment, connectorReview, evidenceClass, requireCurrentOwnership, requireDiscoveryCheckpoints, ...ownership });
  if (enrollment.manualDependency) assert.ok(declaration && declaration.at <= waiting.at,
    'The same signed partner declaration must cover the pending order and recovery');
  verifyPilotPathScopeContinuity(initial, waiting);
  const pathReview = reviewPilotGraphPaths(graph, waiting, requireReviewedPaths);
  return { dependencies: { ...reviewDependencyPaths(query, edges), ...(discovery && { discovery }),
    ...(pathReview && { pathReview }) }, connectorOriginsMatched,
    declarationSha256: declaration?.reference,
    traceCoverage: { ...graph.traceCoverage, graphAt: graph.at, freshnessSeconds: graph.maxAgeSeconds } };
}

function reviewInternalObserverGap(graph, edge, pair, recovery, closedAt, scope) {
  const closing = pilotPathCheck(recovery, pair);
  const lastCurrentUntil = Date.parse(closing.observedAt) + recovery.maxAgeSeconds * 1000;
  assert.ok(closing.status === 'healthy' && closing.trust === 'accepted' && closing.evidence &&
    closing.observedAt <= closedAt && lastCurrentUntil > Date.parse(closedAt),
  'Pilot recovery requires a fresh accepted check from the internal observer');
  assert.equal(graph.maxAgeSeconds, recovery.maxAgeSeconds, 'Graph freshness differs from the signed recovery checkpoint');
  assert.equal(graph.monitoringSince, recovery.since, 'Graph monitoring session differs from the signed recovery checkpoint');
  assert.ok(graph.gaps.some(gap => gap.node === edge.to && gap.source === 'workflow-probe' && (gap.vantage ?? null) === pair.observer),
    'The signed graph is missing the internal observer coverage gap');

  const probes = edge.sources.filter(source => source.kind === 'probe' && source.path === pair.path && source.vantage === pair.observer);
  assert.ok(probes.length <= 1, 'Pilot graph repeats the internal observer check');
  const source = probes[0];
  const evidence = { recoveryProbeSha256: hash(closing.evidence) };
  if (!source) {
    assert.ok(lastCurrentUntil <= Date.parse(graph.at), 'Pilot graph omitted a still-current internal observer check');
    return { ...pair, graphAt: graph.at, status: 'missing', ...evidence };
  }
  const { payload: last, signer } = openSignedEnvelope(graph.documents[source.reference], 'workflow-check', scope.trust.evidenceKeys);
  const location = recovery.requiredLocations?.[pair.path]?.find(item => item.id === pair.observer);
  if (location) assert.equal(signer, location.signer, 'Pilot graph uses a different internal observer key');
  assert.ok(last.observedAt >= closing.observedAt && last.observedAt <= graph.at, 'Pilot graph uses an out-of-order internal observation');
  if (last.observedAt === closing.observedAt) {
    assert.equal(source.reference, evidence.recoveryProbeSha256, 'Pilot graph replaced the internal recovery receipt');
  }
  assert.equal(source.status, 'unknown', 'Pilot graph claims a gap for a current accepted internal observer');
  const expiresAt = new Date(Date.parse(last.observedAt) + graph.maxAgeSeconds * 1000).toISOString();
  assert.ok(expiresAt <= graph.at || last.trust === 'unknown', 'Pilot graph shows a new internal trust failure');
  return { ...pair, graphAt: graph.at, status: expiresAt <= graph.at ? 'stale' : 'inconclusive',
    observedAt: last.observedAt, expiresAt, graphProbeSha256: source.reference, ...evidence };
}

function validateEnrollment(enrollment, scope) {
  requireShape(enrollment, ['schemaVersion', 'targetSha256', 'workflow', 'version', 'policy', 'supportGroup', 'outcome', 'paths',
    'manualDependency', ...(Object.hasOwn(enrollment, 'controlOutcome') ? ['controlOutcome'] : [])]);
  assert.ok([1, 2].includes(enrollment.schemaVersion), 'Unsupported pilot enrollment version');
  assert.equal(enrollment.targetSha256, scope.selected.targetSha256);
  for (const field of ['version', 'policy']) assert.match(enrollment[field], sha256);
  assert.match(enrollment.workflow, identifier);
  assert.ok(typeof enrollment.supportGroup === 'string' && enrollment.supportGroup.length > 0);
  assert.match(enrollment.outcome, identifier);
  assert.equal(typeof enrollment.manualDependency, 'boolean');
  const { paths } = enrollment;
  requireShape(paths, ['ingress', 'partner', 'control', 'internal']);
  const httpsLocations = {};
  for (const pair of Object.values(paths)) {
    requireShape(pair, ['path', 'observer', ...(Object.hasOwn(pair, 'httpsObserver') ? ['httpsObserver'] : [])]);
    assert.match(pair.path, sha256);
    if (pair.observer !== null) assert.match(pair.observer, identifier);
    if (Object.hasOwn(pair, 'httpsObserver')) {
      requireShape(pair.httpsObserver, ['signer', 'endpoint']);
      validateHttpsEndpointPin(pair.httpsObserver.endpoint);
      httpsLocations[pair.path] = [{ id: pair.observer, ...pair.httpsObserver }];
    }
  }
  assert.equal(new Set(Object.values(paths).map(pair => pair.path)).size, 4, 'Choose distinct pilot workflow paths');
  if (Object.keys(httpsLocations).length) {
    assert.equal(Object.keys(httpsLocations).length, 4, 'Approve HTTPS observers and endpoints for all four pilot paths');
    validateVantages(httpsLocations, Object.values(paths).map(({ path }) => ({ id: path })), scope.trust.evidenceKeys);
  }
  if (Object.hasOwn(enrollment, 'controlOutcome')) {
    validateOutcomeRequirements({ [paths.control.path]: enrollment.controlOutcome }, [{ id: paths.control.path }], scope.trust.evidenceKeys);
    assert.equal(enrollment.controlOutcome.provenance, 'application', 'The approved control outcome requires application provenance');
  }
}

export function openPilotEnrollment(document, scope) {
  const { signer, payload } = openSignedEnvelope(document, 'trust-pilot-enrollment', scope.trust.approvalKeys);
  requireShape(payload, ['schemaVersion', 'kind', 'enrollment', 'evidenceClass', 'workflowOwner', 'authorizationSha256', 'approvedAt',
    ...(Object.hasOwn(payload, 'preflightSha256') ? ['preflightSha256'] : []),
    ...(Object.hasOwn(payload, 'preflightNotBefore') ? ['preflightNotBefore'] : []),
    ...(Object.hasOwn(payload, 'partnerRelationship') ? ['partnerRelationship'] : []),
    ...(Object.hasOwn(payload, 'destinations') ? ['destinations'] : []),
    ...(Object.hasOwn(payload, 'responseOperators') ? ['responseOperators'] : []),
    ...(Object.hasOwn(payload, 'approvedOrder') ? ['approvedOrder'] : []),
    ...(Object.hasOwn(payload, 'coordinatorBuild') ? ['coordinatorBuild'] : []),
    ...(Object.hasOwn(payload, 'requireCoordinatorBuildContinuity') ? ['requireCoordinatorBuildContinuity'] : []),
    ...(Object.hasOwn(payload, 'requireImpactObserverContinuity') ? ['requireImpactObserverContinuity'] : []),
    ...(Object.hasOwn(payload, 'requireRecoveryCertificateContinuity') ? ['requireRecoveryCertificateContinuity'] : []),
    ...(Object.hasOwn(payload, 'requireCurrentOwnership') ? ['requireCurrentOwnership'] : []),
    ...(Object.hasOwn(payload, 'requireReviewedPaths') ? ['requireReviewedPaths'] : []),
    ...(Object.hasOwn(payload, 'requireDiscoveryCheckpoints') ? ['requireDiscoveryCheckpoints'] : []),
    ...(Object.hasOwn(payload, 'requireNoticeSequence') ? ['requireNoticeSequence'] : []),
    ...(Object.hasOwn(payload, 'requireIncidentWindowCheckpoints') ? ['requireIncidentWindowCheckpoints'] : []),
    ...(Object.hasOwn(payload, 'requireRoutingPreflight') ? ['requireRoutingPreflight'] : []),
    ...(Object.hasOwn(payload, 'requireOrderReceiptWindow') ? ['requireOrderReceiptWindow'] : []),
    ...(Object.hasOwn(payload, 'webhookRuntimeSource') ? ['webhookRuntimeSource'] : []),
    ...(Object.hasOwn(payload, 'replacesBaselineSha256') ? ['replacesBaselineSha256'] : [])]);
  if (Object.hasOwn(payload, 'replacesBaselineSha256')) {
    assert.match(payload.replacesBaselineSha256, sha256, 'Supply the digest of the previously approved baseline checkpoint');
  }
  if (Object.hasOwn(payload, 'requireCurrentOwnership')) assert.equal(payload.requireCurrentOwnership, true, 'Current ownership must be required when specified');
  if (Object.hasOwn(payload, 'requireReviewedPaths')) assert.equal(payload.requireReviewedPaths, true, 'Path review must be required when specified');
  if (Object.hasOwn(payload, 'requireDiscoveryCheckpoints')) assert.equal(payload.requireDiscoveryCheckpoints, true,
    'Connector discovery checkpoints must be required when specified');
  if (Object.hasOwn(payload, 'requireNoticeSequence')) assert.equal(payload.requireNoticeSequence, true, 'Notice sequencing must be required when specified');
  if (Object.hasOwn(payload, 'requireIncidentWindowCheckpoints')) assert.equal(payload.requireIncidentWindowCheckpoints, true,
    'Incident window checkpoints must be required when specified');
  if (Object.hasOwn(payload, 'requireRoutingPreflight')) assert.ok(payload.requireRoutingPreflight === true && payload.destinations,
    'Pilot routing preflight requires approved destinations');
  if (Object.hasOwn(payload, 'requireOrderReceiptWindow')) assert.ok(payload.requireOrderReceiptWindow === true && payload.approvedOrder,
    'Pilot receipt timing requires an approved order window');
  if (Object.hasOwn(payload, 'webhookRuntimeSource')) {
    assert.match(payload.webhookRuntimeSource, identifier, 'Name the approved webhook runtime source');
    assert.equal(payload.requireOrderReceiptWindow, true, 'Pilot webhook runtime requires the approved order receipt window');
  }
  if (Object.hasOwn(payload, 'requireRecoveryCertificateContinuity')) assert.equal(payload.requireRecoveryCertificateContinuity, true,
    'Recovery certificate continuity must be required when specified');
  if (Object.hasOwn(payload, 'requireImpactObserverContinuity')) assert.equal(payload.requireImpactObserverContinuity, true,
    'Impact observer continuity must be required when specified');
  if (Object.hasOwn(payload, 'requireCoordinatorBuildContinuity')) assert.equal(payload.requireCoordinatorBuildContinuity, true,
    'Coordinator build continuity must be required when specified');
  if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
  if (Object.hasOwn(payload, 'partnerRelationship')) {
    const { partnerRelationship } = payload;
    requireShape(partnerRelationship, ['from', 'to', 'typeId']);
    for (const id of Object.values(partnerRelationship)) assert.match(id, releaseId, 'Use lowercase ServiceNow sys IDs');
    assert.notEqual(partnerRelationship.from, partnerRelationship.to, 'The partner relationship requires distinct CIs');
  }
  if (Object.hasOwn(payload, 'approvedOrder')) {
    const { approvedOrder } = payload;
    const hasFailureOperation = Object.hasOwn(approvedOrder, 'failureOperationSha256');
    requireShape(approvedOrder, ['operationSha256', 'from', 'to', ...(hasFailureOperation ? ['failureOperationSha256'] : [])]);
    assert.match(approvedOrder.operationSha256, sha256, 'Supply the authorized opaque pilot operation reference');
    if (hasFailureOperation) {
      assert.match(approvedOrder.failureOperationSha256, sha256, 'Supply the authorized opaque failure operation reference');
      assert.notEqual(approvedOrder.failureOperationSha256, approvedOrder.operationSha256,
        'Use distinct operation references for the controlled failure and the order submission');
    }
    for (const timestamp of [approvedOrder.from, approvedOrder.to]) {
      const millis = Date.parse(timestamp);
      assert.ok(Number.isFinite(millis) && new Date(millis).toISOString() === timestamp, 'Supply the approved order window in UTC');
    }
    assert.ok(approvedOrder.from < approvedOrder.to && payload.approvedAt < approvedOrder.to, 'Invalid approved order window');
  }
  if (Object.hasOwn(payload, 'preflightSha256')) {
    requireShape(payload.preflightSha256, ['dynatrace', 'serviceNow']);
    for (const report of Object.values(payload.preflightSha256)) assert.match(report, sha256);
  }
  if (Object.hasOwn(payload, 'destinations')) {
    const { destinations } = payload;
    const hasBackup = Object.hasOwn(destinations ?? {}, 'backup');
    const hasHandoff = Object.hasOwn(destinations ?? {}, 'handoff');
    requireShape(destinations, ['primary', ...(hasBackup ? ['backup'] : []), ...(hasHandoff ? ['handoff'] : [])]);
    validateIncidentDestination(destinations.primary, scope);
    if (hasBackup) {
      validateIncidentDestination(destinations.backup, scope);
      assert.notEqual(destinations.primary.endpointSha256, destinations.backup.endpointSha256, 'Choose a separate backup endpoint');
    }
    if (hasHandoff) {
      const { handoff } = destinations;
      requireShape(handoff, ['group', 'destination']);
      assert.match(handoff.group, incidentSupportGroup, 'Choose an enrolled handoff support group');
      assert.notEqual(handoff.group, payload.enrollment?.supportGroup, 'Choose a different support group for the handoff');
      validateIncidentDestination(handoff.destination, scope);
      assert.ok(handoff.destination.receiptSigner, 'The handoff destination requires an independent receiver signature');
      assert.ok([destinations.primary, destinations.backup].filter(Boolean).every(destination =>
        destination.endpointSha256 !== handoff.destination.endpointSha256 && destination.route !== handoff.destination.route &&
        destination.receiptSigner !== handoff.destination.receiptSigner),
      'Choose a separate named handoff destination and signing key');
      assert.ok(payload.responseOperators?.length, 'Pilot handoff approval requires approved response operators');
    }
  }
  if (Object.hasOwn(payload, 'responseOperators')) {
    const { responseOperators } = payload;
    assert.ok(Array.isArray(responseOperators) && responseOperators.length &&
      responseOperators.every(operator => typeof operator === 'string' && identifier.test(operator)) &&
      new Set(responseOperators).size === responseOperators.length,
    'Supply distinct coordinator principal IDs for the approved pilot response operators');
  }
  validateEnrollment(payload.enrollment, scope);
  assert.equal(payload.enrollment.schemaVersion, 2, 'Signed enrollment requires the v2 pilot plan');
  assert.ok(['fixture', 'owned-staging', 'live-customer'].includes(payload.evidenceClass), 'Unknown pilot evidence class');
  if (payload.evidenceClass === 'live-customer') {
    assert.ok(payload.enrollment.controlOutcome, 'Live pilot enrollment requires an approved control application outcome');
    assert.ok(payload.partnerRelationship, 'Live pilot enrollment requires a reviewed ServiceNow partner relationship');
  }
  assert.ok(typeof payload.workflowOwner === 'string' && /^[^\x00-\x1f\x7f]{1,160}$/.test(payload.workflowOwner) &&
    payload.workflowOwner.trim() === payload.workflowOwner, 'Supply the accountable workflow owner reference');
  assert.match(payload.authorizationSha256, sha256, 'Supply the digest of the reviewed pilot authorization');
  const time = Date.parse(payload.approvedAt);
  assert.ok(Number.isFinite(time) && new Date(time).toISOString() === payload.approvedAt, 'Invalid pilot approval time');
  if (Object.hasOwn(payload, 'preflightNotBefore')) {
    const earliest = Date.parse(payload.preflightNotBefore);
    assert.ok(Number.isFinite(earliest) && new Date(earliest).toISOString() === payload.preflightNotBefore && earliest <= time,
      'The approved earliest connector capture must be a UTC time at or before approval');
  }
  return { ...payload, approver: signer };
}

export function approvePilotEnrollment(plan, key, scope, now = Date.now()) {
  requireShape(plan, ['enrollment', 'evidenceClass', 'workflowOwner', 'authorizationSha256',
    ...(Object.hasOwn(plan, 'preflightSha256') ? ['preflightSha256'] : []),
    ...(Object.hasOwn(plan, 'preflightNotBefore') ? ['preflightNotBefore'] : []),
    ...(Object.hasOwn(plan, 'partnerRelationship') ? ['partnerRelationship'] : []),
    ...(Object.hasOwn(plan, 'destinations') ? ['destinations'] : []),
    ...(Object.hasOwn(plan, 'responseOperators') ? ['responseOperators'] : []),
    ...(Object.hasOwn(plan, 'approvedOrder') ? ['approvedOrder'] : []),
    ...(Object.hasOwn(plan, 'coordinatorBuild') ? ['coordinatorBuild'] : []),
    ...(Object.hasOwn(plan, 'requireCoordinatorBuildContinuity') ? ['requireCoordinatorBuildContinuity'] : []),
    ...(Object.hasOwn(plan, 'requireImpactObserverContinuity') ? ['requireImpactObserverContinuity'] : []),
    ...(Object.hasOwn(plan, 'requireRecoveryCertificateContinuity') ? ['requireRecoveryCertificateContinuity'] : []),
    ...(Object.hasOwn(plan, 'requireCurrentOwnership') ? ['requireCurrentOwnership'] : []),
    ...(Object.hasOwn(plan, 'requireReviewedPaths') ? ['requireReviewedPaths'] : []),
    ...(Object.hasOwn(plan, 'requireDiscoveryCheckpoints') ? ['requireDiscoveryCheckpoints'] : []),
    ...(Object.hasOwn(plan, 'requireNoticeSequence') ? ['requireNoticeSequence'] : []),
    ...(Object.hasOwn(plan, 'requireIncidentWindowCheckpoints') ? ['requireIncidentWindowCheckpoints'] : []),
    ...(Object.hasOwn(plan, 'requireRoutingPreflight') ? ['requireRoutingPreflight'] : []),
    ...(Object.hasOwn(plan, 'requireOrderReceiptWindow') ? ['requireOrderReceiptWindow'] : []),
    ...(Object.hasOwn(plan, 'webhookRuntimeSource') ? ['webhookRuntimeSource'] : []),
    ...(Object.hasOwn(plan, 'replacesBaselineSha256') ? ['replacesBaselineSha256'] : [])]);
  if (Object.hasOwn(plan, 'requireRecoveryCertificateContinuity')) assert.equal(plan.requireRecoveryCertificateContinuity, true,
    'Recovery certificate continuity must be required when specified');
  if (Object.hasOwn(plan, 'requireImpactObserverContinuity')) assert.equal(plan.requireImpactObserverContinuity, true,
    'Impact observer continuity must be required when specified');
  if (Object.hasOwn(plan, 'requireCoordinatorBuildContinuity')) assert.equal(plan.requireCoordinatorBuildContinuity, true,
    'Coordinator build continuity must be required when specified');
  if (Object.hasOwn(plan, 'requireCurrentOwnership')) assert.equal(plan.requireCurrentOwnership, true, 'Current ownership must be required when specified');
  if (Object.hasOwn(plan, 'requireReviewedPaths')) assert.equal(plan.requireReviewedPaths, true, 'Path review must be required when specified');
  if (Object.hasOwn(plan, 'requireNoticeSequence')) assert.equal(plan.requireNoticeSequence, true, 'Notice sequencing must be required when specified');
  if (Object.hasOwn(plan, 'requireIncidentWindowCheckpoints')) assert.equal(plan.requireIncidentWindowCheckpoints, true,
    'Incident window checkpoints must be required when specified');
  if (Object.hasOwn(plan, 'requireRoutingPreflight')) assert.equal(plan.requireRoutingPreflight, true, 'Routing preflight must be required when specified');
  if (plan.evidenceClass === 'live-customer') {
    assert.ok(plan.approvedOrder, 'Live pilot enrollment requires an approved test order and window');
    assert.ok(plan.approvedOrder.failureOperationSha256, 'Live pilot enrollment requires an approved failure operation');
    assert.ok(Object.hasOwn(plan, 'responseOperators'), 'Live pilot approval requires approved response operators');
    assert.ok(plan.destinations, 'Live pilot approval requires approved notification destinations');
  }
  if (Object.hasOwn(plan, 'requireDiscoveryCheckpoints')) assert.equal(plan.requireDiscoveryCheckpoints, true,
    'Connector discovery checkpoints must be required when specified');
  if (Object.hasOwn(plan, 'requireOrderReceiptWindow')) assert.equal(plan.requireOrderReceiptWindow, true, 'Pilot receipt timing must be required when specified');
  const document = seal({ ...plan, ...(plan.evidenceClass === 'live-customer' && {
    requireCurrentOwnership: true, requireReviewedPaths: true, requireDiscoveryCheckpoints: true, requireOrderReceiptWindow: true,
    requireRoutingPreflight: true, requireNoticeSequence: true, requireIncidentWindowCheckpoints: true, requireCoordinatorBuildContinuity: true,
    requireImpactObserverContinuity: true, requireRecoveryCertificateContinuity: true,
  }),
    schemaVersion: 1, kind: 'trust-pilot-enrollment', approvedAt: new Date(now).toISOString() }, key);
  openPilotEnrollment(document, scope);
  return document;
}

function verifyAuthorizationDigest(authorizationSha256, authorization) {
  assert.ok(authorizationSha256, 'Authorization record verification requires a signed pilot enrollment');
  assert.ok(Buffer.byteLength(authorization) > 0, 'Supply a nonempty reviewed pilot authorization record');
  assert.equal(digest(authorization), authorizationSha256, 'The authorization record does not match the reviewed digest');
}

function verifyEnrollmentInputs(approval, authorization, preflights) {
  if (authorization !== undefined) verifyAuthorizationDigest(approval?.authorizationSha256, authorization);
  if (preflights === undefined) return;
  assert.ok(approval?.preflightSha256, 'The signed pilot enrollment does not bind connector preflights');
  assert.deepEqual({ dynatrace: hash(preflights.dynatrace), serviceNow: hash(preflights.serviceNow) }, approval.preflightSha256,
    'Connector reports differ from the signed pilot enrollment');
  const review = reviewPilotConnectors(preflights.dynatrace, preflights.serviceNow);
  const captures = review.captures ?? {};
  const complete = Boolean(captures.dynatrace && captures.serviceNow);
  if (approval.evidenceClass === 'live-customer' || approval.preflightNotBefore) {
    assert.ok(complete, 'The pilot requires recorded capture times for both connector preflights');
  }
  for (const [provider, { startedAt, completedAt }] of Object.entries(captures)) {
    assert.ok(completedAt <= approval.approvedAt, provider + ' connector preflight finished after pilot approval');
    assert.ok(!approval.preflightNotBefore || startedAt >= approval.preflightNotBefore,
      provider + ' connector preflight began before the approved capture time');
  }
  const approvedLink = approval.partnerRelationship;
  let partnerRelationship;
  if (approvedLink) {
    const [first, ...duplicates] = review.relationshipChecks.filter(({ from, to, typeId }) =>
      from === approvedLink.from && to === approvedLink.to && typeId === approvedLink.typeId);
    assert.ok(first && duplicates.length === 0, 'Supply exactly one preflight check for the approved ServiceNow partner relationship');
    assert.ok(first.status === 'observed' || approval.enrollment.manualDependency,
      'An unverified ServiceNow partner relationship requires an approved manual dependency');
    partnerRelationship = first;
  }
  return { ...review, ...(complete && { captureVerified: true }), ...(partnerRelationship && { partnerRelationship }),
    ...(approval.preflightNotBefore && { approvedCaptureNotBefore: approval.preflightNotBefore }) };
}

function assertConnectorReadiness(connectorReview) {
  assert.equal(connectorReview.ingressCorrelation, 'matched',
    `Pilot ingress correlation is ${connectorReview.ingressCorrelation}. Compare the Smartscape service with the entry CI.`);
  assert.ok(connectorReview.ownershipReady, 'Confirm the owner and support group on each scoped ServiceNow CI');
}

function assertLivePilotInputs(approval, authorization, connectorReview) {
  assert.ok(authorization !== undefined && connectorReview, 'Live pilot verification requires the reviewed authorization and both connector reports');
  assert.ok(approval.destinations, 'Live pilot verification requires approved notification destinations');
  assert.ok(connectorReview.ciOwnership, 'Live pilot enrollment requires per-CI ServiceNow ownership records');
  assert.ok(connectorReview.connectorOriginSha256, 'Live pilot enrollment requires both connector origins');
  assert.ok(approval.approvedOrder, 'Live pilot enrollment requires an approved test order and window');
  assert.ok(approval.approvedOrder.failureOperationSha256, 'Live pilot enrollment requires an approved failure operation');
}

export function verifyPilotEnrollment(document, authorization, preflights, scope, requireLive) {
  const approval = openPilotEnrollment(document, scope);
  if (requireLive) assert.equal(approval.evidenceClass, 'live-customer', 'Live pilot verification requires a signed live-customer enrollment');
  const connectorReview = verifyEnrollmentInputs(approval, authorization, preflights);
  if (approval.evidenceClass === 'live-customer') assertLivePilotInputs(approval, authorization, connectorReview);
  assertConnectorReadiness(connectorReview);
  const { approver, approvedAt, approvedOrder, authorizationSha256, coordinatorBuild, destinations, evidenceClass, enrollment,
    responseOperators, workflowOwner, requireCurrentOwnership, requireReviewedPaths, requireDiscoveryCheckpoints,
    requireNoticeSequence, requireRoutingPreflight, requireOrderReceiptWindow, requireIncidentWindowCheckpoints,
    requireCoordinatorBuildContinuity, requireRecoveryCertificateContinuity, webhookRuntimeSource, replacesBaselineSha256 } = approval;
  return { enrollmentVerified: true, evidenceClass, environment: scope.selected.environment, enrollment, workflowOwner,
    approver, approvedAt, authorizationSha256, enrollmentSha256: hash(document), connectorReview,
    ...(destinations && { approvedDestinations: destinations }), ...(approvedOrder && { approvedOrder }),
    ...(responseOperators && { approvedResponseOperators: responseOperators }),
    ...(requireCurrentOwnership && { requireCurrentOwnership }), ...(requireReviewedPaths && { requireReviewedPaths }),
    ...(requireNoticeSequence && { requireNoticeSequence }), ...(requireDiscoveryCheckpoints && { requireDiscoveryCheckpoints }),
    ...(requireRoutingPreflight && { requireRoutingPreflight }), ...(requireOrderReceiptWindow && { requireOrderReceiptWindow }),
    ...(requireIncidentWindowCheckpoints && { requireIncidentWindowCheckpoints }),
    ...(requireCoordinatorBuildContinuity && { requireCoordinatorBuildContinuity }),
    ...(requireRecoveryCertificateContinuity && { requireRecoveryCertificateContinuity }),
    ...(webhookRuntimeSource && { webhookRuntimeSource }),
    ...(coordinatorBuild && { coordinatorBuild }), ...(replacesBaselineSha256 && { replacesBaselineSha256 }) };
}

function matchesPilotDestination(receipt, expected, group) {
  return expected && receipt.group === group &&
    ['route', 'type', 'endpointSha256'].every(field => receipt[field] === expected[field]) &&
    (!expected.receiptSigner || (receipt.receiptSigner === expected.receiptSigner && receipt.receiverReceipt));
}

export function pilotDestinationReceipts(incident, destinations, group) {
  const matched = (kind, event) => {
    const delivery = incident.deliveries?.find(item => item.kind === kind);
    if (!delivery?.confirmedAt || !event.recipients.includes(group)) return [];
    return (delivery.acceptedDestinations ?? []).filter(receipt => {
      const expected = receipt.backup ? destinations.backup : destinations.primary;
      return matchesPilotDestination(receipt, expected, receipt.backup ? null : group);
    });
  };
  const result = { opening: matched('trust-incident-opened', incident.events[0]),
    recovery: matched('trust-incident-recovered', incident.events.at(-1)) };
  if (destinations.handoff) {
    const { destination, group: assignedGroup } = destinations.handoff;
    const recovery = incident.deliveries?.find(item => item.kind === 'trust-incident-recovered');
    result.handoffRecovery = (recovery?.acceptedDestinations ?? []).filter(receipt =>
      !receipt.backup && matchesPilotDestination(receipt, destination, assignedGroup));
  }
  return result;
}

function verifyPilotHandoff(metrics, handoff, approvedOperators) {
  if (!handoff) return null;
  const assignments = metrics.responseAssignments ?? [];
  assert.equal(assignments.length, 1, 'The pilot requires exactly one approved incident handoff');
  const [{ actor, at, group, fromGroups, notification }] = assignments;
  assert.ok(approvedOperators?.includes(actor), 'Pilot handoff was recorded by an unapproved operator');
  assert.equal(group.id, handoff.group, 'The incident was reassigned to a different support group than approved');
  const receipt = notification.acceptedDestinations.find(item =>
    !item.backup && matchesPilotDestination(item, handoff.destination, handoff.group));
  assert.ok(receipt, 'Wait for the approved assigned team to accept the incident handoff');
  return { actor, at, group, fromGroups, notificationId: notification.id, acceptedAt: receipt.acceptedAt,
    deliveryId: receipt.deliveryId, receiptSha256: hash(receipt) };
}

function verifyResponseOperators({ acknowledgedBy, mitigationRecordedBy }, approvedOperators) {
  if (!approvedOperators) return false;
  if (acknowledgedBy) assert.ok(approvedOperators.includes(acknowledgedBy), 'Pilot acknowledgment was recorded by an unapproved operator');
  if (mitigationRecordedBy) assert.ok(approvedOperators.includes(mitigationRecordedBy), 'Pilot mitigation was recorded by an unapproved operator');
  return Boolean(acknowledgedBy && mitigationRecordedBy);
}

function orderReceipt(window, label, observedAt, receivedAt, receiptSha256) {
  const inWindow = time => typeof time === 'string' && time >= window.from && time <= window.to;
  assert.ok(receiptSha256 && inWindow(observedAt) && inWindow(receivedAt), label + ' receipt is Unknown or outside the approved order window');
  return { observedAt, receivedAt, receiptSha256 };
}

export function verifyPilotOrderReceipts(window, check, phase, pendingAt) {
  const probe = orderReceipt(window, phase + ' probe', check.observedAt, check.probeReceivedAt, check.evidence && hash(check.evidence));
  if (phase === 'Opening') return { probe };
  const accepted = check.decisions?.find(decision => decision.purpose === 'operation' && decision.status === 'accepted');
  const verifier = orderReceipt(window, phase + ' verifier', accepted?.observedAt, accepted?.receivedAt, accepted?.evidence && hash(accepted.evidence));
  if (phase === 'Pending') return { probe, verifier };
  const outcome = check.outcome;
  const application = orderReceipt(window, 'Recovery application acknowledgment',
    outcome?.observedAt, outcome?.receivedAt, outcome?.evidence && hash(outcome.evidence));
  assert.ok(pendingAt <= application.receivedAt, 'The coordinator already had the application acknowledgment at the pending checkpoint');
  return { probe, verifier, application };
}

function verifyPilotWebhookReport(document, approval, { at, since, baseline }, scope, now) {
  const { enrollment, approvedOrder, webhookRuntimeSource, coordinatorBuild } = approval;
  const { path, observer } = enrollment.paths.partner;
  const replay = verifyTrustExport(document, 'trust-runtime-report', scope, new Map(), now);
  const { payload: report } = openSignedEnvelope(document, 'trust-runtime-report', [scope.coordinator]);
  for (const field of ['workflow', 'version', 'policy']) {
    assert.equal(report[field], enrollment[field], 'Pilot webhook runtime differs from the approved ' + field);
  }
  if (coordinatorBuild) assert.deepEqual(report.coordinatorBuild, coordinatorBuild, 'Pilot webhook runtime differs from the approved coordinator build');
  if (approval.requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(report, baseline, 'Pilot webhook runtime');
  assert.ok(report.since === since && at <= report.at && report.at <= approvedOrder.to && report.at <= new Date(now).toISOString(),
    'Pilot webhook runtime is outside the checkpoint monitoring session or order window');
  const source = report.sources.find(item => item.rule.source === webhookRuntimeSource);
  assert.ok(source?.rule.profile === 'webhook' && source.rule.path === path && source.rule.vantage === observer,
    'Pilot webhook runtime report is missing the approved source, path or observer');
  return { report, replay, source };
}

export function verifyPilotWebhookBaseline(document, approval, baseline, scope, now = Date.now()) {
  assert.ok(document, 'Supply the signed pilot webhook source baseline');
  const { report, source } = verifyPilotWebhookReport(document, approval, { at: baseline.at, since: baseline.since, baseline }, scope, now);
  const { source: id, path, vantage } = source.rule;
  return { at: report.at, source: id, path, observer: vantage, reportSha256: hash(document) };
}

export function verifyPilotWebhookCheckpoint(document, approval, { check, at, since, outcome, baseline }, scope, now = Date.now()) {
  const { enrollment, approvedOrder, webhookRuntimeSource } = approval;
  const { path, observer } = enrollment.paths.partner;
  assert.ok(document, 'Supply the signed ' + (outcome === 'missing' ? 'pending' : 'recovered') + ' pilot webhook runtime report');
  const { report, replay, source } = verifyPilotWebhookReport(document, approval, { at, since, baseline }, scope, now);
  const decision = check.decisions?.find(item => item.purpose === 'operation' && item.status === 'accepted');
  assert.ok(decision?.decision.profile === 'signed-webhook' && check.operationSha256 === approvedOrder.operationSha256,
    'Pilot webhook runtime requires the accepted verifier decision for the approved order');
  const event = source.recent.find(item => item.event.id === decision.decision.eventSha256 &&
    item.event.operationSha256 === approvedOrder.operationSha256);
  assert.ok(event?.result === 'passed' && event.event.algorithm === 'ed25519' && event.event.at === decision.observedAt,
    'Pilot webhook runtime is missing the signed event for the accepted verifier decision');
  const link = replay.operationLinks?.find(item => item.source === webhookRuntimeSource && item.path === path &&
    item.observer === observer && item.eventSha256 === event.event.id && item.operationSha256 === check.operationSha256);
  assert.ok(link && link.probeResult === 'passed' && link.verifierResult === 'accepted' && link.verifierPolicyStatus === 'accepted',
    'Pilot webhook runtime is missing verified probe and verifier correlation');
  assert.ok(link.probeReceiptSha256 === hash(check.evidence) && link.verifierReceiptSha256 === hash(decision.evidence) &&
    link.receivedAt?.probe === check.probeReceivedAt && link.receivedAt?.verifier === decision.receivedAt,
    'Pilot webhook runtime does not use the same signed probe and verifier receipts');
  assert.equal(link.outcomeResult, outcome, 'Pilot webhook runtime does not match the required application outcome');
  if (outcome === 'passed') {
    assert.ok(link.outcomeReceiptSha256 === hash(check.outcome.evidence) && link.receivedAt.outcome === check.outcome.receivedAt,
      'Pilot webhook runtime does not use the same signed application receipt');
  }
  const receipt = replay.runtimeEventReceipts?.find(item => item.source === webhookRuntimeSource &&
    item.path === path && item.observer === observer && item.eventSha256 === event.event.id);
  orderReceipt(approvedOrder, 'Pilot webhook runtime', receipt?.observedAt, receipt?.receivedAt, receipt?.receiptSha256);
  return { at: report.at, source: webhookRuntimeSource, operationSha256: check.operationSha256, outcome,
    receipt, reportSha256: hash(document) };
}

function openingOrderReceipts(window, check, metrics, partner) {
  const receipts = verifyPilotOrderReceipts(window, check, 'Opening');
  const preceding = metrics.openingTransportConfirmations?.find(proof => proof.path === partner.path && proof.observer === partner.observer);
  if (preceding) receipts.precedingProbe = orderReceipt(window, 'Preceding opening probe',
    preceding.priorObservedAt, preceding.priorReceivedAt, preceding.priorProbeSha256);
  return receipts;
}

export function verifyPilotPendingIncident(document,
  { initial, waiting, enrollment, approvedOrder, approvedDestinations, approvedResponseOperators, coordinatorBuild,
    connectorReview, evidenceClass, requireCurrentOwnership, requireNoticeSequence, requireOrderReceiptWindow, requireCoordinatorBuildContinuity }, scope,
  now = Date.now()) {
  const metrics = verifyIncidentMetrics(document, scope, now);
  if (requireNoticeSequence) assert.equal(metrics.noticeSequence?.firstRecorded, 1,
    'Pending pilot evidence requires a complete signed incident notice sequence');
  const { payload: incident } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
  const opening = incident.events[0];
  if (coordinatorBuild) assert.deepEqual(incident.coordinatorBuild, coordinatorBuild,
    'Pending incident differs from the approved coordinator build');
  if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(incident, initial, 'Pending incident');
  assert.ok(incident.id === waiting.incident?.id && waiting.incident.open && incident.workflow === enrollment.workflow &&
    initial.at <= opening.at && opening.at <= waiting.at && incident.at >= waiting.at && incident.events.at(-1).open,
  'The approved incident must remain open during pending capture');
  assert.ok(incident.checks.length === incident.events.length &&
    incident.checks.every(check => check?.since === initial.since && check.version === enrollment.version &&
    check.policy === enrollment.policy && check.maxAgeSeconds === initial.maxAgeSeconds),
  'Pending incident evidence differs from the approved monitoring session');
  const route = pilotWorkflowRoute(initial, enrollment);
  const { pathOwnership } = verifyPilotConnectorPaths(route, enrollment, connectorReview, evidenceClass);
  const pendingOperation = pilotPathCheck(waiting, enrollment.paths.partner).operationSha256;
  for (const [index, checkpoint] of incident.checks.entries()) {
    if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(checkpoint, initial, 'Pending incident checkpoint');
    verifyPilotCheckpointOwnership(checkpoint, enrollment, pathOwnership, requireCurrentOwnership);
    verifyPilotControlCheckpoint({ snapshot: checkpoint, at: incident.events[index].at,
      checkpoint: index === 0 ? 'incident-opened' : 'incident-updated' }, enrollment,
    pendingOperation, approvedOrder?.failureOperationSha256);
  }
  const { partner } = enrollment.paths;
  assert.ok(opening.findings.some(finding => finding.path === partner.path && (finding.vantage ?? null) === partner.observer &&
    finding.supportGroup?.id === enrollment.supportGroup && ['broken', 'policy-violation'].includes(finding.status)),
  'The opening incident must identify the approved partner failure and support group');
  if (approvedOrder) assert.ok(opening.at >= approvedOrder.from && incident.at <= approvedOrder.to,
    'Pending incident evidence is outside the approved order window');
  if (approvedOrder?.failureOperationSha256) {
    const failure = pilotPathCheck(incident.checks[0], partner);
    assert.ok(failure.evidence && failure.operationSha256 === approvedOrder.failureOperationSha256 &&
      failure.observedAt >= initial.at && failure.observedAt >= approvedOrder.from && failure.observedAt <= opening.at,
    'Opening probe refers to another approved failure or falls outside its approved window');
  }
  assertPilotIncidentResponse(metrics, { pending: true });
  const responseOperatorsVerified = verifyResponseOperators(metrics, approvedResponseOperators);
  const handoff = verifyPilotHandoff(metrics, approvedDestinations?.handoff, approvedResponseOperators);
  const openingReceipts = approvedDestinations && pilotDestinationReceipts(incident, approvedDestinations, enrollment.supportGroup).opening;
  if (approvedDestinations) assert.ok(openingReceipts.length, 'An approved destination must accept the opening notice before pending capture');
  const firstFailureAt = pilotFailureCutoff(incident, metrics, partner);
  const openingTiming = requireOrderReceiptWindow && openingOrderReceipts(approvedOrder, pilotPathCheck(incident.checks[0], partner), metrics, partner);
  return { incident, openingReceipts, firstFailureAt, response: {
    capturedAt: incident.at, acknowledgedAt: metrics.acknowledgedAt, acknowledgedBy: metrics.acknowledgedBy,
    mitigationRecordedAt: metrics.mitigationRecordedAt, mitigationRecordedBy: metrics.mitigationRecordedBy,
    ...(approvedResponseOperators && { responseOperatorsVerified }),
    ...(openingReceipts && { approvedOpening: measureApprovedNotice(opening, openingReceipts) }),
    ...(openingTiming && { openingOrderReceipts: openingTiming }),
    ...(handoff && { handoff }), ...(metrics.noticeSequence && { noticeSequence: metrics.noticeSequence }),
    evidenceSha256: metrics.evidenceSha256,
  } };
}

function pilotFailureCutoff(incident, metrics, partner) {
  const opening = incident.events[0];
  const affected = opening.affected?.find(item => item.path === partner.path && (item.vantage ?? null) === partner.observer);
  const confirmation = metrics.openingTransportConfirmations?.find(item => item.path === partner.path && item.observer === partner.observer);
  return [opening.at, affected?.since, pilotPathCheck(incident.checks[0], partner).observedAt, confirmation?.priorObservedAt]
    .filter(Boolean).sort()[0];
}

export function assertPilotApprovedDestinations(review) {
  assert.ok(review.approvedDestinations, 'Pilot review requires approved notification destinations');
  assert.ok(review.destinationDeliveries.opening.length, 'An approved destination must accept the opening notice');
  assert.ok(review.destinationDeliveries.recovery.length, 'An approved destination must accept the recovery notice');
  if (review.approvedDestinations.handoff) assert.ok(review.destinationDeliveries.handoffRecovery.length,
    'The approved assigned team must accept the recovery notice');
}

function measureApprovedNotice(event, receipts) {
  const measure = backup => {
    const receipt = receipts.find(item => item.backup === backup);
    return receipt ? {
      status: 'confirmed', acceptedAt: receipt.acceptedAt, elapsedMs: Date.parse(receipt.acceptedAt) - Date.parse(event.at),
      deliveryId: receipt.deliveryId,
    } : { status: 'unknown', acceptedAt: null, elapsedMs: null, deliveryId: null };
  };
  return { noticeAt: event.at, primary: measure(false), backup: measure(true) };
}

export function pilotBaselineWindowRange(baseline) {
  assert.ok(baseline.since < baseline.at, 'Capture baseline health after monitoring starts for the incident window check');
  return { from: new Date(Date.parse(baseline.at) - 1).toISOString(), to: baseline.at };
}

export function verifyPilotBaselineIncidentWindow(document, baseline, scope, { before, now = Date.now() } = {}) {
  const window = verifyTrustExport(document, incidentWindowKind, scope, new Map(), now);
  for (const field of ['workflow', 'version', 'policy']) {
    assert.equal(window[field], baseline[field], 'Baseline incident window differs from signed workflow health');
  }
  assert.equal(window.monitoringSince, baseline.since, 'Baseline incident window belongs to another monitoring session');
  assert.deepEqual(window.coordinatorBuild, baseline.coordinatorBuild, 'Baseline incident window differs from the signed coordinator build');
  assert.ok(window.includesCheckpoints && window.includesEarlierSessions,
    'Baseline incident window requires signed checkpoints and carry-in across monitoring sessions');
  const { from, to } = pilotBaselineWindowRange(baseline);
  assert.ok(window.from === from && window.to === to, 'Baseline incident window must end at the signed baseline health cutoff');
  assert.ok(Date.parse(window.at) < Date.parse(to) + baseline.maxAgeSeconds * 1000 && (!before || window.at <= before),
    'Capture the baseline incident window while health is fresh and before the opening failure');
  assert.ok(window.incidents.every(incident => incident.closedAt !== null), 'An incident was still open at the signed baseline cutoff');
  return { at: window.at, from, to, signedCheckpoints: true, includesEarlierSessions: true, evidenceSha256: hash(document) };
}

export function pilotRecoveryCertificate(check) {
  const reference = { path: check.path.id, observer: check.vantage ?? null, supportGroup: check.supportGroup,
    operationSha256: check.operationSha256 };
  if (check.trust !== 'accepted' || !check.evidence || !sha256.test(check.identitySha256 ?? '')) {
    return { ...reference, status: 'unknown' };
  }
  return { ...reference, status: 'observed', certificateSha256: check.identitySha256,
    probeSha256: hash(check.evidence), observedAt: check.observedAt, receivedAt: check.probeReceivedAt ?? null };
}

export function assertPilotRecoveryCertificate(recovery, certificateSha256) {
  assert.equal(recovery.status, 'observed', 'Impact qualification requires the certificate on the signed recovery probe for the acknowledged order');
  assert.equal(certificateSha256, recovery.certificateSha256,
    'Post-recovery CBOM certificate differs from the signed recovery probe for the acknowledged order');
}

export function reconcilePilotImpactObservers(graph, health, enrollment) {
  const receipts = graph.workflowEvidenceReceiptTimes;
  assert.ok(health.probeReceiptCutoff === true && receipts,
    'Reverse impact requires coordinator receipt coverage in the graph and post-recovery health');
  const calls = graph.edges.filter(edge => edge.relation === 'calls').flatMap(edge => edge.sources);
  const verifierLinks = graph.edges.filter(edge => edge.relation === 'verifies-with').flatMap(edge => edge.sources);
  const afterHealth = (source, label) => {
    const receivedAt = receipts[source.reference];
    assert.ok(receivedAt === null || source.at > health.at || receivedAt >= health.at,
      'A newer reverse-impact ' + label + ' was already available at the workflow health checkpoint');
  };

  return Object.fromEntries(Object.entries(enrollment.paths).map(([role, pair]) => {
    const check = pilotPathCheck(health, pair);
    const identity = { path: pair.path, observer: pair.observer, supportGroup: check.supportGroup };
    const [probe, ...extra] = calls.filter(source => source.kind === 'probe' &&
      source.path === pair.path && source.vantage === pair.observer);
    assert.ok(!extra.length, 'Reverse impact contains multiple signed probes for the approved ' + role + ' observer');
    if (!probe) {
      assert.ok(!check.evidence, 'Reverse impact omitted the signed health probe for the approved ' + role + ' observer');
      return [role, { ...identity, status: 'unknown', reason: 'probe-missing' }];
    }

    const probeReceivedAt = receipts[probe.reference];
    const sameProbe = check.evidence && probe.reference === hash(check.evidence);
    if (sameProbe) {
      assert.equal(probeReceivedAt, check.probeReceivedAt, 'Reverse impact and workflow health disagree on the ' + role + ' probe receipt time');
    } else {
      assert.ok(!check.evidence || probe.at > check.observedAt, 'Reverse impact replaced the signed ' + role + ' health probe with older or conflicting evidence');
      afterHealth(probe, role + ' probe');
    }

    const decisions = new Map(verifierLinks.filter(source => source.kind === 'verifier' && source.probe === probe.reference &&
      source.path === pair.path && source.vantage === pair.observer).map(source => [source.reference, source]));
    assert.ok(decisions.size <= 1, 'Reverse impact contains multiple verifier decisions for the approved ' + role + ' observer');
    const decision = decisions.values().next().value;
    const healthDecision = sameProbe && check.decisions?.find(item => item.purpose === 'operation' && item.evidence);
    if (healthDecision) assert.ok(decision, 'Reverse impact omitted the signed health verifier decision for the approved ' + role + ' observer');
    if (decision && sameProbe) {
      if (healthDecision && decision.reference === hash(healthDecision.evidence)) {
        assert.equal(receipts[decision.reference], healthDecision.receivedAt,
          'Reverse impact and workflow health disagree on the ' + role + ' verifier receipt time');
      } else {
        assert.ok(!healthDecision || decision.at >= healthDecision.observedAt,
          'Reverse impact replaced the signed ' + role + ' verifier decision with older evidence');
        afterHealth(decision, role + ' verifier decision');
      }
    }
    let reason;
    if (probeReceivedAt === null) reason = 'probe-receipt-unknown';
    else if (Date.parse(probe.at) + graph.maxAgeSeconds * 1000 <= Date.parse(graph.at)) reason = 'probe-stale';
    else if (probe.status === 'unknown') reason = 'trust-unverified';
    return [role, { ...identity, status: probe.status, probeSha256: probe.reference, probeReceivedAt,
      ...(reason && { reason }),
      ...(decision && { verifierSha256: decision.reference, verifierReceivedAt: receipts[decision.reference],
        verifierStatus: decision.status }) }];
  }));
}

export function verifyPilotReview(plan, {
  baseline, baselineGraph, pending, pendingIncident, recovery, graph: dependencyGraph, pendingGraph, authorization, preflights,
  cbomEvidence, cbomImports, consumerImpact, incidentWindow, baselineIncidentWindow, baselineRouting, baselineWebhookRuntime,
  pendingWebhookRuntime, recoveredWebhookRuntime,
}, scope, now = Date.now(), { requireRecoveryCertificateContinuity: reviewerRequiresRecoveryCertificate = false } = {}) {
  if (reviewerRequiresRecoveryCertificate) assert.ok(cbomEvidence && consumerImpact,
    'An independent recovery certificate requirement needs scoped CBOM and reverse impact evidence');
  const approval = plan && Object.hasOwn(plan, 'protected') ? openPilotEnrollment(plan, scope) : null;
  const enrollment = approval ? approval.enrollment : plan;
  if (!approval) validateEnrollment(enrollment, scope);
  const connectorReview = verifyEnrollmentInputs(approval, authorization, preflights);
  const live = approval?.evidenceClass === 'live-customer';
  const requireCurrentOwnership = approval?.requireCurrentOwnership;
  const requireReviewedPaths = approval?.requireReviewedPaths;
  const requireDiscoveryCheckpoints = approval?.requireDiscoveryCheckpoints;
  const requireCoordinatorBuildContinuity = approval?.requireCoordinatorBuildContinuity;
  const requireImpactObserverContinuity = approval?.requireImpactObserverContinuity;
  const requireRecoveryCertificateContinuity = reviewerRequiresRecoveryCertificate || approval?.requireRecoveryCertificateContinuity;
  if (live) {
    assertLivePilotInputs(approval, authorization, connectorReview);
    assertConnectorReadiness(connectorReview);
    assert.ok(incidentWindow, 'Live pilot verification requires the signed incident window');
  }
  if (approval?.requireIncidentWindowCheckpoints) assert.ok(incidentWindow, 'Pilot qualification requires the signed incident window');
  if (requireDiscoveryCheckpoints) assert.ok(baselineGraph, live ? 'Live pilot verification requires the signed baseline dependency graph' :
    'Pilot discovery review requires the signed baseline dependency graph');
  if (approval?.requireRoutingPreflight) assert.ok(baselineRouting, 'Supply the signed pilot routing preflight');
  assert.equal(Boolean(pendingGraph), enrollment.schemaVersion === 2, 'Pilot enrollment v2 requires a pending dependency graph');
  const { paths } = enrollment;
  const signed = (document, kind) => {
    verifyTrustExport(document, kind, scope, new Map(), now);
    return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  };
  function verifyScope(snapshot) {
    for (const field of ['workflow', 'version', 'policy']) {
      assert.equal(snapshot[field], enrollment[field], 'Evidence belongs to another pilot workflow revision or policy');
    }
  }

  const initial = signed(baseline, 'workflow-health');
  function verifyBuild(checkpoint) {
    if (approval?.coordinatorBuild) {
      assert.deepEqual(checkpoint?.coordinatorBuild, approval.coordinatorBuild, 'Signed workflow checkpoint differs from the approved coordinator build');
    }
    if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(checkpoint, initial, 'Signed workflow checkpoint');
  }
  const verifiedExportBuilds = [];
  function verifyExportBuild(kind, document) {
    if (approval?.coordinatorBuild && (live || Object.hasOwn(document, 'coordinatorBuild'))) {
      assert.deepEqual(document.coordinatorBuild, approval.coordinatorBuild, kind + ' differs from the approved coordinator build');
      verifiedExportBuilds.push(kind);
    }
    if (requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(document, initial, kind);
  }
  if (approval) assert.ok(approval.approvedAt <= initial.at, 'Pilot approval must precede the signed baseline');
  const waiting = signed(pending, 'workflow-health');
  let cbomImportSources;
  let expectedGraphImports;
  if (cbomImports !== undefined) {
    const importPaths = new Map(initial.paths.map(({ path }) => [path.id, path]));
    cbomImportSources = importCbomDeclarations(cbomImports, new Set(importPaths.keys()));
    assert.ok(cbomImportSources.length && cbomEvidence, 'Supply the selected CycloneDX sources with signed workflow CBOM evidence');
    for (const health of [initial, waiting]) {
      assert.deepEqual(health.cbomDeclarations, cbomImportSources, 'CycloneDX selection differs from signed workflow health');
    }
    expectedGraphImports = cbomImportSources.map(declaration => {
      const path = importPaths.get(declaration.path);
      return { ...declaration, fromRef: path.from.id, toRef: path.to.id };
    });
  }
  const verifyGraphCbomImports = graph => {
    if (expectedGraphImports) assert.deepEqual(graph.cbomImports?.declarations, expectedGraphImports,
      'CycloneDX selection differs from the signed workflow graph');
  };
  const incidentMetrics = verifyIncidentMetrics(recovery, scope, now);
  assert.ok(incidentMetrics.verifiedRecoveryAt, 'Pilot incident is missing verified recovery');
  const incident = openSignedEnvelope(recovery, 'trust-incident', [scope.coordinator]).payload;
  assert.equal(incident.workflow, enrollment.workflow);
  const opening = incident.events[0];
  const closure = incident.events.at(-1);
  assert.ok(incident.checks.length === incident.events.length && incident.events.every((_, index) => incident.checks[index]),
    'Pilot incident requires signed evidence for every recorded checkpoint');
  const firstCheck = incident.checks[0];
  const finalCheck = incident.checks.at(-1);
  const route = pilotWorkflowRoute(initial, enrollment);
  const { connectorEntry, pathOwnership, partnerRelationship } = verifyPilotConnectorPaths(
    route, enrollment, connectorReview, approval?.evidenceClass);
  const checkpoints = [
    { snapshot: initial, at: initial.at, checkpoint: 'baseline' },
    { snapshot: waiting, at: waiting.at, checkpoint: 'order-pending' },
    ...incident.events.map((event, index) => ({ snapshot: incident.checks[index], at: event.at,
      checkpoint: !event.open ? 'incident-recovered' : index === 0 ? 'incident-opened' : 'incident-updated' })),
  ].sort((left, right) => left.at.localeCompare(right.at));
  const hasProbeTiming = checkpoints.some(({ snapshot }) => snapshot.probeReceiptCutoff);
  const probeTimingVerified = hasProbeTiming && checkpoints.every(({ snapshot }) =>
    snapshot.probeReceiptCutoff === true && snapshot.paths.flatMap(pathChecks).every(check => !check.evidence || typeof check.probeReceivedAt === 'string'));
  if (live && hasProbeTiming) assert.ok(probeTimingVerified, 'A live pilot checkpoint uses a probe with unknown receipt timing');
  const partial = pilotPathCheck(waiting, paths.partner);
  function verifyControlCheckpoint({ snapshot, at, checkpoint }) {
    verifyBuild(snapshot);
    assert.equal(snapshot.since, initial.since, 'Pilot checkpoints belong to different monitoring sessions');
    assert.equal(snapshot.maxAgeSeconds, initial.maxAgeSeconds, 'Pilot checkpoints use different observation freshness windows');
    verifyScope({ ...snapshot, workflow: snapshot.workflow ?? incident.workflow });
    verifyPilotCheckpointOwnership(snapshot, enrollment, pathOwnership, requireCurrentOwnership);
    return verifyPilotControlCheckpoint({ snapshot, at, checkpoint }, enrollment, partial.operationSha256,
      approval?.approvedOrder?.failureOperationSha256);
  }
  const controlCheckpoints = checkpoints.map(verifyControlCheckpoint);
  assert.ok(incident.events.every(event => !event.affected?.some(item => item.path === paths.control.path &&
    (item.vantage ?? null) === paths.control.observer)), 'The control observer entered the incident recovery scope');
  verifyExportBuild('incident', incident);
  assert.ok(initial.at <= opening.at && opening.at <= waiting.at && waiting.at <= closure.at, 'Pilot snapshots are out of order');
  let reviewedIncidentWindow;
  if (incidentWindow) {
    const window = verifyTrustExport(incidentWindow, incidentWindowKind, scope, new Map(), now);
    verifyExportBuild('incident-window', window);
    verifyScope(window);
    assert.equal(window.monitoringSince, initial.since, 'Pilot incident window belongs to another monitoring session');
    assert.equal(window.from, initial.at, 'Pilot incident window must start at the baseline capture');
    assert.equal(window.to, closure.at, 'Pilot incident window must end at the signed recovery');
    assert.deepEqual(window.incidents.map(({ id, openedAt, closedAt }) => ({ id, openedAt, closedAt })),
      [{ id: incident.id, openedAt: opening.at, closedAt: closure.at }],
      'Pilot window must contain exactly the approved incident and its verified recovery');
    if (approval?.requireIncidentWindowCheckpoints) assert.ok(window.includesCheckpoints && window.includesEarlierSessions,
      'Pilot incident window must include signed checkpoints and carry-in across monitoring sessions');
    if (window.includesCheckpoints) verifyIncidentWindowCheckpoints(window.incidents[0], incident);
    reviewedIncidentWindow = { from: window.from, to: window.to, at: window.at, recordedIncidents: window.incidents.length,
      ...(window.includesCheckpoints && { checkpointsVerified: true }),
      ...(window.includesEarlierSessions && { includesEarlierSessions: true }), evidenceSha256: hash(incidentWindow) };
  }
  assert.ok(!initial.incident?.open);
  assert.deepEqual(waiting.incident, { id: incident.id, open: true });
  assert.equal(initial.state, 'healthy', 'Pilot baseline requires a healthy workflow with fresh evidence');
  assert.ok(opening.findings.some(finding => finding.path === paths.partner.path &&
    (finding.vantage ?? null) === paths.partner.observer && finding.supportGroup?.id === enrollment.supportGroup &&
    ['broken', 'policy-violation'].includes(finding.status)), 'The incident did not record the partner failure and assigned support group');
  const affectedPartner = opening.affected?.find(pair => pair.path === paths.partner.path && (pair.vantage ?? null) === paths.partner.observer);
  assert.ok(affectedPartner, 'The partner observer is missing from the incident recovery scope');

  const recovered = pilotPathCheck(finalCheck, paths.partner);
  const recoveryCertificate = requireRecoveryCertificateContinuity && pilotRecoveryCertificate(recovered);
  assert.equal(partial.supportGroup, enrollment.supportGroup);
  assert.equal(recovered.supportGroup, enrollment.supportGroup);
  assert.equal(partial.trust, 'accepted');
  assert.equal(partial.outcome?.status, 'missing', 'Expected restored transport while the order acknowledgment was missing');
  const accepted = partial.decisions?.find(decision => decision.purpose === 'operation' && decision.status === 'accepted');
  assert.ok(partial.evidence && accepted?.evidence,
    'Partial recovery is missing an accepted verifier observation');
  assert.ok(partial.observedAt >= opening.at && partial.observedAt <= waiting.at &&
    Date.parse(partial.observedAt) + waiting.maxAgeSeconds * 1000 > Date.parse(waiting.at),
  'The pending transport observation must be current and fall between incident opening and the pending checkpoint');
  assert.ok(accepted.observedAt >= opening.at && accepted.observedAt <= waiting.at,
    'The accepted verifier observation must fall between incident opening and the pending checkpoint');
  assert.match(partial.operationSha256, sha256);
  assert.equal(recovered.operationSha256, partial.operationSha256, 'Recovered order differs from the pending order');
  assert.deepEqual(waiting.requiredDecisions?.[paths.partner.path], finalCheck.requiredDecisions?.[paths.partner.path],
    'The pending and recovered order use different verifier requirements');
  assert.deepEqual(waiting.requiredOutcomes?.[paths.partner.path], finalCheck.requiredOutcomes?.[paths.partner.path],
    'The pending and recovered order use different application acknowledgment requirements');
  assert.equal(finalCheck.requiredOutcomes?.[paths.partner.path]?.provenance, 'application');
  assert.equal(recovered.outcome?.assertion, enrollment.outcome);
  assert.equal(recovered.outcome?.status, 'passed');
  assert.ok(recovered.outcome.evidence, 'The recovered order is missing its signed application acknowledgment');
  assert.ok(recovered.outcome.observedAt >= waiting.at && recovered.outcome.observedAt <= closure.at,
    'The order acknowledgment is outside the recovery interval');
  const approvedOrder = approval?.approvedOrder;
  let openingFailure;
  let orderReceiptWindow;
  if (approvedOrder) {
    assert.equal(partial.operationSha256, approvedOrder.operationSha256, 'Pilot evidence belongs to another approved order');
    assert.ok([affectedPartner.since, opening.at, partial.observedAt, accepted.observedAt, recovered.outcome.observedAt]
      .every(time => time >= approvedOrder.from && time <= approvedOrder.to),
    'Partner order evidence is outside the approved order window');
    if (approvedOrder.failureOperationSha256) {
      const failure = pilotPathCheck(firstCheck, paths.partner);
      assert.ok(failure.evidence && failure.operationSha256 === approvedOrder.failureOperationSha256,
        'The incident-opening probe refers to a different failure operation');
      assert.ok(failure.observedAt >= initial.at && failure.observedAt >= approvedOrder.from &&
        failure.observedAt <= opening.at && failure.observedAt <= approvedOrder.to,
        'The incident-opening probe is outside the approved failure interval');
      const transportConfirmation = incidentMetrics.openingTransportConfirmations?.find(proof =>
        proof.path === paths.partner.path && proof.observer === paths.partner.observer);
      if (transportConfirmation) {
        assert.ok(transportConfirmation.priorObservedAt >= initial.at && transportConfirmation.priorObservedAt >= approvedOrder.from,
          'The preceding transport failure is outside the approved failure interval');
        if (live) assert.ok(transportConfirmation.receiptTimingVerified, 'Live pilot transport confirmation requires known probe receipt times');
      }
      openingFailure = { path: paths.partner.path, observer: paths.partner.observer, operationSha256: failure.operationSha256,
        observedAt: failure.observedAt, probeSha256: hash(failure.evidence), ...(transportConfirmation && { transportConfirmation }) };
    }
    if (approval.requireOrderReceiptWindow) {
      orderReceiptWindow = {
        opening: openingOrderReceipts(approvedOrder, pilotPathCheck(firstCheck, paths.partner), incidentMetrics, paths.partner),
        pending: verifyPilotOrderReceipts(approvedOrder, partial, 'Pending'),
        recovery: verifyPilotOrderReceipts(approvedOrder, recovered, 'Recovery', waiting.at),
      };
    }
  }

  const recoveryExport = signed(dependencyGraph, 'trust-graph-impact');
  verifyExportBuild('recovery-dependencies', recoveryExport);
  const { graph, input, result: recoveryResult } = recoveryExport;
  verifyScope(graph);
  verifyGraphCbomImports(graph);
  assert.ok(graph.at >= closure.at && input.subject === graph.root && input.direction === 'dependencies' && !recoveryResult.truncated,
    'Supply a complete post-recovery dependency graph from the workflow entry');
  const evidenceClass = approval?.evidenceClass;
  const verifyGraphRoute = value => verifyPilotGraphRoute(value,
    { route, enrollment, connectorReview, evidenceClass, pathOwnership, partnerRelationship, requireCurrentOwnership, requireDiscoveryCheckpoints });
  const { edges, declaration: manual, connectorOriginsMatched: recoveryOriginsMatched, discovery: recoveryDiscovery } = verifyGraphRoute(graph);
  const recoveryPathReview = reviewPilotGraphPaths(graph, initial, requireReviewedPaths);
  const dependencyQueries = { recovery: { ...reviewDependencyPaths(recoveryExport, edges),
    ...(recoveryDiscovery && { discovery: recoveryDiscovery }), ...(recoveryPathReview && { pathReview: recoveryPathReview }) } };
  if (enrollment.manualDependency) assert.ok(manual, 'Missing signed operator declaration for the partner dependency');
  if (partnerRelationship && enrollment.manualDependency) assert.ok(manual.at <= initial.at,
    'Declare the partner relationship before the signed baseline');
  const failureCutoff = pilotFailureCutoff(incident, incidentMetrics, paths.partner);
  const routingPreflight = baselineRouting && verifyPilotRoutingPreflight(baselineRouting, approval, hash(plan), scope, initial, failureCutoff);
  const reviewedBaselineWindow = baselineIncidentWindow &&
    verifyPilotBaselineIncidentWindow(baselineIncidentWindow, initial, scope, { before: failureCutoff, now });
  if (routingPreflight) assertPilotRoutingReady(routingPreflight);
  if (baselineGraph) {
    const baselineExport = signed(baselineGraph, 'trust-graph-impact');
    verifyExportBuild('baseline-dependencies', baselineExport);
    verifyGraphCbomImports(baselineExport.graph);
    const firstFailureAt = [affectedPartner.since, opening.at, openingFailure?.observedAt,
      openingFailure?.transportConfirmation?.priorObservedAt].filter(Boolean).sort()[0];
    const baselineDependencies = verifyPilotBaselineGraph(baselineExport, initial,
      { enrollment, connectorReview, evidenceClass, coordinatorBuild: approval?.coordinatorBuild, requireCurrentOwnership,
        requireReviewedPaths, requireDiscoveryCheckpoints },
      firstFailureAt);
    if (enrollment.manualDependency) assert.equal(baselineDependencies.declarationSha256, manual.reference,
      'The same signed partner declaration must cover the baseline and recovery');
    dependencyQueries.baseline = baselineDependencies;
    assertPilotDiscoveryContinuity(baselineDependencies.discovery, recoveryDiscovery);
  }
  const internalObserverGap = reviewInternalObserverGap(graph, edges.internal, paths.internal, finalCheck, closure.at, scope);

  let pendingTraceCoverage;
  let pendingOriginsMatched = false;
  if (pendingGraph) {
    const pendingExport = signed(pendingGraph, 'trust-graph-impact');
    verifyExportBuild('pending-dependencies', pendingExport);
    const { graph: during } = pendingExport;
    verifyGraphCbomImports(during);
    const { dependencies, connectorOriginsMatched, declarationSha256, traceCoverage } = verifyPilotPendingGraph(
      pendingExport, initial, waiting, { enrollment, connectorReview, evidenceClass, requireCurrentOwnership,
        requireReviewedPaths, requireDiscoveryCheckpoints }, recovered.outcome.observedAt);
    assert.ok(during.at < closure.at && during.root === graph.root,
      'Supply a complete dependency graph captured while the pilot order was awaiting acknowledgment');
    dependencyQueries.pending = dependencies;
    assertPilotDiscoveryContinuity(dependencyQueries.baseline?.discovery, dependencies.discovery);
    assertPilotDiscoveryContinuity(dependencies.discovery, recoveryDiscovery);
    pendingOriginsMatched = connectorOriginsMatched;
    if (enrollment.manualDependency) assert.equal(declarationSha256, manual.reference,
      'The same signed partner declaration must cover the pending order and recovery');
    pendingTraceCoverage = traceCoverage;
  }

  let cbomCoverage;
  let postRecoveryHealth;
  let partnerHealthCheck;
  let postRecoveryControl;
  if (cbomEvidence) {
    cbomCoverage = Object.hasOwn(cbomEvidence, 'kind') ? verifyWorkflowCbomEvidence(cbomEvidence, scope, now) :
      verifyCbomCoverage(cbomEvidence.inventory, cbomEvidence.health, scope, now);
    if (live) assert.ok(cbomCoverage.workflowScoped, 'Live pilot review requires a workflow-scoped CBOM');
    if (recoveryCertificate) assert.ok(cbomCoverage.workflowScoped && cbomCoverage.workflowHealthBound,
      'Recovery certificate comparison requires a signed CBOM bound to post-recovery workflow health');
    verifyExportBuild('cbom', openSignedEnvelope(cbomEvidence.inventory, 'trust-cbom', [scope.coordinator]).payload);
    verifyScope({ workflow: cbomCoverage.workflow, version: cbomCoverage.workflowRevision, policy: cbomCoverage.policy });
    assert.ok(cbomCoverage.healthAt >= closure.at, 'Pilot CBOM requires signed workflow health captured at or after recovery');
    const health = openSignedEnvelope(cbomEvidence.health, 'workflow-health', [scope.coordinator]).payload;
    assert.equal(health.since, initial.since, 'Post-recovery CBOM belongs to another monitoring session');
    verifyBuild(health);
    postRecoveryHealth = health;
    if (cbomImportSources) {
      assert.ok(cbomCoverage.workflowScoped && cbomCoverage.workflowHealthBound,
        'CycloneDX source review requires the signed, bound workflow CBOM');
      assert.deepEqual(health.cbomDeclarations, cbomImportSources, 'CycloneDX selection differs from post-recovery workflow health');
    }
    verifyPilotPathScopeContinuity(initial, health);
    postRecoveryControl = verifyControlCheckpoint({ snapshot: health, at: health.at, checkpoint: 'post-recovery-cbom' });
    partnerHealthCheck = pilotPathCheck(health, paths.partner);
    if (recoveryCertificate) {
      const partner = cbomCoverage.pairs.find(pair => pair.path === paths.partner.path && pair.observer === paths.partner.observer);
      assertPilotRecoveryCertificate(recoveryCertificate, partner?.certificateSha256);
    }
    const internal = pilotPathCheck(health, paths.internal);
    assert.equal(internal.evidence ? hash(internal.evidence) : undefined, internalObserverGap.graphProbeSha256,
      'Post-recovery health and the graph use different internal observer evidence');
    if (internal.evidence && graph.workflowEvidenceReceiptTimes && Object.hasOwn(internal, 'probeReceivedAt')) {
      assert.equal(graph.workflowEvidenceReceiptTimes[hash(internal.evidence)], internal.probeReceivedAt,
        'Post-recovery health and the graph disagree on the internal probe receipt time');
    }
    assert.equal(internal.status, 'unverified', 'Post-recovery health does not confirm the internal observer gap');
    if (internalObserverGap.status === 'stale') {
      assert.ok(internalObserverGap.expiresAt <= health.at, 'The internal observer was still current at the health checkpoint');
    }
    internalObserverGap.healthAt = health.at;
  }

  let certificateImpact;
  let impactPathReview;
  let impactOriginsMatched = true;
  if (consumerImpact) {
    assert.ok(cbomCoverage, 'Pilot consumer impact requires verified CBOM coverage');
    const verifiedImpact = verifyTrustExport(consumerImpact, 'trust-graph-impact', scope, new Map(), now);
    const impactExport = openSignedEnvelope(consumerImpact, 'trust-graph-impact', [scope.coordinator]).payload;
    verifyExportBuild('certificate-impact', impactExport);
    const { graph: impactGraph, input, result } = impactExport;
    verifyScope(impactGraph);
    verifyGraphCbomImports(impactGraph);
    assert.ok(input.direction === 'consumers' && result.rootAffected, 'Supply a reverse impact query that reaches the pilot workflow');
    assert.equal(impactGraph.monitoringSince, graph.monitoringSince, 'Reverse impact belongs to another monitoring session');
    verifyPilotGraphEndpoints(impactGraph, enrollment);
    assert.equal(impactGraph.maxAgeSeconds, graph.maxAgeSeconds, 'Reverse impact uses a different observer freshness window');
    const impactRoute = verifyGraphRoute(impactGraph);
    assertPilotDiscoveryContinuity(dependencyQueries.pending?.discovery ?? dependencyQueries.baseline?.discovery, impactRoute.discovery);
    const impactFirst = impactGraph.at < graph.at ||
      impactGraph.at === graph.at && impactRoute.discovery?.snapshotAt < recoveryDiscovery?.snapshotAt;
    if (impactFirst) assertPilotDiscoveryContinuity(impactRoute.discovery, recoveryDiscovery);
    else assertPilotDiscoveryContinuity(recoveryDiscovery, impactRoute.discovery);
    impactPathReview = reviewPilotGraphPaths(impactGraph, initial, requireReviewedPaths);
    impactOriginsMatched = impactRoute.connectorOriginsMatched;
    if (partnerRelationship && enrollment.manualDependency) assert.equal(impactRoute.declaration?.reference, manual.reference,
      'The reverse impact graph must retain the signed partner declaration');
    const healthAt = Date.parse(cbomCoverage.healthAt);
    const graphAt = Date.parse(impactGraph.at);
    assert.ok(graphAt >= healthAt && graphAt < healthAt + cbomCoverage.freshnessSeconds * 1000,
      'Capture consumer impact within the post-recovery health freshness window');
    const partnerPair = cbomCoverage.pairs.find(pair => pair.path === paths.partner.path && pair.observer === paths.partner.observer);
    const partner = service(impactGraph, route.partner.to.id);
    const partnerMatch = result.matches.find(match => match.node.id === partner.id);
    const certificateEdge = impactGraph.edges.find(edge => edge.from === partner.id && edge.to === result.subject.id &&
      edge.relation === 'authenticates-with');
    assert.ok(result.subject.kind === 'certificate' && result.subject.ref === partnerPair?.certificateSha256 &&
      partnerMatch?.confidence === 'confirmed' && partnerMatch.owner.id === enrollment.supportGroup && partnerHealthCheck.evidence,
    'Query the certificate observed on the affected partner path and observer');
    const { signer: partnerSigner } = openSignedEnvelope(partnerHealthCheck.evidence, 'workflow-check', scope.trust.evidenceKeys);
    const partnerProbe = certificateEdge?.sources.find(source => {
      if (source.kind !== 'probe' || source.status !== 'observed' || source.path !== paths.partner.path ||
        source.vantage !== paths.partner.observer || source.at < partnerHealthCheck.observedAt || source.at > impactGraph.at) return false;
      if (source.at === partnerHealthCheck.observedAt) return source.reference === hash(partnerHealthCheck.evidence);
      return openSignedEnvelope(impactGraph.documents[source.reference], 'workflow-check', scope.trust.evidenceKeys).signer === partnerSigner;
    });
    assert.ok(partnerProbe, 'Reverse impact requires the post-recovery partner probe or a newer check from the same observer');
    const probeReceivedAt = impactGraph.workflowEvidenceReceiptTimes?.[partnerProbe.reference];
    if (probeReceivedAt !== undefined && Object.hasOwn(partnerHealthCheck, 'probeReceivedAt')) {
      if (partnerProbe.reference === hash(partnerHealthCheck.evidence)) {
        assert.equal(probeReceivedAt, partnerHealthCheck.probeReceivedAt, 'Reverse impact and workflow health disagree on the partner probe receipt time');
      } else {
        // A probe can arrive in the same millisecond after the coordinator signs workflow health.
        assert.ok(partnerProbe.at > cbomCoverage.healthAt || probeReceivedAt >= cbomCoverage.healthAt,
          'A newer reverse-impact probe was already available at the workflow health checkpoint');
      }
    }
    const observers = requireImpactObserverContinuity && reconcilePilotImpactObservers(impactGraph, postRecoveryHealth, enrollment);
    certificateImpact = { at: impactGraph.at, graphRevision: impactGraph.revision, path: paths.partner.path,
      ...(observers && { observers }), ...(recoveryCertificate && { recoveryCertificateVerified: true }),
      observer: paths.partner.observer, certificateSha256: result.subject.ref, action: input.action,
      probeSha256: partnerProbe.reference, ...(probeReceivedAt !== undefined && { probeReceivedAt }),
      ...(impactRoute.discovery && { discovery: impactRoute.discovery }),
      ...(verifiedImpact.tlsCertificateRoles && { tlsCertificateRoles: verifiedImpact.tlsCertificateRoles }),
      ...(verifiedImpact.tlsCertificateCoverageGaps && { tlsCertificateCoverageGaps: verifiedImpact.tlsCertificateCoverageGaps }),
      matches: result.matches, alternatives: result.alternatives, gaps: result.gaps, truncated: impactGraph.truncated || result.truncated };
  }

  const destinationDeliveries = approval?.destinations && pilotDestinationReceipts(incident, approval.destinations, enrollment.supportGroup);
  const responseOperatorsVerified = verifyResponseOperators(incidentMetrics, approval?.responseOperators);
  const handoff = verifyPilotHandoff(incidentMetrics, approval?.destinations?.handoff, approval?.responseOperators);
  if (handoff) assert.ok(pendingIncident, 'An approved handoff requires a signed pending incident checkpoint');
  let pendingResponse;
  if (pendingIncident) {
    const { incident: stillOpen, openingReceipts, response } = verifyPilotPendingIncident(pendingIncident,
      { initial, waiting, enrollment, approvedOrder, approvedDestinations: approval?.destinations,
        approvedResponseOperators: approval?.responseOperators, coordinatorBuild: approval?.coordinatorBuild, connectorReview,
        evidenceClass, requireCurrentOwnership, requireNoticeSequence: approval?.requireNoticeSequence,
        requireOrderReceiptWindow: approval?.requireOrderReceiptWindow, requireCoordinatorBuildContinuity }, scope, now);
    assert.ok(stillOpen.at <= recovered.outcome.observedAt && stillOpen.at <= closure.at,
      'Capture the pending incident response before the order acknowledgment and recovery');
    if (orderReceiptWindow) assert.ok(stillOpen.at <= orderReceiptWindow.recovery.application.receivedAt,
      'The coordinator recorded the acknowledgment before the pending incident response');
    verifyRetainedIncidentResponse(stillOpen, incident);
    if (handoff) assert.deepEqual(response.handoff, handoff, 'Recovery changed the signed pending handoff acceptance');
    if (openingReceipts) {
      const retained = new Set(destinationDeliveries.opening.map(hash));
      assert.ok(openingReceipts.every(receipt => retained.has(hash(receipt))), 'Recovery omitted a signed opening delivery receipt');
    }
    verifyExportBuild('pending-incident', stillOpen);
    pendingResponse = response;
  }
  let webhookRuntime;
  if (approval?.webhookRuntimeSource) {
    const pendingProof = verifyPilotWebhookCheckpoint(pendingWebhookRuntime, approval,
      { check: partial, at: waiting.at, since: initial.since, outcome: 'missing', baseline: initial }, scope, now);
    const recoveryProof = verifyPilotWebhookCheckpoint(recoveredWebhookRuntime, approval,
      { check: recovered, at: closure.at, since: initial.since, outcome: 'passed', baseline: initial }, scope, now);
    assert.ok(pendingProof.at <= orderReceiptWindow.recovery.application.receivedAt && pendingProof.at < closure.at,
      'Capture the pending webhook runtime before the order acknowledgment and recovery');
    assert.deepEqual(pendingProof.receipt, recoveryProof.receipt, 'Pending and recovered reports disagree on the retained pilot webhook batch receipt');
    const baselineProof = baselineWebhookRuntime !== undefined && verifyPilotWebhookBaseline(baselineWebhookRuntime, approval, initial, scope, now);
    if (baselineProof) assert.ok(baselineProof.at <= pilotFailureCutoff(incident, incidentMetrics, paths.partner),
      'Capture the webhook source baseline before the opening failure');
    webhookRuntime = { ...(baselineProof && { baseline: baselineProof }), pending: pendingProof, recovered: recoveryProof };
  } else {
    assert.ok(baselineWebhookRuntime === undefined && !pendingWebhookRuntime && !recoveredWebhookRuntime, 'Pilot webhook runtime requires an approved source');
  }
  const pendingNoticeSequence = pendingResponse?.noticeSequence;
  const recoveredNoticeSequence = incidentMetrics.noticeSequence;
  const verifiedNoticeSequence = pendingNoticeSequence?.firstRecorded === 1 && recoveredNoticeSequence?.firstRecorded === 1 &&
    recoveredNoticeSequence.lastRecorded === closure.noticeSequence &&
    pendingNoticeSequence.lastRecorded < recoveredNoticeSequence.lastRecorded;
  if (approval?.requireNoticeSequence) assert.ok(verifiedNoticeSequence,
    'Pilot evidence requires complete signed notice sequences through pending response and recovery');
  const pathStages = {
    baseline: dependencyQueries.baseline?.pathReview, pending: dependencyQueries.pending?.pathReview,
    recovery: dependencyQueries.recovery.pathReview, ...(consumerImpact && { certificateImpact: impactPathReview }),
  };
  const suppliedPathReviews = Object.fromEntries(Object.entries(pathStages).filter(([, stage]) => stage));
  const stages = Object.values(pathStages);
  const pathReviewStatus = stages.some(stage => stage?.status === 'hold') ? 'hold' :
    stages.every(stage => stage?.status === 'reviewed') ? 'reviewed' : 'unverified';
  const review = { targetSha256: enrollment.targetSha256, environment: scope.selected.environment, workflow: enrollment.workflow,
    ...(Object.keys(suppliedPathReviews).length && { pathReview: {
      status: pathReviewStatus, required: Boolean(requireReviewedPaths), stages: suppliedPathReviews,
    } }),
    evidenceClass: approval?.evidenceClass ?? null,
    ...(approval && paths.partner.httpsObserver && { httpsEndpointsVerified: true }),
    ...(destinationDeliveries && { approvedDestinations: approval.destinations, destinationDeliveries, approvedRouting: {
      opening: measureApprovedNotice(opening, destinationDeliveries.opening),
      recovery: measureApprovedNotice(closure, destinationDeliveries.recovery),
      ...(handoff && { handoff, handoffRecovery: measureApprovedNotice(closure, destinationDeliveries.handoffRecovery).primary }),
    } }),
    ...(approval && { workflowOwner: approval.workflowOwner, authorizationSha256: approval.authorizationSha256,
      approvedAt: approval.approvedAt, approver: approval.approver, responseOperatorsVerified }),
    ...(approval?.responseOperators && { approvedResponseOperators: approval.responseOperators }),
    ...(approvedOrder && { approvedOrder, approvedOrderVerified: true }),
    ...(orderReceiptWindow && { orderReceiptWindow }),
    ...(webhookRuntime && { webhookRuntime }),
    ...(openingFailure && { openingFailure }),
    ...(approval?.coordinatorBuild && { coordinatorBuild: approval.coordinatorBuild, coordinatorBuildVerified: true }),
    ...(requireCoordinatorBuildContinuity && { coordinatorBuildContinuity: initial.coordinatorBuild ?
      { status: 'verified', baseline: initial.coordinatorBuild } : { status: 'unknown' } }),
    ...(verifiedExportBuilds.length && { verifiedExportBuilds: verifiedExportBuilds.sort() }),
    ...(authorization !== undefined && { authorizationRecordVerified: true }),
    ...(approval?.preflightSha256 && { preflightSha256: approval.preflightSha256, connectorPreflightsVerified: Boolean(connectorReview) }),
    ...(connectorReview && { connectorReview: { ...connectorReview, ...connectorEntry } }),
    ...(partnerRelationship && { partnerRelationship: { ...partnerRelationship,
      provenance: enrollment.manualDependency ? 'signed-manual' : 'servicenow',
      ...(enrollment.manualDependency && { declarationSha256: manual.reference }) } }),
    ...(recoveryOriginsMatched && pendingOriginsMatched && impactOriginsMatched &&
      (!baselineGraph || dependencyQueries.baseline.connectorOriginsMatched) && { connectorOriginsVerified: true }),
    ...(baselineGraph && { baselineGraphVerified: true }),
    ...(routingPreflight && { routingPreflight }),
    ...(pendingResponse && { pendingResponseVerified: true, pendingResponse }),
    ...(verifiedNoticeSequence && { noticeSequenceVerified: true, noticeSequence: {
      opening: 1, pendingThrough: pendingNoticeSequence.lastRecorded, recovery: recoveredNoticeSequence.lastRecorded,
    } }),
    ...(pathOwnership && { pathOwnership }),
    ...(requireCurrentOwnership && { currentOwnershipVerified: true }),
    version: enrollment.version, policy: enrollment.policy, supportGroup: enrollment.supportGroup, incident: incident.id,
    pendingOrder: { operationSha256: partial.operationSha256, checkpointAt: waiting.at,
      transport: { observedAt: partial.observedAt, probeSha256: hash(partial.evidence) },
      verifier: { observedAt: accepted.observedAt, decisionSha256: hash(accepted.evidence) }, acknowledgment: 'missing' },
    orderAcknowledgedAt: recovered.outcome.observedAt, orderAcknowledgmentSha256: hash(recovered.outcome.evidence),
    ...(recoveryCertificate && { recoveryCertificate }),
    recoveryVerifiedAt: closure.at, manualDependencyRecorded: Boolean(manual),
    ...(hasProbeTiming && { probeTimingVerified }),
    internalObserverGap,
    dependencyQueries,
    controlCoverage: { ...paths.control, checkpoints: controlCheckpoints,
      ...(postRecoveryControl && { postRecovery: postRecoveryControl }),
      ...(approval && enrollment.controlOutcome && { approvedOutcome: enrollment.controlOutcome, applicationOutcomeVerified: true }) },
    baselineCoverage: measureWorkflowCoverage(initial, initial.at),
    pendingCoverage: measureWorkflowCoverage(waiting, waiting.at),
    incidentMetrics, ...(reviewedIncidentWindow && { incidentWindow: reviewedIncidentWindow }),
    ...(reviewedBaselineWindow && { baselineIncidentWindow: reviewedBaselineWindow }),
    ...(cbomCoverage && { cbomCoverage }),
    ...(cbomImportSources && { cbomImportSources }),
    ...(certificateImpact && { certificateImpact }),
    ...(pendingTraceCoverage && { pendingTraceCoverage }),
    evidenceSha256: { baseline: hash(baseline), pending: hash(pending), recovery: hash(recovery), graph: hash(dependencyGraph),
      ...(baselineGraph && { baselineGraph: hash(baselineGraph) }),
      ...(pendingIncident && { pendingIncident: hash(pendingIncident) }),
      ...(pendingGraph && { pendingGraph: hash(pendingGraph) }), ...(reviewedIncidentWindow && { incidentWindow: hash(incidentWindow) }),
      ...(routingPreflight && { baselineRouting: routingPreflight.receiptSha256 }),
      ...(reviewedBaselineWindow && { baselineIncidentWindow: reviewedBaselineWindow.evidenceSha256 }),
      ...(approval && { enrollment: hash(plan) }),
      ...(cbomCoverage && { cbomInventory: hash(cbomEvidence.inventory), cbomHealth: hash(cbomEvidence.health) }),
      ...(cbomImportSources && { cbomImports: hash(cbomImports) }),
      ...(certificateImpact && { consumerImpact: hash(consumerImpact) }) } };
  if (live) assertPilotIncidentResponse(review.incidentMetrics);
  if (live || handoff) assertPilotApprovedDestinations(review);
  return review;
}

function assertLivePilotCheckpoints(review) {
  assert.equal(review.baselineGraphVerified, true, 'Live pilot verification requires the signed baseline dependency graph');
  assert.equal(review.pendingResponseVerified, true, 'Live pilot verification requires the signed pending incident response');
}

export function assertPilotWebhookRuntime(review) {
  assert.ok(review.webhookRuntime, 'Pilot review requires verified webhook runtime');
  assert.ok(review.webhookRuntime.baseline, 'Pilot review requires the signed webhook source baseline');
}

export function assertPilotCbomImports(review) {
  assert.ok(review.cbomImportSources?.length, 'Pilot review requires the original CycloneDX import sources and selections');
}

export function assertPilotIncidentWindowCheckpoints(review) {
  assert.ok(review.incidentWindow?.checkpointsVerified && review.incidentWindow.includesEarlierSessions,
    'Pilot review requires verified incident window checkpoints and carry-in across monitoring sessions');
}

export function assertPilotRoutingPreflight(review) {
  assert.equal(review.routingPreflight?.status, 'matched', 'Pilot review requires a verified baseline routing preflight');
}

export function verifyPilotReviewBundle(bundle, scope, requireLive = false, now = Date.now(), requirements) {
  requireShape(bundle, ['schemaVersion', 'kind', 'enrollment', 'authorization', 'preflights', 'evidence']);
  assert.equal(bundle.schemaVersion, 1, 'Unsupported pilot review bundle version');
  assert.equal(bundle.kind, 'trust-pilot-review-bundle');
  const { enrollment, authorization, preflights, evidence } = bundle;
  assert.ok(typeof authorization === 'string' && /^[A-Za-z0-9_-]+$/.test(authorization), 'Supply the reviewed pilot authorization bytes');
  const authorizationBytes = Buffer.from(authorization, 'base64url');
  assert.equal(authorizationBytes.toString('base64url'), authorization, 'Invalid pilot authorization encoding');
  requireShape(preflights, ['dynatrace', 'serviceNow']);
  const requiredEvidence = ['baseline', 'pending', 'recovery', 'graph', 'pendingGraph', 'cbomEvidence', 'consumerImpact'];
  assert.ok(preflights.dynatrace && preflights.serviceNow && requiredEvidence.every(field => evidence?.[field]) &&
    evidence.cbomEvidence.inventory && evidence.cbomEvidence.health,
  'Pilot bundle requires both preflights, all snapshots, scoped CBOM, and reverse impact evidence');
  requireShape(evidence, [...requiredEvidence, ...['incidentWindow', 'baselineIncidentWindow', 'baselineGraph', 'pendingIncident', 'baselineRouting', 'baselineWebhookRuntime',
    'pendingWebhookRuntime', 'recoveredWebhookRuntime', 'cbomImports'].filter(field => Object.hasOwn(evidence, field))]);
  if (Object.hasOwn(evidence, 'baselineGraph')) assert.ok(evidence.baselineGraph, 'Supply the signed baseline dependency graph');
  if (Object.hasOwn(evidence, 'pendingIncident')) assert.ok(evidence.pendingIncident, 'Supply the signed pending incident response');
  if (Object.hasOwn(evidence, 'baselineRouting')) assert.ok(evidence.baselineRouting, 'Supply the signed pilot routing preflight');
  if (Object.hasOwn(evidence, 'baselineIncidentWindow')) assert.ok(evidence.baselineIncidentWindow, 'Supply the signed baseline incident window');
  if (!Object.hasOwn(evidence.cbomEvidence, 'kind')) requireShape(evidence.cbomEvidence, ['inventory', 'health']);
  verifyPilotEnrollment(enrollment, authorizationBytes, preflights, scope, requireLive);
  const review = verifyPilotReview(enrollment, { ...evidence, preflights, authorization: authorizationBytes }, scope, now, requirements);
  if (review.evidenceClass === 'live-customer') assertLivePilotCheckpoints(review);
  if (requireLive && review.pathReview?.required) assertReviewedPilotPaths(review.pathReview);
  assertPilotIncidentResponse(review.incidentMetrics);
  if (review.approvedDestinations) assertPilotApprovedDestinations(review);
  assert.ok(review.certificateImpact && !review.certificateImpact.truncated, 'Supply a complete reverse certificate impact query');
  return { ...review, completeBundleVerified: true, bundleSha256: hash(bundle) };
}

export function createPilotReviewBundle(enrollment, { authorization, preflights, ...evidence }, scope, requireLive = false, now = Date.now()) {
  assert.ok(authorization !== undefined && preflights, 'Supply the authorization and both connector preflights');
  const bundle = { schemaVersion: 1, kind: 'trust-pilot-review-bundle', enrollment,
    authorization: Buffer.from(authorization).toString('base64url'), preflights, evidence };
  const review = verifyPilotReviewBundle(bundle, scope, false, now);
  if (requireLive) assert.equal(review.evidenceClass, 'live-customer', 'Live pilot verification requires a signed live-customer enrollment');
  return bundle;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const { positionals: args, values } = parseArgs({ allowPositionals: true, options: {
      authorization: { type: 'string' }, dynatrace: { type: 'string' }, servicenow: { type: 'string' },
      'require-live-evidence': { type: 'boolean' }, 'require-reviewed-paths': { type: 'boolean' }, cbom: { type: 'string' }, 'cbom-health': { type: 'string' },
      'cbom-evidence': { type: 'string' }, 'cbom-imports': { type: 'string' }, 'require-cbom-imports': { type: 'boolean' },
      'baseline-graph': { type: 'string' }, 'require-baseline-graph': { type: 'boolean' },
      'pending-incident': { type: 'string' }, 'require-pending-response': { type: 'boolean' }, 'source-commit': { type: 'string' },
      'baseline-routing': { type: 'string' }, 'require-routing-preflight': { type: 'boolean' },
      'baseline-webhook-runtime': { type: 'string' }, 'pending-webhook-runtime': { type: 'string' }, 'recovered-webhook-runtime': { type: 'string' },
      'require-notice-sequence': { type: 'boolean' }, 'require-webhook-runtime': { type: 'boolean' },
      'consumer-impact': { type: 'string' }, 'incident-window': { type: 'string' }, 'require-incident-response': { type: 'boolean' },
      'require-incident-window-checkpoints': { type: 'boolean' }, 'baseline-incident-window': { type: 'string' },
      'require-recovery-certificate': { type: 'boolean' },
    } });
    const { dynatrace: dynatraceFile, servicenow: serviceNowFile } = values;
    assert.equal(dynatraceFile !== undefined, serviceNowFile !== undefined, 'Supply both --dynatrace and --servicenow reports');
    const preflights = dynatraceFile === undefined ? undefined :
      { dynatrace: read(dynatraceFile), serviceNow: read(serviceNowFile) };
    const requireLive = values['require-live-evidence'];
    const requireReviewedPaths = values['require-reviewed-paths'];
    const requireBaselineGraph = values['require-baseline-graph'];
    const requirePendingResponse = values['require-pending-response'];
    const requireNoticeSequence = values['require-notice-sequence'];
    const requireIncidentWindowCheckpoints = values['require-incident-window-checkpoints'];
    const requireRecoveryCertificateContinuity = values['require-recovery-certificate'];
    const requireRoutingPreflight = values['require-routing-preflight'];
    const requireWebhookRuntime = values['require-webhook-runtime'];
    const requireCbomImports = values['require-cbom-imports'];
    const sourceCommit = values['source-commit'];
    const baselineGraphFile = values['baseline-graph'];
    const pendingIncidentFile = values['pending-incident'];
    const baselineRoutingFile = values['baseline-routing'];
    const baselineIncidentWindowFile = values['baseline-incident-window'];
    const baselineWebhookFile = values['baseline-webhook-runtime'];
    const pendingWebhookFile = values['pending-webhook-runtime'];
    const recoveredWebhookFile = values['recovered-webhook-runtime'];
    assert.equal(pendingWebhookFile !== undefined, recoveredWebhookFile !== undefined, 'Supply both pilot webhook runtime checkpoints');
    assert.ok(baselineWebhookFile === undefined || pendingWebhookFile !== undefined, 'Supply the pending and recovered webhook reports with the baseline');
    assert.ok(pendingWebhookFile === undefined || !['connectors', 'approve', 'enrollment', 'verify-bundle', 'destination-fingerprint'].includes(args[0]),
      'Supply webhook runtime reports with the individual pilot exports');
    assert.ok(baselineIncidentWindowFile === undefined || !['connectors', 'approve', 'enrollment', 'verify-bundle', 'destination-fingerprint'].includes(args[0]),
      'Supply --baseline-incident-window with the individual pilot exports');
    assert.ok(baselineRoutingFile === undefined || !['connectors', 'approve', 'enrollment', 'verify-bundle', 'destination-fingerprint'].includes(args[0]),
      'Supply --baseline-routing with the individual pilot exports');
    assert.ok(!(requireBaselineGraph || requirePendingResponse || requireReviewedPaths || requireNoticeSequence || requireRoutingPreflight ||
      requireWebhookRuntime || requireCbomImports || requireIncidentWindowCheckpoints || requireRecoveryCertificateContinuity) || args[0] === 'verify-bundle',
      'Supply strict checkpoint requirements when verifying a pilot bundle');
    if (sourceCommit !== undefined) {
      assert.equal(args[0], 'verify-bundle', 'Use --source-commit when verifying a pilot bundle');
      assert.match(sourceCommit, /^[a-f0-9]{40}$/, 'Supply a full lowercase Git source commit');
    }
    assert.ok(baselineGraphFile === undefined || !['connectors', 'approve', 'enrollment', 'verify-bundle'].includes(args[0]),
      'Supply --baseline-graph with the individual pilot exports');
    assert.ok(pendingIncidentFile === undefined || !['connectors', 'approve', 'enrollment', 'verify-bundle'].includes(args[0]),
      'Supply --pending-incident with the individual pilot exports');
    const requireResponse = values['require-incident-response'];
    const cbomHealth = values['cbom-health'];
    const cbomEvidence = values['cbom-evidence'];
    const cbomImportsFile = values['cbom-imports'];
    const impactFile = values['consumer-impact'];
    const incidentWindowFile = values['incident-window'];
    assert.ok(incidentWindowFile === undefined || !['connectors', 'approve', 'enrollment'].includes(args[0]),
      'Supply --incident-window when verifying a completed pilot');
    assert.equal(values.cbom !== undefined, cbomHealth !== undefined, 'Supply both --cbom and --cbom-health');
    assert.ok(cbomEvidence === undefined || values.cbom === undefined, 'Choose one CBOM capture format');
    const hasCbom = cbomEvidence !== undefined || values.cbom !== undefined;
    assert.ok(cbomImportsFile === undefined || hasCbom &&
      !['connectors', 'approve', 'enrollment', 'verify-bundle', 'destination-fingerprint'].includes(args[0]),
    'Supply --cbom-imports with the individual workflow CBOM exports');
    assert.ok(impactFile === undefined || hasCbom, 'Supply CBOM evidence with --consumer-impact');
    assert.ok(!hasCbom || !['connectors', 'approve', 'enrollment'].includes(args[0]),
      'Supply CBOM coverage when verifying a completed pilot');
    assert.ok(!requireLive || !['connectors', 'approve', 'destination-fingerprint'].includes(args[0]),
      'Use --require-live-evidence when verifying enrollment or completed pilot evidence');
    assert.ok(!requireResponse || !['connectors', 'approve', 'enrollment'].includes(args[0]),
      'Use --require-incident-response when verifying a completed pilot');
    if (requireLive && args[0] !== 'verify-bundle') {
      assert.ok(values.authorization !== undefined && preflights,
        'Live pilot verification requires --authorization and both connector reports');
    }
    if (args[0] === 'destination-fingerprint') {
      const [, destination, ...extra] = args;
      assert.ok(destination && !extra.length && !Object.keys(values).length,
        'Usage: node src/trust-pilot-review.mjs destination-fingerprint destination.json');
      console.log(JSON.stringify({ endpointSha256: incidentDestinationFingerprint(read(destination).url) }));
    } else if (args[0] === 'connectors') {
      const [, dynatrace, serviceNow, ...extra] = args;
      assert.ok(dynatrace && serviceNow && !extra.length && values.authorization === undefined && !preflights,
        'Usage: node src/trust-pilot-review.mjs connectors dynatrace-result.json servicenow-result.json');
      console.log(JSON.stringify(reviewPilotConnectors(read(dynatrace), read(serviceNow))));
    } else if (args[0] === 'approve') {
      const [, plan, verification, key, ...extra] = args;
      assert.ok(plan && verification && key && !extra.length,
        'Usage: node src/trust-pilot-review.mjs approve pilot-plan.json verification.json approver.pem [--authorization FILE]');
      const draft = read(plan);
      const authorization = values.authorization === undefined ? undefined : readFileSync(values.authorization);
      if (draft.evidenceClass === 'live-customer') assert.ok(authorization !== undefined && preflights,
        'Live pilot approval requires --authorization and both connector reports');
      if (authorization !== undefined) verifyAuthorizationDigest(draft.authorizationSha256, authorization);
      assert.ok(!Object.hasOwn(draft, 'preflightSha256'), 'Supply connector reports with --dynatrace and --servicenow');
      const connectorReview = preflights && reviewPilotConnectors(preflights.dynatrace, preflights.serviceNow);
      const scope = verificationScope(read(verification));
      const approval = approvePilotEnrollment({
        ...draft, ...(connectorReview && { preflightSha256: connectorReview.preflightSha256 }),
      }, readFileSync(key, 'utf8'), scope);
      if (draft.evidenceClass === 'live-customer') verifyPilotEnrollment(approval, authorization, preflights, scope, true);
      else if (preflights) verifyEnrollmentInputs(openPilotEnrollment(approval, scope), authorization, preflights);
      console.log(JSON.stringify(approval));
    } else if (args[0] === 'enrollment') {
      const [, plan, verification, ...extra] = args;
      assert.ok(plan && verification && !extra.length && values.cbom === undefined,
        'Usage: node src/trust-pilot-review.mjs enrollment approved-pilot.json verification.json --authorization FILE --dynatrace FILE --servicenow FILE [--require-live-evidence]');
      assert.ok(values.authorization !== undefined && preflights,
        'Pilot enrollment verification requires --authorization and both connector reports');
      const review = verifyPilotEnrollment(read(plan), readFileSync(values.authorization), preflights,
        verificationScope(read(verification)), requireLive);
      console.log(JSON.stringify(review));
    } else if (args[0] === 'verify-bundle') {
      const [, bundle, verification, ...extra] = args;
      assert.ok(bundle && verification && !extra.length &&
        Object.keys(values).every(key => ['require-live-evidence', 'require-baseline-graph', 'require-pending-response', 'require-reviewed-paths',
          'require-notice-sequence', 'require-incident-window-checkpoints', 'require-routing-preflight', 'require-webhook-runtime',
          'require-cbom-imports', 'require-recovery-certificate', 'source-commit'].includes(key)),
        'Usage: node src/trust-pilot-review.mjs verify-bundle pilot-bundle.json verification.json ' +
        '[--require-live-evidence] [--require-baseline-graph] [--require-pending-response] [--require-reviewed-paths] ' +
        '[--require-notice-sequence] [--require-incident-window-checkpoints] [--require-routing-preflight] ' +
        '[--require-webhook-runtime] [--require-cbom-imports] [--require-recovery-certificate] [--source-commit COMMIT]');
      const review = verifyPilotReviewBundle(read(bundle), verificationScope(read(verification)), requireLive, Date.now(),
        { requireRecoveryCertificateContinuity });
      if (requireCbomImports) assertPilotCbomImports(review);
      if (requireReviewedPaths) assertReviewedPilotPaths(review.pathReview);
      if (requireBaselineGraph) assert.equal(review.baselineGraphVerified, true, 'The pilot bundle is missing the signed baseline dependency graph');
      if (requirePendingResponse) assert.equal(review.pendingResponseVerified, true, 'The pilot bundle is missing the signed pending incident response');
      if (requireNoticeSequence) assert.equal(review.noticeSequenceVerified, true,
        'The pilot bundle is missing complete signed notice sequences through pending response and recovery');
      if (requireRoutingPreflight) assertPilotRoutingPreflight(review);
      if (requireIncidentWindowCheckpoints) assertPilotIncidentWindowCheckpoints(review);
      if (requireWebhookRuntime) assertPilotWebhookRuntime(review);
      if (sourceCommit !== undefined) {
        assert.equal(review.coordinatorBuildVerified, true, 'The pilot bundle is missing a verified coordinator build');
        assert.equal(review.coordinatorBuild.sourceRevision, sourceCommit, 'The pilot bundle belongs to another coordinator source commit');
      }
      console.log(JSON.stringify({ ...review, ...(sourceCommit !== undefined && { sourceCommitVerified: true }) }));
    } else {
      const createBundle = args[0] === 'create-bundle';
      const [plan, verification, baseline, pending, recovery, graph, pendingGraph, ...extra] = args.slice(createBundle ? 1 : 0);
      assert.ok(plan && verification && baseline && pending && recovery && graph && !extra.length,
        'Usage: node src/trust-pilot-review.mjs [create-bundle] approved-pilot.json verification.json baseline.json pending.json incident.json graph.json [pending-graph.json] [--authorization FILE]');
      const enrollment = read(plan);
      const scope = verificationScope(read(verification));
      const cbomPacket = cbomEvidence !== undefined ? read(cbomEvidence) : undefined;
      if (cbomEvidence !== undefined) assert.equal(cbomPacket?.kind, workflowCbomEvidenceKind, 'Supply a workflow CBOM evidence packet');
      const evidence = {
        baseline: read(baseline), pending: read(pending), recovery: read(recovery), graph: read(graph),
        ...(baselineGraphFile !== undefined && { baselineGraph: read(baselineGraphFile) }),
        ...(baselineRoutingFile !== undefined && { baselineRouting: read(baselineRoutingFile) }),
        ...(baselineIncidentWindowFile !== undefined && { baselineIncidentWindow: read(baselineIncidentWindowFile) }),
        ...(pendingIncidentFile !== undefined && { pendingIncident: read(pendingIncidentFile) }),
        ...(baselineWebhookFile !== undefined && { baselineWebhookRuntime: read(baselineWebhookFile) }),
        ...(pendingWebhookFile !== undefined && { pendingWebhookRuntime: read(pendingWebhookFile), recoveredWebhookRuntime: read(recoveredWebhookFile) }),
        ...(pendingGraph && { pendingGraph: read(pendingGraph) }),
        ...(incidentWindowFile && { incidentWindow: read(incidentWindowFile) }),
        ...(values.authorization !== undefined && { authorization: readFileSync(values.authorization) }),
        preflights,
        ...(cbomImportsFile !== undefined && { cbomImports: read(cbomImportsFile) }),
        ...(hasCbom && { cbomEvidence: cbomPacket ??
          { inventory: read(values.cbom), health: read(cbomHealth) } }),
        ...(impactFile !== undefined && { consumerImpact: read(impactFile) }),
      };
      if (createBundle) {
        console.log(JSON.stringify(createPilotReviewBundle(enrollment, evidence, scope, requireLive)));
      } else {
        const review = verifyPilotReview(enrollment, evidence, scope);
        if (requireLive) {
          assert.equal(review.evidenceClass, 'live-customer', 'Live pilot verification requires a signed live-customer enrollment');
          assertLivePilotCheckpoints(review);
          if (review.pathReview?.required) assertReviewedPilotPaths(review.pathReview);
        }
        if (requireResponse) {
          assertPilotIncidentResponse(review.incidentMetrics);
          if (review.approvedDestinations) assertPilotApprovedDestinations(review);
        }
        console.log(JSON.stringify(review));
      }
    }
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
