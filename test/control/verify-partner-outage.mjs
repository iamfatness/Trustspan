import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { canonicalJSON, digest, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { importCbomDeclarations } from '../../src/trust-cbom-import.mjs';
import { verifyWorkflowCoverage } from '../../src/trust-workflow-coverage.mjs';
import { assertPilotApprovedDestinations, createPilotReviewBundle, verifyPilotReview, verifyPilotReviewBundle } from '../../src/trust-pilot-review.mjs';
import { assertPilotIncidentResponse, verifyIncidentMetrics } from '../../src/trust-incident-metrics.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import originalScenario from '../../fixtures/partner-outage.v1.json' with { type: 'json' };
import connectorScenario from '../../fixtures/partner-outage.v2.json' with { type: 'json' };
import endpointScenario from '../../fixtures/partner-outage.v3.json' with { type: 'json' };

const scenarios = new Map([originalScenario, connectorScenario, endpointScenario].map(scenario => [hash(scenario), scenario]));

function enrolledScenario(report, scope) {
  if (!report.scenarioBinding) return { scenario: originalScenario, binding: null };
  const { payload: binding } = openSignedEnvelope(report.scenarioBinding, 'acceptance-scenario', [scope.coordinator]);
  const scenario = scenarios.get(binding.manifestSha256);
  assert.ok(scenario, 'Unknown signed partner-outage fixture manifest');
  return { scenario, binding };
}

function verifyPilotWebhookRuntime(exports, scope, enrollment, pending, closed, closure, build) {
  assert.ok(enrollment.approvedOrder && enrollment.paths?.partner, 'Approve the webhook operation before collecting runtime evidence');
  const { operationSha256, from, to } = enrollment.approvedOrder;
  const { path, observer } = enrollment.paths.partner;
  assert.equal(pending.operationSha256, operationSha256);
  assert.equal(closed.operationSha256, operationSha256);
  const reviewed = [];
  for (const [document, checkpoint, expectedOutcome] of [
    [exports.pending, pending, 'missing'], [exports.recovered, closed, 'passed'],
  ]) {
    const proof = verifyTrustExport(document, 'trust-runtime-report', scope);
    const { payload: report } = openSignedEnvelope(document, 'trust-runtime-report', [scope.coordinator]);
    assert.equal(report.workflow, enrollment.workflow);
    assert.equal(report.version, enrollment.version);
    assert.equal(report.policy, enrollment.policy);
    if (build) assert.deepEqual(report.coordinatorBuild, build, 'Pilot webhook telemetry differs from the approved coordinator build');
    const source = report.sources.find(item => item.rule.path === path && item.rule.vantage === observer && item.rule.profile === 'webhook');
    assert.ok(source, 'Pilot webhook telemetry is missing the approved path and observer');
    assert.equal(proof.windowCoverage.find(item => item.source === source.rule.source)?.status, 'receipt-verified');
    const attempt = source.recent.find(item => item.event.operationSha256 === operationSha256);
    assert.ok(attempt, 'The signed runtime window omits the approved webhook attempt');
    assert.deepEqual([attempt.event.algorithm, attempt.result, attempt.reason], ['ed25519', 'passed', 'accepted']);
    assert.equal(attempt.event.id, checkpoint.decisions[0].decision.eventSha256, 'Telemetry and verifier decisions refer to different webhook events');
    const link = proof.operationLinks.find(item => item.eventSha256 === attempt.event.id);
    assert.ok(link, 'The approved webhook is missing signed operation correlation');
    assert.equal(link.probeResult, 'passed');
    assert.equal(link.verifierResult, 'accepted');
    assert.equal(link.probeReceiptSha256, hash(checkpoint.evidence));
    assert.equal(link.verifierReceiptSha256, hash(checkpoint.decisions[0].evidence));
    assert.equal(link.outcomeResult, expectedOutcome);
    assert.equal(link.outcomeReceiptSha256, expectedOutcome === 'passed' ? hash(checkpoint.outcome.evidence) : null);
    assert.ok(from <= attempt.event.at && attempt.event.at <= report.at && report.at <= to,
      'Webhook telemetry is outside the approved order window');
    const receipt = proof.runtimeEventReceipts?.find(item => item.source === source.rule.source &&
      item.path === path && item.observer === observer && item.eventSha256 === attempt.event.id);
    if (proof.runtimeEventReceipts) {
      assert.ok(receipt && from <= receipt.receivedAt && receipt.receivedAt <= to,
        'The approved webhook event needs a coordinator receipt within the order window');
    }
    reviewed.push({ at: report.at, since: report.since, event: attempt.event.id, receipt });
  }
  assert.ok(reviewed[0].at < closure.at && closure.at <= reviewed[1].at, 'Webhook runtime reports must bracket incident recovery');
  assert.equal(reviewed[0].since, reviewed[1].since);
  assert.equal(reviewed[0].event, reviewed[1].event);
  assert.deepEqual(reviewed[0].receipt, reviewed[1].receipt, 'Pending and recovered reports disagree on the retained webhook batch receipt');
  return Boolean(reviewed[0].receipt);
}

export function verifyPartnerOutage(report, source, requireBinding = false) {
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.scenario, 'unexpected-partner-trust-break');
  if (source !== undefined) {
    assert.match(source, /^[a-f0-9]{40}$/);
    assert.equal(report.sourceRevision, source);
  }
  const scope = verificationScope(report.verification);
  const { manifest } = report;
  const { scenario, binding } = enrolledScenario(report, scope);
  if (requireBinding) assert.ok(binding, 'Missing signed partner-outage fixture manifest');
  if (binding) {
    assert.deepEqual(binding, {
      kind: 'acceptance-scenario', schemaVersion: 1, scenario: scenario.scenario, evidenceClass: scenario.evidenceClass,
      manifestSha256: hash(scenario), sourceRevision: report.sourceRevision ?? null, workflowRevision: manifest.version,
      evidenceSha256: hash({ transportFailed: report.transportFailed, deniedPartner: report.deniedPartner,
        waitingForOrder: report.waitingForOrder, partnerRecovery: report.partnerRecovery, missingObserver: report.missingObserver,
        ...(report.baselineHealth && { baselineHealth: report.baselineHealth }),
        ...(report.pendingGraph && { pendingGraph: report.pendingGraph }),
        ...(report.dependencyGraph && { dependencyGraph: report.dependencyGraph }),
        ...(report.signedCbom && { signedCbom: report.signedCbom }),
        ...(Object.hasOwn(report, 'cbomImport') && { cbomImport: report.cbomImport }),
        ...(report.traceOutageGraph && { traceOutageGraph: report.traceOutageGraph }),
        ...(report.partnerConsumerImpact && { partnerConsumerImpact: report.partnerConsumerImpact }),
        ...(report.pilotEnrollment && { pilotEnrollment: report.pilotEnrollment }),
        ...(report.pilotPreflights && { pilotPreflights: report.pilotPreflights }),
        ...(report.pilotIncidentWindow && { pilotIncidentWindow: report.pilotIncidentWindow }),
        ...(report.pilotBaselineGraph && { pilotBaselineGraph: report.pilotBaselineGraph }),
        ...(report.pilotWebhookRuntime && { pilotWebhookRuntime: report.pilotWebhookRuntime }) }),
    });
  }
  assert.equal(manifest.workflow, scenario.workflow);
  assert.equal(manifest.policy, hash(scenario.policyId));
  assert.equal(manifest.supportGroup, hash(scenario.supportGroup).slice(0, 32));
  assert.equal(manifest.outcome, scenario.outcome.assertion);
  assert.equal(manifest.internalVantage, scenario.observerLocations.internal[0]);
  const requiredPaths = Object.values(manifest.paths).sort();
  assert.equal(new Set(requiredPaths).size, 4);
  const snapshots = [report.transportFailed, report.deniedPartner, report.waitingForOrder, report.missingObserver];
  const [failed, denied, waiting, gap] = snapshots.map(document => {
    verifyTrustExport(document, 'workflow-health', scope);
    const { payload } = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]);
    assert.equal(payload.workflow, manifest.workflow);
    assert.equal(payload.version, manifest.version);
    assert.equal(payload.policy, manifest.policy);
    assert.deepEqual(payload.paths.map(item => item.path.id).sort(), requiredPaths);
    assert.equal(payload.maxAgeSeconds, scenario.maxAgeSeconds);
    for (const [role, directions] of Object.entries(scenario.paths)) {
      const item = payload.paths.find(row => row.path.id === manifest.paths[role]);
      assert.deepEqual([item.path.from.id, item.path.to.id], directions);
      assert.deepEqual(item.locations?.map(location => location.vantage) ?? [null], scenario.observerLocations[role]);
    }
    return payload;
  });
  const path = (snapshot, role) => pathChecks(snapshot.paths.find(item => item.path.id === manifest.paths[role]))[0];
  const incidentSummary = verifyTrustExport(report.partnerRecovery, 'trust-incident', scope);
  const { payload: recovered } = openSignedEnvelope(report.partnerRecovery, 'trust-incident', [scope.coordinator]);
  assert.equal(recovered.workflow, manifest.workflow);
  assert.ok(failed.at <= denied.at && denied.at <= waiting.at && waiting.at <= recovered.events.at(-1).at && recovered.at <= gap.at);
  for (const snapshot of [failed, denied, waiting]) {
    assert.deepEqual(snapshot.incident, { id: recovered.id, open: true });
    assert.equal(path(snapshot, 'control').status, 'healthy');
  }
  assert.equal(failed.state, 'broken');
  assert.equal(path(failed, 'partner').trust, 'rejected');
  assert.equal(denied.state, 'broken');
  assert.equal(path(denied, 'partner').decisions[0].decision.reason, report.pilotWebhookRuntime ? 'retired-credential' : 'revoked');
  assert.equal(path(denied, 'partner').decisions[0].status, 'denied');
  assert.equal(path(denied, 'partner').outcome.status, 'missing');
  assert.equal(waiting.state, 'unverified');
  const transportRestored = path(waiting, 'partner');
  assert.equal(transportRestored.trust, 'accepted');
  assert.equal(transportRestored.decisions[0].status, 'accepted');
  assert.equal(transportRestored.outcome.status, 'missing');
  assert.equal(incidentSummary.recoveryVerified, true);
  assert.equal(incidentSummary.openingCutoffVerified, true);
  assert.equal(incidentSummary.missingEvidenceEvents, 0);
  assert.deepEqual(recovered.events[0].recipients, [manifest.supportGroup]);
  const responseActions = recovered.actions.filter(action => action.type !== 'reassigned');
  assert.deepEqual(responseActions.map(action => action.type), ['acknowledged', 'mitigation']);
  assert.ok(recovered.actions.every(action => action.at >= recovered.events[0].at && action.at <= recovered.events.at(-1).at));
  assert.ok(['trust-incident-opened', 'trust-incident-recovered'].every(kind =>
    recovered.deliveries.some(item => item.kind === kind && item.attempts >= 1 && item.deliveredAt && item.deliveredAt <= recovered.at)));
  const completed = recovered.checks.at(-1);
  assert.equal(completed.version, manifest.version);
  assert.equal(completed.policy, manifest.policy);
  assert.deepEqual(completed.paths.map(item => item.path.id).sort(), requiredPaths);
  const restored = path(completed, 'partner');
  assert.equal(restored.operationSha256, transportRestored.operationSha256);
  assert.equal(restored.outcome.assertion, manifest.outcome);
  assert.equal(restored.outcome.status, 'passed');
  assert.equal(path(completed, 'control').status, 'healthy');
  assert.equal(gap.state, 'unverified');
  assert.equal(path(gap, 'partner').status, 'healthy');
  assert.equal(path(gap, 'control').status, 'healthy');
  const observer = path(gap, 'internal');
  assert.equal(observer.vantage, manifest.internalVantage);
  assert.equal(observer.status, 'unverified');
  assert.ok(observer.evidence && Date.parse(observer.observedAt) + gap.maxAgeSeconds * 1000 <= Date.parse(gap.at),
    'The missed internal observation did not expire');
  const pendingCoverage = verifyWorkflowCoverage(report.waitingForOrder, scope);
  assert.equal(pendingCoverage.pairs.find(pair => pair.path === manifest.paths.partner).missingEvidence, true);
  const staleCoverage = verifyWorkflowCoverage(report.missingObserver, scope);
  assert.equal(staleCoverage.requiredPairs, 4);
  assert.equal(staleCoverage.coveredPercent, 75);
  const staleObserver = staleCoverage.pairs.find(pair => pair.observer === manifest.internalVantage);
  assert.equal(staleObserver.staleEvidence, true);
  assert.equal(staleObserver.staleAt, observer.expiresAt, 'Coverage and workflow health must report the same internal observer deadline');
  let manualDeclarationReceiptVerified = false;
  if (report.dependencyGraph) {
    verifyTrustExport(report.dependencyGraph, 'trust-graph-impact', scope);
    const { payload: { graph, input } } = openSignedEnvelope(report.dependencyGraph, 'trust-graph-impact', [scope.coordinator]);
    assert.equal(graph.workflow, manifest.workflow);
    assert.equal(graph.version, manifest.version);
    assert.equal(graph.policy, manifest.policy);
    assert.ok(graph.at >= gap.at && Date.parse(graph.at) - Date.parse(gap.at) < graph.maxAgeSeconds * 1000);
    assert.equal(input.subject, graph.root);
    assert.equal(input.direction, 'dependencies');
    if (graph.traceCoverage) {
      assert.equal(graph.traceCoverage.reason, 'sampled');
      assert.ok(graph.traceCoverage.at <= waiting.at, 'Trace gap must predate the partial-recovery snapshot');
      assert.ok(graph.gaps.some(item => item.node === graph.root && item.source === 'dynatrace-traces'));
    }
    const [from, to] = scenario.paths.partner.map(ref => graph.nodes.find(node => node.kind === 'service' && node.ref === ref));
    assert.equal(to.owner.id, manifest.supportGroup);
    const edge = graph.edges.find(item => item.from === from.id && item.to === to.id && item.relation === 'calls');
    const manual = edge.sources.find(item => item.kind === 'manual' && item.status === 'declared');
    assert.ok(manual);
    if (manual.reference) {
      const declaration = openSignedEnvelope(graph.documents[manual.reference], 'trust-path-declaration', [scope.coordinator]).payload;
      assert.equal(declaration.path, manifest.paths.partner);
      assert.ok(declaration.at <= waiting.at);
      manualDeclarationReceiptVerified = true;
    }
    assert.ok(edge.sources.some(item => item.kind === 'probe' && item.status === 'observed'));
    assert.ok(edge.sources.every(item => item.kind !== 'trace'));
    const internal = graph.nodes.find(node => node.kind === 'service' && node.ref === scenario.paths.internal[1]);
    assert.ok(graph.gaps.some(item => item.node === internal.id && item.vantage === manifest.internalVantage &&
      item.source === 'workflow-probe'));
  }
  let workflowCbomVerified = false;
  let boundCbomVerified = false;
  let cbomImportVerified = false;
  if (report.signedCbom) {
    const coverage = verifyCbomCoverage(report.signedCbom, report.missingObserver, scope);
    assert.equal(coverage.workflowRevision, manifest.version);
    assert.equal(coverage.requiredPairs, 4);
    assert.equal(coverage.freshnessSeconds, gap.maxAgeSeconds);
    workflowCbomVerified = coverage.workflowScoped === true;
    boundCbomVerified = coverage.workflowHealthBound === true;
    assert.equal(coverage.unknownPairs, 1);
    const internal = coverage.pairs.find(pair => pair.path === manifest.paths.internal);
    assert.equal(internal.observer, manifest.internalVantage);
    assert.ok(internal.supportGroup);
    assert.equal(internal.tlsCoverage, 'unknown');
    const partner = coverage.pairs.find(pair => pair.path === manifest.paths.partner);
    assert.equal(partner.supportGroup, manifest.supportGroup);
    assert.equal(partner.tlsCoverage, 'observed');
    assert.equal(partner.certificateSha256, path(gap, 'partner').identitySha256);
    if (Object.hasOwn(report, 'cbomImport')) {
      assert.ok(binding && boundCbomVerified && workflowCbomVerified && report.baselineHealth && report.pilotEnrollment,
        'The CycloneDX import needs a signed pilot baseline and bound workflow inventory');
      const declarations = importCbomDeclarations([report.cbomImport], new Set([manifest.paths.internal]));
      const [declaration] = declarations;
      const { payload: baseline } = openSignedEnvelope(report.baselineHealth, 'workflow-health', [scope.coordinator]);
      const baselineInternal = path(baseline, 'internal');
      assert.deepEqual(declaration.assets, [
        { kind: 'certificate', digest: baselineInternal.identitySha256 },
        { kind: 'public-key', digest: baselineInternal.transport?.publicKeySha256 },
      ], 'The imported selection differs from the intake certificate and key observed at baseline');
      for (const snapshot of [baseline, failed, denied, waiting, gap]) {
        assert.deepEqual(snapshot.cbomDeclarations, declarations, 'Workflow health retained a different CycloneDX declaration');
      }
      const [fromRef, toRef] = scenario.paths.internal;
      for (const document of [report.pilotBaselineGraph, report.pendingGraph, report.dependencyGraph, report.partnerConsumerImpact]) {
        assert.ok(document, 'Missing one of the pilot graphs carrying the CycloneDX declaration');
        const { payload: { graph } } = openSignedEnvelope(document, 'trust-graph-impact', [scope.coordinator]);
        assert.deepEqual(graph.cbomImports?.declarations, [{ ...declaration, fromRef, toRef }],
          'The CycloneDX declaration in the graph differs from the selected source components');
      }
      assert.deepEqual(coverage.pairs.filter(pair => pair.cbomDeclarations), [internal]);
      assert.equal(internal.tlsServerKeyCoverage, 'unknown');
      assert.equal(internal.tlsServerKeyRef, undefined);
      assert.deepEqual(internal.cbomDeclarations.map(({ bomSha256, references }) => [bomSha256, references.length]),
        [[declaration.bomSha256, declaration.assets.length]]);
      const control = coverage.pairs.find(pair => pair.path === manifest.paths.control);
      assert.equal(control.tlsServerKeyCoverage, 'observed');
      assert.equal(control.certificateSha256, baselineInternal.identitySha256);
      assert.equal(control.transport.publicKeySha256, baselineInternal.transport.publicKeySha256);
      cbomImportVerified = true;
    }
  }
  if (Object.hasOwn(report, 'cbomImport')) assert.ok(cbomImportVerified, 'Missing signed pilot CycloneDX import coverage');
  if (report.traceOutageGraph) {
    verifyTrustExport(report.traceOutageGraph, 'trust-graph-impact', scope);
    const { payload: { graph, input } } = openSignedEnvelope(report.traceOutageGraph, 'trust-graph-impact', [scope.coordinator]);
    assert.equal(graph.workflow, manifest.workflow);
    assert.equal(graph.version, manifest.version);
    assert.equal(graph.policy, manifest.policy);
    assert.ok(graph.at >= gap.at);
    assert.equal(graph.traceCoverage.reason, 'unavailable');
    assert.equal(input.subject, graph.root);
    assert.equal(input.direction, 'dependencies');
    assert.ok(graph.gaps.some(gap => gap.node === graph.root && gap.source === 'dynatrace-traces'));
    assert.ok(graph.edges.every(edge => edge.sources.every(source => source.kind !== 'trace' || source.status === 'unknown')));
    const [from, to] = scenario.paths.partner.map(ref => graph.nodes.find(node => node.kind === 'service' && node.ref === ref));
    assert.equal(to.owner.id, manifest.supportGroup);
    assert.ok(graph.edges.some(edge => edge.from === from.id && edge.to === to.id &&
      edge.sources.some(source => source.kind === 'manual' && source.status === 'declared' && source.reference)));
  }
  let pilotReviewVerified = false;
  let pendingTraceCoverageVerified = false;
  let signedEnrollmentVerified = false;
  let connectorPreflightsVerified = false;
  let preflightCaptureVerified = false;
  let connectorOriginsVerified = false;
  let partnerRelationshipVerified = false;
  let connectorIngressVerified = false;
  let ciOwnershipVerified = false;
  let approvedOrderVerified = false;
  let orderReceiptWindowVerified = false;
  let approvedOpeningVerified = false;
  let coordinatorBuildVerified = false;
  let pilotIncidentWindowVerified = false;
  let controlOutcomeVerified = false;
  let postRecoveryControlVerified = false;
  let httpsEndpointsVerified = false;
  let connectorDiscoveryVerified = false;
  if (report.baselineHealth) {
    const enrollment = { schemaVersion: report.pendingGraph ? 2 : 1, targetSha256: scope.selected.targetSha256, workflow: manifest.workflow,
      version: manifest.version, policy: manifest.policy, supportGroup: manifest.supportGroup, outcome: manifest.outcome,
      manualDependency: true, paths: Object.fromEntries(Object.entries(manifest.paths).map(([role, path]) =>
        [role === 'gateway' ? 'ingress' : role, { path, observer: scenario.observerLocations[role][0] }])) };
    if (scenario.requestTargets) {
      const { payload: baseline } = openSignedEnvelope(report.baselineHealth, 'workflow-health', [scope.coordinator]);
      for (const [role, target] of Object.entries(scenario.requestTargets)) {
        const pair = enrollment.paths[role === 'gateway' ? 'ingress' : role];
        const location = baseline.requiredLocations?.[pair.path]?.find(item => item.id === pair.observer);
        assert.equal(location?.endpoint?.requestTargetSha256, digest(target), 'Baseline HTTPS endpoint differs from the fixture request target');
        pair.httpsObserver = { signer: location.signer, endpoint: location.endpoint };
      }
    }
    const snapshots = { baseline: report.baselineHealth, baselineGraph: report.pilotBaselineGraph,
      pending: report.waitingForOrder, recovery: report.partnerRecovery,
      graph: report.dependencyGraph, pendingGraph: report.pendingGraph, incidentWindow: report.pilotIncidentWindow };
    const pilot = verifyPilotReview(report.pilotEnrollment ?? enrollment, { ...snapshots, preflights: report.pilotPreflights,
      ...(report.partnerConsumerImpact && { cbomEvidence: { inventory: report.signedCbom, health: report.missingObserver },
        consumerImpact: report.partnerConsumerImpact }),
    }, scope);
    if (pilot.dependencyQueries.baseline?.discovery) {
      const checkpoint = pilot.dependencyQueries.baseline.discovery;
      assert.equal(checkpoint.coverage.status, 'current');
      assert.equal(pilot.dependencyQueries.pending?.discovery?.coverage.status, 'partial');
      for (const discovery of [pilot.dependencyQueries.pending?.discovery, pilot.dependencyQueries.recovery.discovery,
        pilot.certificateImpact?.discovery]) assert.equal(discovery?.configurationSha256, checkpoint.configurationSha256);
      connectorDiscoveryVerified = true;
    }
    if (report.pilotPreflights) {
      assert.equal(pilot.connectorPreflightsVerified, true);
      connectorPreflightsVerified = true;
      preflightCaptureVerified = pilot.connectorReview.captureVerified === true;
      connectorOriginsVerified = pilot.connectorOriginsVerified === true;
      if (pilot.partnerRelationship) {
        assert.equal(pilot.partnerRelationship.provenance, 'signed-manual');
        assert.equal(pilot.partnerRelationship.status, 'missing');
        partnerRelationshipVerified = true;
      }
      if (scenario.schemaVersion >= 2) {
        assert.equal(pilot.connectorReview.smartscapeIngressVerified, true);
        assert.equal(pilot.connectorReview.ingressEntity, scenario.paths.gateway[1]);
        assert.equal(pilot.connectorReview.traceCoverage, 'unknown');
        assert.ok(pilot.connectorReview.linksNeedingReview.some(link => link.status === 'missing'),
          'Missing ServiceNow relationship must stay visible for review');
        connectorIngressVerified = true;
      }
    }
    if (scenario.requestTargets) {
      assert.equal(pilot.httpsEndpointsVerified, true, 'Current partner fixture requires approved HTTPS endpoints');
      httpsEndpointsVerified = true;
    }
    if (report.pilotPreflights?.serviceNow.cis) {
      assert.deepEqual(Object.keys(pilot.pathOwnership).sort(), ['control', 'ingress', 'internal', 'partner']);
      assert.equal(pilot.pathOwnership.partner.supportGroupId, manifest.supportGroup);
      ciOwnershipVerified = true;
    }
    if (report.pilotIncidentWindow) {
      assert.equal(pilot.incidentWindow.recordedIncidents, 1);
      assert.equal(pilot.incidentWindow.evidenceSha256, hash(report.pilotIncidentWindow));
      pilotIncidentWindowVerified = true;
    }
    assert.equal(pilot.orderAcknowledgedAt, restored.outcome.observedAt);
    assert.equal(pilot.orderAcknowledgmentSha256, hash(restored.outcome.evidence));
    const accepted = transportRestored.decisions.find(decision => decision.purpose === 'operation');
    assert.deepEqual(pilot.pendingOrder, { operationSha256: transportRestored.operationSha256, checkpointAt: waiting.at,
      transport: { observedAt: transportRestored.observedAt, probeSha256: hash(transportRestored.evidence) },
      verifier: { observedAt: accepted.observedAt, decisionSha256: hash(accepted.evidence) }, acknowledgment: 'missing' });
    assert.equal(pilot.internalObserverGap.status, 'stale');
    assert.ok(pilot.recoveryVerifiedAt < pilot.internalObserverGap.expiresAt);
    assert.ok(pilot.internalObserverGap.expiresAt <= pilot.internalObserverGap.graphAt);
    if (report.partnerConsumerImpact) assert.equal(pilot.internalObserverGap.healthAt, gap.at);
    assert.equal(pilot.baselineCoverage.coveredPercent, 100);
    assert.equal(pilot.controlCoverage.path, manifest.paths.control);
    assert.equal(pilot.controlCoverage.checkpoints.length, recovered.events.length + 2);
    for (const query of [pilot.dependencyQueries.recovery, ...(report.pendingGraph ? [pilot.dependencyQueries.pending] : [])]) {
      assert.deepEqual(Object.fromEntries(Object.entries(query.paths).map(([role, path]) => [role, path.service])),
        Object.fromEntries(Object.entries(scenario.paths).map(([role, directions]) => [role === 'gateway' ? 'ingress' : role, directions[1]])));
    }
    controlOutcomeVerified = pilot.controlCoverage.applicationOutcomeVerified === true;
    if (controlOutcomeVerified && report.partnerConsumerImpact) {
      const check = path(gap, 'control');
      assert.ok(check.evidence && check.outcome?.evidence, 'Missing signed control evidence at the post-recovery checkpoint');
      assert.deepEqual(pilot.controlCoverage.postRecovery, { checkpoint: 'post-recovery-cbom', at: gap.at,
        observedAt: check.observedAt, probeSha256: hash(check.evidence), outcomeSha256: hash(check.outcome.evidence) });
      postRecoveryControlVerified = true;
    }
    assert.throws(() => verifyPilotReview(enrollment, { ...snapshots, pending: report.deniedPartner }, scope), /accepted verifier observation/);
    if (report.pendingGraph) {
      assert.equal(pilot.pendingTraceCoverage.reason, 'sampled');
      assert.throws(() => verifyPilotReview(enrollment, { ...snapshots, pendingGraph: undefined }, scope), /requires a pending dependency graph/);
      assert.throws(() => verifyPilotReview(enrollment, { ...snapshots, pendingGraph: report.dependencyGraph }, scope),
        /captured while the pilot order was awaiting acknowledgment/);
      pendingTraceCoverageVerified = true;
    }
    if (report.pilotEnrollment) {
      const receipt = report.pilotEnrollment;
      const { payload, signer } = openSignedEnvelope(receipt, 'trust-pilot-enrollment', scope.trust.approvalKeys);
      const { controlOutcome, ...enrolledPaths } = payload.enrollment;
      assert.deepEqual(enrolledPaths, enrollment);
      if (controlOutcome) {
        assert.equal(controlOutcome.assertion, scenario.outcome.assertion);
        assert.equal(controlOutcome.source, scenario.outcome.source);
        assert.deepEqual(pilot.controlCoverage.approvedOutcome, controlOutcome);
      }
      assert.equal(pilot.evidenceClass, scenario.evidenceClass);
      assert.equal(pilot.workflowOwner, hash('order operations').slice(0, 32));
      assert.equal(pilot.authorizationSha256, hash(scenario));
      assert.equal(pilot.approver, signer);
      assert.equal(pilot.evidenceSha256.enrollment, hash(receipt));
      const relabeled = { ...receipt, payload: Buffer.from(JSON.stringify({ ...payload, evidenceClass: 'live-customer' })).toString('base64url') };
      assert.throws(() => verifyPilotReview(relabeled, snapshots, scope), /Invalid signature/);
      signedEnrollmentVerified = true;
      if (payload.approvedOrder) {
        assert.equal(pilot.approvedOrderVerified, true);
        assert.equal(pilot.approvedOrder.operationSha256, restored.operationSha256);
        approvedOrderVerified = true;
        if (payload.requireOrderReceiptWindow) {
          const { opening, pending, recovery } = pilot.orderReceiptWindow;
          assert.equal(opening.probe.receiptSha256, pilot.openingFailure.probeSha256);
          assert.equal(pending.probe.receiptSha256, pilot.pendingOrder.transport.probeSha256);
          assert.equal(pending.verifier.receiptSha256, pilot.pendingOrder.verifier.decisionSha256);
          assert.equal(recovery.application.receiptSha256, pilot.orderAcknowledgmentSha256);
          assert.equal(recovery.application.observedAt, pilot.orderAcknowledgedAt);
          assert.equal(recovery.application.receivedAt, restored.outcome.receivedAt);
          assert.ok(recovery.application.receivedAt > recovery.application.observedAt);
          orderReceiptWindowVerified = true;
        }
        if (payload.approvedOrder.failureOperationSha256) {
          assert.equal(pilot.openingFailure.operationSha256, payload.approvedOrder.failureOperationSha256);
          approvedOpeningVerified = true;
        }
      }
      if (payload.coordinatorBuild) {
        assert.equal(pilot.coordinatorBuildVerified, true);
        assert.equal(pilot.coordinatorBuild.sourceRevision, report.sourceRevision);
        coordinatorBuildVerified = true;
      }
    } else assert.equal(pilot.evidenceClass, null);
    pilotReviewVerified = true;
  }
  let webhookReceiptTimingVerified = false;
  if (report.pilotWebhookRuntime) {
    const { payload: approval } = openSignedEnvelope(report.pilotEnrollment, 'trust-pilot-enrollment', scope.trust.approvalKeys);
    webhookReceiptTimingVerified = verifyPilotWebhookRuntime(report.pilotWebhookRuntime, scope, { ...approval.enrollment, approvedOrder: approval.approvedOrder },
      transportRestored, restored, recovered.events.at(-1), approval.coordinatorBuild);
  }
  return { workflow: manifest.workflow, recoveryVerified: true, observerGapVerified: true,
    ...(report.pilotWebhookRuntime && { nativeWebhookRuntimeVerified: true }),
    ...(webhookReceiptTimingVerified && { webhookReceiptTimingVerified }),
    ...(report.dependencyGraph && { manualDependencyVerified: true }),
    ...(manualDeclarationReceiptVerified && { manualDeclarationReceiptVerified }),
    ...(report.signedCbom && { cbomCoverageVerified: true }),
    ...(workflowCbomVerified && { workflowCbomVerified }),
    ...(boundCbomVerified && { boundCbomVerified }),
    ...(cbomImportVerified && { cbomImportVerified }),
    ...(report.traceOutageGraph && { traceOutageVerified: true }),
    ...(report.partnerConsumerImpact && pilotReviewVerified && { certificateImpactVerified: true }),
    ...(pilotReviewVerified && { pilotReviewVerified }),
    ...(pilotIncidentWindowVerified && { pilotIncidentWindowVerified }),
    ...(controlOutcomeVerified && { controlOutcomeVerified }),
    ...(postRecoveryControlVerified && { postRecoveryControlVerified }),
    ...(pendingTraceCoverageVerified && { pendingTraceCoverageVerified }),
    ...(connectorPreflightsVerified && { connectorPreflightsVerified }),
    ...(preflightCaptureVerified && { preflightCaptureVerified }),
    ...(connectorOriginsVerified && { connectorOriginsVerified }), ...(connectorDiscoveryVerified && { connectorDiscoveryVerified }),
    ...(partnerRelationshipVerified && { partnerRelationshipVerified }),
    ...(connectorIngressVerified && { connectorIngressVerified }),
    ...(ciOwnershipVerified && { ciOwnershipVerified }),
    ...(approvedOrderVerified && { approvedOrderVerified }),
    ...(orderReceiptWindowVerified && { orderReceiptWindowVerified }),
    ...(approvedOpeningVerified && { approvedOpeningVerified }),
    ...(coordinatorBuildVerified && { coordinatorBuildVerified }),
    ...(httpsEndpointsVerified && { httpsEndpointsVerified }),
    ...(signedEnrollmentVerified && { signedEnrollmentVerified, evidenceClass: scenario.evidenceClass }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [report, source, ...flags] = process.argv.slice(2);
  const pilotFlags = ['--require-pilot-evidence', '--require-pending-graph', '--require-signed-enrollment', '--require-incident-response',
    '--require-pilot-bundle', '--require-approved-destinations', '--require-pilot-ci-ownership', '--require-authorized-pilot-order',
    '--require-coordinator-build', '--require-pilot-incident-window', '--require-control-outcome', '--require-preflight-capture',
    '--require-connector-origins', '--require-partner-relationship', '--require-pilot-export-builds', '--require-workflow-cbom', '--require-bound-cbom',
    '--require-bound-https-endpoints', '--require-probe-receipt-timing', '--require-transport-confirmation', '--require-cbom-probe-receipts', '--require-cbom-import',
    '--require-discovery-checkpoints', '--require-order-receipt-window', '--require-native-webhook-receipts', '--require-webhook-receipt-timing'];
  assert.ok(report && flags.every(flag => ['--require-binding', '--require-graph', ...pilotFlags].includes(flag)),
    'Usage: node test/control/verify-partner-outage.mjs report.json [source-commit] [--require-coordinator-build] [--require-pilot-incident-window] [--require-control-outcome] [--require-preflight-capture] [--require-connector-origins] [--require-partner-relationship] [--require-pilot-export-builds] [--require-workflow-cbom] [--require-bound-cbom] [--require-bound-https-endpoints] [--require-probe-receipt-timing] [--require-transport-confirmation] [--require-cbom-probe-receipts] [--require-cbom-import] [--require-discovery-checkpoints] [--require-order-receipt-window] [--require-native-webhook-receipts] [--require-webhook-receipt-timing]');
  const evidence = JSON.parse(readFileSync(report, 'utf8'));
  const requirePilotEvidence = flags.some(flag => pilotFlags.includes(flag));
  if (flags.includes('--require-graph') || requirePilotEvidence) {
    assert.ok(evidence.dependencyGraph, 'Missing signed dependency graph');
  }
  if (requirePilotEvidence) assert.ok(evidence.signedCbom, 'Missing signed CBOM');
  const result = verifyPartnerOutage(evidence, source, flags.length > 0);
  if (flags.includes('--require-discovery-checkpoints')) assert.ok(result.connectorDiscoveryVerified, 'Missing verified connector discovery checkpoints');
  if (flags.includes('--require-native-webhook-receipts')) assert.ok(result.nativeWebhookRuntimeVerified, 'Missing signed pilot webhook runtime receipts');
  if (flags.includes('--require-webhook-receipt-timing')) assert.ok(result.webhookReceiptTimingVerified, 'Missing verified pilot webhook receipt timing');
  if (flags.includes('--require-order-receipt-window')) assert.ok(result.orderReceiptWindowVerified, 'Missing verified pilot order receipt window');
  if (flags.includes('--require-workflow-cbom')) assert.ok(result.workflowCbomVerified, 'Missing workflow-scoped CBOM');
  if (flags.includes('--require-bound-cbom')) assert.ok(result.boundCbomVerified, 'Missing CBOM bound to the signed workflow health');
  if (flags.includes('--require-cbom-import')) assert.ok(result.cbomImportVerified, 'Missing verified pilot CycloneDX declaration');
  if (flags.includes('--require-bound-https-endpoints')) assert.ok(result.httpsEndpointsVerified, 'Missing approved HTTPS endpoints for the pilot');
  const requireControlOutcome = flags.includes('--require-control-outcome');
  if (requireControlOutcome) {
    assert.ok(result.controlOutcomeVerified, 'Missing approved control application outcome');
    assert.ok(result.postRecoveryControlVerified, 'Missing approved control application outcome at the post-recovery checkpoint');
  }
  const requireExportBuilds = flags.includes('--require-pilot-export-builds');
  const requireBuild = flags.includes('--require-coordinator-build') || requireExportBuilds;
  const requireIncidentWindow = flags.includes('--require-pilot-incident-window');
  const requirePreflightCapture = flags.includes('--require-preflight-capture');
  if (requirePreflightCapture) assert.ok(result.preflightCaptureVerified, 'Missing verified connector preflight capture times');
  const requireConnectorOrigins = flags.includes('--require-connector-origins');
  if (requireConnectorOrigins) assert.ok(result.connectorOriginsVerified, 'Missing signed graph connector origins matching the preflights');
  const requirePartnerRelationship = flags.includes('--require-partner-relationship');
  if (requirePartnerRelationship) assert.ok(result.partnerRelationshipVerified, 'Missing approved partner relationship and signed manual declaration');
  const requireApprovedOrder = requireBuild || requireIncidentWindow || requireControlOutcome || requirePreflightCapture || requireConnectorOrigins ||
    requirePartnerRelationship || flags.includes('--require-authorized-pilot-order');
  if (requireIncidentWindow) assert.ok(result.pilotIncidentWindowVerified, 'Missing signed pilot incident window');
  const requireCiOwnership = requireApprovedOrder || flags.includes('--require-pilot-ci-ownership');
  const requireDestinations = requireCiOwnership || flags.includes('--require-approved-destinations');
  const requireTransportConfirmation = flags.includes('--require-transport-confirmation');
  const requireCbomProbeReceipts = flags.includes('--require-cbom-probe-receipts');
  const requireBundle = requireDestinations || flags.includes('--require-pilot-bundle') ||
    flags.includes('--require-probe-receipt-timing') || requireTransportConfirmation || requireCbomProbeReceipts;
  const requireResponse = requireBundle || flags.includes('--require-incident-response');
  const requireEnrollment = requireResponse || flags.includes('--require-signed-enrollment');
  if (flags.includes('--require-pending-graph') || requireEnrollment) {
    assert.ok(result.pendingTraceCoverageVerified, 'Missing signed pending trace coverage');
  }
  if (requireEnrollment) assert.ok(result.signedEnrollmentVerified, 'Missing independently signed pilot enrollment');
  if (requirePilotEvidence) {
    assert.ok(result.manualDeclarationReceiptVerified, 'Missing signed manual path declaration');
    assert.ok(result.pilotReviewVerified, 'Missing verified pilot baseline and recovery sequence');
    assert.ok(result.traceOutageVerified, 'Missing signed trace outage graph');
    const scope = verificationScope(evidence.verification);
    const { payload: { graph } } = openSignedEnvelope(evidence.traceOutageGraph, 'trust-graph-impact', [scope.coordinator]);
    const archive = graph.nodes.find(node => node.kind === 'service' && node.ref === 'SERVICE-receipt-archive');
    assert.ok(archive && graph.edges.some(edge => edge.to === archive.id &&
      edge.sources.some(item => item.name === 'trace-history' && item.status === 'unknown')),
    'The trace-only dependency was not retained as Unknown');
  }
  if (requireResponse) {
    assertPilotIncidentResponse(verifyIncidentMetrics(evidence.partnerRecovery, verificationScope(evidence.verification)));
    result.incidentResponseVerified = true;
  }
  if (requireBundle) {
    assert.ok(result.certificateImpactVerified && result.connectorPreflightsVerified, 'Missing verified reverse impact or connector preflights');
    const scope = verificationScope(evidence.verification);
    const { scenario } = enrolledScenario(evidence, scope);
    const bundle = createPilotReviewBundle(evidence.pilotEnrollment, {
      authorization: canonicalJSON(scenario), preflights: evidence.pilotPreflights, baseline: evidence.baselineHealth,
      pending: evidence.waitingForOrder, recovery: evidence.partnerRecovery, graph: evidence.dependencyGraph,
      pendingGraph: evidence.pendingGraph, cbomEvidence: { inventory: evidence.signedCbom, health: evidence.missingObserver },
      consumerImpact: evidence.partnerConsumerImpact,
      ...(evidence.pilotIncidentWindow && { incidentWindow: evidence.pilotIncidentWindow }),
      ...(evidence.pilotBaselineGraph && { baselineGraph: evidence.pilotBaselineGraph }),
    }, scope);
    const bundleReview = verifyPilotReviewBundle(bundle, scope);
    result.pilotBundleVerified = bundleReview.completeBundleVerified;
    if (flags.includes('--require-probe-receipt-timing')) {
      assert.equal(bundleReview.probeTimingVerified, true, 'Pilot checkpoints must verify signed probe receipt timing');
      result.probeTimingVerified = true;
    }
    if (requireTransportConfirmation) {
      assert.equal(bundleReview.openingFailure?.transportConfirmation?.receiptTimingVerified, true,
        'Pilot transport incident must verify both opening probes and their receipt times');
      result.transportConfirmationVerified = true;
    }
    if (requireCbomProbeReceipts) {
      const { pairs, workflowHealthBound } = bundleReview.cbomCoverage;
      assert.ok(workflowHealthBound && pairs.every(pair => pair.probeReceipt), 'Pilot CBOM requires receipt coverage bound to workflow health');
      const { path, observer, probeSha256, probeReceivedAt } = bundleReview.certificateImpact;
      assert.ok(pairs.some(pair => pair.path === path && pair.observer === observer &&
        pair.probeReceipt.timing === 'known' && pair.probeReceipt.probeSha256 === probeSha256 &&
        pair.probeReceipt.receivedAt === probeReceivedAt), 'Pilot fixture reverse impact must match the CBOM partner probe receipt');
      result.cbomProbeReceiptsVerified = true;
    }
    if (requirePreflightCapture) assert.equal(bundleReview.connectorReview.captureVerified, true);
    if (requireConnectorOrigins) assert.equal(bundleReview.connectorOriginsVerified, true);
    if (requirePartnerRelationship) assert.equal(bundleReview.partnerRelationship.provenance, 'signed-manual');
    if (requireIncidentWindow) assert.equal(bundleReview.incidentWindow.evidenceSha256, hash(evidence.pilotIncidentWindow));
    if (requireCiOwnership) {
      assert.ok(result.ciOwnershipVerified, 'Missing verified ServiceNow CI ownership for the approved pilot paths');
      assert.deepEqual(Object.keys(bundleReview.pathOwnership).sort(), ['control', 'ingress', 'internal', 'partner']);
    }
    if (flags.includes('--require-order-receipt-window')) assert.ok(bundleReview.orderReceiptWindow, 'Missing order receipt timing in the pilot bundle');
    if (requireApprovedOrder) {
      assert.ok(result.approvedOrderVerified && bundleReview.approvedOrderVerified, 'Missing verified approval for the pilot order and window');
      assert.ok(result.approvedOpeningVerified && bundleReview.openingFailure, 'Missing signed probe for the approved opening failure');
      if (scenario.schemaVersion >= 2) assert.equal(bundleReview.connectorReview.smartscapeIngressVerified, true);
    }
    if (requireBuild) {
      assert.ok(result.coordinatorBuildVerified && bundleReview.coordinatorBuildVerified,
        'Missing verified pilot coordinator build');
    }
    if (requireExportBuilds) {
      assert.deepEqual(bundleReview.verifiedExportBuilds,
        [...(evidence.pilotBaselineGraph ? ['baseline-dependencies'] : []), 'cbom', 'certificate-impact', 'incident',
          'incident-window', 'pending-dependencies', 'recovery-dependencies'],
        'Every pilot export must match the approved coordinator build');
      result.verifiedExportBuilds = bundleReview.verifiedExportBuilds;
    }
    if (requireDestinations) {
      assertPilotApprovedDestinations(bundleReview);
      result.approvedDestinationsVerified = true;
    }
  }
  console.log(JSON.stringify(result));
}
