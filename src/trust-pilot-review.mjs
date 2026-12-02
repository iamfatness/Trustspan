import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { measureWorkflowCoverage } from './trust-workflow-coverage.mjs';

function checkAt(snapshot, pair) {
  const path = snapshot.paths.find(item => item.path.id === pair.path);
  assert.ok(path, 'Pilot path is outside the signed workflow');
  const check = pathChecks(path).find(row => (row.vantage ?? null) === pair.observer);
  assert.ok(check, 'Pilot observer is outside the signed workflow');
  return { ...check, supportGroup: path.owner?.id ?? null, path: path.path };
}

export function verifyPilotReview(enrollment, { baseline, pending, recovery, graph: dependencyGraph }, scope, now = Date.now()) {
  requireShape(enrollment, ['schemaVersion', 'targetSha256', 'workflow', 'version', 'policy', 'supportGroup', 'outcome', 'paths',
    'manualDependency']);
  assert.equal(enrollment.schemaVersion, 1);
  assert.equal(enrollment.targetSha256, scope.selected.targetSha256);
  for (const field of ['version', 'policy']) assert.match(enrollment[field], sha256);
  assert.match(enrollment.workflow, identifier);
  assert.ok(typeof enrollment.supportGroup === 'string' && enrollment.supportGroup.length > 0);
  assert.match(enrollment.outcome, identifier);
  assert.equal(typeof enrollment.manualDependency, 'boolean');
  const { paths } = enrollment;
  requireShape(paths, ['ingress', 'partner', 'control', 'internal']);
  for (const pair of Object.values(paths)) {
    requireShape(pair, ['path', 'observer']);
    assert.match(pair.path, sha256);
    if (pair.observer !== null) assert.match(pair.observer, identifier);
  }
  const required = Object.values(paths);
  assert.equal(new Set(required.map(pair => pair.path)).size, required.length, 'Choose distinct pilot workflow paths');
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
  const waiting = signed(pending, 'workflow-health');
  assert.equal(verifyTrustExport(recovery, 'trust-incident', scope, new Map(), now).recoveryVerified, true,
    'Pilot incident is missing verified recovery');
  const incident = openSignedEnvelope(recovery, 'trust-incident', [scope.coordinator]).payload;
  assert.equal(incident.workflow, enrollment.workflow);
  const opening = incident.events[0];
  const closure = incident.events.at(-1);
  const firstCheck = incident.checks[0];
  const finalCheck = incident.checks.at(-1);
  assert.ok(firstCheck, 'Pilot incident is missing opening observations');
  for (const snapshot of [initial, waiting, firstCheck, finalCheck]) {
    verifyScope({ ...snapshot, workflow: snapshot.workflow ?? incident.workflow });
    for (const pair of required) checkAt(snapshot, pair);
    assert.equal(checkAt(snapshot, paths.control).status, 'healthy', 'Healthy control evidence is missing');
  }
  assert.ok(initial.at <= opening.at && opening.at <= waiting.at && waiting.at <= closure.at, 'Pilot snapshots are out of order');
  assert.ok(!initial.incident?.open);
  assert.deepEqual(waiting.incident, { id: incident.id, open: true });
  assert.equal(checkAt(initial, paths.partner).status, 'healthy');
  assert.ok(opening.findings.some(finding => finding.path === paths.partner.path &&
    (finding.vantage ?? null) === paths.partner.observer && finding.supportGroup?.id === enrollment.supportGroup &&
    ['broken', 'policy-violation'].includes(finding.status)), 'The incident did not record the partner failure and assigned support group');
  assert.ok(opening.affected?.some(pair => pair.path === paths.partner.path && (pair.vantage ?? null) === paths.partner.observer),
    'The partner observer is missing from the incident recovery scope');

  const partial = checkAt(waiting, paths.partner);
  const recovered = checkAt(finalCheck, paths.partner);
  assert.equal(partial.supportGroup, enrollment.supportGroup);
  assert.equal(recovered.supportGroup, enrollment.supportGroup);
  assert.equal(partial.trust, 'accepted');
  assert.equal(partial.outcome?.status, 'missing', 'Expected restored transport while the order acknowledgment was missing');
  assert.ok(partial.evidence && partial.decisions?.some(decision => decision.purpose === 'operation' && decision.status === 'accepted'),
    'Partial recovery is missing an accepted verifier observation');
  assert.match(partial.operationSha256, sha256);
  assert.equal(recovered.operationSha256, partial.operationSha256, 'Recovered order differs from the pending order');
  assert.equal(finalCheck.requiredOutcomes?.[paths.partner.path]?.provenance, 'application');
  assert.equal(recovered.outcome?.assertion, enrollment.outcome);
  assert.equal(recovered.outcome?.status, 'passed');
  assert.ok(recovered.outcome.observedAt >= waiting.at && recovered.outcome.observedAt <= closure.at,
    'The order acknowledgment is outside the recovery interval');

  const { graph, input } = signed(dependencyGraph, 'trust-graph-impact');
  verifyScope(graph);
  assert.ok(graph.at >= closure.at && input.subject === graph.root && input.direction === 'dependencies' && !graph.truncated,
    'Supply a complete post-recovery dependency graph from the workflow entry');
  const node = ref => graph.nodes.find(item => item.kind === 'service' && item.ref === ref);
  const partnerFrom = node(recovered.path.from.id);
  const partnerTo = node(recovered.path.to.id);
  assert.equal(partnerTo?.owner?.id, enrollment.supportGroup);
  const partnerEdge = graph.edges.find(edge => edge.from === partnerFrom?.id && edge.to === partnerTo.id && edge.relation === 'calls');
  assert.ok(partnerEdge, 'Partner dependency is missing from the signed graph');
  const manual = partnerEdge.sources.find(source => source.kind === 'manual' && source.status === 'declared' && source.reference);
  if (enrollment.manualDependency) assert.ok(manual, 'Missing signed operator declaration for the partner dependency');
  const internal = node(checkAt(finalCheck, paths.internal).path.to.id);
  assert.ok(internal && graph.gaps.some(gap => gap.node === internal.id && gap.source === 'workflow-probe' &&
    (gap.vantage ?? null) === paths.internal.observer), 'The signed graph is missing the internal observer coverage gap');

  return { targetSha256: enrollment.targetSha256, environment: scope.selected.environment, workflow: enrollment.workflow,
    version: enrollment.version, policy: enrollment.policy, supportGroup: enrollment.supportGroup, incident: incident.id,
    orderAcknowledgedAt: recovered.outcome.observedAt, recoveryVerifiedAt: closure.at, manualDependencyRecorded: Boolean(manual),
    internalObserverGap: { ...paths.internal, graphAt: graph.at },
    baselineCoverage: measureWorkflowCoverage(initial, initial.at),
    evidenceSha256: { baseline: hash(baseline), pending: hash(pending), recovery: hash(recovery), graph: hash(dependencyGraph) } };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [plan, verification, baseline, pending, recovery, graph, ...extra] = process.argv.slice(2);
    assert.ok(plan && verification && baseline && pending && recovery && graph && !extra.length,
      'Usage: node src/trust-pilot-review.mjs pilot.json verification.json baseline.json pending.json incident.json graph.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyPilotReview(read(plan), {
      baseline: read(baseline), pending: read(pending), recovery: read(recovery), graph: read(graph),
    }, verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
