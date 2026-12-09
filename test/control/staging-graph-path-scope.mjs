import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { graphPathReviewGaps } from '../../src/trust-graph.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const stages = ['unreviewed', 'reviewed', 'unknown', 'absent', 'removed'];

export function verifyStagingGraphScope(packet, scope, revision) {
  assert.match(revision, /^[a-f0-9]{40}$/);
  requireShape(packet, ['schemaVersion', 'kind', 'evidenceClass', 'path', 'graphs', 'pending', 'incident']);
  assert.equal(packet.schemaVersion, 1);
  assert.equal(packet.kind, 'staging-graph-path-scope');
  assert.equal(packet.evidenceClass, 'owned-staging');
  assert.equal(scope.selected.environment, 'staging');
  assert.match(packet.path, sha256);
  requireShape(packet.graphs, stages);

  function read(document, kind) {
    const report = verifyTrustExport(document, kind, scope);
    const { payload } = openSignedEnvelope(document, kind, [scope.coordinator]);
    assert.equal(payload.coordinatorBuild?.sourceRevision, revision, 'Staging evidence came from another coordinator build');
    return { payload, report };
  }

  const graphs = stages.map(stage => {
    const { payload } = read(packet.graphs[stage], 'trust-graph-impact');
    assert.equal(payload.input.direction, 'dependencies');
    assert.equal(payload.input.subject, payload.graph.root);
    assert.ok(!payload.graph.truncated && !payload.result.truncated);
    return payload.graph;
  });
  const [unreviewed, reviewed, unknown, absent, removed] = graphs;
  const { required } = unreviewed.workflowPathReview;
  const { path } = packet;
  const gap = graphPathReviewGaps(unreviewed).find(item => item.path === path);
  assert.ok(gap?.supportGroup?.id, 'The new dependency requires review and an accountable support group');
  const originalReview = unreviewed.workflowPathReview.reviewed;
  assert.ok(!originalReview.includes(path) && !required.includes(path));
  assert.deepEqual(removed.workflowPathReview.reviewed, originalReview);
  for (const [index, graph] of graphs.entries()) {
    assert.equal(graph.workflow, unreviewed.workflow);
    assert.equal(graph.policy, unreviewed.policy);
    assert.deepEqual(graph.workflowPathReview.required, required);
    if (index) assert.ok(graph.at >= graphs[index - 1].at, 'Scope checkpoints are out of order');
  }
  assert.equal(new Set([unreviewed.version, reviewed.version, removed.version]).size, 3, 'Confirmation and removal each require a new revision');
  for (const [graph, status] of [[reviewed, 'present'], [unknown, 'unknown'], [absent, 'absent']]) {
    assert.equal(graph.version, reviewed.version);
    assert.equal(graph.monitoringSince, reviewed.monitoringSince);
    assert.deepEqual(graph.workflowPathReview.reviewed, [...originalReview, path].sort());
    assert.equal(graph.reviewedGraphPathStates?.find(item => item.path === path)?.status, status);
  }

  const { payload: pending } = read(packet.pending, 'workflow-health');
  const { payload: incident, report: recovery } = read(packet.incident, 'trust-incident');
  assert.ok(recovery.recoveryVerified && pending.incident?.open && pending.incident.id === incident.id);
  assert.equal(pending.workflow, removed.workflow);
  assert.equal(incident.workflow, removed.workflow);
  assert.equal(pending.version, removed.version);
  assert.equal(pending.policy, removed.policy);
  assert.equal(pending.since, removed.monitoringSince);
  assert.equal(pending.reviewedPathsSha256, hash(originalReview));
  assert.ok(removed.at <= incident.events[0].at && incident.events[0].at <= pending.at && pending.at <= incident.events.at(-1).at);
  assert.deepEqual(pending.paths.map(item => item.path.id).sort(), required);
  const closure = incident.checks.at(-1);
  assert.equal(closure.version, pending.version);
  assert.equal(closure.since, pending.since);
  assert.deepEqual(closure.paths.map(item => item.path.id).sort(), required);
  const operations = pending.paths.map(item => {
    const waiting = pathChecks(item)[0];
    const recovered = pathChecks(closure.paths.find(row => row.path.id === item.path.id))[0];
    assert.match(waiting.operationSha256, sha256);
    assert.equal(waiting.trust, 'accepted');
    assert.equal(waiting.outcome?.status, 'missing');
    assert.equal(recovered.operationSha256, waiting.operationSha256);
    assert.equal(recovered.outcome?.status, 'passed');
    assert.equal(recovered.outcome?.provenance, 'application');
    return { path: item.path.id, operationSha256: recovered.operationSha256, owner: item.owner?.id ?? null };
  });
  return { evidenceClass: packet.evidenceClass, sourceRevision: revision, workflow: removed.workflow,
    path: { id: path, from: gap.from, to: gap.to, owner: gap.supportGroup.id }, stages,
    workflowRevisions: [unreviewed.version, reviewed.version, removed.version], incident: incident.id,
    recoveryAt: incident.events.at(-1).at, operations, evidenceSha256: hash(packet) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [packet, verification, revision, ...extra] = process.argv.slice(2);
    assert.ok(packet && verification && revision && !extra.length,
      'Usage: node test/control/staging-graph-path-scope.mjs packet.json verification.json source-commit');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyStagingGraphScope(read(packet), verificationScope(read(verification)), revision)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
