import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { replay, verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

function checkManifest(report, scenario, expectedSource) {
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.scenario, scenario);
  assert.match(report.sourceRevision, /^[a-f0-9]{40}$/);
  if (expectedSource !== undefined) assert.equal(report.sourceRevision, expectedSource);
}

function signed(document, kind, scope) {
  return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
}

function releaseAtSource(document, scope, source) {
  const summary = verifyReleaseExport(document, scope);
  const { state } = replay(document.events, scope);
  assert.equal(state.proposal.sourceCommit, source, 'A signed release belongs to another source revision');
  return summary;
}

export function verifyEmergencyRotation(report, expectedSource) {
  checkManifest(report, 'emergency-rotation', expectedSource);
  const { manifest } = report;
  assert.equal(new Set(manifest.targets).size, 2);
  const scopes = new Map(report.verification.map(config => [config.manifest.targetId, verificationScope(config)]));
  assert.deepEqual([...scopes.keys()], manifest.targets);
  const first = scopes.get(manifest.targets[0]);
  const [initial, intervening, completed] = [report.held, report.interveningHold, report.completed].map(document => {
    verifyTrustExport(document, 'trust-rollout', first, scopes);
    const rollout = signed(document, 'trust-rollout', first);
    assert.equal(rollout.workflowId, manifest.workflow);
    assert.deepEqual(rollout.waves.map(wave => wave.target), manifest.targets);
    for (const [index, wave] of rollout.waves.entries()) {
      const release = releaseAtSource(rollout.releaseExports[index], scopes.get(wave.target), report.sourceRevision);
      assert.equal(release.releaseId, wave.id);
    }
    return rollout;
  });
  assert.equal(initial.id, completed.id);
  assert.equal(intervening.id, completed.id);
  assert.ok(initial.at < intervening.at && intervening.at < completed.at);
  assert.equal(initial.status, 'held');
  assert.equal(initial.shadow.lane, 'rehearsal');
  assert.equal(initial.shadow.evidence.state, 'healthy');
  const { pinned, reload, external } = manifest.consumers;
  const exposure = Object.fromEntries(initial.exposures.map(item => [item.consumer, item.status]));
  assert.deepEqual(exposure, { [pinned]: 'loaded-different-digest', [reload]: 'loaded-different-digest', [external]: 'loaded-unknown' });
  assert.equal(initial.shadow.consumerProof.find(row => row.rule.id === pinned).rule.store, 'certificate-pin');
  assert.equal(initial.shadow.consumerProof.find(row => row.rule.id === reload).rule.refresh, 'manual');
  assert.equal(intervening.waves[0].status, 'verified');
  assert.equal(intervening.waves[1].status, 'approved');
  assert.equal(intervening.retired, false);
  assert.equal(intervening.rotationLive[0].consumerProof.find(row => row.rule.id === reload).status, 'loaded-different-digest');
  assert.equal(completed.retired, true);
  assert.ok(completed.usedExceptions.length && completed.usedExceptions.every(item => item.target === manifest.targets[0]));
  for (const [index, proof] of completed.rotationLive.entries()) {
    for (const check of proof.evidence.paths.flatMap(pathChecks)) {
      assert.equal(check.status, 'healthy');
      assert.equal(check.retirement.identitySha256, completed.waves[index].rotation.retiredIdentity);
      assert.equal(check.retirement.outcome, 'rejected');
    }
    assert.ok(proof.consumerProof.every(item => item.status === 'ready'));
  }
  const graph = signed(report.graphProof, 'trust-graph-impact', first);
  verifyTrustExport(report.graphProof, 'trust-graph-impact', first, scopes);
  assert.equal(graph.graph.workflow, manifest.workflow);
  const partner = graph.result.matches.find(item => item.node.kind === 'partner' && item.node.ref === manifest.externalPartner);
  assert.equal(partner.confidence, 'unknown');
  assert.ok(graph.result.gaps.some(gap => gap.node === partner.node.id));
  assert.ok(graph.at <= initial.at);
  const response = signed(report.response, 'trust-incident', first);
  assert.equal(verifyTrustExport(report.response, 'trust-incident', first, scopes).recoveryVerified, true);
  assert.equal(response.workflow, manifest.workflow);
  assert.ok(response.events[0].at >= intervening.at && response.events.at(-1).at <= completed.at);
  assert.deepEqual(response.actions.map(action => action.type), ['acknowledged', 'mitigation']);
  assert.ok(response.checks[0].paths.flatMap(pathChecks).some(check => check.retirement?.outcome === 'accepted'));
  assert.deepEqual(report.before.map(item => item.target), manifest.targets);
  assert.deepEqual(report.after.map(item => item.target), manifest.targets);
  for (const [index, item] of report.before.entries()) {
    const scope = scopes.get(item.target);
    assert.equal(verifyTrustExport(item.impact, 'trust-impact', scope, scopes).observed, 1);
    assert.equal(signed(item.impact, 'trust-impact', scope).subject.id, completed.waves[index].rotation.retiredIdentity);
  }
  for (const item of report.after) {
    const result = verifyTrustExport(item.transition, 'trust-transition', scopes.get(item.target), scopes);
    assert.equal(result.totals.legacy, 1);
    assert.ok(result.totals.hybrid >= 1);
  }
  return { scenario: report.scenario, targets: manifest.targets, retirementVerified: true, externalGapRecorded: true };
}

export function verifyArtifactRecovery(report, expectedSource) {
  checkManifest(report, 'artifact-recovery', expectedSource);
  const { manifest } = report;
  const scope = verificationScope(report.verification);
  assert.equal(scope.selected.targetId, manifest.target);
  const [blocked, rollback, replacement] = [report.blocked, report.rollback, report.replacement].map(document => {
    const result = releaseAtSource(document, scope, report.sourceRevision);
    assert.deepEqual(result.artifact.workflow, { id: manifest.workflow, version: manifest.version, path: manifest.path });
    return result;
  });
  assert.equal(blocked.status, 'blocked');
  assert.equal(blocked.artifact.candidate.reason, 'retired-signer');
  assert.match(blocked.artifact.candidate.sha256, /^[a-f0-9]{64}$/);
  assert.equal(blocked.deployedArtifact, null);
  assert.deepEqual(blocked.timeline.map(item => item.action), ['propose']);
  assert.equal(rollback.status, 'rolled-back');
  const mismatch = rollback.timeline.find(item => item.finding === 'deployed-artifact-mismatch' && item.status === 'rollback-required');
  const event = signed(report.rollback.events[mismatch.sequence - 1], 'release-event', scope);
  const { payload: mounted } = openSignedEnvelope(event.data.artifactDeployment, 'artifact-deployment', [scope.artifactPolicy.deployer]);
  assert.equal(mounted.artifactSha256, blocked.artifact.candidate.sha256);
  assert.equal(rollback.deployedArtifact.sha256, rollback.artifact.recovery.sha256);
  assert.equal(replacement.status, 'verified');
  assert.equal(replacement.artifact.candidate.status, 'accepted');
  assert.equal(replacement.deployedArtifact.sha256, replacement.artifact.candidate.sha256);
  assert.notEqual(replacement.deployedArtifact.sha256, blocked.artifact.candidate.sha256);
  const scopes = new Map([[manifest.target, scope]]);
  assert.equal(verifyTrustExport(report.heldRollout, 'trust-rollout', scope, scopes).status, 'awaiting-final-evidence');
  assert.equal(verifyTrustExport(report.rollout, 'trust-rollout', scope, scopes).retired, true);
  const held = signed(report.heldRollout, 'trust-rollout', scope);
  const final = signed(report.rollout, 'trust-rollout', scope);
  assert.equal(held.id, final.id);
  assert.equal(final.workflowId, manifest.workflow);
  assert.deepEqual(final.waves.map(wave => wave.id), [replacement.releaseId]);
  assert.deepEqual(held.consumerReadiness.map(row => row.status), ['loaded-different-digest', 'loaded-unknown']);
  assert.ok(final.consumerReadiness.every(row => row.status === 'ready'));
  return { scenario: report.scenario, retiredSignerDenied: true, rollbackVerified: true, replacementVerified: true };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [directory, source, ...extra] = process.argv.slice(2);
  assert.ok(directory && !extra.length, 'Usage: node test/control/verify-recovery-scenarios.mjs evidence-directory [source-commit]');
  const read = name => JSON.parse(readFileSync(join(directory, name), 'utf8'));
  console.log(JSON.stringify(verifyEmergencyRotation(read('emergency-rotation.json'), source)));
  console.log(JSON.stringify(verifyArtifactRecovery(read('artifact-recovery.json'), source)));
}
