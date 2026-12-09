import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, requireShape, sha256 } from '../../src/release-state.mjs';
import { cbomReference } from '../../src/trust-cbom.mjs';
import { verifyCbomCoverage, verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { delegatedVerifierRef } from '../../src/trust-graph.mjs';
import { verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

export function verifyDelegatedAction(report, expectedSource, requireReceipts = false, requireScope = false, requireIdentityImpact = false) {
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.scenario, 'delegated-agent-action');
  if (expectedSource !== undefined) assert.equal(report.sourceRevision, expectedSource);
  if (report.sourceRevision !== null) assert.match(report.sourceRevision, /^[a-f0-9]{40}$/);
  const scope = verificationScope(report.verification);
  const { manifest } = report;
  const hasScopeEvidence = Object.hasOwn(report, 'outOfScopeAcceptance');
  if (requireScope) assert.ok(hasScopeEvidence, 'Missing signed delegated scope evidence');
  if (requireIdentityImpact) assert.ok(report.identityImpact, 'Missing signed delegated identity impact');
  for (const digest of [manifest.affected, manifest.control, manifest.baselineVersion, manifest.version, manifest.retired]) assert.match(digest, sha256);
  assert.notEqual(manifest.affected, manifest.control);
  assert.notEqual(manifest.baselineVersion, manifest.version);
  assert.equal(manifest.policy, hash({ workflow: manifest.workflow, scenario: report.scenario, sourceRevision: report.sourceRevision }));
  const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  const [baseline, denied, awaiting] = [report.baseline, report.denied, report.awaitingRetiredCheck].map((document, index) => {
    verifyTrustExport(document, 'workflow-health', scope);
    const snapshot = signed(document, 'workflow-health');
    assert.equal(snapshot.workflow, manifest.workflow);
    assert.equal(snapshot.policy, manifest.policy);
    assert.equal(snapshot.version, index === 0 ? manifest.baselineVersion : manifest.version);
    assert.equal(snapshot.requiredDecisions[manifest.affected].retiredCredentialSha256, index === 0 ? null : manifest.retired);
    assert.equal(snapshot.requiredDecisions[manifest.control].retiredCredentialSha256, null);
    return snapshot;
  });
  const check = (snapshot, path) => {
    const result = snapshot.paths.find(item => item.path.id === path);
    assert.ok(result?.evidence, 'Missing workflow path evidence');
    return result;
  };
  const decisionFor = (path, purpose, status) => {
    const entry = path.decisions.find(item => item.purpose === purpose);
    assert.equal(entry.status, status);
    if (entry.decision) {
      assert.equal(entry.decision.profile, 'delegated-action');
      for (const field of ['action', 'actorSha256', 'principalSha256', 'issuerSha256', 'audienceSha256']) {
        assert.equal(entry.decision[field], manifest[field], 'The delegated action is outside the approved customer or audience');
      }
      assert.equal(entry.decision.operationSha256, path.operationSha256);
    }
    return entry.decision;
  };
  const completed = path => {
    assert.equal(path.trust, 'accepted');
    assert.equal(path.outcome.status, 'passed');
    assert.equal(path.outcome.assertion, manifest.outcome);
  };
  const initialPath = check(baseline, manifest.affected);
  assert.equal(baseline.state, 'healthy');
  assert.ok(!baseline.incident?.open);
  completed(initialPath);
  assert.equal(decisionFor(initialPath, 'operation', 'accepted').credentialSha256, manifest.retired);
  const deniedPath = check(denied, manifest.affected);
  assert.equal(denied.state, 'broken');
  const rejected = decisionFor(deniedPath, 'operation', 'denied');
  assert.equal(rejected.reason, 'revoked');
  assert.equal(rejected.credentialSha256, manifest.retired);
  assert.equal(deniedPath.outcome.status, 'missing');
  const awaitingPath = check(awaiting, manifest.affected);
  assert.equal(awaiting.state, 'unverified');
  completed(awaitingPath);
  const successor = decisionFor(awaitingPath, 'operation', 'accepted');
  assert.notEqual(successor.credentialSha256, manifest.retired);
  assert.equal(decisionFor(awaitingPath, 'retirement', 'missing'), null);
  assert.equal(new Set([initialPath.operationSha256, deniedPath.operationSha256, awaitingPath.operationSha256]).size, 3);
  const incident = signed(report.recovered, 'trust-incident');
  const summary = verifyTrustExport(report.recovered, 'trust-incident', scope);
  assert.equal(summary.recoveryVerified, true);
  assert.equal(summary.missingEvidenceEvents, 0);
  assert.equal(incident.workflow, manifest.workflow);
  assert.equal(incident.events[0].findings[0].path, manifest.affected);
  assert.ok(baseline.at <= denied.at && denied.at <= awaiting.at && awaiting.at <= incident.events.at(-1).at);
  for (const state of [denied, awaiting]) assert.deepEqual(state.incident, { id: incident.id, open: true });
  const final = incident.checks.at(-1);
  assert.equal(final.version, manifest.version);
  assert.equal(final.policy, manifest.policy);
  const recovery = check(final, manifest.affected);
  completed(recovery);
  assert.equal(recovery.operationSha256, awaitingPath.operationSha256);
  assert.equal(decisionFor(recovery, 'operation', 'accepted').credentialSha256, successor.credentialSha256);
  const retired = decisionFor(recovery, 'retirement', 'rejected');
  assert.equal(retired.credentialSha256, manifest.retired);
  assert.equal(retired.reason, 'revoked');
  const controlGrant = decisionFor(check(baseline, manifest.control), 'operation', 'accepted').credentialSha256;
  assert.ok(![manifest.retired, successor.credentialSha256].includes(controlGrant));
  const states = [baseline, denied, awaiting, final];
  if (hasScopeEvidence) {
    assert.equal(verifyTrustExport(report.outOfScopeAcceptance, 'workflow-health', scope).status, 'policy-violation');
    const checkpoint = signed(report.outOfScopeAcceptance, 'workflow-health');
    for (const field of ['workflow', 'policy', 'version', 'since']) assert.equal(checkpoint[field], denied[field]);
    assert.deepEqual(checkpoint.incident, { id: incident.id, open: true });
    assert.ok(denied.at <= checkpoint.at && checkpoint.at <= awaiting.at);
    assert.ok(incident.events.some(event => event.findings.some(item => item.path === manifest.affected && item.status === 'policy-violation')));
    const mismatch = check(checkpoint, manifest.affected);
    assert.equal(mismatch.status, 'policy-violation');
    completed(mismatch);
    assert.ok(![initialPath, deniedPath, awaitingPath].some(item => item.operationSha256 === mismatch.operationSha256));
    const decision = mismatch.decisions.find(entry => entry.purpose === 'operation');
    assert.equal(decision.status, 'policy-violation');
    assert.equal(decision.decision.result, 'accepted');
    assert.notEqual(decision.decision.principalSha256, manifest.principalSha256);
    for (const field of ['action', 'actorSha256', 'issuerSha256', 'audienceSha256']) assert.equal(decision.decision[field], manifest[field]);
    states.push(checkpoint);
    for (const state of states) {
      for (const path of [manifest.affected, manifest.control]) {
        assert.equal(state.requiredDecisions[path].actorSha256, manifest.actorSha256);
        assert.equal(state.requiredDecisions[path].principalSha256, manifest.principalSha256);
      }
    }
  }
  for (const state of states) {
    const control = check(state, manifest.control);
    assert.equal(control.status, 'healthy');
    completed(control);
    assert.equal(decisionFor(control, 'operation', 'accepted').credentialSha256, controlGrant);
  }
  for (const [reportKey, credential, observed] of [['credentialImpact', successor.credentialSha256, 1], ['retiredImpact', manifest.retired, 0]]) {
    const impact = signed(report[reportKey], 'trust-impact');
    assert.deepEqual({ id: impact.subject.id, kind: impact.subject.kind }, { id: credential, kind: 'credential' });
    assert.equal(verifyTrustExport(report[reportKey], 'trust-impact', scope).observed, observed);
  }
  const transition = verifyTrustExport(report.transition, 'trust-transition', scope);
  const transitionEvidence = signed(report.transition, 'trust-transition');
  assert.equal(transitionEvidence.workflow.id, manifest.workflow);
  assert.equal(transitionEvidence.workflow.version, manifest.version);
  assert.equal(transitionEvidence.policy, manifest.policy);
  assert.deepEqual(transitionEvidence.selections.legacy, [manifest.retired]);
  assert.deepEqual(transitionEvidence.selections.successor, [successor.credentialSha256]);
  assert.equal(transition.totals.legacy, 1);
  assert.equal(transition.totals.successor, 1);
  if (requireReceipts) assert.ok(report.transitionWorkflowHealth, 'Missing signed workflow scope for credential transition receipts');
  let credentialTransitionVerified;
  if (report.transitionWorkflowHealth) {
    const coverage = verifyTransitionCoverage(report.transition, report.transitionWorkflowHealth, scope);
    assert.equal(coverage.probeReceiptsVerified, hasScopeEvidence ? 4 : 3);
    assert.equal(coverage.verifierReceiptsVerified, hasScopeEvidence ? 4 : 3);
    assert.deepEqual(new Set(coverage.observerCoverage.map(row => row.path)), new Set([manifest.affected, manifest.control]));
    credentialTransitionVerified = true;
  }
  let credentialInventoryVerified;
  if (report.credentialCbom || report.credentialCbomHealth) {
    assert.ok(report.credentialCbom && report.credentialCbomHealth, 'Supply both signed credential inventory and workflow health');
    const coverage = verifyCbomCoverage(report.credentialCbom, report.credentialCbomHealth, scope);
    assert.equal(coverage.workflowRevision, manifest.version);
    assert.equal(coverage.policy, manifest.policy);
    const decisions = coverage.pairs.find(pair => pair.path === manifest.affected).verifiers;
    const ref = credential => cbomReference(scope.selected.targetSha256, 'credential', credential);
    assert.deepEqual(decisions.map(({ purpose, status, credentialRef, runtimeUse }) => [purpose, status, credentialRef, runtimeUse]),
      [['operation', 'accepted', ref(successor.credentialSha256), true], ['retirement', 'rejected', ref(manifest.retired), false]]);
    assert.ok(coverage.pairs.find(pair => pair.path === manifest.control).verifiers.some(decision =>
      decision.credentialRef === ref(controlGrant) && decision.runtimeUse));
    credentialInventoryVerified = true;
  }
  let identityImpactVerified;
  if (report.identityImpact) {
    assert.ok(hasScopeEvidence, 'Identity impact requires the out-of-scope workflow checkpoint');
    requireShape(report.identityImpact, ['principalWhileUnverified', 'recoveredPrincipal', 'recoveredAgent']);
    const outOfScope = signed(report.outOfScopeAcceptance, 'workflow-health');
    for (const [name, kind, ref, confidence, checkpoint] of [
      ['principalWhileUnverified', 'service-account', manifest.principalSha256, 'unknown', outOfScope],
      ['recoveredPrincipal', 'service-account', manifest.principalSha256, 'confirmed', final],
      ['recoveredAgent', 'workload', manifest.actorSha256, 'confirmed', final],
    ]) {
      const document = report.identityImpact[name];
      verifyTrustExport(document, 'trust-graph-impact', scope);
      const { graph, input, result } = signed(document, 'trust-graph-impact');
      assert.equal(graph.workflow, manifest.workflow);
      assert.equal(graph.version, manifest.version);
      assert.equal(graph.policy, manifest.policy);
      assert.equal(input.direction, 'consumers');
      assert.equal(input.action, 'revoke');
      assert.deepEqual({ kind: result.subject.kind, ref: result.subject.ref }, { kind, ref });
      const rule = checkpoint.requiredDecisions[manifest.affected];
      assert.deepEqual(graph.delegatedEnrollments[manifest.affected].rule, rule);
      const verifier = delegatedVerifierRef(rule.source, manifest.affected);
      const match = result.matches.find(item => item.node.kind === 'verifier' && item.node.ref === verifier);
      assert.equal(match?.confidence, confidence);
      assert.deepEqual(match.owner, check(checkpoint, manifest.affected).owner);
      assert.equal(graph.gaps.some(gap => gap.source === 'delegated-identities' && gap.path === manifest.affected), confidence === 'unknown');
      assert.ok(confidence === 'unknown' ? graph.at >= outOfScope.at && graph.at <= awaiting.at : graph.at >= incident.events.at(-1).at);
    }
    identityImpactVerified = true;
  }
  let identityInventoryVerified;
  if (report.identityCbom) {
    assert.ok(hasScopeEvidence, 'Delegated identity inventory requires the signed scope checkpoint');
    requireShape(report.identityCbom, ['outOfScope', 'recovered']);
    const outside = signed(report.outOfScopeAcceptance, 'workflow-health');
    const actorRef = cbomReference(scope.selected.targetSha256, 'delegated-agent', manifest.actorSha256);
    const principalRef = cbomReference(scope.selected.targetSha256, 'represented-principal', manifest.principalSha256);
    for (const [name, checkpoint, expectedCoverage, expectedStatus] of [
      ['outOfScope', outside, 'unknown', 'policy-violation'], ['recovered', final, 'observed', 'accepted'],
    ]) {
      const bundle = report.identityCbom[name];
      const review = verifyWorkflowCbomEvidence(bundle, scope);
      assert.equal(review.workflow, manifest.workflow);
      assert.equal(review.workflowRevision, manifest.version);
      assert.equal(review.policy, manifest.policy);
      const pair = review.pairs.find(item => item.path === manifest.affected);
      const identity = pair.delegatedIdentity;
      const path = check(checkpoint, manifest.affected);
      const operation = path.decisions.find(item => item.purpose === 'operation');
      assert.equal(identity.coverage, expectedCoverage);
      assert.equal(identity.actorRef, actorRef);
      assert.equal(identity.principalRef, principalRef);
      assert.equal(identity.source, operation.decision.source);
      assert.equal(identity.presented.receiptSha256, hash(operation.evidence));
      assert.equal(identity.presented.actorRef, actorRef);
      assert.equal(identity.presented.principalRef, cbomReference(scope.selected.targetSha256, 'represented-principal', operation.decision.principalSha256));
      assert.equal(identity.presented.status, expectedStatus);
      assert.equal(pair.verifiers.find(item => item.purpose === 'operation').runtimeUse, expectedCoverage === 'observed');
      assert.equal(review.pairs.find(item => item.path === manifest.control).delegatedIdentity?.coverage, 'observed');
    }
    identityInventoryVerified = true;
  }
  return { workflow: manifest.workflow, controlStayedHealthy: true, retiredGrantRejected: true, recoveryVerified: true,
    ...(hasScopeEvidence && { delegatedScopeVerified: true }),
    ...(identityImpactVerified && { identityImpactVerified }),
    ...(identityInventoryVerified && { identityInventoryVerified }),
    ...(credentialTransitionVerified && { credentialTransitionVerified }),
    ...(credentialInventoryVerified && { credentialInventoryVerified }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [report, source, ...flags] = process.argv.slice(2);
  assert.ok(report && flags.every(flag => ['--require-verifier-receipts', '--require-delegated-scope', '--require-identity-impact', '--require-delegated-cbom'].includes(flag)),
    'Usage: node test/control/verify-delegated-action.mjs report.json [source-commit] [--require-verifier-receipts] ' +
      '[--require-delegated-scope] [--require-identity-impact] [--require-delegated-cbom]');
  const packet = JSON.parse(readFileSync(report, 'utf8'));
  if (flags.includes('--require-delegated-cbom')) assert.ok(packet.identityCbom, 'Missing bound delegated identity CBOM');
  console.log(JSON.stringify(verifyDelegatedAction(packet, source,
    flags.includes('--require-verifier-receipts'), flags.includes('--require-delegated-scope'), flags.includes('--require-identity-impact'))));
}
