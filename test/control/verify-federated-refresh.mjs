import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, sha256 } from '../../src/release-state.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { verifyFederatedCache } from '../../src/trust-federated-cache.mjs';
import { verifyApprovedTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, ...flags] = process.argv.slice(2);
const supportedFlags = ['--require-cache-evidence', '--require-coordinator-cache', '--require-signature-impact', '--require-signature-cbom', '--require-signature-transition',
  '--require-target-signature-coverage', '--require-federated-issuer-impact', '--require-retired-credential-impact',
  '--require-federated-audience-impact', '--require-verifier-transition-outcomes', '--require-gateway-telemetry', '--require-federation-lookup', '--require-algorithm-lookup', '--require-federated-credential-lookup'];
assert.ok(file && flags.every(flag => supportedFlags.includes(flag)),
  'Usage: node test/control/verify-federated-refresh.mjs evidence.json source-commit ' + supportedFlags.map(flag => '[' + flag + ']').join(' '));
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const signed = (document, kind) => openSignedEnvelope(document, kind, [scope.coordinator]).payload;
const fixture = signed(evidence, 'federated-verifier-refresh');
assert.equal(fixture.schemaVersion, 1);
assert.equal(fixture.evidenceClass, 'fixture');
assert.equal(fixture.sourceRevision, sourceRevision);
const { affected, control, staleCache, refreshedCache, retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256 } = fixture;
const credentials = [retiredCredentialSha256, successorCredentialSha256, controlCredentialSha256];
for (const digest of [affected, control, ...credentials]) assert.match(digest, sha256);
assert.notEqual(affected, control);
assert.equal(new Set(credentials).size, 3);
assert.deepEqual(staleCache.credentials, [retiredCredentialSha256]);
assert.deepEqual(refreshedCache.credentials, [retiredCredentialSha256, successorCredentialSha256]);
const includesCacheEvidence = Boolean(fixture.staleCacheEvidence || fixture.refreshedCacheEvidence);
if (flags.includes('--require-cache-evidence')) assert.ok(includesCacheEvidence, 'Missing signed verifier cache observations');
if (includesCacheEvidence) {
  for (const [document, health, expected] of [
    [fixture.staleCacheEvidence, fixture.stale, staleCache],
    [fixture.refreshedCacheEvidence, fixture.awaitingOutcome, refreshedCache],
  ]) {
    const verified = verifyFederatedCache(document, health, scope);
    assert.equal(verified.path, affected);
    assert.equal(verified.observedAt, expected.at);
    assert.deepEqual(verified.credentials, [...expected.credentials].sort());
  }
}

const coordinatorCacheReports = fixture.coordinatorCacheReports;
if (flags.includes('--require-coordinator-cache')) assert.ok(coordinatorCacheReports, 'Missing signed coordinator verifier cache reports');
if (coordinatorCacheReports) {
  const review = name => verifyTrustExport(coordinatorCacheReports[name], 'trust-federated-cache-report', scope);
  const [before, pending, after] = ['stale', 'pending', 'recovered'].map(name => {
    const report = review(name);
    assert.equal(report.workflow, fixture.workflow);
    assert.equal(report.policy, fixture.policy);
    assert.equal(report.version, fixture.version);
    assert.equal(report.sources.find(source => source.path === control).status, 'unobserved');
    const row = report.sources.find(source => source.path === affected);
    assert.equal(row.retiredCredential.cache, 'present');
    assert.equal(row.status, 'observed');
    return row;
  });
  assert.deepEqual(before.credentials, [retiredCredentialSha256]);
  assert.equal(before.evidenceSha256, hash(fixture.staleCacheEvidence));
  assert.equal(before.businessOutcome, 'failed');
  assert.deepEqual(pending.credentials, [retiredCredentialSha256, successorCredentialSha256].sort());
  assert.equal(pending.evidenceSha256, hash(fixture.refreshedCacheEvidence));
  assert.equal(pending.businessOutcome, 'missing');
  assert.equal(after.retirementDecision, 'rejected');
  assert.equal(after.businessOutcome, 'passed');
}

const credentialLookup = fixture.federatedCredentialLookup;
if (flags.includes('--require-federated-credential-lookup')) assert.ok(credentialLookup, 'Missing signed federated key lookups');
if (credentialLookup) {
  const review = checkpoint => verifyTrustExport(credentialLookup[checkpoint], 'trust-target-graph-impact', scope);
  const row = report => report.federatedCredentials.find(item => item.workflow === fixture.workflow).bindings
    .find(item => item.path === affected);
  const staleKey = review('stale');
  assert.equal(staleKey.subject.ref, retiredCredentialSha256);
  assert.deepEqual([row(staleKey).cache, row(staleKey).accepted, row(staleKey).businessOutcome], ['present', 'unknown', 'failed']);
  assert.equal(row(staleKey).cacheEvidenceSha256, hash(fixture.staleCacheEvidence));
  const pendingKey = review('pending');
  assert.equal(pendingKey.subject.ref, successorCredentialSha256);
  assert.deepEqual([row(pendingKey).cache, row(pendingKey).accepted, row(pendingKey).businessOutcome], ['present', 'matched', 'missing']);
  const recoveredKey = review('recovered');
  assert.equal(recoveredKey.subject.ref, retiredCredentialSha256);
  assert.deepEqual([row(recoveredKey).cache, row(recoveredKey).accepted, row(recoveredKey).retirement, row(recoveredKey).businessOutcome],
    ['present', 'different-key', 'rejected', 'passed']);
  const unknownKey = review('unknown');
  assert.equal(unknownKey.matched, 0);
  assert.ok(unknownKey.coverageWorkflows.some(item => item.workflow === 'returns'));
}

function paths(snapshot) {
  assert.equal(snapshot.version, fixture.version);
  assert.equal(snapshot.policy, fixture.policy);
  assert.deepEqual(snapshot.paths.map(item => item.path.id).sort(), [affected, control].sort());
  assert.equal(snapshot.requiredDecisions[affected].retiredCredentialSha256, retiredCredentialSha256);
  assert.equal(snapshot.requiredDecisions[control].retiredCredentialSha256, null);
  return [snapshot.paths.find(item => item.path.id === affected), snapshot.paths.find(item => item.path.id === control)];
}

function checkControl(item) {
  assert.equal(item.status, 'healthy');
  assert.equal(item.outcome.status, 'passed');
  assert.equal(item.decisions[0].status, 'accepted');
  assert.equal(item.decisions[0].decision.credentialSha256, controlCredentialSha256);
}

const [baseline, stale, awaitingOutcome, awaitingRetirement] = [
  fixture.baseline, fixture.stale, fixture.awaitingOutcome, fixture.awaitingRetirement,
].map(document => {
  verifyTrustExport(document, 'workflow-health', scope);
  const snapshot = signed(document, 'workflow-health');
  assert.equal(snapshot.workflow, fixture.workflow);
  checkControl(paths(snapshot)[1]);
  return snapshot;
});
const [before] = paths(baseline);
assert.equal(before.status, 'healthy');
assert.ok(!baseline.incident?.open);
assert.equal(before.outcome.status, 'passed');
assert.equal(before.decisions[0].status, 'accepted');
assert.equal(before.decisions[0].decision.credentialSha256, successorCredentialSha256);
const [failed, during] = paths(stale);
assert.equal(failed.trust, 'accepted');
assert.equal(failed.outcome.status, 'failed');
assert.equal(failed.decisions[0].status, 'unverified');
assert.equal(failed.decisions[0].decision.reason, 'source-unavailable');
assert.equal(failed.status, 'broken');
assert.ok(baseline.at <= staleCache.at && staleCache.at < failed.observedAt && failed.observedAt <= stale.at);
assert.ok(staleCache.at < during.observedAt && during.observedAt <= stale.at);
assert.ok(stale.at < refreshedCache.at && refreshedCache.at < awaitingOutcome.at && awaitingOutcome.at <= awaitingRetirement.at);

const [waiting] = paths(awaitingOutcome);
assert.ok(refreshedCache.at < waiting.observedAt && waiting.observedAt <= awaitingOutcome.at);
assert.equal(waiting.trust, 'accepted');
assert.equal(waiting.decisions[0].status, 'accepted');
assert.equal(waiting.decisions[0].decision.credentialSha256, successorCredentialSha256);
assert.equal(waiting.outcome.status, 'missing');
const [acknowledged] = paths(awaitingRetirement);
assert.equal(acknowledged.operationSha256, waiting.operationSha256);
assert.equal(acknowledged.outcome.status, 'passed');
assert.equal(acknowledged.decisions[1].status, 'missing');

assert.equal(verifyTrustExport(fixture.recovered, 'trust-incident', scope).recoveryVerified, true);
const incident = signed(fixture.recovered, 'trust-incident');
assert.equal(incident.workflow, fixture.workflow);
for (const state of [stale, awaitingOutcome, awaitingRetirement]) {
  assert.deepEqual(state.incident, { id: incident.id, open: true });
}
assert.ok(incident.events[0].findings.some(item => item.path === affected && item.status === 'broken'));
assert.ok(incident.events.every(event => event.findings.every(item => item.path !== control)));
assert.ok(awaitingRetirement.at <= incident.events.at(-1).at);
const [recovered, healthy] = paths(incident.checks.at(-1));
checkControl(healthy);
assert.equal(recovered.operationSha256, waiting.operationSha256);
assert.equal(recovered.outcome.status, 'passed');
assert.equal(recovered.status, 'healthy');
assert.equal(recovered.decisions[0].status, 'accepted');
assert.equal(recovered.decisions[0].decision.credentialSha256, successorCredentialSha256);
assert.equal(recovered.decisions[1].status, 'rejected');
assert.equal(recovered.decisions[1].decision.reason, 'retired-credential');
assert.equal(recovered.decisions[1].decision.credentialSha256, retiredCredentialSha256);
const includesSignatureImpact = Boolean(fixture.staleSignatureImpact || fixture.recoveredSignatureImpact);
if (flags.includes('--require-signature-impact')) assert.ok(includesSignatureImpact, 'Missing signed token signature impact');
if (includesSignatureImpact) {
  const affectedVerifier = baseline.requiredDecisions[affected].source;
  const controlVerifier = baseline.requiredDecisions[control].source;
  for (const checkpoint of [
    { document: fixture.staleSignatureImpact, at: stale.at, sources: [controlVerifier], gap: true },
    { document: fixture.recoveredSignatureImpact, at: incident.at, sources: [affectedVerifier, controlVerifier], gap: false },
  ]) {
    const result = verifyTrustExport(checkpoint.document, 'trust-graph-impact', scope);
    const { graph, input } = signed(checkpoint.document, 'trust-graph-impact');
    assert.equal(graph.at, checkpoint.at);
    assert.equal(graph.workflow, fixture.workflow);
    assert.equal(graph.version, fixture.version);
    assert.equal(graph.policy, fixture.policy);
    assert.ok(result.rootAffected && result.workflowDependency.owner?.id === 'payments');
    const signature = graph.nodes.find(node => node.id === input.subject);
    assert.equal(signature?.kind, 'algorithm');
    assert.equal(signature.ref, 'token-signature:ES256');
    const references = graph.edges.filter(edge => edge.to === signature.id && edge.relation === 'uses-algorithm');
    assert.deepEqual(references.flatMap(edge => edge.sources.filter(source => source.kind === 'verifier' && source.status === 'observed')
      .map(source => source.name)).sort(), [...checkpoint.sources].sort());
    assert.equal(graph.gaps.some(gap => gap.source === affectedVerifier && gap.reason === 'Token signing algorithm is unverified'), checkpoint.gap);
  }
}
const includesSignatureCbom = Boolean(fixture.staleCbom || fixture.recoveredCbom || fixture.recoveredHealth);
if (flags.includes('--require-signature-cbom')) assert.ok(includesSignatureCbom, 'Missing signed token signature inventory');
if (includesSignatureCbom) {
  const restoredHealth = signed(fixture.recoveredHealth, 'workflow-health');
  assert.equal(restoredHealth.at, incident.at);
  for (const [index, path] of paths(restoredHealth).entries()) {
    const closed = [recovered, healthy][index];
    assert.equal(hash(path.decisions[0].evidence), hash(closed.decisions[0].evidence), 'CBOM recovery checkpoint uses a different verifier receipt');
  }
  for (const [inventory, health, affectedCoverage] of [
    [fixture.staleCbom, fixture.stale, 'unknown'],
    [fixture.recoveredCbom, fixture.recoveredHealth, 'observed'],
  ]) {
    const review = verifyCbomCoverage(inventory, health, scope);
    assert.equal(review.workflow, fixture.workflow);
    assert.equal(review.workflowRevision, fixture.version);
    assert.equal(review.policy, fixture.policy);
    for (const [path, expected] of [[affected, affectedCoverage], [control, 'observed']]) {
      const decision = review.pairs.find(pair => pair.path === path).verifiers.find(item => item.purpose === 'operation');
      assert.equal(decision.tokenSignatureCoverage, expected);
      assert.equal(decision.tokenSignatureAlgorithm, expected === 'observed' ? 'ES256' : undefined);
      if (expected === 'observed') assert.match(decision.verifierReceiptSha256, sha256);
    }
  }
}
const targetSignature = fixture.targetSignatureImpact;
if (flags.includes('--require-target-signature-coverage')) assert.ok(targetSignature, 'Missing target-wide token signature coverage');
if (targetSignature) {
  const initial = verifyTrustExport(targetSignature.stale, 'trust-target-graph-impact', scope);
  const resolved = verifyTrustExport(targetSignature.resolved, 'trust-target-graph-impact', scope);
  const alternate = verifyTrustExport(targetSignature.alternate, 'trust-graph-impact', scope);
  for (const review of [initial, resolved]) {
    assert.equal(review.coverageProtocol, 'token-signature');
    assert.equal(review.scanned, 2);
    assert.equal(review.matched, 1);
    assert.equal(review.truncated, false);
    assert.equal(review.workflowDependencies[0].workflow, fixture.workflow);
  }
  assert.equal(initial.at, stale.at);
  assert.equal(initial.coverageWorkflows.length, 2);
  const checkoutGap = initial.coverageWorkflows.find(item => item.workflow === fixture.workflow).gaps[0];
  assert.equal(checkoutGap.path, affected);
  assert.equal(checkoutGap.evidenceSha256, hash(failed.decisions[0].evidence));
  const returns = initial.coverageWorkflows.find(item => item.workflow === 'returns');
  assert.equal(returns.gaps.length, 1);
  const [gap] = returns.gaps;
  assert.equal(gap.path, targetSignature.alternatePath);
  assert.equal(gap.vantage, targetSignature.alternateObserver);
  assert.equal(gap.owner.id, 'returns-operations');
  assert.equal(gap.evidenceSha256, null);
  assert.deepEqual(resolved.coverageWorkflows, []);
  assert.ok(alternate.rootAffected && alternate.workflow === returns.workflow && alternate.at === resolved.at);
  const { graph, input } = signed(targetSignature.alternate, 'trust-graph-impact');
  assert.equal(graph.nodes.find(node => node.id === input.subject)?.ref, 'token-signature:RS256');
  assert.ok(graph.edges.some(edge => edge.to === input.subject && edge.sources.some(source =>
    source.status === 'observed' && source.path === gap.path && source.vantage === gap.vantage)));
  const original = signed(targetSignature.stale, 'trust-target-graph-impact').coverageRecords[0].graph;
  assert.equal(graph.version, original.version);
  assert.deepEqual(graph.federatedEnrollments ?? graph.tokenSignatureEnrollments,
    original.federatedEnrollments ?? original.tokenSignatureEnrollments);
}
const includesSignatureTransition = Boolean(fixture.signatureTransition || fixture.signatureTransitionApproval || fixture.signatureTransitionHealth);
if (flags.includes('--require-signature-transition')) assert.ok(includesSignatureTransition, 'Missing signed token signature transition');
if (includesSignatureTransition) {
  const review = verifyApprovedTransitionCoverage(fixture.signatureTransition, fixture.signatureTransitionHealth, fixture.signatureTransitionApproval, scope);
  assert.equal(review.workflow, fixture.workflow);
  assert.equal(review.workflowRevision, fixture.version);
  assert.equal(review.policy, fixture.policy);
  assert.equal(review.purpose, 'federation-token-signature');
  assert.equal(review.approval.evidenceClass, fixture.evidenceClass);
  assert.deepEqual(review.selections, { legacy: ['rs256'], successor: ['es256'], hybrid: [] });
  assert.deepEqual(review.totals, { attempts: 8, legacy: 2, successor: 5, hybrid: 0, other: 0, unknown: 1,
    succeeded: 7, failed: 0, inconclusive: 1 });
  assert.equal(review.verifierReceiptsVerified, review.verifierOutcomes ? 8 : 7);
  if (review.verifierOutcomes) assert.deepEqual(review.verifierOutcomes, { authorized: 7, 'source-unavailable': 1 });
  assert.equal(review.readiness.aggregate.meetsTarget, true);
  assert.equal(review.readiness.status, 'hold');
  assert.deepEqual(review.readiness.cohorts.find(cohort => cohort.path === control).reasons, ['below-adoption-target']);
}
const tokenLookup = fixture.exactTokenAlgorithmLookup;
if (flags.includes('--require-algorithm-lookup')) assert.ok(tokenLookup, 'Missing signed token signing algorithm lookup');
if (tokenLookup) {
  const unknown = verifyTrustExport(tokenLookup.stale, 'trust-target-graph-impact', scope);
  const resolved = verifyTrustExport(tokenLookup.resolved, 'trust-target-graph-impact', scope);
  assert.equal(unknown.subject.ref, 'token-signature:es256');
  assert.equal(unknown.coverageProtocol, 'token-signature');
  assert.equal(resolved.subject.ref, unknown.subject.ref);
  assert.deepEqual(unknown.coverageWorkflows.flatMap(item => item.gaps.map(gap => gap.path)).sort(),
    [affected, fixture.targetSignatureImpact.alternatePath].sort());
  assert.equal(resolved.affectedWorkflows, 1);
  assert.deepEqual(resolved.coverageWorkflows, []);
}
const issuerImpact = fixture.issuerImpact;
if (flags.includes('--require-federated-issuer-impact')) assert.ok(issuerImpact, 'Missing target-wide federated issuer impact');
if (issuerImpact) {
  const configuredIssuer = baseline.requiredDecisions[affected].issuerSha256;
  const healthyIssuer = baseline.requiredDecisions[control].issuerSha256;
  assert.notEqual(configuredIssuer, healthyIssuer);
  assert.equal(baseline.requiredDecisions[affected].source, baseline.requiredDecisions[control].source);
  for (const { document, issuer, expectedPaths, confidence, time } of [
    { document: issuerImpact.configured, issuer: configuredIssuer, expectedPaths: [affected, issuerImpact.returnsPath], confidence: ['unknown', 'unknown'] },
    { document: issuerImpact.stale, issuer: configuredIssuer, expectedPaths: [affected, issuerImpact.returnsPath], confidence: ['unknown', 'unknown'], time: stale.at },
    { document: issuerImpact.control, issuer: healthyIssuer, expectedPaths: [], confidence: ['confirmed'], time: stale.at },
    { document: issuerImpact.awaitingOutcome, issuer: configuredIssuer, expectedPaths: [issuerImpact.returnsPath], confidence: ['confirmed', 'unknown'], time: awaitingOutcome.at },
    { document: issuerImpact.confirmed, issuer: configuredIssuer, expectedPaths: [], confidence: ['confirmed', 'confirmed'] },
  ]) {
    const review = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    const { records } = signed(document, 'trust-target-graph-impact');
    assert.equal(review.coverageProtocol, 'federated-issuer');
    assert.equal(review.scanned, 2);
    assert.equal(review.truncated, false);
    if (time) assert.equal(review.at, time);
    assert.equal(records[0].result.subject.ref, issuer);
    assert.deepEqual(review.workflowDependencies.map(item => item.confidence), confidence);
    const gaps = review.coverageWorkflows.flatMap(workflow => workflow.gaps);
    assert.deepEqual(gaps.map(gap => gap.path), expectedPaths);
    for (const gap of gaps) {
      if (gap.path === issuerImpact.returnsPath) {
        assert.equal(gap.owner.id, 'returns-operations');
        assert.equal(gap.vantage, issuerImpact.returnsObserver);
        assert.equal(gap.evidenceSha256, null);
      } else assert.equal(gap.evidenceSha256, document === issuerImpact.stale ? hash(failed.decisions[0].evidence) : null);
    }
    const observed = records[0].graph.edges.filter(edge => edge.to === records[0].result.subject.id)
      .flatMap(edge => edge.sources.filter(source => source.kind === 'verifier' && source.status === 'observed'));
    if (document === issuerImpact.control) {
      assert.deepEqual(observed.map(source => source.path), [control]);
      assert.equal(observed[0].reference, hash(during.decisions[0].evidence));
    } else if (document === issuerImpact.awaitingOutcome) {
      assert.deepEqual(observed.map(source => source.path), [affected]);
      assert.equal(observed[0].reference, hash(waiting.decisions[0].evidence));
      assert.equal(waiting.outcome.status, 'missing');
      assert.ok(awaitingOutcome.incident.open);
    }
  }
  const unpinned = verifyTrustExport(issuerImpact.unpinned, 'trust-target-graph-impact', scope);
  const differentiated = verifyTrustExport(issuerImpact.differentiated, 'trust-target-graph-impact', scope);
  const settlement = verifyTrustExport(issuerImpact.settlement, 'trust-target-graph-impact', scope);
  for (const review of [unpinned, differentiated, settlement]) {
    assert.equal(review.scanned, 3);
    assert.equal(review.matched, 2);
    assert.equal(review.truncated, false);
  }
  assert.deepEqual(unpinned.coverageWorkflows.map(item => item.workflow), ['settlement']);
  assert.deepEqual(differentiated.coverageWorkflows, []);
  const [unknownSource] = signed(issuerImpact.unpinned, 'trust-target-graph-impact').coverageRecords;
  const [acceptedSource] = signed(issuerImpact.settlement, 'trust-target-graph-impact').records.filter(record => record.graph.workflow === 'settlement');
  assert.equal(acceptedSource.graph.version, unknownSource.graph.version);
  assert.deepEqual(acceptedSource.graph.federatedEnrollments, unknownSource.graph.federatedEnrollments);
  const [gap] = unpinned.coverageWorkflows[0].gaps;
  assert.equal(unknownSource.graph.federatedEnrollments[gap.path].rule.issuerSha256, null);
  assert.equal(acceptedSource.result.subject.ref, healthyIssuer);
  const binding = acceptedSource.graph.edges.find(edge => edge.to === acceptedSource.result.subject.id);
  assert.ok(binding.sources.some(source => source.kind === 'verifier' && source.path === gap.path && source.status === 'observed'));
  assert.ok(settlement.workflowDependencies.some(item => item.workflow === 'settlement' && item.confidence === 'confirmed'));
}
const federationLookup = fixture.federationLookup;
if (flags.includes('--require-federation-lookup')) assert.ok(federationLookup, 'Missing signed federation lookups');
if (federationLookup) {
  const query = key => verifyTrustExport(federationLookup[key], 'trust-target-graph-impact', scope);
  const configured = query('configured');
  assert.equal(configured.subject.ref, baseline.requiredDecisions[affected].issuerSha256);
  assert.equal(configured.coverageProtocol, 'federated-issuer');
  assert.deepEqual(configured.workflowDependencies.map(item => item.confidence), ['unknown', 'unknown']);
  const recovered = query('recovered');
  assert.equal(recovered.subject.ref, configured.subject.ref);
  assert.deepEqual(recovered.workflowDependencies.map(item => item.confidence), ['confirmed', 'confirmed']);
  assert.ok(recovered.federation.every(item => item.bindings.every(binding => binding.status === 'verified')));
  const unknown = query('unknown');
  assert.equal(unknown.matched, 0);
  assert.deepEqual(unknown.coverageWorkflows.map(item => item.workflow), ['settlement']);
  assert.equal(unknown.coverageWorkflows[0].gaps[0].evidenceSha256, null);
  assert.ok(unknown.coverageWorkflows[0].gaps[0].owner.id);
  const absent = query('absent');
  assert.notEqual(absent.subject.ref, configured.subject.ref);
  assert.equal(absent.subject.ref, unknown.subject.ref);
  assert.equal(absent.matched, 0);
  assert.equal(absent.scanned, 3);
  assert.equal(absent.truncated, false);
  assert.deepEqual(absent.coverageWorkflows, []);
  const audience = query('audience');
  assert.equal(audience.coverageProtocol, 'federated-audience');
  assert.equal(audience.subject.ref, baseline.requiredDecisions[affected].audienceSha256);
  assert.equal(audience.matched, 2);
  assert.ok(audience.federation.every(item => item.bindings.every(binding => binding.status === 'unknown')));
}
const retiredImpact = fixture.retiredCredentialImpact;
if (flags.includes('--require-retired-credential-impact')) assert.ok(retiredImpact, 'Missing retired verifier credential impact');
if (retiredImpact) {
  const violation = verifyTrustExport(retiredImpact.stillAcceptedHealth, 'workflow-health', scope);
  assert.equal(violation.status, 'policy-violation');
  assert.ok(violation.incident.open);
  const [stillAccepted] = paths(signed(retiredImpact.stillAcceptedHealth, 'workflow-health'));
  assert.equal(stillAccepted.outcome.status, 'passed');
  assert.equal(stillAccepted.decisions[0].status, 'accepted');
  assert.equal(stillAccepted.decisions[1].status, 'policy-violation');
  for (const { document, status, operation, at } of [
    { document: retiredImpact.configured, status: 'unknown' },
    { document: retiredImpact.waiting, status: 'unknown', at: awaitingRetirement.at },
    { document: retiredImpact.rejected, status: 'rejected', operation: recovered, at: incident.at },
    { document: retiredImpact.stillAccepted, status: 'still-accepted', operation: stillAccepted, at: violation.at },
  ]) {
    const result = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    const { records } = signed(document, 'trust-target-graph-impact');
    assert.equal(result.matched, 2);
    assert.equal(result.truncated, false);
    if (at) assert.equal(result.at, at);
    assert.equal(records[0].result.subject.ref, retiredCredentialSha256);
    const [checkout, returns] = result.retirementControls;
    assert.equal(checkout.workflow, fixture.workflow);
    assert.equal(returns.workflow, 'returns');
    const [check] = checkout.checks;
    assert.equal(check.path, affected);
    assert.equal(check.owner.id, 'payments');
    assert.equal(check.status, status);
    assert.equal(check.evidenceSha256, operation ? hash(operation.decisions[1].evidence) : null);
    assert.equal(check.probeSha256, operation ? hash(operation.evidence) : null);
    assert.equal(returns.checks[0].path, retiredImpact.returnsPath);
    assert.equal(returns.checks[0].vantage, retiredImpact.returnsObserver);
    assert.equal(returns.checks[0].owner.id, 'returns-operations');
    assert.equal(returns.checks[0].status, 'unknown');
    assert.equal(returns.checks[0].evidenceSha256, null);
  }
}
const audienceImpact = fixture.audienceImpact;
if (flags.includes('--require-federated-audience-impact')) assert.ok(audienceImpact, 'Missing federated audience impact');
if (audienceImpact) {
  const expectedAudience = baseline.requiredDecisions[affected].audienceSha256;
  const expectedIssuer = baseline.requiredDecisions[affected].issuerSha256;
  const healthyIssuer = baseline.requiredDecisions[control].issuerSha256;
  assert.equal(expectedAudience, baseline.requiredDecisions[control].audienceSha256);
  assert.notEqual(healthyIssuer, expectedIssuer);
  for (const { document, operations, at } of [
    { document: audienceImpact.configured, operations: [] },
    { document: audienceImpact.stale, operations: [during], at: stale.at },
    { document: audienceImpact.awaitingOutcome, operations: [waiting, during], at: awaitingOutcome.at },
  ]) {
    const report = verifyTrustExport(document, 'trust-target-graph-impact', scope);
    const { records } = signed(document, 'trust-target-graph-impact');
    assert.equal(report.coverageProtocol, 'federated-audience');
    assert.equal(report.matched, 2);
    assert.equal(report.truncated, false);
    if (at) assert.equal(report.at, at);
    assert.equal(records[0].result.subject.ref, expectedAudience);
    const rows = report.federation.flatMap(group => group.bindings);
    assert.equal(rows.length, 3);
    assert.ok(rows.every(row => row.enrolledAudienceSha256 === expectedAudience));
    const verified = rows.filter(row => row.status === 'verified');
    assert.equal(verified.length, operations.length);
    for (const operation of operations) {
      const row = verified.find(item => item.path === operation.path.id);
      const decision = operation.decisions[0];
      assert.equal(row.issuerSha256, operation.path.id === control ? healthyIssuer : expectedIssuer);
      assert.equal(row.audienceSha256, expectedAudience);
      assert.equal(row.operationSha256, operation.operationSha256);
      assert.equal(row.evidenceSha256, hash(decision.evidence));
      assert.equal(row.probeSha256, hash(operation.evidence));
    }
    for (const row of rows.filter(item => item.status === 'unknown')) {
      assert.equal(row.issuerSha256, null);
      assert.equal(row.audienceSha256, null);
    }
  }
  assert.ok(awaitingOutcome.incident.open && waiting.outcome.status === 'missing');
  verifyTrustExport(audienceImpact.rejectedHealth, 'workflow-health', scope);
  const [rejected] = paths(signed(audienceImpact.rejectedHealth, 'workflow-health'));
  const [denial] = rejected.decisions;
  assert.equal(denial.status, 'denied');
  assert.equal(denial.decision.reason, 'audience-mismatch');
  assert.equal(denial.decision.audienceSha256, audienceImpact.rejectedAudienceSha256);
  const report = verifyTrustExport(audienceImpact.rejected, 'trust-graph-impact', scope);
  const { result } = signed(audienceImpact.rejected, 'trust-graph-impact');
  assert.equal(result.subject.ref, audienceImpact.rejectedAudienceSha256);
  assert.equal(report.workflowDependency.confidence, 'unknown');
  const [binding] = report.federation[0].bindings;
  assert.equal(binding.status, 'unknown');
  assert.equal(binding.enrolledAudienceSha256, expectedAudience);
  assert.equal(binding.audienceSha256, null);
  assert.equal(binding.evidenceSha256, hash(denial.evidence));
  assert.equal(binding.probeSha256, hash(rejected.evidence));
}
const verifierTransitionOutcomes = fixture.verifierTransitionOutcomes;
if (flags.includes('--require-verifier-transition-outcomes')) assert.ok(verifierTransitionOutcomes, 'Missing verifier transition outcomes');
if (verifierTransitionOutcomes) {
  const { historical, current, credential, operationSha256, historicalCutoff, receiptAt } = verifierTransitionOutcomes;
  assert.match(operationSha256, sha256);
  assert.ok(historicalCutoff < receiptAt);
  for (const [document, expectedOutcome, expectedSelections] of [
    [historical, 'source-unavailable', { unknown: 3, successor: 0 }],
    [current, 'authorized', { unknown: 2, successor: 1 }],
    [credential, 'authorized', { unknown: 2, successor: 1 }],
  ]) {
    const review = verifyTrustExport(document, 'trust-transition', scope);
    const report = signed(document, 'trust-transition');
    assert.equal(report.workflow.id, fixture.workflow);
    assert.equal(report.workflow.version, fixture.version);
    assert.equal(report.policy, fixture.policy);
    assert.equal(report.to, document === historical ? historicalCutoff : receiptAt);
    assert.equal(review.totals.attempts, 3);
    assert.equal(review.totals.failed, 1);
    assert.equal(review.totals.unknown, expectedSelections.unknown);
    assert.equal(review.totals.successor, expectedSelections.successor);
    assert.deepEqual(review.verifierOutcomes, { [expectedOutcome]: 1, 'invalid-signature': 1, 'missing-decision': 1 });
    assert.equal(review.verifierReceiptsVerified, 2);
    const { samples } = report.cohorts.find(cohort => cohort.path === affected);
    const missing = samples.find(sample => sample.verifierOutcome === 'missing-decision');
    assert.equal(missing.selection, null);
    assert.equal(missing.verifierSha256, undefined);
    const invalid = samples.find(sample => sample.verifierOutcome === 'invalid-signature');
    assert.equal(invalid.selection, null);
    const invalidProof = openSignedEnvelope(report.verifierReceipts[invalid.verifierSha256], 'workflow-verifier', scope.trust.evidenceKeys);
    assert.equal(invalidProof.payload.reason, 'invalid-signature');
    const effect = samples.find(sample => sample.verifierOutcome === expectedOutcome);
    const { payload: decision } = openSignedEnvelope(report.verifierReceipts[effect.verifierSha256], 'workflow-verifier', scope.trust.evidenceKeys);
    assert.equal(decision.operationSha256, operationSha256);
    assert.equal(decision.reason, expectedOutcome);
    if (expectedOutcome === 'authorized') {
      assert.equal(effect.verifierAt, historicalCutoff);
      assert.equal(effect.verifierReceivedAt, receiptAt);
    } else assert.ok(effect.verifierReceivedAt < historicalCutoff);
  }
}
const gatewayTelemetry = fixture.runtimeTelemetry;
if (flags.includes('--require-gateway-telemetry')) assert.ok(gatewayTelemetry, 'Missing signed gateway telemetry');
if (gatewayTelemetry) {
  const { baseline: current, stale: unavailable, source } = gatewayTelemetry;
  function verifyGatewaySnapshot(document, checkpoint) {
    const summary = verifyTrustExport(document, 'trust-runtime-report', scope);
    const report = signed(document, 'trust-runtime-report');
    assert.equal(report.workflow, fixture.workflow);
    assert.equal(report.version, fixture.version);
    assert.equal(report.policy, fixture.policy);
    assert.equal(report.at, checkpoint.at);
    const row = report.sources.find(item => item.rule.source === source);
    assert.equal(row.rule.path, affected);
    assert.equal(row.rule.profile, 'federation');
    assert.equal(summary.windowCoverage.find(item => item.source === source).status, 'receipt-verified');
    return { row, links: summary.operationLinks };
  }
  const normal = verifyGatewaySnapshot(current, baseline);
  const priorOperation = before.operationSha256;
  const drift = normal.row.recent.find(item => item.event.operationSha256 === priorOperation);
  assert.equal(normal.row.status, 'degraded');
  assert.deepEqual(normal.row.counts, { passed: 0, failed: 1, unknown: 0 });
  assert.equal(drift.reason, 'unexpected-lifetime');
  assert.equal(drift.event.algorithm, 'es256');
  assert.ok(drift.event.lifetimeSeconds > normal.row.rule.maxLifetimeSeconds);
  assert.equal(drift.event.outcome, 'passed');
  const completed = normal.links.find(item => item.operationSha256 === priorOperation);
  assert.equal(completed.verifierResult, 'accepted');
  assert.equal(completed.outcomeResult, 'passed');
  const outage = verifyGatewaySnapshot(unavailable, stale);
  const missing = outage.row.recent.find(item => item.event.operationSha256 === failed.operationSha256);
  assert.deepEqual([missing.event.outcome, missing.event.algorithm, missing.event.lifetimeSeconds], ['unknown', null, null]);
  const failedLink = outage.links.find(item => item.operationSha256 === failed.operationSha256);
  assert.equal(failedLink.verifierResult, null);
  assert.equal(failedLink.outcomeResult, 'failed');
  assert.equal(failed.decisions[0].decision.operationSha256, failedLink.operationSha256);
}
console.log(JSON.stringify({ workflow: fixture.workflow, evidenceClass: fixture.evidenceClass, staleVerifierVerified: true,
  healthyControlVerified: true, businessRecoveryVerified: true, predecessorRejectionVerified: true,
  ...(gatewayTelemetry && { gatewayTelemetryVerified: true }),
  ...(includesCacheEvidence && { verifierCacheReceiptsVerified: 2 }),
  ...(coordinatorCacheReports && { coordinatorCacheReportsVerified: 3 }),
  ...(credentialLookup && { federatedCredentialLookupVerified: true }),
  ...(includesSignatureImpact && { tokenSignatureImpactVerified: true }),
  ...(targetSignature && { targetSignatureCoverageVerified: true }),
  ...(issuerImpact && { federatedIssuerImpactVerified: true }),
  ...(tokenLookup && { tokenAlgorithmLookupVerified: true }),
  ...(federationLookup && { federationLookupVerified: true }),
  ...(retiredImpact && { retiredCredentialImpactVerified: true }),
  ...(audienceImpact && { federatedAudienceImpactVerified: true }),
  ...(verifierTransitionOutcomes && { verifierTransitionOutcomesVerified: true }),
  ...(includesSignatureCbom && { tokenSignatureCbomVerified: true }),
  ...(includesSignatureTransition && { tokenSignatureTransitionVerified: true }) }));
