import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verificationScope } from '../../src/release-journal.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { verifyRiskNotification } from '../../src/trust-risk-evidence.mjs';
import { verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

function readFixture(directory, name, revision) {
  const data = JSON.parse(readFileSync(join(directory, name + '.json'), 'utf8'));
  assert.equal(data.evidenceClass, 'fixture', name + ' must be labelled fixture evidence');
  assert.equal(data.sourceRevision, revision, name + ' belongs to another source revision');
  const scope = verificationScope(data.verification);
  return { data, scope, verify: (document, kind) => verifyTrustExport(document, kind, scope) };
}

function verifySsh(fixture, authority) {
  const { data, scope, verify } = fixture;
  const { recovered } = data;
  assert.equal(verify(recovered.report, 'workflow-health').status, 'healthy');
  const cbom = verifyCbomCoverage(recovered.inventory, recovered.report, scope);
  assert.equal(cbom.sshHostVerifiedPairs, 1);
  assert.equal(cbom.sshUserVerifiedPairs, 1);
  const impacts = Object.values(data.graphImpact);
  assert.ok(impacts.length, 'Missing signed SSH graph impact');
  for (const impact of impacts) assert.ok(verify(impact, 'trust-graph-impact').rootAffected);

  if (authority) {
    assert.equal(verify(data.targetUserCaImpact, 'trust-target-graph-impact').affectedWorkflows, 2);
    const exchange = state => verify(data.targetExchangeImpact[state], 'trust-target-graph-impact');
    const missing = exchange('missing');
    assert.equal(missing.coverageProtocol, 'ssh');
    assert.equal(missing.coverageWorkflows[0].gaps[0].evidenceSha256, null);
    assert.match(exchange('unattributed').coverageWorkflows[0].gaps[0].reason, /did not identify the SSH key exchange/);
    assert.ok(exchange('rejected').coverageWorkflows[0].gaps[0].evidenceSha256);
    const different = exchange('different');
    assert.equal(different.affectedWorkflows, 1);
    assert.deepEqual(different.coverageWorkflows, []);
    const matching = exchange('matching');
    assert.equal(matching.affectedWorkflows, 2);
    assert.deepEqual(matching.coverageWorkflows, []);
    return { confirmedWithMatchingExchange: matching.affectedWorkflows, unknown: missing.coverageWorkflows[0].workflow };
  }

  const { sshTransition, tlsTransition, sshAdvisory } = data;
  const transition = verifyTransitionCoverage(sshTransition.report, sshTransition.health, scope);
  assert.equal(transition.purpose, 'ssh-key-establishment');
  assert.equal(transition.probeReceiptsVerified, 3);
  assert.deepEqual(transition.totals, { attempts: 3, legacy: 1, successor: 0, hybrid: 1, other: 0, unknown: 1,
    succeeded: 2, failed: 1, inconclusive: 0 });
  const tls = verifyTransitionCoverage(tlsTransition.report, tlsTransition.health, scope, Date.now(), tlsTransition.criteria);
  assert.equal(tls.readiness.status, 'not-applicable');
  const held = verifyRiskNotification(sshAdvisory.held, scope);
  const delivered = verifyRiskNotification(sshAdvisory.delivered, scope);
  assert.equal(held.delivery.hold.reason, 'fresh-match-required');
  assert.equal(delivered.status, 'delivered');
  assert.equal(delivered.matches[0].purpose, 'ssh-key-establishment');
  return { signedAttempts: transition.probeReceiptsVerified, hybrid: transition.totals.hybrid, advisory: delivered.status };
}

function verifyLdaps({ data, scope, verify }) {
  const { operationFailed, recovered, unpinnedCbom, unpinnedHealth } = data;
  assert.equal(verify(operationFailed, 'workflow-health').status, 'broken');
  assert.equal(verify(recovered, 'workflow-health').status, 'healthy');
  assert.equal(verify(data.impact, 'trust-impact').observed, 2);
  assert.ok(verify(data.graph, 'trust-graph-impact').matchesByConfidence.confirmed > 0);
  assert.equal(verifyCbomCoverage(data.cbom, operationFailed, scope).observedTrustAnchorPairs, 2);
  const unpinned = verifyCbomCoverage(unpinnedCbom, unpinnedHealth, scope);
  assert.equal(unpinned.unknownTrustAnchorPairs, 1);
  assert.deepEqual(verify(data.unpinnedGraph, 'trust-graph-impact').tlsTrustAnchorGaps.map(gap => gap.vantage), ['east']);
  const transition = verifyTransitionCoverage(data.transition, operationFailed, scope);
  assert.equal(transition.totals.hybrid, 2);
  assert.equal(transition.totals.failed, 2);
  return { hybrid: transition.totals.hybrid, unknownAnchorObservers: unpinned.unknownTrustAnchorPairs };
}

function verifyCaImpact({ data, verify }, requireLeaf = false, requireRoles = false) {
  const impact = key => verify(data[key], 'trust-target-graph-impact');
  const missing = impact('missingCa');
  const unknown = impact('unknownCa');
  const missingLdaps = impact('missingLdapsCa');
  for (const report of [missing, unknown, missingLdaps]) {
    assert.equal(report.workflowDependencies[0].workflow, 'checkout');
    assert.equal(report.coverageWorkflows[0].workflow, 'returns');
    assert.equal(report.coverageWorkflows[0].gaps[0].vantage, 'west-client');
  }
  assert.ok(unknown.coverageWorkflows[0].gaps[0].evidenceSha256);
  const different = impact('differentCa');
  const matching = impact('matchingCa');
  assert.equal(different.affectedWorkflows, 1);
  assert.equal(matching.affectedWorkflows, 2);
  assert.deepEqual(different.coverageWorkflows, []);
  assert.deepEqual(matching.coverageWorkflows, []);
  const ca = { confirmedWithMatchingCa: matching.affectedWorkflows, unknown: missing.coverageWorkflows[0].workflow };
  if (!data.missingLeaf && !requireLeaf && !requireRoles) return ca;
  assert.ok(['missingLeaf', 'missingLdapsLeaf', 'unknownLeafReceipt', 'differentLeaf', 'matchingLeaf', 'workflowLeaf'].every(key => data[key]),
    'Missing signed TLS server certificate coverage fixtures');
  const missingLeaf = impact('missingLeaf');
  const missingLdapsLeaf = impact('missingLdapsLeaf');
  const unknownLeaf = impact('unknownLeafReceipt');
  for (const report of [missingLeaf, missingLdapsLeaf, unknownLeaf]) {
    assert.equal(report.workflowDependencies[0].workflow, 'checkout');
    const returns = report.coverageWorkflows[0];
    assert.equal(returns.workflow, 'returns');
    assert.equal(returns.gaps[0].vantage, 'west-client');
    assert.equal(returns.gaps[0].ownerSource, 'path');
    assert.ok(returns.gaps[0].owner.id);
  }
  assert.equal(unknownLeaf.coverageWorkflows[0].gaps[0].reason, 'Probe receipt time is Unknown');
  assert.ok(unknownLeaf.coverageWorkflows[0].gaps[0].evidenceSha256);
  const differentLeaf = impact('differentLeaf');
  const matchingLeaf = impact('matchingLeaf');
  assert.equal(differentLeaf.affectedWorkflows, 1);
  assert.equal(matchingLeaf.affectedWorkflows, 2);
  assert.deepEqual(differentLeaf.coverageWorkflows, []);
  assert.deepEqual(matchingLeaf.coverageWorkflows, []);
  const workflowLeaf = verify(data.workflowLeaf, 'trust-graph-impact');
  assert.equal(workflowLeaf.workflow, 'returns');
  assert.ok(workflowLeaf.rootAffected);
  assert.equal(workflowLeaf.tlsCertificateCoverageGaps[0].vantage, 'west-client');
  assert.notEqual(workflowLeaf.tlsCertificateCoverageGaps[0].owner.id, workflowLeaf.workflowDependency.owner.id);
  const certificateCoverage = { ...ca, confirmedWithMatchingLeaf: matchingLeaf.affectedWorkflows,
    scopedLeafUnknown: workflowLeaf.tlsCertificateCoverageGaps[0].vantage };
  if (!data.crossRole && !requireRoles) return certificateCoverage;
  const roles = ['trust-anchor', 'tls-server-certificate'];
  for (const key of ['crossRole', 'crossRoleFromLeaf']) {
    const report = impact(key);
    assert.deepEqual(report.tlsCertificateRoles, roles);
    assert.equal(report.affectedWorkflows, 2);
    const returns = report.coverageWorkflows.find(row => row.workflow === 'returns');
    assert.equal(returns.gaps.length, 1);
    const [gap] = returns.gaps;
    assert.equal(gap.vantage, 'west-client');
    assert.equal(gap.certificateRole, 'trust-anchor');
    assert.equal(gap.owner.id, 'returns-processor');
    assert.ok(gap.evidenceSha256);
  }
  const complete = verify(data.sameWorkflowRoles, 'trust-graph-impact');
  assert.deepEqual(complete.tlsCertificateRoles, roles);
  assert.deepEqual(complete.tlsCertificateCoverageGaps, []);
  const pending = verify(data.unknownBothRoles, 'trust-graph-impact');
  assert.deepEqual(pending.tlsCertificateRoles, roles);
  const missingBoth = pending.tlsCertificateCoverageGaps.filter(gap => gap.vantage === 'north-client');
  assert.deepEqual(missingBoth.map(gap => gap.certificateRole), roles);
  assert.ok(missingBoth.every(gap => gap.owner.id === 'returns-processor' && gap.evidenceSha256 === null));
  if (requireRoles) assert.ok(data.exactCertificateLookup, 'Missing signed fingerprint-only X.509 certificate fixtures');
  const exact = data.exactCertificateLookup;
  if (exact) {
    const query = key => verify(exact[key], 'trust-target-graph-impact');
    const mixedRoles = query('mixedRoles');
    assert.equal(mixedRoles.affectedWorkflows, 2);
    assert.equal(mixedRoles.subject.kind, 'certificate');
    assert.deepEqual(mixedRoles.tlsCertificateRoles, roles);
    assert.deepEqual(mixedRoles.coverageWorkflows[0].gaps.map(gap => [gap.certificateRole, gap.vantage, gap.owner.id]),
      [['trust-anchor', 'west-client', 'returns-processor']]);
    const ldapsUnknown = query('ldapsUnknown');
    assert.equal(ldapsUnknown.subject.ref, mixedRoles.subject.ref);
    assert.deepEqual(ldapsUnknown.coverageWorkflows[0].gaps.map(gap => [gap.certificateRole, gap.vantage]),
      roles.map(role => [role, 'west-client']));
    const noMatch = query('noMatch');
    const noMatchWithUnknown = query('noMatchWithUnknown');
    assert.equal(noMatch.scanned, 2);
    assert.equal(noMatch.matched, 0);
    assert.equal(noMatch.truncated, false);
    assert.deepEqual(noMatch.coverageWorkflows, []);
    assert.equal(noMatchWithUnknown.matched, 0);
    assert.equal(noMatchWithUnknown.subject.ref, noMatch.subject.ref);
    assert.deepEqual(noMatchWithUnknown.coverageWorkflows[0].gaps.filter(gap => gap.vantage === 'north-client'), missingBoth);
  }
  return { ...certificateCoverage, sharedCertificateRoles: roles, unknownBothRoles: 'north-client',
    ...(exact && { fingerprintOnlyLookupVerified: true }) };
}

function verifyTlsServerKey({ data, verify }, required) {
  const packets = data.tlsServerKeyImpact;
  if (required) assert.ok(packets, 'Missing signed TLS server key impact fixtures');
  if (!packets) return null;
  const target = checkpoint => verify(packets[checkpoint], 'trust-target-graph-impact');
  const pending = target('pending');
  assert.equal(pending.affectedWorkflows, 1);
  assert.equal(pending.coverageWorkflows[0].workflow, 'returns');
  const [east, west] = pending.coverageWorkflows[0].gaps;
  assert.deepEqual([east.vantage, west.vantage], ['east-client', 'west-client']);
  assert.ok(pending.coverageWorkflows[0].gaps.every(gap => gap.owner.id === 'ops' && gap.evidenceSha256 === null));
  const absent = target('missing').coverageWorkflows[0].gaps.find(gap => gap.vantage === west.vantage);
  assert.equal(absent.reason, 'The signed probe did not identify the TLS server public key');
  assert.ok(absent.evidenceSha256 && absent.owner.id === 'ops');
  const matching = target('matching');
  assert.equal(matching.affectedWorkflows, 2);
  assert.ok(matching.workflowDependencies.every(workflow => workflow.confidence === 'confirmed'));
  const local = verify(packets.scoped, 'trust-graph-impact');
  assert.equal(local.workflowDependency.confidence, 'confirmed');
  assert.deepEqual(local.tlsServerKeyCoverageGaps, [east]);
  const unknown = target('unknownReceipt').coverageWorkflows[0].gaps.find(gap => gap.vantage === west.vantage);
  assert.equal(unknown.reason, 'Probe receipt time is Unknown');
  const different = target('different');
  assert.equal(different.affectedWorkflows, 1);
  assert.deepEqual(different.coverageWorkflows, []);
  if (required) assert.ok(packets.exactLookup, 'Missing signed fingerprint-only HTTPS server key fixtures');
  const exact = packets.exactLookup;
  if (exact) {
    const known = verify(exact.matching, 'trust-target-graph-impact');
    assert.equal(known.affectedWorkflows, 2);
    assert.equal(known.coverageProtocol, 'tls-server-key');
    assert.match(known.subject.ref, /^[a-f0-9]{64}$/);
    assert.deepEqual(known.coverageWorkflows[0].gaps, [east]);
    const unknown = verify(exact.unknown, 'trust-target-graph-impact');
    const absent = verify(exact.absent, 'trust-target-graph-impact');
    assert.equal(unknown.matched, 0);
    assert.equal(absent.matched, 0);
    assert.equal(absent.subject.ref, unknown.subject.ref);
    assert.notEqual(absent.subject.ref, known.subject.ref);
    assert.equal(absent.scanned, known.scanned);
    assert.equal(absent.truncated, false);
    assert.deepEqual(unknown.coverageWorkflows[0].gaps, [east]);
    assert.deepEqual(absent.coverageWorkflows, []);
  }
  return { matchingWorkflows: matching.affectedWorkflows, unknownObservers: [east.vantage, west.vantage],
    ...(exact && { fingerprintOnlyLookupVerified: true }) };
}

function verifyAlgorithmLookups(tls, ssh, required) {
  const tlsLookups = tls.data.exactAlgorithmLookup;
  const sshLookups = ssh.data.exactAlgorithmLookup;
  if (required) assert.ok(tlsLookups && sshLookups, 'Missing signed direct TLS or SSH algorithm queries');
  if (!tlsLookups || !sshLookups) return null;
  const tlsQuery = key => tls.verify(tlsLookups[key], 'trust-target-graph-impact');
  const sshQuery = key => ssh.verify(sshLookups[key], 'trust-target-graph-impact');
  const unknown = tlsQuery('unknown');
  assert.equal(unknown.subject.ref, 'key-establishment:x25519mlkem768');
  assert.equal(unknown.matched, 0);
  assert.deepEqual(unknown.coverageWorkflows.map(item => item.workflow), ['returns']);
  assert.deepEqual(unknown.coverageWorkflows[0].gaps.map(gap => [gap.vantage, gap.owner.id]), [['west-client', 'ops']]);
  const absent = tlsQuery('absent');
  assert.equal(absent.subject.ref, unknown.subject.ref);
  assert.equal(absent.scanned, 2);
  assert.equal(absent.matched, 0);
  assert.equal(absent.truncated, false);
  assert.deepEqual(absent.coverageWorkflows, []);
  const hybrid = tlsQuery('known');
  assert.equal(hybrid.subject.ref, unknown.subject.ref);
  assert.deepEqual(hybrid.workflowDependencies.map(item => [item.workflow, item.confidence]), [['returns', 'confirmed']]);
  assert.deepEqual(hybrid.coverageWorkflows, []);
  assert.equal(tlsQuery('rsaFamily').affectedWorkflows, 2);
  assert.equal(tlsQuery('rsa2048').affectedWorkflows, 1);
  const sshUnknown = sshQuery('unknown');
  const sshConfirmed = sshQuery('matching');
  assert.equal(sshUnknown.coverageProtocol, 'ssh');
  assert.equal(sshUnknown.subject.ref, sshConfirmed.subject.ref);
  assert.equal(sshUnknown.affectedWorkflows, 1);
  assert.equal(sshUnknown.coverageWorkflows[0].workflow, 'host-ca-access');
  assert.ok(sshUnknown.coverageWorkflows[0].gaps[0].owner.id);
  assert.equal(sshConfirmed.affectedWorkflows, 2);
  assert.deepEqual(sshConfirmed.coverageWorkflows, []);
  return { tls: true, ssh: true };
}

function verifyDelegatedIdentityLookups({ data, verify }, required) {
  const lookups = data.delegatedIdentityLookup;
  if (required) assert.ok(lookups, 'Missing signed delegated identity searches');
  if (!lookups) return false;
  const query = key => verify(lookups[key], 'trust-target-graph-impact');
  const pinned = query('pinned');
  assert.equal(pinned.coverageProtocol, 'delegated-identity');
  assert.equal(pinned.subject.kind, 'service-account');
  assert.deepEqual(pinned.workflowDependencies.map(item => [item.workflow, item.confidence]), [['delegated-checkout', 'confirmed']]);
  assert.ok(pinned.delegation[0].bindings.every(binding => binding.status === 'verified' && binding.evidenceSha256 &&
    binding.probeSha256 && binding.operationSha256 && binding.principalSha256 === pinned.subject.ref));
  const unknown = query('unknown');
  assert.equal(unknown.scanned, 3);
  assert.equal(unknown.matched, 0);
  assert.deepEqual(unknown.coverageWorkflows.map(row => row.workflow), ['returns']);
  assert.deepEqual(unknown.coverageWorkflows[0].gaps.map(gap => [gap.vantage, gap.owner.id]), [['returns-east', 'ops'], ['returns-west', 'ops']]);
  const actor = query('agent');
  const principal = query('principal');
  assert.equal(actor.subject.kind, 'workload');
  assert.equal(principal.subject.kind, 'service-account');
  assert.equal(actor.subject.ref, principal.subject.ref);
  assert.deepEqual(actor.workflowDependencies.map(item => item.workflow), ['returns']);
  assert.deepEqual(principal.workflowDependencies.map(item => item.workflow), ['delegated-checkout']);
  assert.deepEqual(actor.coverageWorkflows[0].gaps.map(gap => gap.vantage), ['returns-east']);
  assert.deepEqual(principal.coverageWorkflows, actor.coverageWorkflows);
  const absent = query('absent');
  assert.equal(absent.subject.ref, unknown.subject.ref);
  assert.equal(absent.scanned, unknown.scanned);
  assert.equal(absent.matched, 0);
  assert.equal(absent.truncated, false);
  assert.deepEqual(absent.coverageWorkflows, []);
  return true;
}

function verifyPolicyLookups({ data, verify }, required) {
  const lookups = data.policyLookup;
  if (required) assert.ok(lookups, 'Missing signed workflow policy searches');
  if (!lookups) return null;
  const query = key => verify(lookups[key], 'trust-target-graph-impact');
  const pending = query('pending');
  assert.deepEqual(pending.policyEvaluations.map(item => [item.workflow, item.status, item.evaluatedPairs, item.coveredPairs]),
    [['checkout', 'unverified', 1, 0]]);
  assert.ok(pending.coverageWorkflows.some(item => item.workflow === 'returns' &&
    item.gaps.some(gap => gap.reason === 'No active monitoring policy is recorded')));
  const confirmed = query('confirmed');
  assert.equal(confirmed.affectedWorkflows, 2);
  assert.deepEqual(confirmed.policyEvaluations.map(item => [item.workflow, item.status, item.evaluatedPairs, item.coveredPairs]),
    [['checkout', 'healthy', 1, 1], ['returns', 'unverified', 0, 0]]);
  const expired = query('expired');
  assert.ok(expired.coverageWorkflows.some(item => item.workflow === 'checkout' &&
    item.gaps.some(gap => gap.reason === 'The signed policy evaluation has expired')));
  const replaced = query('replaced');
  assert.equal(replaced.subject.ref, confirmed.subject.ref);
  assert.deepEqual([replaced.scanned, replaced.matched, replaced.truncated], [2, 0, false]);
  assert.deepEqual(replaced.coverageWorkflows, []);
  return { activeWorkflows: confirmed.affectedWorkflows, retiredMatches: replaced.matched };
}

function verifyConsumerMaterialLookups({ data, verify }, required) {
  const reports = data.consumerMaterialLookup;
  if (required) assert.ok(reports, 'Missing signed trust-store material searches');
  if (!reports) return null;
  const query = key => verify(reports[key], 'trust-target-graph-impact');
  const declaration = query('declarationOnly');
  assert.equal(declaration.coverageProtocol, 'consumer-material');
  assert.deepEqual(declaration.workflowDependencies.map(item => [item.workflow, item.confidence]), [['checkout', 'potential']]);
  assert.deepEqual(declaration.coverageWorkflows.map(item => item.workflow), ['checkout', 'returns']);
  const exercised = query('exercised');
  const loaded = query('loaded');
  assert.notEqual(exercised.subject.ref, loaded.subject.ref);
  for (const report of [exercised, loaded]) {
    assert.equal(report.affectedWorkflows, 1);
    assert.deepEqual(report.coverageWorkflows[0].gaps.map(gap => [gap.consumer.id, gap.owner.id, gap.reason]),
      [['checkout-pin', 'ops', 'Loaded and exercised digests differ']]);
  }
  assert.deepEqual(query('bundle').workflowDependencies.map(item => item.workflow), ['returns']);
  const unresolved = query('unresolved');
  assert.equal(unresolved.matched, 0);
  assert.deepEqual(unresolved.coverageWorkflows.map(item => item.workflow), ['checkout']);
  assert.deepEqual(query('current').coverageWorkflows, []);
  const expired = query('expired');
  assert.ok(expired.coverageWorkflows.find(item => item.workflow === 'checkout').gaps.some(gap =>
    gap.consumer.load === 'stale' && gap.consumer.use === 'stale'));
  return { declaredMatch: true, conflictingRuntime: true, verifiedBundle: true };
}

try {
  const [directory, revision, ...requirements] = process.argv.slice(2);
  assert.ok(directory && /^[a-f0-9]{40}$/.test(revision) &&
    requirements.every(flag => ['--require-tls-certificate-coverage', '--require-tls-certificate-roles', '--require-tls-server-key', '--require-algorithm-lookup', '--require-delegated-identity-lookup', '--require-policy-lookup', '--require-consumer-material-lookup'].includes(flag)),
    'Usage: node test/control/verify-trust-impact-fixtures.mjs <evidence-directory> <source-commit> [--require-tls-certificate-coverage|--require-tls-certificate-roles] [--require-tls-server-key] [--require-algorithm-lookup] [--require-delegated-identity-lookup] [--require-policy-lookup] [--require-consumer-material-lookup]');
  const read = name => readFixture(directory, name, revision);
  const ssh = verifySsh(read('ssh-workflow'), false);
  const sshFixture = read('ssh-host-ca');
  const sshTarget = verifySsh(sshFixture, true);
  const ldaps = verifyLdaps(read('ldaps-workflow'));
  const tls = read('target-ca-coverage');
  const requireRoles = requirements.includes('--require-tls-certificate-roles');
  const caTarget = verifyCaImpact(tls, requireRoles || requirements.includes('--require-tls-certificate-coverage'), requireRoles);
  const tlsServerKey = verifyTlsServerKey(tls, requirements.includes('--require-tls-server-key'));
  const algorithmLookup = verifyAlgorithmLookups(tls, sshFixture, requirements.includes('--require-algorithm-lookup'));
  const delegatedIdentityLookup = verifyDelegatedIdentityLookups(tls, requirements.includes('--require-delegated-identity-lookup'));
  const policyLookup = verifyPolicyLookups(tls, requirements.includes('--require-policy-lookup'));
  const consumerMaterialLookup = verifyConsumerMaterialLookups(tls, requirements.includes('--require-consumer-material-lookup'));
  console.log(JSON.stringify({ evidenceClass: 'fixture', sourceRevision: revision, ssh, sshTarget, ldaps, caTarget,
    ...(tlsServerKey && { tlsServerKey }), ...(algorithmLookup && { algorithmLookup }), ...(delegatedIdentityLookup && { delegatedIdentityLookup }),
    ...(policyLookup && { policyLookup }), ...(consumerMaterialLookup && { consumerMaterialLookup }) }));
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}

