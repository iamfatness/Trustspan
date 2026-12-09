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

function verifyCaImpact({ data, verify }) {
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
  return { confirmedWithMatchingCa: matching.affectedWorkflows, unknown: missing.coverageWorkflows[0].workflow };
}

try {
  const [directory, revision, ...extra] = process.argv.slice(2);
  assert.ok(directory && /^[a-f0-9]{40}$/.test(revision) && !extra.length,
    'Usage: node test/control/verify-trust-impact-fixtures.mjs <evidence-directory> <source-commit>');
  const read = name => readFixture(directory, name, revision);
  const ssh = verifySsh(read('ssh-workflow'), false);
  const sshTarget = verifySsh(read('ssh-host-ca'), true);
  const ldaps = verifyLdaps(read('ldaps-workflow'));
  const caTarget = verifyCaImpact(read('target-ca-coverage'));
  console.log(JSON.stringify({ evidenceClass: 'fixture', sourceRevision: revision, ssh, sshTarget, ldaps, caTarget }));
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}

