import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { evidenceKeyId, openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { requireShape } from '../src/release-state.mjs';
import { verifySignedPortfolioReview } from '../src/trust-portfolio.mjs';

const sourceRevision = '935a2d33a7171d305d0381f4ea25531bb6d31657';
const reviewer = 'c41720afd5827977ad641046b7326adb219a79479fea616c21e6767f90e5076c';
const enrolled = new Map([
  ['checkout-stage', 'd7f22de9253dd20078bd6f16240a23a2364d3e531b645f3e8ae8a84a82117514'],
  ['isolated-checkout-stage', '0fd5492b9c373bec06a2400a09ec45b0630212c7c1c66e53f2e4261b29f1ee94'],
]);

export function portfolioRehearsal(bundle) {
  requireShape(bundle, ['schemaVersion', 'reviewerPublicKey', 'checkpoints']);
  assert.equal(bundle.schemaVersion, 1);
  assert.equal(evidenceKeyId(bundle.reviewerPublicKey), reviewer);
  requireShape(bundle.checkpoints, ['open', 'recovered']);
  const checkpoints = {};
  for (const [name, expectedOpen] of [['open', 2], ['recovered', 1]]) {
    const { packet, roster, attestation } = bundle.checkpoints[name];
    const { review, signedAt } = verifySignedPortfolioReview(attestation, packet, roster, bundle.reviewerPublicKey);
    assert.equal(review.evidenceClass, 'fixture');
    assert.equal(review.scope.source, 'reviewer-roster');
    assert.equal(review.scope.workflowCount, enrolled.size);
    assert.equal(review.incidents.verifiedWindows, enrolled.size);
    assert.equal(review.incidents.carriedIn, 1);
    assert.equal(review.incidents.unresolvedAtWindowEnd, expectedOpen);
    assert.equal(review.incidents.recoveredWithinWindow, enrolled.size - expectedOpen);
    for (const { verification, health } of packet.workflows) {
      const scope = verificationScope(verification);
      assert.equal(evidenceKeyId(scope.coordinator), enrolled.get(scope.selected.targetId));
      const { payload } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
      assert.equal(payload.coordinatorBuild.sourceRevision, sourceRevision);
    }
    const workflows = [...enrolled.keys()].map(target => {
      const { workflow, coverage, incidents } = review.workflows.find(row => row.target === target);
      assert.equal(workflow, 'checkout');
      assert.equal(incidents.length, 1);
      const [incident] = incidents;
      assert.equal(incident.recovered, name === 'recovered' && target === 'isolated-checkout-stage');
      return { target, state: coverage.status, coveredPairs: coverage.coveredPairs, requiredPairs: coverage.requiredPairs,
        incident: incident.id, recovered: incident.recovered, carriedIn: incident.carriedIn,
        ownerFallbacks: coverage.workflowFallbackPairs };
    });
    checkpoints[name] = { window: review.window, signedAt, coveredPairs: review.coverage.coveredPairs,
      requiredPairs: review.coverage.requiredPairs, unresolved: review.incidents.unresolvedAtWindowEnd,
      recovered: review.incidents.recoveredWithinWindow, carriedIn: review.incidents.carriedIn, workflows };
  }
  assert.equal(checkpoints.open.window.from, checkpoints.recovered.window.from);
  assert.ok(checkpoints.open.window.to < checkpoints.recovered.window.to);
  assert.deepEqual(checkpoints.open.workflows.map(row => row.incident), checkpoints.recovered.workflows.map(row => row.incident));
  return { sourceRevision, evidenceClass: 'fixture', checkpoints };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    assert.equal(process.argv.length, 3, 'Usage: node site/portfolio-rehearsal.mjs workflow-portfolio-review.json');
    console.log(JSON.stringify(portfolioRehearsal(JSON.parse(readFileSync(process.argv[2], 'utf8'))), null, 2));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
