import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

export function verifyTransitionCoverage(transition, workflowHealth, scope, now = Date.now()) {
  const summary = verifyTrustExport(transition, 'trust-transition', scope, new Map(), now);
  verifyTrustExport(workflowHealth, 'workflow-health', scope, new Map(), now);
  assert.ok(summary.lane === 'live' && Object.hasOwn(summary, 'probeReceiptsVerified'),
    'Supply a live TLS transition report with signed probe receipts');
  const { payload: report } = openSignedEnvelope(transition, 'trust-transition', [scope.coordinator]);
  const { payload: health } = openSignedEnvelope(workflowHealth, 'workflow-health', [scope.coordinator]);
  assert.equal(report.workflow.id, health.workflow, 'Transition report belongs to another workflow');
  assert.equal(report.workflow.version, health.version, 'Transition report belongs to another workflow revision');
  assert.equal(report.policy, health.policy, 'Transition report belongs to another monitoring policy');
  assert.ok(report.to <= health.at && report.lowerBound === (report.from < health.since ? health.since : report.from) &&
    report.maxAgeSeconds === health.maxAgeSeconds, 'Transition window differs from the signed monitoring session');

  const pair = (path, observer) => JSON.stringify([path, observer]);
  const enrolled = new Map(health.paths.flatMap(({ path }) => (health.requiredLocations?.[path.id] ?? [null])
    .map(location => [pair(path.id, location?.id ?? null), location?.signer ?? null])));
  assert.equal(report.cohorts.length, enrolled.size, 'Transition report must include every enrolled path and observer');
  for (const cohort of report.cohorts) {
    const key = pair(cohort.path, cohort.vantage);
    assert.ok(enrolled.has(key), 'Transition cohort is outside the signed workflow');
    assert.equal(cohort.observerKey, enrolled.get(key), 'Transition observer key differs from the signed workflow');
  }

  return {
    ...summary, targetSha256: report.targetSha256, environment: report.environment, workflowRevision: health.version, policy: health.policy,
    from: report.from, to: report.to, lowerBound: report.lowerBound, freshnessSeconds: report.maxAgeSeconds,
    observerCoverage: report.cohorts.map(({ path, vantage, available, counts, coverage, freshness }) =>
      ({ path, observer: vantage, available, counts, coverage, freshness })),
    evidenceSha256: { transition: hash(transition), workflowHealth: hash(workflowHealth) },
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [transition, workflowHealth, verification, ...extra] = process.argv.slice(2);
    assert.ok(transition && workflowHealth && verification && !extra.length,
      'Usage: node src/trust-transition-coverage.mjs transition.json workflow-health.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyTransitionCoverage(read(transition), read(workflowHealth), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
