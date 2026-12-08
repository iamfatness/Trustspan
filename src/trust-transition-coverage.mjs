import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, requireShape } from './release-state.mjs';
import { credentialTransitionProfile, sshTransitionExclusions } from './trust-transitions.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

function reviewReadiness(report, health, criteria) {
  requireShape(criteria, ['schemaVersion', 'purpose', 'acceptedSelections', 'minimumAdoptionPercent', 'minimumAttemptsPerCohort']);
  assert.equal(criteria.schemaVersion, 1, 'Unsupported transition criteria version');
  assert.equal(criteria.purpose, report.purpose, 'Transition criteria specify another cryptographic purpose');
  const successors = [...report.selections.successor, ...report.selections.hybrid];
  assert.ok(Array.isArray(criteria.acceptedSelections) && criteria.acceptedSelections.length > 0 &&
    new Set(criteria.acceptedSelections).size === criteria.acceptedSelections.length &&
    criteria.acceptedSelections.every(selection => successors.includes(selection)),
    'Choose distinct accepted values from the signed successor and hybrid selections');
  assert.ok(Number.isFinite(criteria.minimumAdoptionPercent) && criteria.minimumAdoptionPercent > 0 &&
    criteria.minimumAdoptionPercent <= 100, 'Choose an adoption threshold above zero and at most 100 percent');
  assert.ok(Number.isSafeInteger(criteria.minimumAttemptsPerCohort) && criteria.minimumAttemptsPerCohort > 0,
    'Choose a positive minimum attempt count');

  const accepted = new Set(criteria.acceptedSelections);
  const freshnessCutoff = Date.parse(health.at) - report.maxAgeSeconds * 1000;
  const adoption = (successes, attempts) => ({
    attempts, successfulAcceptedAttempts: successes,
    adoptionPercent: attempts ? successes * 100 / attempts : null,
    meetsTarget: attempts > 0 && successes * 100 >= criteria.minimumAdoptionPercent * attempts,
  });
  const cohorts = report.cohorts.map(cohort => {
    const successes = cohort.samples.filter(sample => sample.result === 'succeeded' && accepted.has(sample.selection));
    const attempts = cohort.samples.length;
    const measures = adoption(successes.length, attempts);
    const current = cohort.samples.some(sample => Date.parse(sample.at) > freshnessCutoff);
    const currentAccepted = successes.some(sample => Date.parse(sample.at) > freshnessCutoff &&
      (sample.verifierAt === undefined || Date.parse(sample.verifierAt) > freshnessCutoff));
    const reasons = [];
    if (!cohort.available) reasons.push('no-observations');
    if (cohort.coverage === 'truncated') reasons.push('truncated');
    if (attempts && !current) reasons.push('stale');
    if (current && !currentAccepted) reasons.push('no-current-accepted-selection');
    if (attempts < criteria.minimumAttemptsPerCohort) reasons.push('insufficient-attempts');
    if (attempts && !measures.meetsTarget) reasons.push('below-adoption-target');
    return { path: cohort.path, observer: cohort.vantage, ...measures, currentAccepted, reasons };
  });
  const reasons = report.from === report.lowerBound ? [] : ['window-predates-monitoring'];
  const aggregate = adoption(cohorts.reduce((sum, item) => sum + item.successfulAcceptedAttempts, 0), report.totals.attempts);
  const status = !cohorts.length ? 'not-applicable' : reasons.length || cohorts.some(item => item.reasons.length) ? 'hold' : 'meets-criteria';
  return { status,
    assessedAt: health.at, workflowHealthStatus: health.state, criteria, criteriaSha256: hash(criteria), aggregate, reasons, cohorts };
}

export function verifyTransitionCoverage(transition, workflowHealth, scope, now = Date.now(), criteria) {
  const summary = verifyTrustExport(transition, 'trust-transition', scope, new Map(), now);
  verifyTrustExport(workflowHealth, 'workflow-health', scope, new Map(), now);
  assert.ok(summary.lane === 'live' && Object.hasOwn(summary, 'probeReceiptsVerified'),
    'Supply a live transition report with signed probe receipts');
  const { payload: report } = openSignedEnvelope(transition, 'trust-transition', [scope.coordinator]);
  const { payload: health } = openSignedEnvelope(workflowHealth, 'workflow-health', [scope.coordinator]);
  assert.equal(report.workflow.id, health.workflow, 'Transition report belongs to another workflow');
  assert.equal(report.workflow.version, health.version, 'Transition report belongs to another workflow revision');
  assert.equal(report.policy, health.policy, 'Transition report belongs to another monitoring policy');
  assert.ok(report.to <= health.at && report.lowerBound === (report.from < health.since ? health.since : report.from) &&
    report.maxAgeSeconds === health.maxAgeSeconds, 'Transition window differs from the signed monitoring session');

  const pair = (path, observer) => JSON.stringify([path, observer]);
  const profile = credentialTransitionProfile(report.purpose);
  const { excludedSshPaths } = report;
  if (excludedSshPaths !== undefined) {
    assert.deepEqual(excludedSshPaths, sshTransitionExclusions(health.paths.map(item => item.path), health.requiredLocations),
      'Transition SSH exclusions differ from the signed workflow');
  }
  const excluded = new Set(excludedSshPaths);
  const paths = health.paths.filter(({ path }) => profile ? health.requiredDecisions?.[path.id]?.profile === profile : !excluded.has(path.id));
  if (profile) {
    const rules = Object.fromEntries(paths.map(({ path }) => [path.id, health.requiredDecisions[path.id]]));
    assert.deepEqual(report.decisionRules, rules, 'Transition verifier rules differ from the signed workflow');
  }
  const enrolled = new Map(paths.flatMap(({ path }) => (health.requiredLocations?.[path.id] ?? [null])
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
    ...(criteria !== undefined && { readiness: reviewReadiness(report, health, criteria) }),
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [transition, workflowHealth, verification, criteria, ...extra] = process.argv.slice(2);
    assert.ok(transition && workflowHealth && verification && !extra.length,
      'Usage: node src/trust-transition-coverage.mjs transition.json workflow-health.json verification.json [criteria.json]');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const result = verifyTransitionCoverage(read(transition), read(workflowHealth), verificationScope(read(verification)),
      Date.now(), criteria === undefined ? undefined : read(criteria));
    console.log(JSON.stringify(result));
    if (result.readiness && result.readiness.status !== 'meets-criteria') process.exitCode = 1;
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
