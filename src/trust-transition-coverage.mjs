import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { transitionVerifierProfile, normalizeTransitionSelections, sshTransitionPaths } from './trust-transitions.mjs';
import { sshKeyExchangePurpose } from './trust-ssh.mjs';
import { ldapsOperation } from './trust-ldaps.mjs';
import { hasHttpsEndpointPin, pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const approvalKind = 'trust-transition-approval';
const approvalFields = ['schemaVersion', 'evidenceClass', 'workflow', 'version', 'policy', 'monitoringSince', 'from', 'to', 'selections', 'criteria'];
const date = time => new Date(time).toISOString();
const isoTime = value => Number.isFinite(Date.parse(value)) && value === date(Date.parse(value));
const observerPair = (path, observer) => JSON.stringify([path, observer]);

function validateReadinessCriteria(criteria, purpose, selections) {
  const version = criteria?.schemaVersion;
  assert.ok([1, 2, 3, 4].includes(version), 'Unsupported transition criteria version');
  const hasOutcomeProvenance = Object.hasOwn(criteria, 'outcomeProvenance');
  requireShape(criteria, ['schemaVersion', 'purpose', 'acceptedSelections', 'minimumAdoptionPercent', 'minimumAttemptsPerCohort',
    ...([2, 3].includes(version) ? ['requireApplicationOutcome'] : []), ...(version >= 3 ? ['requireLatestAcceptedSelection'] : []),
    ...(version === 4 ? ['requireSshAuthentication'] : []), ...(hasOutcomeProvenance ? ['outcomeProvenance'] : [])]);
  if (hasOutcomeProvenance) {
    assert.ok([2, 3].includes(version) && criteria.requireApplicationOutcome === true &&
      ['application', 'synthetic'].includes(criteria.outcomeProvenance), 'Choose application or synthetic provenance for a required outcome');
  }
  if (version === 2) assert.equal(criteria.requireApplicationOutcome, true, 'Version 2 criteria require signed application outcomes');
  if (version >= 3) assert.equal(criteria.requireLatestAcceptedSelection, true, 'Criteria require the latest accepted selection');
  if (version === 3) {
    assert.equal(typeof criteria.requireApplicationOutcome, 'boolean', 'Specify whether the latest selection requires a signed application outcome');
  }
  if (version === 4) {
    assert.equal(purpose, sshKeyExchangePurpose, 'Version 4 criteria apply to SSH key establishment');
    assert.equal(criteria.requireSshAuthentication, true, 'Version 4 criteria require verified SSH user authentication');
  }
  assert.equal(criteria.purpose, purpose, 'Transition criteria specify another cryptographic purpose');
  const successors = [...selections.successor, ...selections.hybrid];
  assert.ok(Array.isArray(criteria.acceptedSelections) && criteria.acceptedSelections.length > 0 &&
    new Set(criteria.acceptedSelections).size === criteria.acceptedSelections.length &&
    criteria.acceptedSelections.every(selection => successors.includes(selection)),
    'Choose distinct accepted values from the signed successor and hybrid selections');
  assert.ok(Number.isFinite(criteria.minimumAdoptionPercent) && criteria.minimumAdoptionPercent > 0 &&
    criteria.minimumAdoptionPercent <= 100, 'Choose an adoption threshold above zero and at most 100 percent');
  assert.ok(Number.isSafeInteger(criteria.minimumAttemptsPerCohort) && criteria.minimumAttemptsPerCohort > 0,
    'Choose a positive minimum attempt count');
}

function assessApplicationOutcome(cohort, acceptedSamples, check, health, scope, lowerBound, assessedAt, requiredProvenance) {
  if (!health.requiredOutcomes?.[cohort.path]) return { status: 'not-enrolled' };
  const probe = check?.evidence && hash(check.evidence);
  if (!probe || !acceptedSamples.some(sample => sample.observationSha256 === probe)) return { status: 'unverified' };
  const { outcome } = check;
  if (!outcome?.evidence || outcome.observedAt < lowerBound || outcome.observedAt > assessedAt ||
      outcome.receivedAt > assessedAt || outcome.expiresAt <= assessedAt) return { status: 'unverified' };
  const { payload: { result, provenance } } = openSignedEnvelope(outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
  return { status: requiredProvenance && provenance !== requiredProvenance ? 'provenance-mismatch' : result, provenance };
}

function latestCheckpointSamples(cohort, check, assessedAt, receiptCutoff) {
  const latest = cohort.samples.filter(sample => sample.at === cohort.latest);
  if (!check?.evidence || !latest.length) return [];
  const arrivedLater = check.probeReceivedAt > assessedAt;
  // When later health shows a probe outside the cutoff, use the latest attempt in the signed window.
  if (check.observedAt > assessedAt || (receiptCutoff && arrivedLater)) return latest;
  const reference = hash(check.evidence);
  return arrivedLater ? [] : latest.filter(sample => sample.observationSha256 === reference);
}

function reviewSshAuthentication(latest, report, scope, freshnessCutoff) {
  const fresh = latest.filter(sample => Date.parse(sample.at) > freshnessCutoff);
  const verdicts = fresh.map(({ observationSha256 }) => {
    const { payload } = openSignedEnvelope(report.probeReceipts[observationSha256], 'workflow-check', scope.trust.evidenceKeys);
    return payload.ssh.userTrust;
  });
  if (verdicts.includes('rejected')) return 'rejected';
  return verdicts.length && verdicts.every(verdict => verdict === 'accepted') ? 'accepted' : 'unverified';
}

function reviewReadiness(report, health, checks, criteria, assessedAt, scope) {
  validateReadinessCriteria(criteria, report.purpose, report.selections);

  const accepted = new Set(criteria.acceptedSelections);
  const freshnessCutoff = Date.parse(assessedAt) - report.maxAgeSeconds * 1000;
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
    const acceptedSamples = successes.filter(sample => Date.parse(sample.at) > freshnessCutoff &&
      (sample.verifierAt === undefined || Date.parse(sample.verifierAt) > freshnessCutoff));
    const currentAccepted = acceptedSamples.length > 0;
    const reasons = [];
    if (!cohort.available) reasons.push('no-observations');
    if (cohort.coverage === 'truncated') reasons.push('truncated');
    if (cohort.probeReceiptTimeUnknown) reasons.push('probe-receipt-time-unknown');
    if (attempts && !current) reasons.push('stale');
    if (current && !currentAccepted) reasons.push('no-current-accepted-selection');
    if (attempts < criteria.minimumAttemptsPerCohort) reasons.push('insufficient-attempts');
    if (attempts && !measures.meetsTarget) reasons.push('below-adoption-target');
    const check = checks.get(observerPair(cohort.path, cohort.vantage));
    const latest = criteria.requireLatestAcceptedSelection ? latestCheckpointSamples(cohort, check, assessedAt, report.probeReceiptCutoff) : [];
    const latestAccepted = criteria.requireLatestAcceptedSelection ? latest.length > 0 &&
      latest.every(sample => acceptedSamples.includes(sample)) : undefined;
    if (latestAccepted === false && attempts) reasons.push('latest-observation-not-accepted');
    const sshAuthentication = criteria.requireSshAuthentication && reviewSshAuthentication(latest, report, scope, freshnessCutoff);
    if (sshAuthentication && sshAuthentication !== 'accepted') reasons.push('ssh-authentication-' + sshAuthentication);
    const application = criteria.requireApplicationOutcome &&
      assessApplicationOutcome(cohort, acceptedSamples, check, health, scope, report.lowerBound, assessedAt, criteria.outcomeProvenance);
    if (application && application.status !== 'passed') reasons.push('application-outcome-' + application.status);
    return { path: cohort.path, observer: cohort.vantage, ...measures, currentAccepted,
      ...(latestAccepted !== undefined && { latestAccepted }), ...(sshAuthentication && { sshAuthentication }),
      ...(application && { applicationOutcome: application.status }),
      ...(criteria.outcomeProvenance && application?.provenance && { applicationOutcomeProvenance: application.provenance }), reasons };
  });
  const reasons = report.from === report.lowerBound ? [] : ['window-predates-monitoring'];
  const aggregate = adoption(cohorts.reduce((sum, item) => sum + item.successfulAcceptedAttempts, 0), report.totals.attempts);
  const status = !cohorts.length ? 'not-applicable' : reasons.length || cohorts.some(item => item.reasons.length) ? 'hold' : 'meets-criteria';
  return { status,
    assessedAt, workflowHealthStatus: health.state, ...(assessedAt !== health.at && { workflowHealthCapturedAt: health.at }),
    criteria, criteriaSha256: hash(criteria), aggregate, reasons, cohorts };
}

export function openTransitionApproval(document, scope) {
  const { payload, signer } = openSignedEnvelope(document, approvalKind, scope.trust.approvalKeys);
  requireShape(payload, [...approvalFields, 'kind', 'targetSha256', 'approvedAt']);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Transition approval targets another environment');
  assert.ok(['fixture', 'owned-staging', 'live-customer'].includes(payload.evidenceClass), 'Choose the evidence environment');
  assert.match(payload.workflow, identifier);
  assert.match(payload.version, sha256);
  assert.match(payload.policy, sha256);
  const { monitoringSince, from, to, approvedAt, selections, criteria } = payload;
  assert.ok([monitoringSince, from, to, approvedAt].every(isoTime) && monitoringSince <= from &&
    from < to && Date.parse(to) - Date.parse(from) <= 7 * 86400000, 'Supply a UTC transition window within the enrolled monitoring session');
  assert.ok(approvedAt <= from, 'Approve transition criteria before the observation window starts');
  assert.deepEqual(selections, normalizeTransitionSelections(selections, criteria?.purpose), 'Use normalized approved transition selections');
  validateReadinessCriteria(criteria, criteria.purpose, selections);
  return { payload, signer };
}

export function approveTransitionCriteria(plan, scope, key, now = Date.now()) {
  requireShape(plan, approvalFields);
  const document = seal({ ...plan, kind: approvalKind, targetSha256: scope.selected.targetSha256, approvedAt: date(now) }, key);
  openTransitionApproval(document, scope);
  return document;
}

export function verifyTransitionCoverage(transition, workflowHealth, scope, now = Date.now(), criteria, { assessAtWindowEnd = false } = {}) {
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

  const profile = transitionVerifierProfile(report.purpose);
  const sshOnly = report.purpose === sshKeyExchangePurpose;
  const signedSshPaths = sshOnly ? report.sshPaths : report.excludedSshPaths;
  if (signedSshPaths !== undefined) {
    assert.deepEqual(signedSshPaths, sshTransitionPaths(health.paths.map(item => item.path), health.requiredLocations),
      sshOnly ? 'Transition SSH paths differ from the signed workflow' : 'Transition SSH exclusions differ from the signed workflow');
  }
  const sshScope = new Set(signedSshPaths);
  const paths = health.paths.filter(({ path }) => profile ? health.requiredDecisions?.[path.id]?.profile === profile :
    sshScope.has(path.id) === sshOnly);
  if (profile) {
    const rules = Object.fromEntries(paths.map(({ path }) => [path.id, health.requiredDecisions[path.id]]));
    assert.deepEqual(report.decisionRules, rules, 'Transition verifier rules differ from the signed workflow');
  }
  const enrolled = new Map(paths.flatMap(({ path }) => (health.requiredLocations?.[path.id] ?? [null])
    .map(location => [observerPair(path.id, location?.id ?? null), location])));
  const checks = new Map(paths.flatMap(item => pathChecks(item).map(check => [observerPair(item.path.id, check.vantage ?? null), check])));
  assert.equal(report.cohorts.length, enrolled.size, 'Transition report must include every enrolled path and observer');
  for (const cohort of report.cohorts) {
    const key = observerPair(cohort.path, cohort.vantage);
    assert.ok(enrolled.has(key), 'Transition cohort is outside the signed workflow');
    const location = enrolled.get(key);
    assert.equal(cohort.observerKey, location?.signer ?? null, 'Transition observer key differs from the signed workflow');
    const endpoint = location?.endpoint;
    if (sshOnly) assert.deepEqual(cohort.sshEndpoint, endpoint, 'Transition SSH endpoint differs from the signed workflow');
    assert.deepEqual(cohort.httpsEndpoint, hasHttpsEndpointPin(endpoint) ? endpoint : undefined,
      'Transition HTTPS endpoint differs from the signed workflow');
    assert.deepEqual(cohort.ldapsEndpoint, endpoint?.operation === ldapsOperation ? endpoint : undefined,
      'Transition LDAPS endpoint differs from the signed workflow');
    const check = checks.get(key);
    if (!check?.evidence) continue;
    const digest = hash(check.evidence);
    const sample = cohort.samples.find(item => item.observationSha256 === digest);
    const receiptCheckpoint = report.probeReceiptCutoff && Object.hasOwn(check, 'probeReceivedAt');
    if (receiptCheckpoint && check.observedAt > report.from && check.observedAt >= report.lowerBound && check.observedAt <= report.to) {
      if (check.probeReceivedAt === null) {
        assert.ok(cohort.probeReceiptTimeUnknown > 0, 'Transition omitted a signed workflow probe with Unknown receipt timing');
      } else if (check.probeReceivedAt <= report.to) {
        assert.ok(sample || cohort.coverage === 'truncated', 'Complete transition report omitted a signed workflow probe available at the cutoff');
        assert.ok(cohort.latest >= check.observedAt, 'Transition latest observation predates a signed workflow probe available at the cutoff');
      }
    }
    if (!sample) continue;
    if (receiptCheckpoint) {
      assert.equal(sample.probeReceivedAt, check.probeReceivedAt,
        'Signed transition and workflow health have different receipt times for the same probe');
    }
    const decision = profile && check.decisions?.find(item => item.purpose === 'operation');
    if (!decision?.evidence) continue;
    const reference = hash(decision.evidence);
    if (sample.verifierSha256 === reference && Object.hasOwn(sample, 'verifierReceivedAt')) {
      assert.equal(sample.verifierReceivedAt, decision.receivedAt,
        'Signed transition and workflow health have different receipt times for the same verifier decision');
    }
    // Later health can show a decision that could not enter the original reporting window.
    const inWindow = decision.observedAt >= report.lowerBound && decision.observedAt <= report.to && decision.receivedAt <= report.to;
    const includedResult = decision.decision.result !== 'unverified' || Object.hasOwn(report, 'verifierOutcomes');
    if (inWindow && includedResult) assert.equal(sample.verifierSha256, reference,
      'Transition omitted the verifier decision available for the same probe at the cutoff');
  }

  return {
    ...summary, targetSha256: report.targetSha256, environment: report.environment, workflowRevision: health.version, policy: health.policy,
    from: report.from, to: report.to, lowerBound: report.lowerBound, monitoringSince: health.since, selections: report.selections,
    freshnessSeconds: report.maxAgeSeconds,
    observerCoverage: report.cohorts.map(({ path, vantage, available, counts, coverage, freshness }) =>
      ({ path, observer: vantage, available, counts, coverage, freshness })),
    evidenceSha256: { transition: hash(transition), workflowHealth: hash(workflowHealth) },
    ...(criteria !== undefined && { readiness: reviewReadiness(report, health, checks, criteria, assessAtWindowEnd ? report.to : health.at, scope) }),
  };
}

export function verifyApprovedTransitionCoverage(transition, workflowHealth, approval, scope, now = Date.now(), options) {
  const { payload: plan, signer } = openTransitionApproval(approval, scope);
  const review = verifyTransitionCoverage(transition, workflowHealth, scope, now, plan.criteria, options);
  assert.ok(review.workflow === plan.workflow && review.workflowRevision === plan.version && review.policy === plan.policy &&
    review.monitoringSince === plan.monitoringSince, 'Transition evidence belongs to another approved workflow or monitoring session');
  assert.ok(review.from === plan.from && review.to === plan.to, 'Transition evidence uses a different approved observation window');
  assert.ok(Date.parse(review.to) <= now, 'The approved transition observation window has not closed');
  assert.deepEqual(review.selections, plan.selections, 'Transition evidence uses different approved selections');
  return { ...review, approval: { signer, approvedAt: plan.approvedAt, evidenceClass: plan.evidenceClass, sha256: hash(approval) } };
}

export function rolloutTransitionWindow(approval, proof, scope) {
  requireShape(approval, ['actor', 'receivedAt', 'document']);
  const { payload: plan } = openTransitionApproval(approval.document, scope);
  assert.match(approval.actor, identifier);
  assert.ok(isoTime(approval.receivedAt) && plan.approvedAt <= approval.receivedAt && approval.receivedAt <= proof.at,
    'Transition approval is outside the rollout decision time');
  assert.equal(plan.criteria.requireLatestAcceptedSelection, true, 'Rollout transition criteria must require the latest accepted selection');
  return plan.workflow === proof.workflow && plan.version === proof.version && plan.policy === proof.policy &&
    plan.monitoringSince === proof.monitoringSince && plan.from >= proof.since ? plan : null;
}

export function rolloutTransitionBlocker(proof, scope, planner) {
  const transition = proof.transition;
  const prefix = 'Rollout held: ' + proof.target + ' · ';
  if (!transition) return prefix + 'signed transition approval is required';
  const { approval } = transition;
  assert.notEqual(approval.actor, planner, 'Transition approval must be independent');
  const window = rolloutTransitionWindow(approval, proof, scope);
  const closed = window && window.to <= proof.at;
  requireShape(transition, ['approval', ...(closed ? ['report', 'health'] : [])]);
  if (!window) return prefix + 'transition approval does not match the current live monitoring session';
  if (!closed) return prefix + 'approved transition observation window is still open';
  const { readiness, freshnessSeconds, at } = verifyApprovedTransitionCoverage(transition.report, transition.health, approval.document, scope,
    Date.parse(proof.at));
  assert.equal(at, proof.at, 'Transition report is outside this rollout decision');
  const { payload: signedHealth } = openSignedEnvelope(transition.health, 'workflow-health', [scope.coordinator]);
  assert.deepEqual(signedHealth.paths.map(item => item.path.id).sort(), proof.evidence.paths.map(item => item.path.id).sort(),
    'Transition health omits required rollout paths');
  assert.deepEqual(signedHealth.requiredLocations, proof.evidence.requiredLocations, 'Transition health uses different rollout observers');
  assert.equal(freshnessSeconds, proof.maxAgeSeconds, 'Transition freshness differs from the rollout evidence');
  assert.equal(readiness.assessedAt, proof.at, 'Transition health is outside this rollout decision');
  if (readiness.status === 'meets-criteria') return null;
  const blockers = readiness.cohorts.flatMap(cohort => cohort.reasons.map(reason => (cohort.observer ?? cohort.path) + ' · ' + reason));
  return prefix + (blockers.length ? blockers.join(', ') : 'approved transition criteria are unverified');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const args = process.argv.slice(2);
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    if (args[0] === 'approve') {
      const [, plan, verification, key, ...extra] = args;
      assert.ok(plan && verification && key && !extra.length,
        'Usage: node src/trust-transition-coverage.mjs approve plan.json verification.json approver.pem');
      console.log(JSON.stringify(approveTransitionCriteria(read(plan), verificationScope(read(verification)), readFileSync(key, 'utf8'))));
    } else {
      const approved = args[0] === 'verify-approved';
      const [transition, workflowHealth, verification, criteria, ...extra] = approved ? args.slice(1) : args;
      assert.ok(transition && workflowHealth && verification && (!approved || criteria) && !extra.length,
        'Usage: node src/trust-transition-coverage.mjs [verify-approved] transition.json workflow-health.json verification.json [criteria-or-approval.json]');
      const scope = verificationScope(read(verification));
      const result = approved ? verifyApprovedTransitionCoverage(read(transition), read(workflowHealth), read(criteria), scope) :
        verifyTransitionCoverage(read(transition), read(workflowHealth), scope, Date.now(), criteria === undefined ? undefined : read(criteria));
      console.log(JSON.stringify(result));
      if (result.readiness && result.readiness.status !== 'meets-criteria') process.exitCode = 1;
    }
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
