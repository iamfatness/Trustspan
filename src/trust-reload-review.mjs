import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import {
  consumerAssociation, consumerOutcome, consumerStageIntervals, currentConsumerStage, hasComparableConsumerRuntime, reviewCurrentConsumer,
  unknownConsumerImpact,
} from './trust-consumers.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

function verifyConsumerEnrollment(report, health) {
  if (health?.consumerRulesSha256 === undefined) return 'unknown';
  assert.equal(hash(report.consumers.map(row => row.rule)), health.consumerRulesSha256,
    'Consumer enrollment differs from signed workflow health');
  return 'verified';
}

function replacementTiming(row, context, replacementDigest, loaded, exercised) {
  const at = Date.parse(context.at);
  const age = context.maxAgeSeconds * 1000;
  const currentDeliveryStage = stage => {
    const { event } = row.stages[stage];
    return event?.digest === replacementDigest && Date.parse(event.observedAt) + age > at &&
      (!event.validUntil || event.validUntil > context.at) ? event.stateAt : null;
  };
  const issuedAt = currentDeliveryStage('issued');
  const distributedAt = currentDeliveryStage('distributed');
  const loadedAt = loaded?.digest === replacementDigest ? loaded.stateAt : null;
  const exercisedAt = exercised?.digest === replacementDigest ? exercised.stateAt : null;
  const timestamps = { issuedAt, distributedAt, loadedAt, exercisedAt };
  if (!Object.hasOwn(row, 'firstUse')) return { ...timestamps, ...consumerStageIntervals(timestamps) };
  const firstExercisedAt = exercisedAt && row.firstUse?.event.digest === replacementDigest ? row.firstUse.event.stateAt : null;
  return { ...timestamps, firstExercisedAt, ...consumerStageIntervals({ ...timestamps, exercisedAt: firstExercisedAt }) };
}

function runtimeCheckpoint(row, context, kind, previousDigest, replacementDigest) {
  const current = stage => currentConsumerStage(row, stage, context) ? row.stages[stage].event : null;
  const loaded = current('loaded');
  const exercised = current('exercised');
  const previous = consumerAssociation(row, previousDigest, context, kind);
  const previousStages = (previous?.matching ?? []).filter(({ stage }) => current(stage)).map(({ stage }) => stage);
  const timing = replacementTiming(row, context, replacementDigest, loaded, exercised);
  const exactReplacement = [timing.distributionMs, timing.reloadMs, timing.firstUseMs].every(Number.isInteger);
  let status = 'runtime-unknown';
  if (previousStages.length) status = 'previous-material-observed';
  else if (exactReplacement) status = 'replacement-verified';
  else if (loaded?.digest === replacementDigest && exercised?.digest !== replacementDigest) status = 'replacement-use-unverified';
  else if (loaded?.digest || exercised?.digest) status = 'replacement-unverified';
  return { status, previousStages, replacementTiming: timing,
    loaded: loaded?.digest ? { digest: loaded.digest, at: loaded.stateAt } : null,
    exercised: exercised?.digest ? { digest: exercised.digest, at: exercised.stateAt } : null,
    ...(previous && { declaredPrevious: previous.declared }) };
}

export function verifyReloadReview(plan, evidence, scope, now = Date.now()) {
  const cohortOutcomes = plan?.schemaVersion === 2;
  requireShape(plan, ['schemaVersion', 'workflow', 'version', 'policy', 'consumer', 'previousDigest', 'replacementDigest',
    ...(cohortOutcomes ? ['requireCohortOutcomes'] :
      Object.hasOwn(plan, 'requireWorkflowOutcome') ? ['requireWorkflowOutcome'] : [])]);
  requireShape(evidence, ['before', 'after', 'beforeImpact', 'afterImpact',
    ...(Object.hasOwn(evidence, 'workflowHealth') ? ['workflowHealth'] : [])]);
  if (Object.hasOwn(plan, 'requireWorkflowOutcome')) assert.equal(typeof plan.requireWorkflowOutcome, 'boolean');
  assert.ok(plan.schemaVersion === 1 || cohortOutcomes, 'Unsupported reload review plan version');
  if (cohortOutcomes) assert.equal(plan.requireCohortOutcomes, true, 'Version 2 reviews require signed cohort outcomes');
  if (cohortOutcomes || plan.requireWorkflowOutcome) assert.ok(evidence.workflowHealth,
    'Supply signed workflow health for the operation that exercised the replacement');
  for (const field of ['workflow', 'consumer']) assert.match(plan[field], identifier);
  for (const field of ['version', 'policy', 'previousDigest', 'replacementDigest']) assert.match(plan[field], sha256);
  assert.notEqual(plan.previousDigest, plan.replacementDigest, 'Select distinct previous and replacement digests');
  const open = (document, kind) => {
    verifyTrustExport(document, kind, scope, new Map(), now);
    return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  };
  const consumer = (report, id) => report.consumers.find(row => row.rule.id === id);
  const reports = [evidence.before, evidence.after].map(document => open(document, 'trust-consumer-report'));
  const [before, after] = reports;
  for (const report of reports) {
    for (const field of ['workflow', 'version', 'policy']) {
      assert.equal(report[field], plan[field], 'Consumer report belongs to another workflow revision or policy');
    }
  }
  assert.equal(before.since, after.since, 'Consumer reports span different monitoring sessions');
  assert.equal(before.maxAgeSeconds, after.maxAgeSeconds, 'Consumer freshness changed during the review');
  assert.deepEqual(before.consumers.map(row => row.rule), after.consumers.map(row => row.rule),
    'The enrolled consumer cohort changed between checkpoints');
  assert.ok(before.at < after.at, 'Supply the before and after checkpoints in order');
  const previous = consumer(before, plan.consumer);
  const current = consumer(after, plan.consumer);
  assert.ok(previous && current, 'The selected consumer is missing from a signed checkpoint');
  assert.equal(previous.status, 'loaded-different-digest', 'The earlier checkpoint must show a distributed replacement awaiting load');
  if (!cohortOutcomes) assert.equal(current.status, 'ready', 'The replacement must be issued, distributed, loaded and exercised');
  for (const stage of ['issued', 'distributed']) {
    assert.equal(previous.stages[stage].event.digest, plan.replacementDigest);
    assert.equal(current.stages[stage].event?.digest, plan.replacementDigest);
    assert.equal(previous.stages[stage].event.stateAt, current.stages[stage].event.stateAt,
      'The before and after reports describe different deliveries');
  }
  assert.equal(previous.stages.loaded.event.digest, plan.previousDigest);
  const { loaded, exercised } = current.stages;
  if (!cohortOutcomes) {
    assert.equal(loaded.event.digest, plan.replacementDigest);
    assert.equal(exercised.event.digest, plan.replacementDigest);
  }
  if (loaded.event?.digest === plan.replacementDigest) {
    assert.ok(loaded.event.stateAt >= before.at, 'Replacement load must follow the earlier checkpoint');
  }
  if (loaded.event?.digest === plan.replacementDigest && exercised.event?.digest === plan.replacementDigest) {
    assert.ok(exercised.event.stateAt >= loaded.event.stateAt, 'Replacement use must follow load');
  }

  const kind = current.rule.store === 'certificate-pin' ? 'certificate' : 'consumer-digest';
  function verifyImpact(document, checkpoint) {
    const impact = open(document, 'trust-impact');
    assert.equal(impact.subject.kind, kind);
    assert.equal(impact.subject.id, plan.previousDigest);
    const at = Date.parse(impact.at);
    assert.ok(at >= Date.parse(checkpoint.at) && at < Date.parse(checkpoint.at) + checkpoint.maxAgeSeconds * 1000,
      'Export impact immediately after the corresponding consumer checkpoint');
    const row = impact.workflows.find(item => item.workflow === plan.workflow);
    if (row) assert.equal(row.version, plan.version, 'Impact report belongs to another workflow revision');
    if (row?.consumerEvidence) {
      const { payload } = openSignedEnvelope(row.consumerEvidence, 'trust-consumer-report', [scope.coordinator]);
      assert.equal(payload.policy, plan.policy, 'Impact report belongs to another workflow policy');
      assert.equal(payload.since, checkpoint.since, 'Impact report belongs to another monitoring session');
    }
    const context = { ...checkpoint, at: impact.at };
    const matches = row?.matches ?? [];
    const gaps = impact.gaps.filter(gap => gap.workflow === plan.workflow);
    const consumerGaps = new Map(gaps.filter(gap => gap.consumer).map(gap => [gap.consumer.id, gap]));
    for (const state of checkpoint.consumers) {
      const expected = consumerAssociation(state, plan.previousDigest, context, kind);
      const { rule } = state;
      const match = matches.find(value => value.path.id === rule.path && (value.vantage ?? null) === rule.vantage);
      const association = match?.consumerAssociations?.find(value => value.id === rule.id);
      assert.deepEqual(association ?? null, expected, 'Impact associations disagree with the signed consumer checkpoint');
      const expectedGap = unknownConsumerImpact(state, context, impact.subject);
      const gap = consumerGaps.get(rule.id);
      if (expectedGap) {
        assert.ok(gap, 'Impact omitted Unknown coverage for the signed consumer ' + rule.id);
        assert.equal(gap.version, plan.version, 'Unknown consumer coverage belongs to another workflow revision');
        assert.equal(gap.path.id, rule.path, 'Unknown consumer coverage belongs to another path');
        assert.equal(gap.vantage ?? null, rule.vantage, 'Unknown consumer coverage belongs to another observer');
        consumerGaps.delete(rule.id);
      }
    }
    assert.equal(consumerGaps.size, 0, 'Impact reports Unknown coverage outside the signed consumer checkpoint');
    return { at: impact.at, revision: impact.revision, coordinatorBuild: impact.coordinatorBuild, gaps, matches };
  }
  const oldImpact = verifyImpact(evidence.beforeImpact, before);
  const newImpact = verifyImpact(evidence.afterImpact, after);
  if (loaded.event?.digest === plan.replacementDigest) {
    assert.ok(oldImpact.at <= loaded.event.stateAt, 'The earlier impact export must precede replacement load');
  }
  assert.equal(consumerAssociation(previous, plan.previousDigest, { ...before, at: oldImpact.at }, kind)?.observed, true,
    'The previous digest must still be observed before reload');
  if (!cohortOutcomes) assert.ok(!consumerAssociation(current, plan.previousDigest, { ...after, at: newImpact.at }, kind)?.observed,
    'The previous digest is still observed after reload');

  let workflowOutcome;
  let workflowOutcomeHold;
  let health;
  if (Object.hasOwn(evidence, 'workflowHealth')) {
    health = open(evidence.workflowHealth, 'workflow-health');
    for (const field of ['workflow', 'version', 'policy', 'since', 'maxAgeSeconds']) {
      assert.equal(health[field], after[field], 'Workflow health belongs to another reload scope or monitoring session');
    }
    assert.ok(health.at >= after.at, 'Capture signed workflow health after the replacement use checkpoint');
  }

  const consumerEnrollment = verifyConsumerEnrollment(after, health);
  const beforeContext = { ...before, at: oldImpact.at };
  const afterContext = { ...after, at: newImpact.at };
  const assessedAt = health?.at > newImpact.at ? health.at : newImpact.at;
  const assessmentContext = { ...after, at: assessedAt };
  const requireReceiptTiming = health?.probeReceiptCutoff === true;
  if (health && !cohortOutcomes) {
    const result = consumerOutcome(current, health, assessmentContext, scope, { requireReceiptTiming });
    if (result.receiptHold) workflowOutcomeHold = result;
    else {
      assert.ok(result.status === 'passed', result.reason);
      workflowOutcome = result.proof;
    }
  }
  const afterById = new Map(after.consumers.map(row => [row.rule.id, row]));
  const location = (path, observer) => JSON.stringify([path, observer ?? null]);
  const supportGroups = new Map([oldImpact, newImpact].flatMap(({ matches, gaps }) => [
    ...matches.map(match => [location(match.path.id, match.vantage), match.owner?.id ?? null]),
    ...gaps.filter(gap => gap.consumer).map(gap => [location(gap.path.id, gap.vantage), gap.supportGroup]),
  ]));
  const healthOwners = new Map(health?.paths.map(({ path, owner }) => [path.id, owner?.id ?? null]) ?? []);
  if (health?.at === newImpact.at) {
    for (const { consumer, path, supportGroup } of newImpact.gaps) {
      const healthOwner = healthOwners.get(path.id);
      if (consumer && healthOwner) assert.equal(supportGroup, healthOwner, 'Unknown consumer coverage has a different support group from signed workflow health');
    }
  }
  const consumerProgress = before.consumers.flatMap(row => {
    const { id, path, vantage, store, refresh } = row.rule;
    const currentRow = afterById.get(id);
    const linked = consumerAssociation(row, plan.previousDigest, beforeContext, kind) ||
      consumerAssociation(currentRow, plan.previousDigest, afterContext, kind);
    if (!linked && hasComparableConsumerRuntime(row, beforeContext, kind) &&
        hasComparableConsumerRuntime(currentRow, assessmentContext, kind)) return [];
    const checkpoint = runtimeCheckpoint(currentRow, assessmentContext, kind, plan.previousDigest, plan.replacementDigest);
    if (cohortOutcomes) {
      checkpoint.applicationOutcome = checkpoint.status !== 'replacement-verified' ?
        { status: 'unverified', reason: 'The replacement needs current load and use evidence' } :
        health.requiredOutcomes?.[path] ? consumerOutcome(currentRow, health, assessmentContext, scope, { requireReceiptTiming }) :
          { status: 'not-enrolled', reason: 'The consumer path has no enrolled application outcome' };
    }
    return [{ id, path, observer: vantage, store, refresh,
      supportGroup: supportGroups.get(location(path, vantage)) ?? healthOwners.get(path) ?? null,
      ...(!linked && { previousImpact: 'unknown' }),
      before: runtimeCheckpoint(row, beforeContext, kind, plan.previousDigest, plan.replacementDigest),
      after: checkpoint }];
  });
  const ready = !workflowOutcomeHold && (!cohortOutcomes || consumerEnrollment === 'verified') &&
    consumerProgress.every(row => row.after.status === 'replacement-verified' &&
      (!cohortOutcomes || row.after.applicationOutcome.status === 'passed'));
  const timing = consumerProgress.find(row => row.id === plan.consumer).after.replacementTiming;
  return { targetSha256: scope.selected.targetSha256, environment: scope.selected.environment,
    workflow: plan.workflow, version: plan.version, policy: plan.policy, consumer: plan.consumer,
    path: current.rule.path, observer: current.rule.vantage, freshnessSeconds: after.maxAgeSeconds,
    previousDigest: plan.previousDigest, replacementDigest: plan.replacementDigest,
    distributionMs: timing.distributionMs, reloadMs: timing.reloadMs, firstUseMs: timing.firstUseMs,
    assessedAt, ...(health && { requireReceiptTiming }), ...(workflowOutcome && { workflowOutcome }),
    ...(workflowOutcomeHold && { workflowOutcomeHold }),
    impactRevision: { before: oldImpact.revision, after: newImpact.revision },
    coordinatorBuilds: {
      before: before.coordinatorBuild ?? null, after: after.coordinatorBuild ?? null,
      beforeImpact: oldImpact.coordinatorBuild ?? null, afterImpact: newImpact.coordinatorBuild ?? null,
      ...(health && { workflowHealth: health.coordinatorBuild ?? null }),
    },
    consumerProgress, consumerEnrollment,
    consumerReadiness: ready ? 'verified' : 'held',
    remainingImpact: newImpact.matches.map(({ path, vantage, owner, confidence, consumerAssociations = [] }) => ({
      path: path.id, observer: vantage ?? null, supportGroup: owner?.id ?? null, confidence,
      consumers: consumerAssociations.map(({ id, load, use }) => ({ id, load, use })),
    })),
    remainingGaps: newImpact.gaps.map(({ path, vantage, reason, consumer, supportGroup }) => ({
      path: path.id, observer: vantage ?? null, reason, ...(consumer && { consumer, supportGroup }),
    })),
    evidenceSha256: Object.fromEntries(Object.entries(evidence).map(([name, document]) => [name, hash(document)])) };
}

export function verifyCurrentConsumerReview(evidence, scope, now = Date.now()) {
  requireShape(evidence, ['consumers', 'workflowHealth']);
  const open = (document, kind) => {
    verifyTrustExport(document, kind, scope, new Map(), now);
    return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  };
  const report = open(evidence.consumers, 'trust-consumer-report');
  const health = open(evidence.workflowHealth, 'workflow-health');
  for (const field of ['workflow', 'version', 'policy', 'since', 'at', 'maxAgeSeconds']) {
    assert.equal(report[field], health[field], 'Consumer and workflow evidence differ at ' + field);
  }
  assert.deepEqual(report.coordinatorBuild, health.coordinatorBuild, 'Consumer and workflow evidence come from different builds');
  assert.deepEqual([...report.paths].sort(), health.paths.map(row => row.path.id).sort(), 'Consumer and workflow evidence cover different paths');
  for (const field of ['requiredLocations', 'requiredOutcomes', 'requiredDecisions']) {
    assert.deepEqual(report[field] ?? {}, health[field] ?? {}, 'Consumer and workflow enrollment differ at ' + field);
  }
  const consumerEnrollment = verifyConsumerEnrollment(report, health);
  return { targetSha256: report.targetSha256, environment: scope.selected.environment, workflow: report.workflow, version: report.version,
    policy: report.policy, at: report.at, ...(report.coordinatorBuild && { coordinatorBuild: report.coordinatorBuild }), consumerEnrollment,
    consumers: report.consumers.map(row => ({
      id: row.rule.id, path: row.rule.path, observer: row.rule.vantage, stageStatus: row.status,
      supportGroup: health.paths.find(item => item.path.id === row.rule.path).owner?.id ?? null,
      ...reviewCurrentConsumer(row, health, report, scope),
    })),
    evidenceSha256: Object.fromEntries(Object.entries(evidence).map(([name, document]) => [name, hash(document)])),
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const args = process.argv.slice(2);
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    if (args[0] === 'verify-current') {
      assert.equal(args.length, 3, 'Usage: node src/trust-reload-review.mjs verify-current consumer-evidence.json verification.json');
      console.log(JSON.stringify(verifyCurrentConsumerReview(read(args[1]), verificationScope(read(args[2])))));
    } else {
      const [plan, verification, before, after, beforeImpact, afterImpact, flag, health, ...extra] = args;
      assert.ok(plan && verification && before && after && beforeImpact && afterImpact && !extra.length &&
        (flag === undefined || flag === '--workflow-health' && health),
      'Usage: node src/trust-reload-review.mjs reload-plan.json verification.json before.json after.json before-impact.json after-impact.json [--workflow-health health.json]');
      const reviewPlan = read(plan);
      const result = verifyReloadReview(reviewPlan, {
        before: read(before), after: read(after), beforeImpact: read(beforeImpact), afterImpact: read(afterImpact),
        ...(health && { workflowHealth: read(health) }),
      }, verificationScope(read(verification)));
      console.log(JSON.stringify(result));
      if (result.consumerReadiness === 'held' && (reviewPlan.schemaVersion === 2 || result.workflowOutcomeHold)) process.exitCode = 1;
    }
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
