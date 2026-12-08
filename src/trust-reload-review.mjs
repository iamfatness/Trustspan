import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { consumerAssociation, currentConsumerStage } from './trust-consumers.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { pathChecks } from './trust-vantages.mjs';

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
  const elapsed = (start, end) => start && end && start <= end ? Date.parse(end) - Date.parse(start) : null;
  return { issuedAt, distributedAt, loadedAt, exercisedAt, distributionMs: elapsed(issuedAt, distributedAt),
    reloadMs: elapsed(distributedAt, loadedAt), firstUseMs: elapsed(loadedAt, exercisedAt) };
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
  requireShape(plan, ['schemaVersion', 'workflow', 'version', 'policy', 'consumer', 'previousDigest', 'replacementDigest',
    ...(Object.hasOwn(plan, 'requireWorkflowOutcome') ? ['requireWorkflowOutcome'] : [])]);
  requireShape(evidence, ['before', 'after', 'beforeImpact', 'afterImpact',
    ...(Object.hasOwn(evidence, 'workflowHealth') ? ['workflowHealth'] : [])]);
  if (Object.hasOwn(plan, 'requireWorkflowOutcome')) assert.equal(typeof plan.requireWorkflowOutcome, 'boolean');
  if (plan.requireWorkflowOutcome) assert.ok(evidence.workflowHealth, 'Supply signed workflow health for the operation that exercised the replacement');
  assert.equal(plan.schemaVersion, 1);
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
  assert.equal(current.status, 'ready', 'The replacement must be issued, distributed, loaded and exercised');
  for (const stage of ['issued', 'distributed']) {
    assert.equal(previous.stages[stage].event.digest, plan.replacementDigest);
    assert.equal(previous.stages[stage].event.stateAt, current.stages[stage].event.stateAt,
      'The before and after reports describe different deliveries');
  }
  assert.equal(previous.stages.loaded.event.digest, plan.previousDigest);
  for (const { event } of Object.values(current.stages)) assert.equal(event.digest, plan.replacementDigest);
  const { issued, distributed, loaded, exercised } = current.stages;
  assert.ok(loaded.event.stateAt >= before.at && exercised.event.stateAt >= loaded.event.stateAt,
    'Replacement load and use must follow the earlier checkpoint');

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
    for (const state of checkpoint.consumers) {
      const expected = consumerAssociation(state, plan.previousDigest, context, kind);
      const { rule } = state;
      const match = matches.find(value => value.path.id === rule.path && (value.vantage ?? null) === rule.vantage);
      const association = match?.consumerAssociations?.find(value => value.id === rule.id);
      assert.deepEqual(association ?? null, expected, 'Impact associations disagree with the signed consumer checkpoint');
    }
    const gaps = impact.gaps.filter(gap => gap.workflow === plan.workflow);
    return { at: impact.at, revision: impact.revision, gaps, matches };
  }
  const oldImpact = verifyImpact(evidence.beforeImpact, before);
  const newImpact = verifyImpact(evidence.afterImpact, after);
  assert.ok(oldImpact.at <= loaded.event.stateAt, 'The earlier impact export must precede replacement load');
  assert.equal(consumerAssociation(previous, plan.previousDigest, { ...before, at: oldImpact.at }, kind)?.observed, true,
    'The previous digest must still be observed before reload');
  assert.ok(!consumerAssociation(current, plan.previousDigest, { ...after, at: newImpact.at }, kind)?.observed,
    'The previous digest is still observed after reload');

  let workflowOutcome;
  if (Object.hasOwn(evidence, 'workflowHealth')) {
    const health = open(evidence.workflowHealth, 'workflow-health');
    for (const field of ['workflow', 'version', 'policy', 'since', 'maxAgeSeconds']) {
      assert.equal(health[field], after[field], 'Workflow health belongs to another reload scope or monitoring session');
    }
    assert.ok(health.at >= after.at, 'Capture signed workflow health after the replacement use checkpoint');
    const at = health.at > newImpact.at ? health.at : newImpact.at;
    const context = { ...after, at };
    assert.ok(['loaded', 'exercised'].every(stage => currentConsumerStage(current, stage, context)),
      'The replacement load and use evidence is stale at workflow verification');
    const { operationSha256 } = exercised.event;
    assert.ok(operationSha256, 'The replacement use receipt requires a signed operation reference');
    const path = health.paths.find(item => item.path.id === current.rule.path);
    const check = path && pathChecks(path).find(item => (item.vantage ?? null) === current.rule.vantage);
    assert.equal(check?.operationSha256, operationSha256, 'The signed workflow check refers to a different operation');
    assert.ok(check.evidence && check.status === 'healthy' && check.trust === 'accepted' && check.expiresAt > at &&
      check.outcome?.status === 'passed' && check.outcome.provenance === 'application' &&
      check.outcome.evidence && check.outcome.expiresAt > at && check.outcome.observedAt >= loaded.event.stateAt,
    'The same operation requires a fresh passing signed application outcome under the replacement');
    const { signer: probeSigner } = openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys);
    const { signer: outcomeSigner } = openSignedEnvelope(check.outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
    const consumerSigners = new Set([current.rule.issuer, current.rule.distribution, current.rule.runtime]);
    assert.ok(!consumerSigners.has(probeSigner) && !consumerSigners.has(outcomeSigner),
      'Application and probe evidence require signers separate from the enrolled consumer evidence keys');
    workflowOutcome = { operationSha256, assertion: check.outcome.assertion, observedAt: check.outcome.observedAt,
      probeSha256: hash(check.evidence), outcomeSha256: hash(check.outcome.evidence), useSha256: hash(exercised.evidence) };
  }

  const beforeContext = { ...before, at: oldImpact.at };
  const afterContext = { ...after, at: newImpact.at };
  const afterById = new Map(after.consumers.map(row => [row.rule.id, row]));
  const location = (path, observer) => JSON.stringify([path, observer ?? null]);
  const supportGroups = new Map([...oldImpact.matches, ...newImpact.matches].map(match =>
    [location(match.path.id, match.vantage), match.owner?.id ?? null]));
  const consumerProgress = before.consumers.filter(row =>
    consumerAssociation(row, plan.previousDigest, beforeContext, kind) ||
    consumerAssociation(afterById.get(row.rule.id), plan.previousDigest, afterContext, kind))
    .map(row => {
      const { id, path, vantage, store, refresh } = row.rule;
      return { id, path, observer: vantage, store, refresh, supportGroup: supportGroups.get(location(path, vantage)) ?? null,
        before: runtimeCheckpoint(row, beforeContext, kind, plan.previousDigest, plan.replacementDigest),
        after: runtimeCheckpoint(afterById.get(id), afterContext, kind, plan.previousDigest, plan.replacementDigest) };
    });
  const lag = (start, end) => Date.parse(end.event.stateAt) - Date.parse(start.event.stateAt);
  return { targetSha256: scope.selected.targetSha256, environment: scope.selected.environment,
    workflow: plan.workflow, version: plan.version, policy: plan.policy, consumer: plan.consumer,
    path: current.rule.path, observer: current.rule.vantage, freshnessSeconds: after.maxAgeSeconds,
    previousDigest: plan.previousDigest, replacementDigest: plan.replacementDigest,
    distributionMs: lag(issued, distributed), reloadMs: lag(distributed, loaded), firstUseMs: lag(loaded, exercised),
    ...(workflowOutcome && { workflowOutcome }),
    impactRevision: { before: oldImpact.revision, after: newImpact.revision },
    consumerProgress,
    consumerReadiness: consumerProgress.every(row => row.after.status === 'replacement-verified') ? 'verified' : 'held',
    remainingImpact: newImpact.matches.map(({ path, vantage, owner, confidence, consumerAssociations = [] }) => ({
      path: path.id, observer: vantage ?? null, supportGroup: owner?.id ?? null, confidence,
      consumers: consumerAssociations.map(({ id, load, use }) => ({ id, load, use })),
    })),
    remainingGaps: newImpact.gaps.map(({ path, vantage, reason }) => ({ path: path.id, observer: vantage ?? null, reason })),
    evidenceSha256: Object.fromEntries(Object.entries(evidence).map(([name, document]) => [name, hash(document)])) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [plan, verification, before, after, beforeImpact, afterImpact, flag, health, ...extra] = process.argv.slice(2);
    assert.ok(plan && verification && before && after && beforeImpact && afterImpact && !extra.length &&
      (flag === undefined || flag === '--workflow-health' && health),
    'Usage: node src/trust-reload-review.mjs reload-plan.json verification.json before.json after.json before-impact.json after-impact.json [--workflow-health health.json]');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyReloadReview(read(plan), {
      before: read(before), after: read(after), beforeImpact: read(beforeImpact), afterImpact: read(afterImpact),
      ...(health && { workflowHealth: read(health) }),
    }, verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
