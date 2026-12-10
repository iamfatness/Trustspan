import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash, sha256 } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [file, sourceRevision, ...flags] = process.argv.slice(2);
assert.ok(file && flags.every(flag => ['--require-window-replay', '--require-operation-correlation', '--require-heartbeat-replay',
  '--require-window-boundaries', '--require-operation-receipt-timing', '--require-runtime-routing', '--require-collector-coverage',
  '--require-collector-oauth', '--require-runtime-batch-receipt-timing', '--require-operation-session'].includes(flag)),
  'Usage: node test/control/verify-runtime-compromise.mjs evidence.json source-commit [--require-window-replay] [--require-operation-correlation] [--require-heartbeat-replay] [--require-window-boundaries] [--require-operation-receipt-timing] [--require-runtime-routing] [--require-collector-coverage] [--require-collector-oauth] [--require-runtime-batch-receipt-timing] [--require-operation-session]');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
const scope = verificationScope(verification);
const { payload } = openSignedEnvelope(evidence, 'runtime-compromise-fixture', [scope.coordinator]);
assert.equal(payload.schemaVersion, 1);
assert.equal(payload.evidenceClass, 'fixture');
assert.equal(payload.sourceRevision, sourceRevision);

const runtime = document => {
  const result = verifyTrustExport(document, 'trust-runtime-report', scope);
  const { payload: report } = openSignedEnvelope(document, 'trust-runtime-report', [scope.coordinator]);
  return { result, report };
};
const { result: anomaly, report: before } = runtime(payload.anomaly);
const { result: observed, report: after } = runtime(payload.compromise);
assert.ok(anomaly.degraded > 0);
assert.deepEqual(anomaly.sourceCompromises, []);
assert.equal(observed.sourceCompromises.length, 1);
const requireWindowReplay = flags.includes('--require-window-replay');
const requireOperationCorrelation = flags.includes('--require-operation-correlation');
const requireHeartbeatReplay = flags.includes('--require-heartbeat-replay');
const requireWindowBoundaries = flags.includes('--require-window-boundaries');
const requireOperationReceiptTiming = flags.includes('--require-operation-receipt-timing');
const requireOperationSession = flags.includes('--require-operation-session');
const requireRuntimeRouting = flags.includes('--require-runtime-routing');
const requireCollectorCoverage = flags.includes('--require-collector-coverage');
const requireCollectorOAuth = flags.includes('--require-collector-oauth');
const requireRuntimeBatchTiming = flags.includes('--require-runtime-batch-receipt-timing');
if (requireRuntimeBatchTiming) {
  assert.ok(payload.delayedBatchCutoff, 'Missing the signed delayed runtime batch cutoff');
  const { before: earlier, after: later, eventSha256 } = payload.delayedBatchCutoff;
  const cutoff = runtime(earlier);
  const received = runtime(later);
  for (const snapshot of [cutoff, received]) {
    assert.equal(snapshot.report.windowEvidenceVersion, 2);
    for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(snapshot.report[field], before[field]);
  }
  assert.ok(!cutoff.result.runtimeEventReceipts.some(item => item.eventSha256 === eventSha256));
  const timing = received.result.runtimeEventReceipts.find(item => item.eventSha256 === eventSha256);
  assert.ok(timing && timing.source === 'webhook-east' && timing.observedAt < cutoff.report.at &&
    cutoff.report.at < timing.receivedAt && timing.receivedAt === received.report.at && timing.availableAt === timing.receivedAt,
    'The delayed runtime batch must be counted at its verified receipt time');
  const source = snapshot => snapshot.report.sources.find(row => row.rule.source === timing.source);
  assert.equal(source(received).counts.failed, source(cutoff).counts.failed + 1);
}
if (requireCollectorOAuth) {
  assert.ok(Array.isArray(payload.collectorOAuth) && payload.collectorOAuth.length === 3, 'Missing the three signed OAuth collector checkpoints');
  const [initial, denied, resumed] = payload.collectorOAuth.map((document, index) => {
    const { result, report } = runtime(document);
    const verified = result.sourceCoverage.find(item => item.source === 'tls-east');
    const source = report.sources.find(item => item.rule.source === 'tls-east');
    const { latest } = source.coverageEvidence;
    const { payload: heartbeat } = openSignedEnvelope(latest, 'workflow-telemetry', scope.trust.evidenceKeys);
    assert.equal(heartbeat.coverage, index === 1 ? 'unavailable' : 'complete');
    assert.equal(heartbeat.events.length, index === 1 ? 0 : 1);
    for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(report[field], before[field]);
    return { at: report.at, verified, receiptSha256: hash(latest) };
  });
  assert.ok(initial.at < denied.at && denied.at < resumed.at);
  assert.equal(denied.verified.status, 'unavailable');
  const issue = { checkpoint: 'latest', at: denied.at, coverage: 'unavailable',
    reason: 'grail-authentication-unavailable', receiptSha256: denied.receiptSha256 };
  assert.deepEqual(denied.verified.collectionIssues[0], issue);
  assert.equal(resumed.verified.status, 'partial');
  assert.deepEqual(resumed.verified.collectionIssues[0], { ...issue, checkpoint: 'incomplete' });
}
if (requireCollectorCoverage) {
  assert.ok(payload.collectorCoverage, 'Missing the signed collector coverage fixtures');
  const { sampled, outage, restored } = payload.collectorCoverage;
  const tls = document => {
    const { result, report } = runtime(document);
    const verified = result.sourceCoverage.find(row => row.source === 'tls-east');
    assert.equal(verified.observer, 'storefront');
    assert.ok(sha256.test(verified.path));
    assert.equal(result.heartbeatCoverage.find(row => row.source === 'tls-east').status, 'receipt-verified');
    return { verified, report, source: report.sources.find(row => row.rule.source === 'tls-east') };
  };
  const preview = tls(sampled);
  const denied = tls(outage);
  const recovered = tls(restored);
  assert.ok(preview.report.at < denied.report.at && denied.report.at < recovered.report.at);
  assert.equal(preview.verified.status, 'unavailable');
  assert.equal(denied.verified.status, 'unavailable');
  assert.equal(recovered.verified.status, 'partial');
  assert.deepEqual(preview.verified.collectionIssues, [{ checkpoint: 'latest', at: preview.report.at,
    coverage: 'unavailable', reason: 'grail-sampled', receiptSha256: hash(preview.source.coverageEvidence.latest) }]);
  assert.deepEqual(denied.verified.collectionIssues, [{ checkpoint: 'latest', at: denied.report.at,
    coverage: 'unavailable', reason: 'grail-access-denied', receiptSha256: hash(denied.source.coverageEvidence.latest) }]);
  assert.deepEqual(recovered.verified.collectionIssues, [{ ...denied.verified.collectionIssues[0], checkpoint: 'incomplete' }]);
  assert.deepEqual(recovered.source.counts, { ...denied.source.counts, passed: denied.source.counts.passed + 1 });
}
if (requireHeartbeatReplay) {
  const { result: outage, report: during } = runtime(payload.outage);
  const { result: resume, report: resumed } = runtime(payload.resumed);
  const tls = report => report.sources.find(row => row.rule.source === 'tls-east');
  assert.ok(before.at < during.at && during.at < resumed.at && resumed.at < after.at);
  for (const report of [during, resumed]) {
    for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(report[field], before[field]);
  }
  assert.equal(tls(during).status, 'stale');
  assert.equal(tls(resumed).status, 'partial');
  assert.deepEqual(tls(resumed).coverageEvidence.gap, {
    previousAt: tls(during).lastHeartbeat,
    nextAt: tls(resumed).lastHeartbeat,
  });
  assert.equal(outage.heartbeatCoverage.find(row => row.source === 'tls-east').status, 'receipt-verified');
  const restored = resume.heartbeatCoverage.find(row => row.source === 'tls-east');
  assert.ok(restored.status === 'receipt-verified' && restored.receipts >= 4);
}
if (requireWindowBoundaries) {
  assert.ok(payload.windowBoundaries, 'Missing the signed runtime window boundary fixtures');
  const { beforeWindowResume, atWindowResume, beforeFutureBatch, afterFutureBatch, earlyBatch } = payload.windowBoundaries;
  const carried = runtime(beforeWindowResume);
  const resumed = runtime(atWindowResume);
  const early = runtime(beforeFutureBatch);
  const matured = runtime(afterFutureBatch);
  for (const { report } of [carried, resumed, early, matured]) {
    for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(report[field], before[field]);
  }
  const tls = report => report.sources.find(row => row.rule.source === 'tls-east');
  const webhook = report => report.sources.find(row => row.rule.source === 'webhook-east');
  const coverage = (result, source) => result.sourceCoverage.find(row => row.source === source);
  const carriedCoverage = coverage(carried.result, 'tls-east');
  assert.equal(carriedCoverage.status, 'partial');
  assert.equal(carriedCoverage.carryIn.coverage, 'unavailable');
  assert.ok(carriedCoverage.carryIn.at < tls(carried.report).start);
  assert.equal(tls(carried.report).coverageEvidence.gap, null);
  assert.equal(coverage(resumed.result, 'tls-east').status, 'within-threshold');
  assert.equal(coverage(resumed.result, 'tls-east').carryIn, null);
  for (const report of [early, matured]) {
    assert.equal(report.result.windowCoverage.find(row => row.source === 'webhook-east').status, 'receipt-verified');
  }
  assert.deepEqual(webhook(early.report).counts, { passed: 1, failed: 0, unknown: 0 });
  const { recent, latestAnomaly, windowReceipts, counts } = webhook(matured.report);
  assert.deepEqual(counts, { passed: 1, failed: 1, unknown: 0 });
  assert.equal(latestAnomaly.queuedAt, matured.report.at);
  const sourceBatch = windowReceipts.batches.map(document =>
    openSignedEnvelope(document, 'workflow-telemetry', scope.trust.evidenceKeys).payload)
    .find(batch => batch.batchSha256 === earlyBatch.batch);
  assert.ok(sourceBatch && sourceBatch.observedAt === matured.report.at && earlyBatch.receivedAt === early.report.at &&
    earlyBatch.receivedAt < sourceBatch.observedAt, 'Early batch evidence does not match both reporting cutoffs');
  assert.ok(recent.some(row => row.result === 'failed' && row.event.at < early.report.at &&
    sourceBatch.events.some(event => event.id === row.event.id)), 'Missing the failure held before the source observation cutoff');
}
if (requireOperationReceiptTiming) {
  assert.ok(payload.operationCutoffs, 'Missing signed runtime operation cutoff fixtures');
  const { beforeProbe, afterProbe, afterVerifier, afterOutcome, unknownProbe } = payload.operationCutoffs;
  const stages = [beforeProbe, afterProbe, afterVerifier, afterOutcome, unknownProbe].map(runtime);
  for (const { report } of stages) {
    assert.ok(report.correlationEvidence.schemaVersion >= 2);
    for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(report[field], before[field]);
  }
  const [early, probed, verified, completed, unknown] = stages;
  assert.ok(early.report.at < probed.report.at && probed.report.at < verified.report.at &&
    verified.report.at < completed.report.at && completed.report.at === unknown.report.at);
  const finalLink = completed.result.operationLinks.find(item => item.source === 'webhook-east');
  assert.ok(finalLink && finalLink.outcomeResult === 'passed');
  const link = stage => stage.result.operationLinks.find(item => item.operationSha256 === finalLink.operationSha256);
  assert.deepEqual(finalLink.receivedAt, { probe: probed.report.at, verifier: verified.report.at, outcome: completed.report.at });
  assert.equal(link(early), undefined);
  assert.equal(link(probed).verifierResult, null);
  assert.equal(link(probed).outcomeResult, 'missing');
  assert.deepEqual(link(probed).receivedAt, { probe: probed.report.at, verifier: null, outcome: null });
  assert.equal(link(verified).verifierResult, 'accepted');
  assert.equal(link(verified).outcomeResult, 'missing');
  assert.deepEqual(link(verified).receivedAt, { probe: probed.report.at, verifier: verified.report.at, outcome: null });
  assert.equal(link(unknown), undefined);
  const gap = unknown.result.operationReceiptTimingGaps.find(item => item.operationSha256 === finalLink.operationSha256);
  assert.ok(gap);
  for (const field of ['source', 'path', 'observer', 'eventSha256', 'probeReceiptSha256']) {
    assert.equal(gap[field], finalLink[field]);
  }
}
if (requireOperationSession) {
  assert.ok(payload.operationSession, 'Missing the signed runtime monitoring session fixture');
  const { report: document, operations } = payload.operationSession;
  const { result, report } = runtime(document);
  assert.equal(report.correlationEvidence.schemaVersion, 3);
  for (const field of ['workflow', 'version', 'policy']) assert.equal(report[field], before[field]);
  assert.ok(report.since > before.since);
  const source = 'webhook-east';
  assert.equal(result.windowCoverage.find(row => row.source === source).status, 'receipt-verified');
  const events = report.sources.find(row => row.rule.source === source).recent;
  const link = role => result.operationLinks.find(row => row.operationSha256 === operations[role] && row.source === source);
  assert.deepEqual(events.map(row => row.event.operationSha256).sort(), Object.values(operations).sort());
  assert.equal(new Set(Object.values(operations)).size, 4);
  assert.equal(link('probe'), undefined);
  assert.equal(link('verifier').verifierResult, null);
  assert.equal(link('verifier').outcomeResult, 'passed');
  assert.equal(link('outcome').verifierResult, 'accepted');
  assert.equal(link('outcome').outcomeResult, 'missing');
  const current = link('current');
  assert.deepEqual(current.receivedAt, { probe: report.since, verifier: report.since, outcome: report.since });
  assert.deepEqual([current.probeResult, current.verifierResult, current.outcomeResult], ['passed', 'accepted', 'passed']);
}
if (requireRuntimeRouting) {
  assert.ok(payload.notificationRouting, 'Missing signed runtime notification routing fixtures');
  const beforeRoute = runtime(payload.notificationRouting.before);
  const afterRoute = runtime(payload.notificationRouting.after);
  assert.ok(beforeRoute.report.at < afterRoute.report.at);
  for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(afterRoute.report[field], beforeRoute.report[field]);
  const first = beforeRoute.result.notificationRouting;
  const last = afterRoute.result.notificationRouting;
  assert.ok(!first.truncated && !last.truncated && first.notices.length === 2 && last.notices.length === 2);
  assert.deepEqual(last.notices.map(item => item.kind).sort(), ['trust-runtime-anomaly', 'trust-runtime-compromise-reported']);
  for (const notice of last.notices) {
    const queued = first.notices.find(item => item.id === notice.id);
    assert.ok(queued);
    for (const field of ['source', 'path', 'observer', 'queuedAt', 'queuedSupportGroup']) assert.equal(notice[field], queued[field]);
    assert.equal(queued.deliveries.length, 1);
    const [initial] = queued.deliveries;
    assert.equal(initial.group, null);
    assert.equal(initial.owner.id, notice.queuedSupportGroup);
    assert.equal(notice.deliveries.length, 2);
    assert.deepEqual(notice.deliveries.find(item => item.group === null), initial);
    const ownerDelivery = notice.deliveries.find(item => item.group !== null);
    assert.equal(ownerDelivery.ownerSource, 'path');
    assert.notEqual(ownerDelivery.group, notice.queuedSupportGroup);
    assert.equal(ownerDelivery.group, ownerDelivery.owner.id);
    assert.ok(ownerDelivery.attemptedAt > beforeRoute.report.at);
  }
}
if (requireWindowReplay) {
  assert.equal(anomaly.windowCoverage?.length, 5);
  assert.ok(anomaly.windowCoverage.every(row => row.status === 'receipt-verified'));
  assert.equal(observed.windowCoverage?.find(row => row.source === 'token-east')?.status, 'receipt-verified');
}
const [compromise] = observed.sourceCompromises;
assert.equal(compromise.subjectKind, 'key');
assert.equal(compromise.assessment, 'confirmed');
assert.equal(compromise.source, 'token-east');
assert.match(compromise.subjectSha256, sha256);
assert.ok(before.at < compromise.observedAt && compromise.observedAt <= after.at);
for (const field of ['workflow', 'version', 'policy', 'since']) assert.equal(after[field], before[field]);
const tokenBefore = before.sources.find(item => item.rule.source === compromise.source);
const tokenAfter = after.sources.find(item => item.rule.source === compromise.source);
assert.deepEqual(tokenAfter.counts, tokenBefore.counts);
assert.equal(tokenAfter.failurePercent, tokenBefore.failurePercent);
assert.deepEqual(tokenAfter.latestAnomaly, tokenBefore.latestAnomaly);

const health = verifyTrustExport(payload.health, 'workflow-health', scope);
assert.equal(health.status, 'healthy');
const { payload: snapshot } = openSignedEnvelope(payload.health, 'workflow-health', [scope.coordinator]);
for (const field of ['workflow', 'version', 'policy', 'since', 'at']) assert.equal(after[field], snapshot[field]);
assert.deepEqual(snapshot.requiredTelemetry.find(rule => rule.source === compromise.source), tokenAfter.rule);
assert.ok(snapshot.paths.some(item => item.path.id === compromise.path && item.locations?.some(row => row.vantage === compromise.observer)));
if (requireOperationCorrelation) {
  for (const [verified, packet] of [[anomaly, before], [observed, after]]) {
    assert.equal(verified.operationLinks?.length, 1);
    assert.equal(verified.unavailableOperationLinks, 1);
    const [link] = verified.operationLinks;
    assert.equal(link.source, compromise.source);
    assert.equal(link.path, compromise.path);
    assert.equal(link.observer, compromise.observer);
    assert.equal(link.probeResult, 'passed');
    assert.equal(link.verifierResult, 'accepted');
    assert.equal(link.verifierPolicyStatus, 'accepted');
    assert.equal(link.outcomeResult, 'passed');
    assert.equal(link.outcomeProvenance, 'application');
    for (const key of ['probeReceiptSha256', 'verifierReceiptSha256', 'outcomeReceiptSha256']) assert.match(link[key], sha256);
    const { correlationEvidence: enrolled } = packet;
    assert.deepEqual(enrolled.locations, snapshot.requiredLocations ?? {});
    assert.deepEqual(enrolled.decisions, snapshot.requiredDecisions ?? {});
    assert.deepEqual(enrolled.outcomes, snapshot.requiredOutcomes ?? {});
    assert.equal(enrolled.maxAgeSeconds, snapshot.maxAgeSeconds);
  }
}
console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision, workflow: after.workflow,
  sourceCompromiseVerified: true, independentAnomalyVerified: true, workflowHealth: health.status,
  ...(requireWindowReplay && { replayedAnomalySources: anomaly.windowCoverage.length }),
  ...(requireOperationCorrelation && { verifiedOperationLinks: anomaly.operationLinks.length }),
  ...(requireHeartbeatReplay && { sourceOutageAndResumptionVerified: true }),
  ...(requireWindowBoundaries && { carryInOutageVerified: true, futureObservationCutoffVerified: true }),
  ...(requireOperationReceiptTiming && { operationReceiptCutoffsVerified: true }),
  ...(requireOperationSession && { operationSessionVerified: true }),
  ...(requireRuntimeBatchTiming && { runtimeBatchReceiptCutoffVerified: true }),
  ...(requireRuntimeRouting && { runtimeOwnershipChangeVerified: true }),
  ...(requireCollectorCoverage && { collectorCoverageReasonsVerified: true }),
  ...(requireCollectorOAuth && { collectorOAuthRecoveryVerified: true }) }));
