import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

function elapsed(from, to) {
  const duration = Date.parse(to) - Date.parse(from);
  return Number.isFinite(duration) && duration >= 0 ? duration : null;
}

function measuredCoverage(snapshot, at) {
  if (!snapshot || !Number.isSafeInteger(snapshot.maxAgeSeconds) || snapshot.maxAgeSeconds <= 0) return null;
  const freshnessSeconds = snapshot.maxAgeSeconds;
  const pairs = snapshot.paths.flatMap(({ path, owner, ...item }) => pathChecks(item).map(check => {
    const durations = [check, ...(check.outcome ? [check.outcome] : []), ...(check.decisions ?? [])]
      .map(receipt => receipt.evidence ? elapsed(receipt.observedAt, at) : null);
    const ownerRecorded = Boolean(owner?.id);
    const missingEvidence = durations.some(value => value === null);
    const staleEvidence = durations.some(value => value !== null && value >= freshnessSeconds * 1000);
    const inconclusive = !missingEvidence && !staleEvidence && check.status === 'unverified';
    return { path: path.id, observer: check.vantage ?? null, ownerRecorded, missingEvidence, staleEvidence, inconclusive };
  }));
  return {
    at, workflowRevision: snapshot.version, freshnessSeconds, requiredPairs: pairs.length,
    coveredPairs: pairs.filter(pair => pair.ownerRecorded && !pair.missingEvidence && !pair.staleEvidence && !pair.inconclusive).length,
    missingOwnerPairs: pairs.filter(pair => !pair.ownerRecorded).length,
    missingEvidencePairs: pairs.filter(pair => pair.missingEvidence).length,
    staleEvidencePairs: pairs.filter(pair => pair.staleEvidence).length,
    inconclusivePairs: pairs.filter(pair => pair.inconclusive).length,
    pairs,
  };
}

export function verifyIncidentMetrics(document, scope, now = Date.now()) {
  const verified = verifyTrustExport(document, 'trust-incident', scope, new Map(), now);
  const { payload } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
  const opening = payload.events[0];
  const ending = payload.events.at(-1);
  const openingSnapshot = payload.checks[0];
  const matchingFinding = affected => opening.findings?.find(finding => finding.path === affected.path &&
    (finding.vantage ?? null) === (affected.vantage ?? null));
  const cutoff = openingSnapshot ? (opening.affected ?? []).filter(affected => matchingFinding(affected) &&
    elapsed(affected.since, opening.at) !== null).sort((a, b) => a.since.localeCompare(b.since))[0] : null;
  const delivery = payload.deliveries?.find(item => item.kind === 'trust-incident-opened');
  const confirmedAt = delivery?.attempts > 0 && elapsed(opening.at, delivery.deliveredAt) !== null &&
    elapsed(delivery.deliveredAt, delivery.confirmedAt) !== null && elapsed(delivery.confirmedAt, payload.at) !== null
    ? delivery.confirmedAt : null;
  const recoveredAt = verified.recoveryVerified ? ending.at : null;
  return {
    targetSha256: payload.targetSha256, environment: scope.selected.environment,
    workflow: payload.workflow, incident: payload.id, evidenceSha256: hash(document),
    openingNoticeAttempts: delivery?.attempts ?? null,
    openingNotice: confirmedAt ? 'confirmed' : delivery?.deliveredAt ? 'delivery-time-unverified' : delivery ? 'unconfirmed' : 'not-recorded',
    observedAt: cutoff?.since ?? null, observedBasis: cutoff ?
      (matchingFinding(cutoff).status === 'unverified' ? 'coverage-gap-deadline' : 'opening-failure-cutoff') : null,
    openedAt: opening.at, routingConfirmedAt: confirmedAt, verifiedRecoveryAt: recoveredAt,
    detectionMs: elapsed(cutoff?.since, opening.at), routingMs: elapsed(opening.at, confirmedAt),
    recoveryMs: elapsed(cutoff?.since, recoveredAt),
    openingCoverage: measuredCoverage(openingSnapshot, opening.at),
    recoveryCoverage: recoveredAt ? measuredCoverage(payload.checks.at(-1), recoveredAt) : null,
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [report, verification, ...extra] = process.argv.slice(2);
    assert.ok(report && verification && !extra.length, 'Usage: node src/trust-incident-metrics.mjs incident.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyIncidentMetrics(read(report), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
