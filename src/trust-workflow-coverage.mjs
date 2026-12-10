import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { pathChecks, summaryState } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

export function measureWorkflowCoverage(snapshot, at) {
  if (!snapshot || !Number.isSafeInteger(snapshot.maxAgeSeconds) || snapshot.maxAgeSeconds <= 0) return null;
  const sampledAt = Date.parse(at);
  const freshnessSeconds = snapshot.maxAgeSeconds;
  const freshnessMs = freshnessSeconds * 1000;
  const receiptCutoff = snapshot.probeReceiptCutoff === true;
  function receiptStatus(kind, receipt) {
    const observedAt = receipt.evidence ? Date.parse(receipt.observedAt) : NaN;
    const age = sampledAt - observedAt;
    const receivedAt = receiptCutoff && receipt.evidence ? (kind === 'probe' ? receipt.probeReceivedAt : receipt.receivedAt) : null;
    const timing = receiptCutoff && receipt.evidence && (!receivedAt ? 'unknown' : receivedAt > at ? 'after-cutoff' : 'known');
    const freshness = !Number.isFinite(age) ? 'missing' : age < 0 || timing === 'after-cutoff' ? 'future' :
      age >= freshnessMs ? 'stale' : 'current';
    const expiresAt = Number.isFinite(observedAt) ? new Date(observedAt + freshnessMs).toISOString() : null;
    const basis = receipt.coverageBasis;
    const basisAfterCutoff = basis && (basis.probeReceivedAt > at || (basis.outcomeReceivedAt ?? basis.decisionReceivedAt) > at ||
      Date.parse(receipt.coverageExpiresAt) - freshnessMs > sampledAt);
    const coverageDeadline = basisAfterCutoff ? null :
      kind === 'probe' ? expiresAt ?? receipt.expiresAt ?? null : receipt.coverageExpiresAt ?? expiresAt;
    return { kind, ...(receipt.purpose && { purpose: receipt.purpose }), observedAt: expiresAt ? receipt.observedAt : null,
      expiresAt, coverageDeadline, freshness, ...(timing && { receivedAt: receivedAt ?? null, receiptTiming: timing }) };
  }
  const pairs = snapshot.paths.flatMap(({ path, owner, ownerSource, ownershipIssue, ...item }) => pathChecks(item).map(check => {
    const receipts = [receiptStatus('probe', check), ...(check.outcome ? [receiptStatus('application-outcome', check.outcome)] : []),
      ...(check.decisions ?? []).map(decision => receiptStatus('verifier-decision', decision))];
    const ownerRecorded = Boolean(owner?.id);
    const ownerFallback = ownerRecorded && ownerSource === 'workflow-fallback';
    const missingEvidence = receipts.some(receipt => ['missing', 'future'].includes(receipt.freshness));
    const staleAt = receipts.filter(receipt => receipt.freshness === 'stale').map(receipt => receipt.expiresAt).sort()[0] ?? null;
    const staleEvidence = staleAt !== null;
    const unknownReceiptTime = receipts.some(receipt => receipt.receiptTiming === 'unknown');
    const inconclusive = !missingEvidence && !staleEvidence && (check.status === 'unverified' || unknownReceiptTime);
    return { path: path.id, observer: check.vantage ?? null, status: check.status, ownerRecorded, ownerFallback,
      supportGroup: ownerRecorded ? { id: owner.id, name: owner.name ?? null } : null,
      ownerSource: ownerRecorded ? ownerSource ?? null : null,
      ...(ownershipIssue && { ownershipIssue }), missingEvidence, staleEvidence, staleAt, inconclusive, receipts,
      ...(receiptCutoff && { unknownReceiptTime }) };
  }));
  const coveredPairs = pairs.filter(pair => pair.ownerRecorded && !pair.missingEvidence && !pair.staleEvidence && !pair.inconclusive).length;
  return {
    at, workflowRevision: snapshot.version, freshnessSeconds, requiredPairs: pairs.length, coveredPairs,
    coveredPercent: pairs.length ? coveredPairs * 100 / pairs.length : null,
    unknownPairs: pairs.filter(pair => pair.missingEvidence || pair.inconclusive).length,
    missingOwnerPairs: pairs.filter(pair => !pair.ownerRecorded).length,
    workflowFallbackPairs: pairs.filter(pair => pair.ownerFallback).length,
    missingEvidencePairs: pairs.filter(pair => pair.missingEvidence).length,
    staleEvidencePairs: pairs.filter(pair => pair.staleEvidence).length,
    inconclusivePairs: pairs.filter(pair => pair.inconclusive).length,
    ...(receiptCutoff && { unknownReceiptTimePairs: pairs.filter(pair => pair.unknownReceiptTime).length }),
    pairs,
  };
}

export function verifyWorkflowCoverage(document, scope, now = Date.now(), { windowEnd } = {}) {
  const verified = verifyTrustExport(document, 'workflow-health', scope, new Map(), now);
  const { payload } = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]);
  if (windowEnd !== undefined) {
    const captureDelay = Date.parse(payload.at) - Date.parse(windowEnd);
    assert.ok(captureDelay >= 0 && captureDelay < payload.maxAgeSeconds * 1000,
      'Export workflow health at the end of the portfolio window within the enrolled freshness period');
    assert.ok(Date.parse(payload.since) <= Date.parse(windowEnd), 'Workflow monitoring started after the portfolio window ended');
  }
  const measured = measureWorkflowCoverage(payload, windowEnd ?? payload.at);
  if (windowEnd !== undefined) {
    for (const pair of measured.pairs) {
      if (pair.missingEvidence || pair.staleEvidence || pair.unknownReceiptTime) pair.status = 'unverified';
    }
  }
  return {
    targetSha256: payload.targetSha256, environment: scope.selected.environment,
    workflow: payload.workflow, policy: payload.policy,
    status: windowEnd !== undefined ? summaryState(measured.pairs) : verified.status, evidenceSha256: hash(document),
    ...(payload.applicationCoverageBasis && { applicationCoverageBasisVerified: true }),
    ...(payload.verifierCoverageBasis && { verifierCoverageBasisVerified: true }),
    ...(windowEnd !== undefined && { capturedAt: payload.at, capturedStatus: verified.status, monitoringSince: payload.since }),
    ...measured,
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [report, verification, ...extra] = process.argv.slice(2);
    assert.ok(report && verification && !extra.length, 'Usage: node src/trust-workflow-coverage.mjs workflow-health.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyWorkflowCoverage(read(report), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
