import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

export function measureWorkflowCoverage(snapshot, at) {
  if (!snapshot || !Number.isSafeInteger(snapshot.maxAgeSeconds) || snapshot.maxAgeSeconds <= 0) return null;
  const sampledAt = Date.parse(at);
  const freshnessSeconds = snapshot.maxAgeSeconds;
  const pairs = snapshot.paths.flatMap(({ path, owner, ownerSource, ...item }) => pathChecks(item).map(check => {
    const ages = [check, ...(check.outcome ? [check.outcome] : []), ...(check.decisions ?? [])]
      .map(receipt => receipt.evidence ? sampledAt - Date.parse(receipt.observedAt) : NaN);
    const ownerRecorded = Boolean(owner?.id);
    const ownerFallback = ownerRecorded && ownerSource === 'workflow-fallback';
    const missingEvidence = ages.some(age => !Number.isFinite(age) || age < 0);
    const staleEvidence = ages.some(age => age >= freshnessSeconds * 1000);
    const inconclusive = !missingEvidence && !staleEvidence && check.status === 'unverified';
    return { path: path.id, observer: check.vantage ?? null, status: check.status, ownerRecorded, ownerFallback,
      supportGroup: ownerRecorded ? { id: owner.id, name: owner.name ?? null } : null,
      ownerSource: ownerRecorded ? ownerSource ?? null : null,
      missingEvidence, staleEvidence, inconclusive };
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
    pairs,
  };
}

export function verifyWorkflowCoverage(document, scope, now = Date.now()) {
  const verified = verifyTrustExport(document, 'workflow-health', scope, new Map(), now);
  const { payload } = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]);
  return {
    targetSha256: payload.targetSha256, environment: scope.selected.environment,
    workflow: payload.workflow, policy: payload.policy, status: verified.status, evidenceSha256: hash(document),
    ...measureWorkflowCoverage(payload, payload.at),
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
