import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { digest, evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape } from '../../src/release-state.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

export function verifyStagingVaultRenewal(packet, revision) {
  assert.match(revision, gitCommit);
  const hasProgress = Object.hasOwn(packet, 'progress');
  requireShape(packet, ['verification', 'issuer', 'authority', 'attestation', 'issued', 'pending', 'completion', 'recoveredHealth',
    ...(hasProgress ? ['progress'] : [])]);
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'owned-staging');
  const authority = createPublicKey(packet.authority);
  assert.ok(![scope.coordinator, ...scope.trust.evidenceKeys, ...scope.trust.approvalKeys].map(evidenceKeyId).includes(evidenceKeyId(authority)));
  const { payload: stage } = openSignedEnvelope(packet.attestation, 'staging-vault-renewal', [authority]);
  requireShape(stage, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'vaultVersion', 'mount', 'actionRole', 'limitedSchedule',
    'issuedSha256', 'pendingSha256', 'completionSha256', 'healthSha256', 'checkedAt', ...(hasProgress ? ['progressSha256'] : [])]);
  assert.equal(stage.evidenceClass, 'owned-staging');
  assert.equal(stage.sourceRevision, revision);
  assert.match(stage.vaultVersion, /^\d+\.\d+\.\d+$/);
  assert.equal(stage.mount, 'checkout-pki');
  assert.equal(stage.actionRole, 'checkout-tls');
  assert.equal(stage.checkedAt, new Date(stage.checkedAt).toISOString());
  for (const name of ['issued', 'pending', 'completion']) assert.equal(stage[name + 'Sha256'], hash(packet[name]));
  assert.equal(stage.healthSha256, hash(packet.recoveredHealth));

  const verified = verifyTrustExport(packet.completion, 'certificate-renewal-completion', scope);
  assert.ok(verified.deadlineMet && verified.replacementLifetimeLimitMet &&
    verified.replacementValiditySeconds < verified.predecessorValiditySeconds);
  const { payload: completion } = openSignedEnvelope(packet.completion, 'certificate-renewal-completion', [scope.coordinator]);
  assert.ok(completion.at <= stage.checkedAt);
  const { priorSchedule } = completion;
  const limit = stage.limitedSchedule.maximumReplacementLifetimeHours;
  for (const field of ['lineage', 'provider', 'fingerprint', 'expiresAt', 'owner', 'providerRevision', 'accessRevision']) {
    assert.equal(stage.limitedSchedule[field], priorSchedule[field]);
  }
  assert.ok(Number.isSafeInteger(limit) && limit > 0 && limit < verified.maximumReplacementLifetimeHours &&
    limit * 3600 < verified.replacementValiditySeconds);

  const issuer = new X509Certificate(packet.issuer);
  assert.ok(issuer.ca);
  const checkpoints = [packet.issued, packet.pending, completion.issuerEvidence].map(document => {
    const result = verifyTrustExport(document, 'issuer-action-report', scope);
    assert.equal(result.issuer, 'provider-applied');
    const { payload: report } = openSignedEnvelope(document, 'issuer-action-report', [scope.coordinator]);
    assert.equal(report.proposal.id, verified.issuerActionId);
    assert.equal(report.proposal.provider, priorSchedule.provider);
    assert.equal(report.proposal.signingRole, stage.actionRole);
    const leaf = new X509Certificate(report.providerResult.certificate);
    assert.ok(leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey));
    assert.equal(digest(issuer.raw), report.proposal.issuerFingerprint);
    assert.equal(digest(leaf.raw), verified.replacementFingerprint);
    const match = report.proposal.impact[0];
    assert.equal(report.proposal.impact.length, 1);
    const observed = report.observations.find(item => item.workflow === match.workflow && item.version === match.version &&
      (!match.policy || item.policy === match.policy));
    const path = observed?.paths.find(item => item.path.id === match.path);
    assert.ok(path, 'Issuer action omits the enrolled checkout');
    const check = pathChecks(path).find(item => (item.vantage ?? null) === match.vantage);
    assert.ok(check, 'Issuer action omits the enrolled observer');
    return { match, policy: observed.policy, client: result.client, at: report.at, check };
  });
  const [issued, pending, recovered] = checkpoints;
  assert.deepEqual(checkpoints.map(item => item.client), ['unverified', 'unverified', 'verified']);
  assert.ok(issued.at < pending.at && pending.at < recovered.at);
  assert.equal(issued.check.evidence, null);
  assert.equal(pending.check.outcome?.status, 'missing');
  assert.equal(recovered.check.outcome?.status, 'passed');
  if (hasProgress) {
    assert.equal(stage.progressSha256, hash(packet.progress));
    requireShape(packet.progress, ['pending', 'lifetime', 'ready']);
    const progress = ['pending', 'lifetime', 'ready'].map(name => {
      const checked = verifyTrustExport(packet.progress[name], 'certificate-renewal-progress', scope);
      assert.equal(checked.jobId, verified.jobId);
      assert.equal(checked.issuerActionId, verified.issuerActionId);
      assert.equal(checked.replacementFingerprint, verified.replacementFingerprint);
      assert.equal(checked.replacementValiditySeconds, verified.replacementValiditySeconds);
      assert.equal(checked.clientChecks[0].replacementObserved, true);
      return checked;
    });
    const [awaitingOutcome, overLimit, ready] = progress;
    assert.ok(pending.at <= awaitingOutcome.at && awaitingOutcome.at < overLimit.at && overLimit.at <= ready.at && ready.at <= recovered.at);
    assert.deepEqual(progress.map(item => item.status), ['issued-awaiting-client', 'replacement-lifetime-exceeded', 'client-verified']);
    assert.equal(awaitingOutcome.clientChecks[0].applicationOutcome, 'missing');
    assert.equal(awaitingOutcome.clientChecks[0].probeSha256, hash(pending.check.evidence));
    assert.equal(overLimit.clientChecks[0].applicationOutcome, 'passed');
    assert.equal(overLimit.client, 'verified');
    assert.equal(overLimit.replacementLifetimeLimitMet, false);
    assert.equal(overLimit.scheduleRevision, stage.limitedSchedule.revision);
    assert.equal(ready.scheduleRevision, priorSchedule.revision);
  }
  assert.deepEqual(pending.check.evidence, recovered.check.evidence, 'The acknowledgment must belong to the pending checkout order');
  const { payload: probe, signer } = openSignedEnvelope(pending.check.evidence, 'workflow-check', scope.trust.evidenceKeys);
  const { payload: outcome, signer: outcomeSigner } = openSignedEnvelope(recovered.check.outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
  assert.notEqual(signer, outcomeSigner);
  assert.equal(probe.trust, 'accepted');
  assert.equal(probe.operation, 'passed');
  assert.equal(probe.identitySha256, verified.replacementFingerprint);
  assert.equal(outcome.operationSha256, probe.operationSha256);
  assert.equal(outcome.assertion, 'order-recorded');
  assert.equal(outcome.result, 'passed');
  assert.ok(outcome.observedAt > pending.at);
  verifyTrustExport(packet.recoveredHealth, 'workflow-health', scope);
  const { payload: health } = openSignedEnvelope(packet.recoveredHealth, 'workflow-health', [scope.coordinator]);
  assert.equal(health.coordinatorBuild?.sourceRevision, revision);
  assert.equal(health.workflow, recovered.match.workflow);
  assert.equal(health.version, recovered.match.version);
  assert.ok(checkpoints.every(item => item.policy === health.policy));
  assert.ok(health.at >= completion.at && health.at <= stage.checkedAt);
  assert.deepEqual(pathChecks(health.paths.find(item => item.path.id === recovered.match.path))[0].outcome.evidence, recovered.check.outcome.evidence);
  const { timing } = verified;
  assert.equal(timing.requiredClientChecks, 1);
  assert.equal(timing.requiredApplicationReceipts, 1);
  assert.equal(timing.firstRetainedProbeAt, probe.observedAt);
  assert.equal(timing.lastRequiredApplicationReceiptAt, recovered.check.outcome.receivedAt);
  assert.equal(timing.latestRequiredEvidenceAt, timing.lastRequiredApplicationReceiptAt);
  assert.ok(timing.issuerToFirstRetainedProbeMs < timing.issuerToLatestRequiredEvidenceMs &&
    timing.issuerToLatestRequiredEvidenceMs <= timing.issuerToScheduleAdvancementMs);
  return { evidenceClass: stage.evidenceClass, sourceRevision: revision, vaultVersion: stage.vaultVersion, workflow: health.workflow,
    predecessorValiditySeconds: verified.predecessorValiditySeconds, replacementValiditySeconds: verified.replacementValiditySeconds,
    maximumReplacementLifetimeHours: verified.maximumReplacementLifetimeHours, rejectedLifetimeLimitHours: limit,
    replacementFingerprint: verified.replacementFingerprint, sameOrderAcknowledged: true, deadlineMet: true, timing,
    ...(hasProgress && { signedProgressVerified: true }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [file, revision] = process.argv.slice(2);
  console.log(JSON.stringify(verifyStagingVaultRenewal(JSON.parse(readFileSync(file, 'utf8')), revision)));
}
