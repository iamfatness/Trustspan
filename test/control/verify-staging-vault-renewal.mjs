import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { digest, evidenceKeyId, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape } from '../../src/release-state.mjs';
import { verifyDeployment } from '../../src/trust-certificate-deployment.mjs';
import { issuerImpactCheck } from '../../src/trust-issuer-actions.mjs';
import { renewalAdvanceReminder, renewalRoutingDigest } from '../../src/trust-certificate-renewals.mjs';
import { verifyRenewalDeployment } from '../../src/trust-renewal-deployment.mjs';
import { pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

export function verifyStagingVaultRenewal(packet, revision) {
  assert.match(revision, gitCommit);
  const hasProgress = Object.hasOwn(packet, 'progress');
  const hasReminder = Object.hasOwn(packet, 'reminder');
  const hasNative = Object.hasOwn(packet, 'nativeDeployment');
  const hasApache = Object.hasOwn(packet, 'apacheDeployment');
  requireShape(packet, ['verification', 'issuer', 'authority', 'attestation', 'issued', 'pending', 'completion', 'recoveredHealth',
    ...(hasProgress ? ['progress'] : []), ...(hasReminder ? ['reminder'] : []),
    ...(hasNative ? ['nativeDeployment'] : []), ...(hasApache ? ['apacheDeployment'] : [])]);
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'owned-staging');
  const authority = createPublicKey(packet.authority);
  assert.ok(![scope.coordinator, ...scope.trust.evidenceKeys, ...scope.trust.approvalKeys].map(evidenceKeyId).includes(evidenceKeyId(authority)));
  const { payload: stage } = openSignedEnvelope(packet.attestation, 'staging-vault-renewal', [authority]);
  const multiObserver = Object.hasOwn(stage, 'requiredObservers');
  const hasRestart = Object.hasOwn(stage, 'vaultInventory');
  if (multiObserver) {
    assert.ok(hasProgress);
    assert.deepEqual(stage.requiredObservers, ['east-client', 'west-client']);
  }
  if (hasRestart) assert.ok(multiObserver);
  const observers = multiObserver ? stage.requiredObservers : [null];
  requireShape(stage, ['schemaVersion', 'kind', 'evidenceClass', 'sourceRevision', 'vaultVersion', 'mount', 'actionRole', 'limitedSchedule',
    'issuedSha256', 'pendingSha256', 'completionSha256', 'healthSha256', 'checkedAt', ...(hasProgress ? ['progressSha256'] : []),
    ...(multiObserver ? ['requiredObservers'] : []), ...(hasRestart ? ['vaultInventory'] : []),
    ...(hasReminder ? ['reminderSha256'] : []), ...(hasNative ? ['nativeDeploymentSha256'] : []),
    ...(hasApache ? ['apacheDeploymentSha256'] : [])]);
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
  const checkpoint = document => {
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
    const { impact } = report.proposal;
    assert.equal(impact.length, observers.length);
    const matches = observers.map(observer => {
      const match = impact.find(item => item.vantage === observer);
      assert.ok(match, 'Issuer action omits the enrolled observer');
      const proof = report.observations.find(item => item.workflow === match.workflow && item.version === match.version &&
        (!match.policy || item.policy === match.policy));
      const check = issuerImpactCheck(match, report.observations);
      assert.ok(check, 'Issuer action omits the observer result');
      return { match, policy: proof.policy, check };
    });
    for (const { match, policy } of matches) {
      for (const field of ['workflow', 'version', 'path']) assert.equal(match[field], matches[0].match[field]);
      assert.equal(policy, matches[0].policy);
    }
    return { matches, proposal: report.proposal, client: result.client, at: report.at, leaf };
  };
  const checkpoints = [packet.issued, packet.pending, completion.issuerEvidence].map(checkpoint);
  const [issued, pending, recovered] = checkpoints;
  assert.deepEqual(checkpoints.map(item => item.client), ['unverified', 'unverified', 'verified']);
  assert.ok(issued.at < pending.at && pending.at < recovered.at);
  assert.ok(checkpoints.every(item => hash(item.proposal) === hash(issued.proposal)));
  assert.ok(issued.matches.every(({ check }) => check.evidence === null));
  const pendingStatuses = multiObserver ? ['passed', 'missing'] : ['missing'];
  assert.deepEqual(pending.matches.map(({ check }) => check.outcome?.status), pendingStatuses);
  const readProbe = check => openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys);
  const readAcknowledgedOrder = (check, fingerprint) => {
    assert.equal(check.outcome?.status, 'passed');
    const { payload: probe, signer } = readProbe(check);
    const { payload: outcome, signer: outcomeSigner } = openSignedEnvelope(check.outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
    assert.notEqual(signer, outcomeSigner);
    assert.equal(probe.trust, 'accepted');
    assert.equal(probe.operation, 'passed');
    assert.equal(probe.identitySha256, fingerprint);
    assert.equal(outcome.operationSha256, probe.operationSha256);
    assert.equal(outcome.assertion, 'order-recorded');
    assert.equal(outcome.result, 'passed');
    return { probe, outcome, signer, outcomeSigner };
  };
  const completedOrders = recovered.matches.map(({ check }, index) => {
    const waiting = pending.matches[index].check;
    assert.deepEqual(waiting.evidence, check.evidence, 'The acknowledgment must belong to the pending checkout order');
    const result = readAcknowledgedOrder(check, verified.replacementFingerprint);
    if (pendingStatuses[index] === 'missing') assert.ok(result.outcome.observedAt > pending.at);
    else assert.deepEqual(waiting.outcome, check.outcome);
    return result;
  });
  if (hasProgress) {
    assert.equal(stage.progressSha256, hash(packet.progress));
    const names = ['pending', 'lifetime', 'ready'];
    requireShape(packet.progress, [...names, ...(multiObserver ? ['lagging'] : []), ...(hasRestart ? ['restarted'] : [])]);
    const readProgress = name => {
      const checked = verifyTrustExport(packet.progress[name], 'certificate-renewal-progress', scope);
      assert.equal(checked.jobId, verified.jobId);
      assert.equal(checked.issuerActionId, verified.issuerActionId);
      assert.equal(checked.replacementFingerprint, verified.replacementFingerprint);
      assert.equal(checked.replacementValiditySeconds, verified.replacementValiditySeconds);
      const { payload } = openSignedEnvelope(packet.progress[name], 'certificate-renewal-progress', [scope.coordinator]);
      const capture = checkpoint(payload.issuerEvidence);
      assert.equal(hash(capture.proposal), hash(issued.proposal));
      const checks = observers.map(observer => checked.clientChecks.find(row => row.observer === observer));
      assert.equal(checked.clientChecks.length, observers.length);
      return { ...checked, checks, capture };
    };
    const progress = names.map(readProgress);
    assert.ok(progress.every(item => item.checks.every(row => row.replacementObserved)));
    const [awaitingOutcome, overLimit, ready] = progress;
    assert.ok(pending.at <= awaitingOutcome.at && awaitingOutcome.at < overLimit.at && overLimit.at <= ready.at && ready.at <= recovered.at);
    assert.deepEqual(progress.map(item => item.status), ['issued-awaiting-client', 'replacement-lifetime-exceeded', 'client-verified']);
    assert.deepEqual(awaitingOutcome.checks.map(row => row.applicationOutcome), pendingStatuses);
    assert.deepEqual(awaitingOutcome.checks.map(row => row.blocker),
      pendingStatuses.map(status => status === 'missing' ? 'application-outcome-missing' : null));
    assert.deepEqual(awaitingOutcome.checks.map(row => row.operationSha256), completedOrders.map(({ probe }) => probe.operationSha256));
    assert.deepEqual(awaitingOutcome.checks.map(row => row.probeSha256), pending.matches.map(({ check }) => hash(check.evidence)));
    assert.ok([overLimit, ready].every(item => item.checks.every((row, index) => row.applicationOutcome === 'passed' &&
      row.blocker === null && row.probeSha256 === hash(recovered.matches[index].check.evidence))));
    for (const item of [overLimit, ready]) {
      assert.deepEqual(item.capture.matches.map(({ check }) => check.outcome), recovered.matches.map(({ check }) => check.outcome));
    }
    assert.equal(overLimit.client, 'verified');
    assert.equal(overLimit.replacementLifetimeLimitMet, false);
    assert.equal(overLimit.scheduleRevision, stage.limitedSchedule.revision);
    assert.equal(ready.scheduleRevision, priorSchedule.revision);
    if (hasRestart) {
      const restarted = readProgress('restarted');
      assert.ok(awaitingOutcome.at < restarted.at && restarted.at < overLimit.at);
      assert.equal(restarted.status, 'issued-awaiting-client');
      assert.equal(restarted.client, 'unverified');
      assert.equal(restarted.scheduleRevision, awaitingOutcome.scheduleRevision);
      assert.deepEqual(restarted.checks, awaitingOutcome.checks);
      assert.deepEqual(restarted.capture.matches, awaitingOutcome.capture.matches);
      const inventoryFields = ['beforeIssuance', 'afterIssuance', 'afterRetry'];
      requireShape(stage.vaultInventory, inventoryFields);
      const { beforeIssuance, afterIssuance, afterRetry } = stage.vaultInventory;
      for (const serials of [beforeIssuance, afterIssuance, afterRetry]) {
        assert.deepEqual(serials, [...new Set(serials)].sort());
        for (const serial of serials) assert.match(serial, /^[1-9a-f][0-9a-f]{0,39}$/);
      }
      const serial = recovered.leaf.serialNumber.toLowerCase().replace(/^0+/, '');
      assert.ok(!beforeIssuance.includes(serial));
      assert.deepEqual(afterIssuance, [...beforeIssuance, serial].sort());
      assert.deepEqual(afterRetry, afterIssuance);
    }
    if (multiObserver) {
      const lagging = readProgress('lagging');
      assert.ok(issued.at < lagging.at && lagging.at < pending.at);
      assert.equal(lagging.status, 'issued-awaiting-client');
      assert.equal(lagging.client, 'unverified');
      assert.deepEqual(lagging.checks.map(row => row.replacementObserved), [true, false]);
      assert.deepEqual(lagging.checks.map(row => row.blocker), [null, 'replacement-not-observed']);
      assert.deepEqual(lagging.checks.map(row => row.observedIdentitySha256), [verified.replacementFingerprint, verified.predecessorFingerprint]);
      const [first, second] = lagging.capture.matches.map(({ check }) => check);
      assert.deepEqual(first.evidence, recovered.matches[0].check.evidence);
      assert.deepEqual(first.outcome, recovered.matches[0].check.outcome);
      const older = readAcknowledgedOrder(second, verified.predecessorFingerprint);
      const [east, west] = completedOrders;
      assert.notEqual(east.signer, west.signer);
      assert.equal(older.signer, west.signer);
      assert.equal(east.outcomeSigner, west.outcomeSigner);
      assert.equal(older.outcomeSigner, west.outcomeSigner);
      const orders = [east, west, older];
      assert.equal(new Set(orders.map(({ probe }) => probe.operationSha256)).size, orders.length);
      assert.deepEqual(east.probe.endpoint, west.probe.endpoint);
      assert.deepEqual(older.probe.endpoint, west.probe.endpoint);
      assert.equal(east.probe.endpoint.requestTargetSha256, digest('/checkout'));
      assert.deepEqual(orders.map(({ probe }) => probe.dns?.addresses), [['127.0.0.1'], ['127.0.0.2'], ['127.0.0.2']]);
    }
  }
  verifyTrustExport(packet.recoveredHealth, 'workflow-health', scope);
  const { payload: health } = openSignedEnvelope(packet.recoveredHealth, 'workflow-health', [scope.coordinator]);
  const { match } = recovered.matches[0];
  assert.equal(health.coordinatorBuild?.sourceRevision, revision);
  assert.equal(health.workflow, match.workflow);
  assert.equal(health.version, match.version);
  assert.ok(checkpoints.every(item => item.matches.every(row => row.policy === health.policy)));
  assert.ok(health.at >= completion.at && health.at <= stage.checkedAt);
  const healthChecks = pathChecks(health.paths.find(item => item.path.id === match.path));
  assert.equal(healthChecks.length, observers.length);
  for (const { match, check } of recovered.matches) {
    const observed = healthChecks.find(item => (item.vantage ?? null) === match.vantage);
    assert.deepEqual(observed?.evidence, check.evidence);
    assert.deepEqual(observed?.outcome.evidence, check.outcome.evidence);
  }
  if (hasReminder) {
    assert.ok(hasProgress, 'Supply signed prior schedule progress for the reminder');
    assert.equal(stage.reminderSha256, hash(packet.reminder));
    requireShape(packet.reminder, ['receiver', 'acceptance']);
    const receiver = createPublicKey(packet.reminder.receiver);
    assert.ok(![authority, scope.coordinator, ...scope.trust.evidenceKeys, ...scope.trust.approvalKeys]
      .map(evidenceKeyId).includes(evidenceKeyId(receiver)), 'Use a separate webhook receiver key');
    const { payload: accepted } = openSignedEnvelope(packet.reminder.acceptance, 'staging-renewal-reminder-acceptance', [receiver]);
    requireShape(accepted, ['schemaVersion', 'kind', 'event', 'deliveryId', 'at', 'eventSha256', 'status']);
    assert.equal(accepted.schemaVersion, 1);
    assert.equal(accepted.status, 204);
    assert.equal(accepted.at, new Date(accepted.at).toISOString());
    const { event } = accepted;
    assert.equal(accepted.eventSha256, hash(event));
    assert.equal(accepted.deliveryId, hash({ event: event.id, destination: 'webhook:renewal-owner' }));
    assert.equal(event.at, new Date(event.at).toISOString());
    assert.ok(event.at >= priorSchedule.escalationAt && event.at > pending.at && event.at <= accepted.at && accepted.at <= completion.at,
      'The webhook must accept the reminder before this schedule advances');
    const ready = verifyTrustExport(packet.progress.ready, 'certificate-renewal-progress', scope);
    assert.equal(ready.escalation, 'advance-due');
    assert.equal(event.kind, renewalAdvanceReminder);
    assert.equal(event.target, scope.selected.targetId);
    assert.equal(event.workflow, health.workflow);
    assert.equal(event.lineage, verified.lineage);
    assert.equal(event.issuer, priorSchedule.provider);
    assert.equal(event.renewalJob, verified.jobId);
    assert.equal(event.actionId, verified.issuerActionId);
    assert.equal(event.expiresAt, verified.predecessorExpiresAt);
    assert.equal(event.fingerprint, verified.predecessorFingerprint);
    assert.equal(event.replacementFingerprint, verified.replacementFingerprint);
    assert.deepEqual(event.recipients, [...new Set(recovered.matches.map(item => item.match.owner))].sort());
    assert.deepEqual(event.findings.map(item => item.vantage).sort(), observers);
    assert.ok(event.findings.every(item => item.status === 'client-verified' && event.recipients.includes(item.supportGroup.id)));
    if (event.routingSha256) {
      for (const finding of event.findings) {
        const entry = recovered.matches.find(item => item.match.path === finding.path && item.match.vantage === finding.vantage);
        assert.equal(entry?.match.owner, finding.supportGroup.id, 'Reminder routing differs from the verified client ownership');
      }
      assert.equal(event.routingSha256, renewalRoutingDigest(event.findings));
    }
    assert.equal(event.id, hash({ scope: scope.selected.targetSha256, job: verified.jobId, workflow: health.workflow,
      kind: renewalAdvanceReminder, recipients: event.recipients, ...(event.routingSha256 && { routingSha256: event.routingSha256 }) }));
  }
  let handoffFixturesVerified = 0;
  for (const [field, adapter] of [['nativeDeployment', 'nginx'], ['apacheDeployment', 'apache']]) {
    if (!Object.hasOwn(packet, field)) continue;
    const version = adapter + 'Version';
    const listener = packet[field];
    assert.equal(stage[field + 'Sha256'], hash(listener));
    requireShape(listener, ['binding', version, 'held', 'rollback', 'installed',
      ...(Object.hasOwn(listener, 'handoffFixtures') ? ['handoffFixtures'] : [])]);
    const { binding, held, rollback, installed, handoffFixtures } = listener;
    assert.match(listener[version], /^\d+\.\d+\.\d+$/);
    assert.deepEqual(binding.verification, packet.verification);
    assert.equal(binding.deployment.adapter, adapter);
    assert.equal(binding.deployment.hostname, 'checkout.trustspan.test');
    const heldReview = verifyRenewalDeployment(binding, packet.issued, held, undefined, Date.parse(stage.checkedAt));
    assert.equal(heldReview.status, 'held');
    assert.ok(heldReview.deployment.configured && heldReview.deployment.served);
    assert.ok(heldReview.deployment.checks.every(check => check.outcome === 'failed'));
    const restored = verifyRenewalDeployment(binding, packet.issued, held, rollback, Date.parse(stage.checkedAt));
    assert.equal(restored.status, 'rollback-verified');
    const deployed = verifyRenewalDeployment(binding, packet.issued, installed, undefined, Date.parse(stage.checkedAt));
    assert.equal(deployed.status, 'verified');
    assert.equal(deployed.replacement, verified.replacementFingerprint);
    assert.ok(held.at < rollback.at && rollback.at < installed.at, 'Native deployment checkpoints are out of order');
    assert.deepEqual(deployed.observerBindings.map(observer => observer.id).sort(), observers);
    if (handoffFixtures) {
      requireShape(handoffFixtures, ['evidenceClass', 'wrongSigner', 'wrongTarget']);
      assert.equal(handoffFixtures.evidenceClass, 'fixture');
      assert.ok(deployed.observerBindings.every(observer => observer.requestTargetSha256 === digest(binding.deployment.path)));
      for (const [name, expected] of [['wrongSigner', /different signing key from the approved workflow/],
        ['wrongTarget', /Deployment request target differs from the approved workflow/]]) {
        const { enrollment, report } = handoffFixtures[name];
        assert.equal(enrollment.adapter, adapter);
        assert.equal(verifyDeployment(enrollment, report).status, 'verified');
        assert.throws(() => verifyRenewalDeployment({ ...binding, deployment: enrollment }, packet.issued, report,
          undefined, Date.parse(stage.checkedAt)), expected);
      }
      handoffFixturesVerified++;
    }
  }
  const { timing } = verified;
  const probeReceiptsVerified = Object.hasOwn(timing, 'firstRequiredProbeReceiptAt');
  const probeReceipts = probeReceiptsVerified ? recovered.matches.map(({ check }) => check.probeReceivedAt).sort() : [];
  if (probeReceiptsVerified) {
    assert.ok(probeReceipts.every(time => time >= timing.issuerConfirmedAt && time <= verified.completedAt));
    assert.equal(timing.firstRequiredProbeReceiptAt, probeReceipts[0]);
    assert.equal(timing.lastRequiredProbeReceiptAt, probeReceipts.at(-1));
  }
  assert.equal(timing.requiredClientChecks, observers.length);
  assert.equal(timing.requiredApplicationReceipts, observers.length);
  assert.equal(timing.firstRetainedProbeAt, completedOrders.map(({ probe }) => probe.observedAt).sort()[0]);
  assert.equal(timing.lastRequiredApplicationReceiptAt, recovered.matches.map(({ check }) => check.outcome.receivedAt).sort().at(-1));
  assert.equal(timing.latestRequiredEvidenceAt,
    [timing.lastRequiredApplicationReceiptAt, timing.lastRequiredProbeReceiptAt].filter(Boolean).sort().at(-1));
  assert.ok(timing.issuerToFirstRetainedProbeMs < timing.issuerToLatestRequiredEvidenceMs &&
    timing.issuerToLatestRequiredEvidenceMs <= timing.issuerToScheduleAdvancementMs);
  return { evidenceClass: stage.evidenceClass, sourceRevision: revision, vaultVersion: stage.vaultVersion, workflow: health.workflow,
    predecessorValiditySeconds: verified.predecessorValiditySeconds, replacementValiditySeconds: verified.replacementValiditySeconds,
    maximumReplacementLifetimeHours: verified.maximumReplacementLifetimeHours, rejectedLifetimeLimitHours: limit,
    replacementFingerprint: verified.replacementFingerprint, sameOrderAcknowledged: true, deadlineMet: true, timing,
    ...(hasProgress && { signedProgressVerified: true }), ...(probeReceiptsVerified && { probeReceiptsVerified }),
    ...(multiObserver && { verifiedObservers: observers, heldOnOlderLeaf: true, heldOnMissingObserverOutcome: true }),
    ...(hasRestart && { restartReplayVerified: true }), ...(hasReminder && { advanceReminderVerified: true }),
    ...(hasNative && { nativeDeploymentVerified: true, nginxVersion: packet.nativeDeployment.nginxVersion }),
    ...(hasApache && { apacheDeploymentVerified: true, apacheVersion: packet.apacheDeployment.apacheVersion }),
    ...(handoffFixturesVerified === 2 && { handoffFixturesVerified: true }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [file, revision, ...flags] = process.argv.slice(2);
  assert.ok(flags.every(flag => ['--require-advance-reminder', '--require-native-deployment', '--require-apache-deployment',
    '--require-handoff-bindings'].includes(flag)));
  const result = verifyStagingVaultRenewal(JSON.parse(readFileSync(file, 'utf8')), revision);
  if (flags.includes('--require-advance-reminder')) assert.ok(result.advanceReminderVerified, 'Missing verified renewal schedule reminder');
  if (flags.includes('--require-native-deployment')) assert.ok(result.nativeDeploymentVerified, 'Missing verified NGINX renewal deployment');
  if (flags.includes('--require-apache-deployment')) assert.ok(result.apacheDeploymentVerified, 'Missing verified Apache renewal deployment');
  if (flags.includes('--require-handoff-bindings')) assert.ok(result.handoffFixturesVerified, 'Missing offline renewal handoff binding checks');
  console.log(JSON.stringify(result));
}
