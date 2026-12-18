import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { evidenceKeyId } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyRenewalDeployment } from '../src/trust-renewal-deployment.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyStagingVaultRenewal } from '../test/control/verify-staging-vault-renewal.mjs';

export function vaultRenewalRehearsal(packet) {
  assert.equal(evidenceKeyId(createPublicKey(packet.authority)),
    '56d71ee0c54b2e4bd1c347e9a1ef228efa8ec489bdaad5d42ca4023c620d1e78');
  const verified = verifyStagingVaultRenewal(packet, 'fa1d20f5ff2cabf773fc757ec867676e3d038467');
  assert.ok(verified.signedProgressVerified && verified.restartReplayVerified && verified.advanceReminderVerified &&
    verified.nativeDeploymentVerified && verified.apacheDeploymentVerified);
  const scope = verificationScope(packet.verification);
  const checkpoints = Object.fromEntries(Object.entries(packet.progress).map(([name, evidence]) => {
    const review = verifyTrustExport(evidence, 'certificate-renewal-progress', scope);
    return [name, { at: review.at, status: review.status, lifetimeLimit: review.maximumReplacementLifetimeHours,
      checks: review.clientChecks.map(check => ({ observer: check.observer, supportGroup: check.supportGroup,
        replacementObserved: check.replacementObserved, applicationOutcome: check.applicationOutcome, blocker: check.blocker })) }];
  }));
  const completion = verifyTrustExport(packet.completion, 'certificate-renewal-completion', scope);
  const native = {};
  for (const [prefix, listener, server] of [['native', packet.nativeDeployment, 'NGINX ' + verified.nginxVersion],
    ['apache', packet.apacheDeployment, 'Apache HTTP Server ' + verified.apacheVersion]]) {
    const { binding, held, rollback, installed } = listener;
    for (const [name, report] of [['held', held], ['rollback', rollback], ['verified', installed]]) {
      const review = report === rollback ? verifyRenewalDeployment(binding, packet.issued, held, rollback) :
        verifyRenewalDeployment(binding, packet.issued, report);
      const { status, served, checks } = review.rollback ?? review.deployment;
      native[prefix + '-' + name] = { server, status, served, checks, at: report.at };
    }
  }
  return { evidenceClass: verified.evidenceClass, sourceRevision: verified.sourceRevision,
    predecessorValiditySeconds: verified.predecessorValiditySeconds, replacementValiditySeconds: verified.replacementValiditySeconds,
    ownerReminderVerified: verified.advanceReminderVerified, deadlineMet: verified.deadlineMet, checkpoints,
    advancedAt: completion.completedAt, native };
}
