import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { evidenceKeyId } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyRenewalDeployment } from '../src/trust-renewal-deployment.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyStagingVaultRenewal } from '../test/control/verify-staging-vault-renewal.mjs';

export function vaultRenewalRehearsal(packet) {
  assert.equal(evidenceKeyId(createPublicKey(packet.authority)),
    '8cff01b942a72cffa3f837d169fc60af5899965d9592692822c1f59786e08283');
  const verified = verifyStagingVaultRenewal(packet, '78ccc1d08c0f7bfaf28f505bee58407d4a0e432e');
  assert.ok(verified.signedProgressVerified && verified.restartReplayVerified && verified.advanceReminderVerified && verified.nativeDeploymentVerified);
  const scope = verificationScope(packet.verification);
  const checkpoints = Object.fromEntries(Object.entries(packet.progress).map(([name, evidence]) => {
    const review = verifyTrustExport(evidence, 'certificate-renewal-progress', scope);
    return [name, { at: review.at, status: review.status, lifetimeLimit: review.maximumReplacementLifetimeHours,
      checks: review.clientChecks.map(check => ({ observer: check.observer, supportGroup: check.supportGroup,
        replacementObserved: check.replacementObserved, applicationOutcome: check.applicationOutcome, blocker: check.blocker })) }];
  }));
  const completion = verifyTrustExport(packet.completion, 'certificate-renewal-completion', scope);
  const { binding, nginxVersion, held, rollback, installed } = packet.nativeDeployment;
  const native = Object.fromEntries([['native-held', held], ['native-rollback', rollback], ['native-verified', installed]].map(([name, report]) => {
    const review = report === rollback ? verifyRenewalDeployment(binding, packet.issued, held, rollback) :
      verifyRenewalDeployment(binding, packet.issued, report);
    const { status, served, checks } = review.rollback ?? review.deployment;
    return [name, { status, served, checks, at: report.at }];
  }));
  return { evidenceClass: verified.evidenceClass, sourceRevision: verified.sourceRevision,
    predecessorValiditySeconds: verified.predecessorValiditySeconds, replacementValiditySeconds: verified.replacementValiditySeconds,
    ownerReminderVerified: verified.advanceReminderVerified, deadlineMet: verified.deadlineMet, checkpoints,
    advancedAt: completion.completedAt, nginxVersion, native };
}
