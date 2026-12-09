import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { evidenceKeyId } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyStagingVaultRenewal } from '../test/control/verify-staging-vault-renewal.mjs';

export function vaultRenewalRehearsal(packet) {
  assert.equal(evidenceKeyId(createPublicKey(packet.authority)),
    '00a29b6c41fe422a6af6d8d13656f5791bf44e0d63171dc3a0989fae50d00de1');
  const verified = verifyStagingVaultRenewal(packet, 'cd9f0f3a5b6811a55d18b0239e7f616c6601926c');
  assert.ok(verified.signedProgressVerified && verified.restartReplayVerified && verified.advanceReminderVerified);
  const scope = verificationScope(packet.verification);
  const checkpoints = Object.fromEntries(Object.entries(packet.progress).map(([name, evidence]) => {
    const review = verifyTrustExport(evidence, 'certificate-renewal-progress', scope);
    return [name, { at: review.at, status: review.status, lifetimeLimit: review.maximumReplacementLifetimeHours,
      checks: review.clientChecks.map(check => ({ observer: check.observer, supportGroup: check.supportGroup,
        replacementObserved: check.replacementObserved, applicationOutcome: check.applicationOutcome, blocker: check.blocker })) }];
  }));
  const completion = verifyTrustExport(packet.completion, 'certificate-renewal-completion', scope);
  return { evidenceClass: verified.evidenceClass, sourceRevision: verified.sourceRevision,
    predecessorValiditySeconds: verified.predecessorValiditySeconds, replacementValiditySeconds: verified.replacementValiditySeconds,
    ownerReminderVerified: verified.advanceReminderVerified, deadlineMet: verified.deadlineMet, checkpoints,
    advancedAt: completion.completedAt };
}
