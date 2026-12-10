import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { digest, evidenceKeyId, openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { authorizedDeployment, openDeploymentReceipt, verifyDeployment } from './trust-certificate-deployment.mjs';
import { issuerImpactCheck } from './trust-issuer-actions.mjs';
import { hasHttpsEndpointPin } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

export function verifyRenewalDeployment(binding, issuerReport, deploymentReport, rollbackReport, now = Date.now()) {
  requireShape(binding, ['schemaVersion', 'provider', 'workflow', 'version', 'policy', 'path', 'verification', 'deployment']);
  assert.equal(binding.schemaVersion, 1, 'Unsupported renewal deployment binding version');
  for (const id of [binding.provider, binding.workflow]) assert.match(id, identifier);
  for (const digest of [binding.version, binding.policy, binding.path]) assert.match(digest, sha256);

  const scope = verificationScope(binding.verification);
  const issuance = verifyTrustExport(issuerReport, 'issuer-action-report', scope, new Map(), now);
  assert.ok(issuance.action === 'renew' && issuance.issuer === 'provider-applied', 'Use a confirmed renewal issuer report');
  const { payload: { proposal: renewal, providerResult, observations } } = openSignedEnvelope(issuerReport, 'issuer-action-report', [scope.coordinator]);
  assert.equal(renewal.provider, binding.provider, 'Renewal uses a different enrolled issuer');
  const workflowEvidence = observations.filter(row => row.workflow === binding.workflow && row.version === binding.version && row.policy === binding.policy);
  const locations = renewal.impact.filter(row => row.path === binding.path && row.monitored && row.owner &&
    issuerImpactCheck(row, workflowEvidence)).map(row => row.vantage).sort();
  const observers = binding.deployment.observers.map(row => row.id).sort();
  assert.deepEqual(locations, observers, 'Approved renewal must cover the bound workflow path and its deployment observers');
  const enrolledLocations = new Map((workflowEvidence[0]?.requiredLocations?.[binding.path] ?? []).map(location => [location.id, location]));
  const observerBindings = binding.deployment.observers.map(({ id, publicKey }) => {
    const location = enrolledLocations.get(id);
    const signerSha256 = evidenceKeyId(createPublicKey(publicKey));
    assert.equal(signerSha256, location?.signer, 'Deployment observer ' + id + ' uses a different signing key from the approved workflow');
    const requestTargetSha256 = hasHttpsEndpointPin(location.endpoint) ? location.endpoint.requestTargetSha256 : null;
    if (requestTargetSha256) {
      assert.equal(digest(binding.deployment.path), requestTargetSha256, 'Deployment request target differs from the approved workflow for ' + id);
    }
    return { id, signerSha256, requestTargetSha256 };
  });

  const deployment = verifyDeployment(binding.deployment, deploymentReport);
  const intent = authorizedDeployment(binding.deployment, deploymentReport.proposal, deploymentReport.approval,
    deploymentReport.predecessor, Date.parse(deploymentReport.at), false);
  assert.equal(intent.action, 'deploy', 'Use the installation report for the renewed certificate');
  assert.equal(intent.before.leafSha256, renewal.fingerprint, 'Deployment uses a different renewal predecessor');
  assert.equal(intent.after.leafSha256, providerResult.fingerprint, 'Deployment uses a different issued leaf');
  const issuedLeaf = new X509Certificate(providerResult.certificate);
  assert.ok(issuedLeaf.checkHost(binding.deployment.hostname, { subject: 'never', wildcards: false }),
    'Issued leaf must cover the exact enrolled hostname');
  const receipt = openDeploymentReceipt(binding.deployment, deploymentReport.receipt);
  assert.ok(providerResult.at <= intent.at && Date.parse(intent.at) >= issuedLeaf.validFromDate.getTime() &&
    Date.parse(receipt.dispatchAt) < issuedLeaf.validToDate.getTime() && Date.parse(deploymentReport.at) <= now,
    'Deployment must follow issuance and occur within the renewed certificate validity');
  if (deployment.status === 'verified') assert.ok(Date.parse(deploymentReport.at) < issuedLeaf.validToDate.getTime(),
    'Verified deployment must be recorded before the renewed certificate expires');

  let rollback;
  if (rollbackReport !== undefined) {
    assert.equal(deployment.status, 'held', 'Rollback review requires a held installation');
    assert.equal(hash(rollbackReport.predecessor), hash(deploymentReport), 'Rollback belongs to a different deployment');
    assert.ok(Date.parse(rollbackReport.at) <= now, 'Rollback evidence is in the future');
    rollback = verifyDeployment(binding.deployment, rollbackReport);
    assert.equal(rollback.action, 'rollback');
    if (rollback.status === 'rollback-verified') {
      const prior = new X509Certificate(providerResult.originalCertificate);
      assert.ok(Date.parse(rollbackReport.at) < prior.validToDate.getTime(),
        'Verified rollback must be recorded before the predecessor expires');
    }
  }
  return { kind: 'certificate-renewal-deployment-review', workflow: binding.workflow, version: binding.version,
    policy: binding.policy, path: binding.path, targetSha256: scope.selected.targetSha256, issuer: binding.provider,
    issuerAction: renewal.id, issuedAt: providerResult.at, deployedAt: receipt.dispatchAt,
    predecessor: renewal.fingerprint, replacement: providerResult.fingerprint, observerBindings,
    status: rollback?.status ?? deployment.status, deployment, ...(rollback && { rollback }),
    evidenceSha256: { binding: hash(binding), issuer: hash(issuerReport), deployment: hash(deploymentReport),
      ...(rollbackReport && { rollback: hash(rollbackReport) }) } };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const files = process.argv.slice(2);
    assert.ok(files.length === 3 || files.length === 4,
      'Usage: node src/trust-renewal-deployment.mjs binding.json issuer-action.json deployment.json [rollback.json]');
    const review = verifyRenewalDeployment(...files.map(file => JSON.parse(readFileSync(file, 'utf8'))));
    console.log(JSON.stringify(review, null, 2));
    if (review.status === 'held') process.exitCode = 3;
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
