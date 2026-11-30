import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest, rsaRetirementProfile, target } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';

const [directory, context, repoURL, mode] = process.argv.slice(2);
const gateway = mode === 'rsa' ? rsaRetirementProfile : 'gateway-tls';
const gatewayPolicy = mode === 'rsa' ? 'policies/operator-rsa-retirement.v1.json' : 'policies/operator-gateway.v1.json';
const policies = [
  ['stage-east', gateway, gatewayPolicy],
  ['stage-west', gateway, gatewayPolicy],
  ['upload-staging', 'upload-rotation', 'policies/upload-rotation.v1.json'],
  ['payment-staging', 'payment-signing', 'policies/payment-signing-cutover.v1.json'],
];
const config = { schemaVersion: 1, principals: [], targets: [] };
const write = (path, value) => writeFileSync(path, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
for (const [id, profile, policy] of policies) {
  const out = join(directory, id);
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const key = (name) => {
    const keys = generateKeyPairSync('ed25519');
    const path = join(out, name + '.key');
    writeFileSync(path, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    return { path, pem: keys.publicKey.export({ type: 'spki', format: 'pem' }),
      id: digest(keys.publicKey.export({ type: 'spki', format: 'der' })) };
  };
  const observer = key('observer');
  const approver = key('approver');
  const coordinator = key('coordinator');
  const deploy = profile === gateway;
  const manifest = { schemaVersion: 1, targetId: id, environment: id, profile,
    topology: deploy ? 'kubernetes-envoy' : 'operator-runner', policySha256: digest(readFileSync(policy)) };
  const verification = { manifest, coordinatorKey: coordinator.pem, mode: deploy ? 'deploy' : 'report', trust: {
    schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
    maxObservationAgeSeconds: 86400, maxApprovalAgeSeconds: 604800,
    evidenceKeys: [observer.pem], approvalKeys: [approver.pem],
  } };
  const argo = deploy ? { context, namespace: 'argocd', project: 'trustspan', application: id, repoURL, path: id,
    destinationNamespace: id } : null;
  verification.deploymentBinding = argo ? hash(argo) : null;
  if (profile === rsaRetirementProfile) verification.policyEpoch = 1;
  config.targets.push({ verification, coordinatorKeyPath: coordinator.path, argo });
  for (const role of ['operator', 'approver', 'reviewer']) {
    const token = randomBytes(32).toString('hex');
    writeFileSync(join(out, role + '.token'), token, { mode: 0o600 });
    config.principals.push({ id: id + '-' + role, role, targets: [id],
      tokenSha256: digest(token), approvalKeyId: role === 'approver' ? approver.id : null });
  }
  write(join(out, 'manifest.json'), manifest);
  write(join(out, 'verification.json'), verification);
}
write(join(directory, 'coordinator.json'), config);
