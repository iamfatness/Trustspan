import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { measurement, nonce, seal, target } from '../src/operator-evidence.mjs';
import { snapshotDatabase, verifySnapshot } from '../src/release-backup.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash } from '../src/release-state.mjs';
import { ReleaseStore } from '../src/release-store.mjs';

const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = keys();
const approver = keys();
const coordinator = keys();
const manifest = { schemaVersion: 1, environment: 'staging', targetId: 'stage-east', topology: 'kubernetes-envoy',
  profile: 'gateway-tls', policySha256: hash('test-policy') };
const selected = target(manifest);
const verification = { manifest, mode: 'deploy', deploymentBinding: hash('test-deployment'), coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256, maxObservationAgeSeconds: 60,
  maxApprovalAgeSeconds: 60, evidenceKeys: [observer.publicKey], approvalKeys: [approver.publicKey],
} };
const scope = verificationScope(verification);
const root = mkdtempSync(join(tmpdir(), 'trustspan-backup-'));
const database = join(root, 'working.sqlite');
const destination = join(root, 'snapshot.sqlite');
const store = new ReleaseStore(database, new Map([[manifest.targetId, { ...scope, privateKey: coordinator.privateKey }]]));
const sourceCommit = 'b'.repeat(40);
const at = new Date().toISOString();
const proof = (phase, revision) => {
  const challenge = nonce();
  const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision,
    checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
  return seal(measurement(raw, selected, challenge, revision, at, sourceCommit, phase), observer.privateKey);
};

try {
  const revision = 'b'.repeat(64);
  const proposal = { sourceCommit, baselineGit: 'a'.repeat(40), candidateGit: sourceCommit, expectedRevision: revision,
    baseline: proof('baseline', 'a'.repeat(64)), candidate: proof('promotion', revision) };
  store.append({ target: manifest.targetId, actor: 'operator', action: 'propose', data: proposal, idempotency: hash(nonce()) });
  const snapshot = await snapshotDatabase(database, destination);
  assert.equal(snapshot.releases, 1);
  assert.equal(snapshot.activeReleases, 1);
  assert.deepEqual(await verifySnapshot(destination, snapshot.sha256), snapshot);
  await assert.rejects(snapshotDatabase(database, destination), { code: 'EEXIST' });
  assert.deepEqual(await verifySnapshot(destination, snapshot.sha256), snapshot);
  const damaged = readFileSync(destination);
  damaged[0] ^= 1;
  writeFileSync(destination, damaged);
  await assert.rejects(verifySnapshot(destination, snapshot.sha256), /digest differs/);
  console.log('Online SQLite snapshot retains committed WAL evidence, refuses overwrite and detects corruption.');
} finally {
  store.close();
  rmSync(root, { recursive: true, force: true });
}
