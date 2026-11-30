import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readJson } from './operator-evidence.mjs';
import { argoConfig } from './release-argo.mjs';
import { verificationScope } from './release-journal.mjs';
import { oidcConfig } from './release-identity.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';

export function loadConfig(filename) {
  const config = readJson(filename);
  const usesOIDC = Object.hasOwn(config, 'oidc');
  requireShape(config, ['schemaVersion', 'principals', 'targets', ...(usesOIDC ? ['oidc'] : [])]);
  const oidc = usesOIDC ? oidcConfig(config.oidc) : null;
  const credential = oidc ? 'subject' : 'tokenSha256';
  assert.equal(config.schemaVersion, 1);
  assert.ok(Array.isArray(config.targets) && config.targets.length);
  assert.ok(Array.isArray(config.principals) && config.principals.length);
  const targets = new Map();
  for (const entry of config.targets) {
    requireShape(entry, ['verification', 'coordinatorKeyPath', 'argo']);
    const scope = verificationScope(entry.verification);
    const key = readFileSync(entry.coordinatorKeyPath);
    assert.ok(createPublicKey(key).equals(scope.coordinator), 'Coordinator private key does not match its configuration');
    const id = scope.selected.targetId;
    assert.ok(!targets.has(id), 'Duplicate target ID');
    assert.equal(Boolean(entry.argo), scope.mode === 'deploy', 'Deployment targets require a pinned Argo CD application');
    const argo = entry.argo && argoConfig(entry.argo);
    if (argo) assert.equal(hash(argo), scope.deploymentBinding, 'Argo CD application differs from its enrollment');
    targets.set(id, { ...scope, privateKey: key, argo });
  }
  for (const entry of config.principals) {
    requireShape(entry, ['id', 'role', 'targets', credential, 'approvalKeyId']);
    assert.match(entry.id, identifier, 'Invalid principal ID');
    assert.notEqual(entry.id, 'deployment-worker', 'Principal ID is reserved');
    if (oidc) assert.match(entry.subject, /^[\x21-\x7e]{1,255}$/, 'Invalid enrolled subject');
    else assert.match(entry.tokenSha256, sha256, 'Invalid token hash');
    assert.ok(['admin', 'operator', 'approver', 'reviewer', 'collector'].includes(entry.role), 'Unknown principal role');
    assert.ok(Array.isArray(entry.targets) && entry.targets.length && entry.targets.every(key => targets.has(key)), 'Unknown authorized target');
    if (entry.role === 'approver') assert.match(entry.approvalKeyId, sha256, 'Approver requires a signing key fingerprint');
    else assert.equal(entry.approvalKeyId, null);
  }
  for (const field of ['id', credential]) {
    assert.equal(new Set(config.principals.map(entry => entry[field])).size, config.principals.length, 'Duplicate principal or token');
  }
  return { principals: config.principals, targets, oidc };
}
