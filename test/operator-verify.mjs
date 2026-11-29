import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { join } from 'node:path';
import { readJson, seal, target, trustPolicy, verifyBundle, verifyProfileBundle } from '../src/operator-evidence.mjs';

const directory = process.argv[2];
const manifest = readJson(join(directory, 'target.json'));
const selected = target(manifest);
const config = readJson(join(directory, 'trust.json'));
const bundle = readJson(join(directory, 'bundle.json'));
const trust = trustPolicy(config, selected);
const profile = bundle.kind === 'profile-matrix';
const verifier = profile ? verifyProfileBundle : verifyBundle;
const verify = (value, scope = selected, keys = trust, now = Date.now()) => verifier(value, scope, keys, now);
assert.deepEqual(verify(bundle).decisions.map(item => item.verdict), profile ? ['pass', 'fail', 'unknown'] : ['fail', 'pass', 'unknown', 'pass']);

const tampered = structuredClone(bundle);
const changed = profile ? 'candidate' : 'deployment';
const contents = JSON.parse(Buffer.from(tampered[changed].payload, 'base64url'));
contents.observedRevision = 'a'.repeat(64);
tampered[changed].payload = Buffer.from(JSON.stringify(contents)).toString('base64url');
assert.throws(() => verify(tampered), /signature/i);

const rotation = generateKeyPairSync('ed25519');
const impostor = rotation.publicKey.export({ type: 'spki', format: 'pem' });
const overlap = trustPolicy({ ...config, evidenceKeys: [...config.evidenceKeys, impostor] }, selected);
const original = JSON.parse(Buffer.from(bundle[changed].payload, 'base64url'));
const renewed = { ...bundle, [changed]: seal(original, rotation.privateKey.export({ type: 'pkcs8', format: 'pem' })) };
assert.throws(() => verify(renewed), /untrusted signer/i);
assert.deepEqual(verify(renewed, selected, overlap).decisions, verify(bundle).decisions);
const incomplete = seal({ ...original, checks: original.checks.slice(0, -1) }, rotation.privateKey.export({ type: 'pkcs8', format: 'pem' }));
assert.throws(() => verify({ ...bundle, [changed]: incomplete }, selected, overlap), /observation checks/i);
const wrongPublisher = trustPolicy({ ...config, evidenceKeys: [impostor] }, selected);
assert.throws(() => verify(bundle, selected, wrongPublisher), /untrusted signer/i);
const wrongApprover = trustPolicy({ ...config, approvalKeys: [impostor] }, selected);
assert.throws(() => verify(bundle, selected, wrongApprover), /untrusted signer/i);

const foreign = target({ ...manifest, environment: 'different-staging' });
const foreignTrust = trustPolicy({ ...config, environment: foreign.environment, targetSha256: foreign.targetSha256 }, foreign);
assert.throws(() => verify(bundle, foreign, foreignTrust), /environment/i);
const otherPolicy = target({ ...manifest, policySha256: 'b'.repeat(64) });
const otherTrust = trustPolicy({ ...config, targetSha256: otherPolicy.targetSha256 }, otherPolicy);
assert.throws(() => verify(bundle, otherPolicy, otherTrust), /target|policy/i);
assert.throws(() => verify(bundle, selected, trust, Date.now() + 8 * 86400 * 1000), /stale/i);
const replay = profile ? { ...bundle, unknown: bundle.candidate } : { ...bundle, rollback: bundle.deployment };
assert.throws(() => verify(replay), /phase|replay/i);
assert.throws(() => verify({ ...bundle, approval: bundle.baseline }), /role/i);
console.log('Verified release lifecycle and rejected tampering, wrong roles, wrong environment or policy, stale evidence, and replay.');
