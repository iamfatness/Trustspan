import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

function validateCache(payload) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'policy', 'lane',
    'source', 'action', 'issuerSha256', 'audienceSha256', 'observedAt', 'credentials',
    ...(Object.hasOwn(payload, 'vantage') ? ['vantage'] : [])]);
  for (const key of ['targetSha256', 'version', 'path', 'policy', 'issuerSha256', 'audienceSha256']) assert.match(payload[key], sha256);
  for (const key of ['workflow', 'source', 'action']) assert.match(payload[key], identifier);
  if (Object.hasOwn(payload, 'vantage')) assert.match(payload.vantage, identifier);
  assert.ok(['live', 'rehearsal'].includes(payload.lane), 'Invalid federated cache observation lane');
  const at = Date.parse(payload.observedAt);
  assert.ok(Number.isFinite(at) && new Date(at).toISOString() === payload.observedAt, 'Invalid federated cache observation time');
  assert.ok(Array.isArray(payload.credentials) && payload.credentials.length <= 200);
  for (const credential of payload.credentials) assert.match(credential, sha256);
  assert.deepEqual(payload.credentials, [...new Set(payload.credentials)].sort(), 'Expected sorted, distinct cached credential digests');
  return payload;
}

export const signFederatedCache = (snapshot, key) =>
  seal(validateCache({ ...snapshot, schemaVersion: 1, kind: 'workflow-federated-cache' }), key);

export function verifyFederatedCache(document, health, scope, now = Date.now()) {
  verifyTrustExport(health, 'workflow-health', scope, new Map(), now);
  const { payload: snapshot } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
  const { payload, signer } = openSignedEnvelope(document, 'workflow-federated-cache', scope.trust.evidenceKeys);
  validateCache(payload);
  for (const key of ['targetSha256', 'workflow', 'version', 'policy']) {
    assert.equal(payload[key], snapshot[key], 'Cache observation belongs to another workflow revision or policy');
  }
  assert.equal(payload.lane, 'live', 'Use a live cache observation with workflow health');
  const path = snapshot.paths.find(row => row.path.id === payload.path);
  assert.ok(path && (path.locations ? path.locations.some(row => row.vantage === payload.vantage) : payload.vantage === undefined),
    'Cache observation path and location must be enrolled in the signed workflow');
  const rule = snapshot.requiredDecisions?.[payload.path];
  assert.equal(rule?.profile, 'federated-session', 'The path requires a federated verifier enrollment');
  assert.equal(signer, rule.signer, 'Cache observation was signed by a different verifier');
  for (const key of ['source', 'action']) assert.equal(payload[key], rule[key], 'Cache observation is outside the enrolled verifier');
  for (const key of ['issuerSha256', 'audienceSha256']) {
    if (rule[key] !== null) assert.equal(payload[key], rule[key], 'Cache observation is outside the enrolled issuer or audience');
  }
  const elapsed = Date.parse(snapshot.at) - Date.parse(payload.observedAt);
  assert.ok(elapsed >= 0 && elapsed < snapshot.maxAgeSeconds * 1000 && payload.observedAt >= snapshot.since,
    'Cache observation falls outside the signed health checkpoint');
  const { kind, schemaVersion, ...observation } = payload;
  return { ...observation, signer, checkpointAt: snapshot.at, freshnessSeconds: snapshot.maxAgeSeconds,
    evidenceSha256: { cache: hash(document), health: hash(health) } };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [cache, health, verification, ...extra] = process.argv.slice(2);
    assert.ok(cache && health && verification && !extra.length,
      'Usage: node src/trust-federated-cache.mjs cache.json workflow-health.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyFederatedCache(read(cache), read(health), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
