import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { evidenceKeyId } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { signDecision } from './trust-decisions.mjs';
import { signTelemetry } from './trust-telemetry.mjs';

const webhookId = /^(?!.*\.)[\x21-\x7e]{1,255}$/;
const unixSeconds = /^(0|[1-9][0-9]{0,14})$/;
const signatureValue = /^v2a,([A-Za-z0-9+/]{86}==)$/;
const unobservedSigner = hash('webhook-signer-unobserved');

function publisherKey(key) {
  if (typeof key === 'string' && /^whpk_[A-Za-z0-9+/]{43}=$/.test(key)) {
    const x = Buffer.from(key.slice(5), 'base64').toString('base64url');
    return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
  }
  assert.ok(key?.type === 'public' || typeof key === 'string' && key.startsWith('-----BEGIN PUBLIC KEY-----'),
    'Use a publisher public key');
  const publicKey = key.type === 'public' ? key : createPublicKey(key);
  assert.equal(publicKey.asymmetricKeyType, 'ed25519', 'Use Ed25519 webhook publisher keys');
  return publicKey;
}

function matchPublisher(headers, body, endpointId, publishers) {
  const { 'webhook-id': id, 'webhook-timestamp': timestamp, 'webhook-signature': signature } = headers;
  if (typeof id !== 'string' || !webhookId.test(id) || typeof timestamp !== 'string' || !unixSeconds.test(timestamp) ||
    typeof signature !== 'string' || signature.length > 2048 || body.length > 1024 * 1024) return null;
  const signatures = signature.split(/ +/).map(value => signatureValue.exec(value)?.[1]).filter(Boolean);
  if (signatures.length < 1 || signatures.length > 8) return null;
  const digest = createHash('sha256').update(endpointId + '.' + id + '.' + timestamp + '.').update(body).digest();
  const candidates = signatures.map(value => Buffer.from(value, 'base64'));
  return publishers.find(({ key }) => candidates.some(value => verifySignature(null, digest, key, value))) ?? null;
}

export function createSignedWebhookVerifier(config, { decisionKey, telemetryKey, acceptDelivery, now = Date.now }) {
  requireShape(config, ['binding', 'endpointId', 'issuerSha256', 'activeKeys', 'retiredKeys', 'maxSkewSeconds', 'telemetrySource']);
  const { binding, endpointId, issuerSha256, activeKeys, retiredKeys, maxSkewSeconds, telemetrySource } = config;
  requireShape(binding, ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'source', 'action',
    ...(Object.hasOwn(binding, 'vantage') ? ['vantage'] : [])]);
  assert.match(endpointId, webhookId, 'Use the endpoint ID issued by the publisher');
  assert.match(issuerSha256, sha256, 'Set the enrolled webhook publisher reference');
  assert.match(telemetrySource, identifier, 'Set the enrolled webhook telemetry source');
  assert.ok(Number.isInteger(maxSkewSeconds) && maxSkewSeconds >= 1 && maxSkewSeconds <= 600,
    'Set the webhook timestamp tolerance in seconds');
  assert.ok(Array.isArray(activeKeys) && activeKeys.length > 0 && Array.isArray(retiredKeys) && activeKeys.length + retiredKeys.length <= 16,
    'Enroll up to sixteen distinct webhook publisher keys, including an active key');
  assert.equal(typeof acceptDelivery, 'function', 'Use the application’s atomic delivery inbox');
  const publishers = [...activeKeys.map(key => ({ key: publisherKey(key), retired: false })),
    ...retiredKeys.map(key => ({ key: publisherKey(key), retired: true }))].map(entry => ({ ...entry, id: evidenceKeyId(entry.key) }));
  const decisionPublic = createPublicKey(decisionKey);
  const telemetryPublic = createPublicKey(telemetryKey);
  const keyIds = [...publishers.map(item => item.id), evidenceKeyId(decisionPublic), evidenceKeyId(telemetryPublic)];
  assert.ok(decisionPublic.asymmetricKeyType === 'ed25519' && telemetryPublic.asymmetricKeyType === 'ed25519' &&
    new Set(keyIds).size === keyIds.length, 'Publisher, verifier, and telemetry keys must be distinct Ed25519 keys');
  const { targetSha256, workflow, version, path, policy, lane, vantage = null } = binding;
  const audienceSha256 = hash(endpointId);
  const signBatch = (observedAt, events) => {
    const batch = { targetSha256, workflow, version, path, policy, lane, vantage, source: telemetrySource,
      profile: 'webhook', observedAt, coverage: 'complete', events };
    return signTelemetry({ ...batch, batchSha256: hash(batch) }, telemetryKey);
  };
  const authorize = async ({ headers, body, operationSha256, purpose = 'operation' }) => {
    assert.match(operationSha256, sha256, 'Use the webhook attempt’s workflow operation reference');
    assert.ok(Buffer.isBuffer(body), 'Use the exact webhook request body bytes');
    assert.ok(['operation', 'retirement'].includes(purpose), 'Choose an operation or retirement observation');
    const checkedAt = now();
    const observedAt = new Date(checkedAt).toISOString();
    const publisher = matchPublisher(headers, body, endpointId, publishers);
    let disposition = 'denied';
    let reason = 'invalid-signature';
    let signal = 'invalid-signature';
    if (publisher) {
      const seconds = Number(headers['webhook-timestamp']);
      if (Math.abs(Math.floor(checkedAt / 1000) - seconds) > maxSkewSeconds) {
        if (purpose === 'retirement') {
          disposition = 'unverified';
          reason = 'challenge-inconclusive';
        } else {
          reason = signal = 'expired';
        }
      } else if (publisher.retired) {
        reason = 'retired-credential';
        signal = 'signer-denied';
      } else if (purpose === 'retirement') {
        disposition = 'accepted';
        reason = 'authorized';
      } else {
        const deliverySha256 = hash({ targetSha256, issuerSha256, audienceSha256, id: headers['webhook-id'] });
        let delivery;
        try {
          delivery = await acceptDelivery({ deliverySha256, operationSha256, body: Buffer.from(body), observedAt });
        } catch {
          delivery = 'unavailable';
        }
        if (delivery === 'accepted') {
          disposition = signal = 'accepted';
          reason = 'authorized';
        } else if (delivery === 'duplicate') {
          reason = 'policy-denied';
          signal = 'replay-denied';
        } else {
          disposition = 'unverified';
          reason = 'source-unavailable';
          signal = 'unobserved';
        }
      }
    }
    const eventSha256 = hash({ binding, operationSha256, purpose, observedAt, disposition, reason, signal, signer: publisher?.id ?? null });
    const evidence = signDecision({ ...binding, profile: 'signed-webhook', purpose, operationSha256, eventSha256, observedAt,
      result: disposition, reason, credentialSha256: publisher?.id ?? unobservedSigner,
      issuerSha256: publisher ? issuerSha256 : null, audienceSha256: publisher ? audienceSha256 : null,
      ...(purpose === 'operation' && disposition === 'accepted' && { webhookSignatureAlgorithm: 'Ed25519' }) }, decisionKey);
    const telemetry = purpose === 'operation' && signBatch(observedAt, [{ id: eventSha256, at: observedAt, operationSha256,
      outcome: disposition === 'accepted' ? 'passed' : disposition === 'denied' ? 'failed' : 'unknown', reason: signal,
      algorithm: publisher ? 'ed25519' : null, lifetimeSeconds: null }]);
    return { authorized: purpose === 'operation' && disposition === 'accepted', duplicate: signal === 'replay-denied', evidence,
      ...(telemetry && { telemetry }) };
  };
  authorize.telemetryHeartbeat = () => signBatch(new Date(now()).toISOString(), []);
  return authorize;
}
