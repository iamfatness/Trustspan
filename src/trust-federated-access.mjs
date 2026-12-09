import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { calculateJwkThumbprint, createRemoteJWKSet, exportJWK, jwtVerify } from 'jose';
import { oidcConfig, oidcKeyCacheOptions } from './release-identity.mjs';
import { evidenceKeyId } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { signDecision } from './trust-decisions.mjs';
import { signFederatedCache } from './trust-federated-cache.mjs';
import { signTelemetry } from './trust-telemetry.mjs';

const accessToken = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/;
const scopeToken = /^[\x21\x23-\x5b\x5d-\x7e]{1,100}$/;
const absentCredential = hash({ source: 'federated-access', credential: null });

function rejection(error) {
  switch (error.code) {
    case 'ERR_JWKS_NO_MATCHING_KEY':
    case 'ERR_JWKS_MULTIPLE_MATCHING_KEYS':
    case 'ERR_JWKS_TIMEOUT':
      return ['unverified', 'source-unavailable'];
    case 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED':
    case 'ERR_JOSE_ALG_NOT_ALLOWED':
    case 'ERR_JWS_INVALID':
    case 'ERR_JWT_INVALID':
      return ['denied', 'invalid-signature'];
    case 'ERR_JWT_EXPIRED':
      return ['denied', error.claim === 'exp' ? 'expired' : 'policy-denied'];
    case 'ERR_JWT_CLAIM_VALIDATION_FAILED':
      return ['denied', error.claim === 'iss' ? 'issuer-denied' : error.claim === 'aud' ? 'audience-mismatch' : 'policy-denied'];
    default:
      return ['unverified', 'source-unavailable'];
  }
}

const ref = value => typeof value === 'string' ? hash(value) : null;
const credential = async key => Buffer.from(await calculateJwkThumbprint(await exportJWK(key)), 'base64url').toString('hex');

function telemetryEvent({ result, reason, observedAt, operationSha256, eventSha256, tokenSignatureAlgorithm }, claims) {
  const observedLifetime = Number.isSafeInteger(claims?.iat) && Number.isSafeInteger(claims?.exp) ? claims.exp - claims.iat : -1;
  const lifetimeSeconds = observedLifetime >= 0 && observedLifetime <= 31_536_000 ? observedLifetime : null;
  const algorithm = tokenSignatureAlgorithm?.toLowerCase() ?? null;
  const [outcome, label] = result === 'accepted' ? ['passed', 'accepted'] : result === 'unverified' ? ['unknown', 'unobserved'] :
    ['failed', ({ 'audience-mismatch': 'audience-denied', 'scope-denied': 'policy-denied' })[reason] ?? reason];
  return { id: hash({ eventSha256, algorithm, lifetimeSeconds }), at: observedAt, operationSha256,
    outcome, reason: label, algorithm, lifetimeSeconds };
}

export function createFederatedAccessVerifier(config, signingKey, { keySet, now = Date.now, telemetrySigningKey } = {}) {
  const hasTelemetry = Object.hasOwn(config, 'telemetrySource');
  requireShape(config, ['oidc', 'binding', 'requiredScopes', 'maxLifetimeSeconds', 'retiredCredentialSha256',
    ...(hasTelemetry ? ['telemetrySource'] : [])]);
  const oidc = oidcConfig(config.oidc);
  const { binding, requiredScopes, maxLifetimeSeconds, retiredCredentialSha256 } = config;
  requireShape(binding, ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'source', 'action',
    ...(Object.hasOwn(binding, 'vantage') ? ['vantage'] : [])]);
  assert.ok(Array.isArray(requiredScopes) && requiredScopes.length <= 32 &&
    requiredScopes.every(scope => typeof scope === 'string' && scopeToken.test(scope)) &&
    new Set(requiredScopes).size === requiredScopes.length, 'Use distinct OAuth scopes');
  assert.ok(Number.isSafeInteger(maxLifetimeSeconds) && maxLifetimeSeconds > 0 && maxLifetimeSeconds <= 86400,
    'Set a finite maximum access token lifetime in seconds');
  if (retiredCredentialSha256 !== null) assert.match(retiredCredentialSha256, sha256);
  assert.equal(hasTelemetry, telemetrySigningKey !== undefined, 'Configure the telemetry source and its signing key together');
  let telemetryBatch;
  if (hasTelemetry) {
    const { telemetrySource } = config;
    assert.match(telemetrySource, identifier, 'Use the enrolled federation telemetry source ID');
    const telemetryKey = createPublicKey(telemetrySigningKey);
    assert.ok(telemetryKey.asymmetricKeyType === 'ed25519' && evidenceKeyId(telemetryKey) !== evidenceKeyId(createPublicKey(signingKey)),
      'Federation telemetry requires a separate Ed25519 signing key');
    const { targetSha256, workflow, version, path, policy, lane, vantage = null } = binding;
    telemetryBatch = (observedAt, events) => {
      const batch = { targetSha256, workflow, version, path, policy, lane, vantage,
        source: telemetrySource, profile: 'federation', observedAt, coverage: 'complete', events };
      return signTelemetry({ ...batch, batchSha256: hash(batch) }, telemetrySigningKey);
    };
  }
  const resolveKey = keySet ?? createRemoteJWKSet(new URL(oidc.jwksURL), oidcKeyCacheOptions(oidc));
  const authorize = async (authorization, operationSha256, purpose = 'operation') => {
    assert.match(operationSha256, sha256, 'Use the workflow operation reference');
    assert.ok(['operation', 'retirement'].includes(purpose), 'Choose an operation or retirement observation');
    const checkedAt = new Date(now());
    const token = typeof authorization === 'string' && authorization.length <= 8200 ? accessToken.exec(authorization)?.[1] : null;
    let claims;
    let key;
    let keyRef = absentCredential;
    let tokenSignatureAlgorithm = null;
    let decision = ['denied', 'invalid-signature'];
    if (token) {
      try {
        ({ payload: claims } = await jwtVerify(token, async (header, jws) => {
          key = await resolveKey(header, jws);
          return key;
        }, {
          issuer: oidc.issuer, audience: oidc.audience, algorithms: [oidc.algorithm], typ: 'at+jwt',
          requiredClaims: ['sub', 'client_id', 'iat', 'exp', 'jti'], maxTokenAge: maxLifetimeSeconds, currentDate: checkedAt,
        }));
        keyRef = await credential(key);
        tokenSignatureAlgorithm = oidc.algorithm;
        const audience = [claims.aud].flat();
        const scopes = typeof claims.scope === 'string' ? claims.scope.split(' ') : [];
        if (audience.length !== 1 || audience[0] !== oidc.audience) decision = ['denied', 'audience-mismatch'];
        else if ([claims.sub, claims.client_id, claims.jti].some(value => typeof value !== 'string' || !value.length) ||
          claims.exp <= claims.iat || claims.exp - claims.iat > maxLifetimeSeconds) decision = ['denied', 'policy-denied'];
        else if (!requiredScopes.every(scope => scopes.includes(scope))) decision = ['denied', 'scope-denied'];
        else if (keyRef === retiredCredentialSha256) decision = ['denied', 'retired-credential'];
        else decision = ['accepted', 'authorized'];
      } catch (error) {
        decision = rejection(error);
        // JOSE checks the signature before reporting a failed claims check.
        if (key && (error.code === 'ERR_JWT_CLAIM_VALIDATION_FAILED' || error.code === 'ERR_JWT_EXPIRED')) {
          claims = error.payload;
          keyRef = await credential(key);
          tokenSignatureAlgorithm = oidc.algorithm;
        }
      }
    }
    const [result, reason] = decision;
    const audience = [claims?.aud].flat();
    const observedAt = checkedAt.toISOString();
    const eventSha256 = hash({ binding, operationSha256, purpose, result, reason, keyRef, observedAt });
    const observation = { ...binding, profile: 'federated-session', operationSha256, eventSha256,
      purpose, observedAt, result, reason, credentialSha256: keyRef, issuerSha256: ref(claims?.iss), tokenSignatureAlgorithm,
      audienceSha256: audience.length === 1 ? ref(audience[0]) : null };
    return { authorized: result === 'accepted' && purpose === 'operation', evidence: signDecision(observation, signingKey),
      ...(telemetryBatch && purpose === 'operation' && { telemetry: telemetryBatch(observedAt, [telemetryEvent(observation, claims)]) }) };
  };
  if (telemetryBatch) authorize.telemetryHeartbeat = () => telemetryBatch(new Date(now()).toISOString(), []);
  authorize.cacheObservation = async () => {
    const observedAt = new Date(now()).toISOString();
    const cached = resolveKey.jwks?.();
    assert.ok(Array.isArray(cached?.keys), 'The verifier has no readable cached key set');
    const publicSigningKeys = cached.keys.filter(key => (oidc.algorithm === 'RS256' ? key.kty === 'RSA' :
      key.kty === 'EC' && key.crv === 'P-256') && !Object.hasOwn(key, 'd') &&
      (!key.alg || key.alg === oidc.algorithm) && (!key.use || key.use === 'sig') &&
      (!key.key_ops || key.key_ops.includes('verify')));
    assert.ok(publicSigningKeys.length <= 200, 'Cached signing key set exceeds 200 keys');
    const fingerprints = await Promise.all(publicSigningKeys.map(async key =>
      Buffer.from(await calculateJwkThumbprint(key), 'base64url').toString('hex')));
    return signFederatedCache({ ...binding, issuerSha256: hash(oidc.issuer), audienceSha256: hash(oidc.audience),
      observedAt, credentials: [...new Set(fingerprints)].sort() }, signingKey);
  };
  return authorize;
}
