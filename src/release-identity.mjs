import assert from 'node:assert/strict';
import { KeyObject, timingSafeEqual } from 'node:crypto';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { digest, evidenceKeyId } from './operator-evidence.mjs';
import { identifier, requireShape, sha256 } from './release-state.mjs';

export const accessSessionKind = 'trust-access-session';
const defaultCacheSeconds = 60;
const validCache = seconds => Number.isSafeInteger(seconds) && seconds >= 5 && seconds <= 600;
const algorithms = ['ES256', 'RS256'];
const validTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

export function oidcConfig(config) {
  requireShape(config, ['issuer', 'audience', 'jwksURL', 'algorithm',
    ...(Object.hasOwn(config, 'jwksCacheSeconds') ? ['jwksCacheSeconds'] : [])]);
  const claims = ['issuer', 'jwksURL'].map(field => {
    assert.ok(typeof config[field] === 'string' && config[field].length <= 512, 'Invalid identity provider URL');
    const url = new URL(config[field]);
    assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash, 'Use an HTTPS identity provider URL');
    return url;
  });
  assert.equal(claims[0].origin, claims[1].origin, 'The identity provider and key set must share an origin');
  assert.match(config.audience, /^[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,199}$/, 'Invalid access token audience');
  assert.ok(algorithms.includes(config.algorithm), 'Unsupported identity provider signing algorithm');
  if (Object.hasOwn(config, 'jwksCacheSeconds')) assert.ok(validCache(config.jwksCacheSeconds), 'Set the key cache to 5–600 seconds');
  return config;
}

export function oidcKeyCacheOptions({ jwksCacheSeconds = defaultCacheSeconds }) {
  const cacheMaxAge = jwksCacheSeconds * 1000;
  return { timeoutDuration: 4000, cooldownDuration: Math.min(cacheMaxAge, 15000), cacheMaxAge };
}

export async function identityVerifier(principals, oidc, keys) {
  if (!oidc) {
    return authorization => {
      const token = /^Bearer ([a-f0-9]{64})$/.exec(authorization ?? '')?.[1];
      if (!token) return null;
      const actual = Buffer.from(digest(token), 'hex');
      return principals.find(item => timingSafeEqual(actual, Buffer.from(item.tokenSha256, 'hex'))) ?? null;
    };
  }
  const { createRemoteJWKSet, jwtVerify } = await import('jose');
  const jwksCacheSeconds = oidc.jwksCacheSeconds ?? defaultCacheSeconds;
  const keySet = keys ?? createRemoteJWKSet(new URL(oidc.jwksURL), oidcKeyCacheOptions(oidc));
  const bySubject = new Map(principals.map(item => [item.subject, item]));
  return async (authorization, includeEvidence = false) => {
    const token = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(authorization ?? '')?.[1];
    if (!token || token.length > 8192) return null;
    try {
      const { payload, key, protectedHeader } = await jwtVerify(token, keySet, {
        issuer: oidc.issuer, audience: oidc.audience, algorithms: [oidc.algorithm], typ: 'at+jwt',
        requiredClaims: ['sub', 'iat', 'exp'], maxTokenAge: '15m', clockTolerance: 5,
      });
      if (payload.exp - payload.iat > 900 || payload.exp <= payload.iat) return null;
      if (Array.isArray(payload.aud) && (payload.aud.length !== 1 || payload.aud[0] !== oidc.audience)) return null;
      const principal = bySubject.get(payload.sub) ?? null;
      if (!principal || !includeEvidence) return principal;
      const signer = evidenceKeyId(key instanceof KeyObject ? key : KeyObject.from(key));
      return { ...principal, sessionEvidence: {
        tokenSha256: digest(token), signer, algorithm: protectedHeader.alg,
        issuerSha256: digest(oidc.issuer), audienceSha256: digest(oidc.audience), jwksCacheSeconds,
        issuedAt: new Date(payload.iat * 1000).toISOString(), expiresAt: new Date(payload.exp * 1000).toISOString(),
      } };
    } catch {
      return null;
    }
  };
}

export function verifyAccessSession(payload, scope) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'at', 'principal', 'role', 'credential',
    ...(Object.hasOwn(payload, 'coordinatorBuild') ? ['coordinatorBuild'] : [])]);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.kind, accessSessionKind);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Access session belongs to another target');
  if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
  assert.match(payload.principal, identifier);
  assert.ok(['admin', 'operator', 'approver', 'reviewer'].includes(payload.role), 'Invalid access session role');
  const { at, credential } = payload;
  requireShape(credential, ['tokenSha256', 'signer', 'algorithm', 'issuerSha256', 'audienceSha256', 'jwksCacheSeconds', 'issuedAt', 'expiresAt']);
  for (const key of ['tokenSha256', 'signer', 'issuerSha256', 'audienceSha256']) assert.match(credential[key], sha256);
  assert.ok(algorithms.includes(credential.algorithm) && validCache(credential.jwksCacheSeconds));
  const { issuedAt, expiresAt } = credential;
  assert.ok([at, issuedAt, expiresAt].every(validTime));
  const lifetime = Date.parse(expiresAt) - Date.parse(issuedAt);
  assert.ok(lifetime > 0 && lifetime <= 900_000 && Date.parse(issuedAt) - Date.parse(at) <= 5_000 &&
    Date.parse(at) - Date.parse(expiresAt) <= 5_000, 'Access evidence falls outside the token lifetime');
  return payload;
}
