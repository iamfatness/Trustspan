import assert from 'node:assert/strict';
import { timingSafeEqual } from 'node:crypto';
import { digest } from './operator-evidence.mjs';
import { requireShape } from './release-state.mjs';

export function oidcConfig(config) {
  requireShape(config, ['issuer', 'audience', 'jwksURL', 'algorithm']);
  const claims = ['issuer', 'jwksURL'].map(field => {
    assert.ok(typeof config[field] === 'string' && config[field].length <= 512, 'Invalid identity provider URL');
    const url = new URL(config[field]);
    assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash, 'Use an HTTPS identity provider URL');
    return url;
  });
  assert.equal(claims[0].origin, claims[1].origin, 'The identity provider and key set must share an origin');
  assert.match(config.audience, /^[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,199}$/, 'Invalid access token audience');
  assert.ok(['ES256', 'RS256'].includes(config.algorithm), 'Unsupported identity provider signing algorithm');
  return config;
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
  const keySet = keys ?? createRemoteJWKSet(new URL(oidc.jwksURL), { timeoutDuration: 4000, cooldownDuration: 15000 });
  const bySubject = new Map(principals.map(item => [item.subject, item]));
  return async authorization => {
    const token = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(authorization ?? '')?.[1];
    if (!token || token.length > 8192) return null;
    try {
      const { payload } = await jwtVerify(token, keySet, {
        issuer: oidc.issuer, audience: oidc.audience, algorithms: [oidc.algorithm], typ: 'at+jwt',
        requiredClaims: ['sub', 'iat', 'exp'], maxTokenAge: '15m', clockTolerance: 5,
      });
      if (payload.exp - payload.iat > 900 || payload.exp <= payload.iat) return null;
      if (Array.isArray(payload.aud) && (payload.aud.length !== 1 || payload.aud[0] !== oidc.audience)) return null;
      return bySubject.get(payload.sub) ?? null;
    } catch {
      return null;
    }
  };
}
