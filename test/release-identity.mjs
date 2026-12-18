import assert from 'node:assert/strict';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { KeyObject } from 'node:crypto';
import { digest, evidenceKeyId } from '../src/operator-evidence.mjs';
import { identityVerifier, oidcConfig } from '../src/release-identity.mjs';

const config = oidcConfig({ issuer: 'https://issuer.test', audience: 'trustspan',
  jwksURL: 'https://issuer.test/.well-known/jwks.json', algorithm: 'ES256' });
const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
const key = await exportJWK(publicKey);
const principals = [{ subject: 'alice', id: 'alice', role: 'approver', targets: ['east'] }];
const verify = await identityVerifier(principals, config, createLocalJWKSet({ keys: [{ ...key, kid: 'test' }] }));
const issue = ({ type = 'at+jwt', issuer = config.issuer, audience = config.audience, subject = 'alice',
  age = 0, lifetime = 120 } = {}) => {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({}).setProtectedHeader({ alg: 'ES256', kid: 'test', typ: type }).setIssuer(issuer)
    .setAudience(audience).setSubject(subject).setIssuedAt(now - age).setExpirationTime(now - age + lifetime).sign(privateKey);
};
const authentication = async options => verify('Bearer ' + await issue(options));
assert.equal(await authentication(), principals[0]);
assert.equal(await authentication({ type: 'application/at+jwt' }), principals[0]);
const session = await issue();
const verifiedSession = await verify('Bearer ' + session, true);
assert.equal(verifiedSession.sessionEvidence.tokenSha256, digest(session));
assert.equal(verifiedSession.sessionEvidence.signer, evidenceKeyId(KeyObject.from(publicKey)));
assert.equal(verifiedSession.sessionEvidence.jwksCacheSeconds, 60);
for (const jwksCacheSeconds of [0, -1, 1.5, 601]) assert.throws(() => oidcConfig({ ...config, jwksCacheSeconds }), /key cache/);
for (const options of [{ type: 'JWT' }, { issuer: 'https://another.test' }, { subject: 'bob' },
  { audience: ['trustspan', 'another-service'] }, { audience: 'other' }, { age: 200 }, { lifetime: 1800 }]) {
  assert.equal(await authentication(options), null);
}
const tampered = (await issue()).split('.');
tampered[2] = (tampered[2][0] === 'A' ? 'B' : 'A') + tampered[2].slice(1);
assert.equal(await verify('Bearer ' + tampered.join('.')), null);
const local = 'a'.repeat(64);
assert.equal(await verify('Bearer ' + local), null);
const legacy = await identityVerifier([{ tokenSha256: digest(local), role: 'operator' }], null);
assert.equal(legacy('Bearer ' + local).role, 'operator');
assert.throws(() => oidcConfig({ ...config, jwksURL: 'https://unrelated.test/jwks' }), /share an origin/);
console.log('Scoped access tokens require the configured issuer, audience, type, lifetime, signature and enrolled subject.');
