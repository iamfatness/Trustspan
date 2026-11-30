import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, sign, X509Certificate } from 'node:crypto';
import { digest } from './operator-evidence.mjs';
import { requireShape, sha256 } from './release-state.mjs';

const noncePattern = /^[A-Za-z0-9_-]{8,1024}$/;
const problemPrefix = 'urn:ietf:params:acme:error:';
const reasons = new Map([['KEY_COMPROMISE', 1], ['SUPERSEDED', 4], ['CESSATION_OF_OPERATION', 5]]);

function acmeUrl(value, origin) {
  assert.ok(typeof value === 'string' && value.length <= 512, 'Enter an exact ACME URL');
  const url = new URL(value);
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash && url.pathname !== '/' &&
    (!origin || origin === url.origin), 'Use HTTPS ACME URLs on the enrolled origin');
  return url;
}

export function acmeAccount(input, allowed) {
  requireShape(input, ['directory', 'account', 'keySha256']);
  const directory = acmeUrl(input.directory);
  assert.ok(allowed.has(directory.origin), 'Enroll an allowed ACME issuer origin');
  const account = acmeUrl(input.account, directory.origin);
  assert.notEqual(account.href, directory.href, 'Use the existing ACME account URL');
  assert.match(input.keySha256, sha256);
  return { directory: directory.href, account: account.href, keySha256: input.keySha256 };
}

async function readAcmeJson(response) {
  assert.ok(response.body, 'ACME returned an empty JSON response');
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    assert.ok(size <= 32 * 1024, 'ACME response exceeds the size limit');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function revocationJws(account, key, url, nonce, certificate, reason) {
  const ec = key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1';
  const rsa = key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048;
  assert.ok(ec || rsa, 'Use an ES256 or RS256 ACME account key');
  const protectedPart = Buffer.from(JSON.stringify({ alg: ec ? 'ES256' : 'RS256', kid: account, nonce, url })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ certificate: certificate.raw.toString('base64url'), reason })).toString('base64url');
  const signature = sign('sha256', Buffer.from(protectedPart + '.' + payload), ec ? { key, dsaEncoding: 'ieee-p1363' } : key);
  return { protected: protectedPart, payload, signature: signature.toString('base64url') };
}

export async function revokeAcmeLeaf(config, accountKey, leafPem, fingerprint, reason, allowed, fetcher = fetch) {
  const account = acmeAccount(config, allowed);
  const privateKey = createPrivateKey(accountKey);
  assert.equal(digest(createPublicKey(privateKey).export({ type: 'spki', format: 'der' })), account.keySha256,
    'Use the pinned ACME account key');
  const leaf = new X509Certificate(leafPem);
  assert.ok(!leaf.ca && digest(leaf.raw) === fingerprint, 'Use the exact approved predecessor leaf');
  assert.ok(reasons.has(reason), 'Choose an end-entity revocation reason');
  const origin = new URL(account.directory).origin;
  const signal = AbortSignal.timeout(20_000);
  const directory = await fetcher(new URL(account.directory), { redirect: 'error', signal, headers: { accept: 'application/json' } });
  assert.equal(directory.status, 200, 'ACME directory is unavailable');
  const advertised = await readAcmeJson(directory);
  const nonceUrl = acmeUrl(advertised.newNonce, origin);
  const revokeUrl = acmeUrl(advertised.revokeCert, origin);
  for (let attempt = 0; attempt < 2; attempt++) {
    const challenge = await fetcher(nonceUrl, { method: 'HEAD', redirect: 'error', signal, cache: 'no-store' });
    assert.ok(challenge.ok, 'ACME nonce endpoint is unavailable');
    const nonce = challenge.headers.get('replay-nonce');
    assert.match(nonce ?? '', noncePattern, 'ACME did not supply a valid nonce');
    const envelope = revocationJws(account.account, privateKey, revokeUrl.href, nonce, leaf, reasons.get(reason));
    const result = await fetcher(revokeUrl, { method: 'POST', redirect: 'error', signal,
      headers: { 'content-type': 'application/jose+json', accept: 'application/problem+json' }, body: JSON.stringify(envelope) });
    if (result.status === 200) {
      await result.body?.cancel();
      return { status: 'accepted' };
    }
    const problem = await readAcmeJson(result);
    const type = typeof problem?.type === 'string' && problem.type.startsWith(problemPrefix) ? problem.type.slice(problemPrefix.length) : '';
    if (result.status >= 400 && result.status < 500) {
      if (type === 'badNonce' && attempt === 0) continue;
      if (type === 'alreadyRevoked') return { status: 'already-revoked' };
      if (['badRevocationReason', 'unauthorized', 'malformed'].includes(type)) {
        throw Object.assign(new Error('ACME rejected the approved request'), { code: 'ACME_REJECTED' });
      }
    }
    throw new Error('ACME revocation acknowledgement is unconfirmed');
  }
}
