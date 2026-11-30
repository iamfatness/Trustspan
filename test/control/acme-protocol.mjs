import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest } from '../../src/operator-evidence.mjs';
import { acmeInventoryPolicy, readAcmeLeaf, readEnrolledAcmeLeaf, revokeAcmeLeaf } from '../../src/trust-acme.mjs';

const root = mkdtempSync(join(tmpdir(), 'trustspan-acme-protocol-'));
try {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-days', '1', '-subj', '/CN=checkout.example.com', '-addext', 'basicConstraints=critical,CA:false',
    '-keyout', join(root, 'leaf.key'), '-out', join(root, 'leaf.pem')], { stdio: 'ignore' });
  const pem = readFileSync(join(root, 'leaf.pem'), 'utf8');
  const leaf = new X509Certificate(pem);
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const fingerprint = digest(leaf.raw);
  const key = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const origin = 'https://acme.example.com';
  const config = { directory: origin + '/directory', account: origin + '/acct/42', keySha256: digest(publicKey.export({ type: 'spki', format: 'der' })) };
  const allowed = new Set([origin]);
  let nonceReads = 0;
  let posts = 0;
  let mode = 'reject-first-nonce';
  const fetcher = async (url, options) => {
    assert.equal(url.origin, origin);
    assert.equal(options.redirect, 'error');
    if (url.pathname === '/directory') return Response.json({ newNonce: origin + '/nonce',
      revokeCert: mode === 'different-origin' ? 'https://elsewhere.example/revoke' : origin + '/revoke' });
    if (url.pathname === '/nonce') {
      assert.equal(options.method, 'HEAD');
      return new Response(null, { status: 204, headers: { 'replay-nonce': 'fixture-' + ++nonceReads } });
    }
    assert.ok(['/revoke', '/certificate/42'].includes(url.pathname));
    assert.equal(options.headers['content-type'], 'application/jose+json');
    const document = JSON.parse(options.body);
    const decode = value => JSON.parse(Buffer.from(value, 'base64url'));
    assert.deepEqual(decode(document.protected), { alg: 'ES256', kid: config.account, url: url.href, nonce: 'fixture-' + nonceReads });
    assert.ok(verify('sha256', Buffer.from(document.protected + '.' + document.payload), { key: publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(document.signature, 'base64url')));
    if (url.pathname === '/certificate/42') {
      assert.equal(document.payload, '');
      assert.equal(options.headers.accept, 'application/pem-certificate-chain');
      return new Response(pem);
    }
    assert.deepEqual(decode(document.payload), { certificate: leaf.raw.toString('base64url'), reason: 1 });
    posts++;
    if (mode === 'reject-first-nonce' && posts === 1) return Response.json({ type: 'urn:ietf:params:acme:error:badNonce' }, { status: 400 });
    if (mode === 'already-revoked') return Response.json({ type: 'urn:ietf:params:acme:error:alreadyRevoked' }, { status: 400 });
    if (mode === 'uncertain') throw new Error('Fixture loses receipt after the write');
    return new Response(null, { status: 200 });
  };
  const revoke = (input = config, value = fingerprint) => revokeAcmeLeaf(input, key, pem, value, 'KEY_COMPROMISE', allowed, fetcher);
  await assert.rejects(revoke(config, '0'.repeat(64)), /exact approved predecessor/);
  await assert.rejects(revoke({ ...config, keySha256: '0'.repeat(64) }), /pinned ACME account key/);
  assert.deepEqual(await revoke(), { status: 'accepted' });
  assert.equal(posts, 2, 'A nonce error earns one fresh, signed attempt');
  mode = 'already-revoked';
  assert.deepEqual(await revoke(), { status: 'already-revoked' });
  mode = 'uncertain';
  await assert.rejects(revoke(), /loses receipt/);
  assert.equal(posts, 4, 'An uncertain write is sent once');
  mode = 'different-origin';
  await assert.rejects(revoke(), /enrolled origin/);
  assert.equal(posts, 4);
  const certificate = await readAcmeLeaf(config, key, origin + '/certificate/42', allowed, fetcher);
  assert.equal(digest(certificate.raw), fingerprint);
  await assert.rejects(readAcmeLeaf(config, key, 'https://elsewhere.example/certificate/42', allowed, fetcher), /enrolled origin/);
  const inventory = { ...config, certificateUrls: [origin + '/certificate/42'] };
  assert.deepEqual(acmeInventoryPolicy(inventory, allowed), inventory);
  assert.equal(digest((await readEnrolledAcmeLeaf(inventory, key, inventory.certificateUrls[0], allowed, fetcher)).raw), fingerprint);
  assert.throws(() => readEnrolledAcmeLeaf(inventory, key, origin + '/certificate/43', allowed, fetcher), /enrolled in the ACME source/);
  console.log('Verified signed ACME protocol requests, nonce retry, enrolled origin, and no replay after an ambiguous submission.');
} finally {
  rmSync(root, { recursive: true, force: true });
}
