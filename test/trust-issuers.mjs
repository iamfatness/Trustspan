import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readIssuer } from '../src/trust-issuers.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-issuer-'));
try {
  const cert = join(dir, 'certificate.pem');
  const key = join(dir, 'certificate.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-days', '30', '-subj', '/CN=checkout.fixture', '-addext', 'subjectAltName=DNS:checkout.fixture', '-out', cert, '-keyout', key],
  { stdio: 'ignore' });
  const pem = readFileSync(cert, 'utf8');
  const fingerprint = new X509Certificate(pem).fingerprint256.replaceAll(':', '').toLowerCase();
  const source = { origin: 'https://www.digicert.com', scope: '8', kind: 'digicert' };
  const seen = [];
  const order = (id, status, extras = {}) => ({ id, container: { id: 8 }, status, certificate: { id: id + 1000 }, ...extras });
  const fetcher = async (url, options) => {
    assert.equal(url.origin, source.origin);
    assert.equal(options.headers['x-dc-devkey'], 'read-only-fixture');
    assert.equal(options.redirect, 'error');
    seen.push(url);
    if (url.pathname.endsWith('/order/certificate')) {
      assert.equal(url.searchParams.get('filters[container_id]'), '8');
      const offset = Number(url.searchParams.get('offset'));
      const orders = offset ? [order(101, 'revoked')] : [order(1, 'issued', { is_renewed: true }),
        order(2, 'expired'), ...Array.from({ length: 98 }, (_, index) => order(index + 3, 'pending'))];
      return Response.json({ orders, page: { total: 101 } });
    }
    assert.match(url.pathname, /\/certificate\/(1001|1002|1101)\/download\/format\/pem_nointermediate$/);
    if (url.pathname.includes('/1002/')) return new Response(null, { status: 404 });
    return new Response(pem);
  };
  const inventory = await readIssuer(source, 'read-only-fixture', fetcher);
  assert.deepEqual(seen.filter(url => url.pathname.endsWith('/order/certificate')).map(url => url.searchParams.get('offset')), ['0', '100']);
  assert.deepEqual(inventory.certificates.map(item => [item.fingerprint, item.providerStatus]), [[fingerprint, 'issued'], [fingerprint, 'revoked']]);
  assert.equal(inventory.certificates[0].renewed, true);
  assert.equal(inventory.certificates[1].reason, null, 'A revocation alone does not establish compromise');
  assert.equal(inventory.complete, false);
  assert.equal(inventory.skipped, 1);
  await assert.rejects(() => readIssuer(source, 'read-only-fixture', async () =>
    Response.json({ orders: [order(9, 'issued', { container: { id: 7 } })], page: { total: 1 } })), /outside the selected division/);
  console.log('DigiCert import verified scoped pagination, certificate fingerprints, renewal, revocation, and partial coverage.');
} finally {
  rmSync(dir, { force: true, recursive: true });
}
