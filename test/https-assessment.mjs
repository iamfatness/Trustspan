import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import { after, before, test } from 'node:test';
import { connect, createSecureContext, TLSSocket } from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { assessHttps } from '../src/https-assessment.mjs';
import { authenticationAnchors, serverAuthentication } from '../src/https-authentication.mjs';

const run = promisify(execFile);

const root = mkdtempSync(join(tmpdir(), 'trustspan-https-auth-'));
after(() => rmSync(root, { recursive: true, force: true }));
const file = (id, ext = 'pem') => id + '.' + ext;
const read = id => readFileSync(join(root, file(id)));
const config = pathToFileURL(join(root, 'endpoints.json'));
const endpoint = (id, url, caFile = 'ec-root.pem', serverAuthenticationPolicy = 'rsa-denied') =>
  ({ id, url, caFile, policy: 'dual-compatible', serverAuthenticationPolicy });

before(() => {
  const openssl = (...args) => execFileSync('openssl', args, { cwd: root, stdio: ['ignore', 'ignore', 'pipe'] });
  function issue(id, algorithm, issuer, ca = false) {
    const ext = ca
      ? ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign']
      : ['basicConstraints=critical,CA:FALSE', 'subjectAltName=DNS:localhost', 'keyUsage=critical,digitalSignature',
          'extendedKeyUsage=serverAuth'];
    const keyOptions = {
      ec: ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'],
      rsa: ['-newkey', 'rsa:2048'],
      'rsa-pss': ['-newkey', 'rsa-pss', '-pkeyopt', 'rsa_keygen_bits:2048'],
    }[algorithm];
    const identity = ['-noenc', '-subj', '/CN=' + id, '-keyout', file(id, 'key')];
    if (!issuer) {
      openssl('req', '-x509', ...keyOptions, ...identity, '-days', '1', '-out', file(id),
        ...ext.flatMap(line => ['-addext', line]));
      return;
    }
    openssl('req', '-new', ...keyOptions, ...identity, '-out', file(id, 'csr'));
    writeFileSync(join(root, file(id, 'ext')), ext.join('\n'));
    openssl('x509', '-req', '-in', file(id, 'csr'), '-CA', file(issuer), '-CAkey', file(issuer, 'key'),
      '-CAcreateserial', '-extfile', file(id, 'ext'), '-days', '1', '-out', file(id));
  }

  issue('ec-root', 'ec', null, true);
  issue('rsa-root', 'rsa', null, true);
  issue('ec-issuer', 'ec', 'rsa-root', true);
  issue('ec-leaf', 'ec', 'ec-root');
  issue('pinned-leaf', 'ec');
  issue('rsa-leaf', 'rsa', 'ec-root');
  issue('mixed-leaf', 'ec', 'ec-issuer');
  issue('pss-leaf', 'rsa-pss', 'ec-root');
});

test('classifies certificate paths from in-memory trusted TLS handshakes', async () => {
  async function handshake(leaf, ca, issuer) {
    const wire = () => new Duplex({ read() {}, write(chunk, encoding, callback) {
      this.peer.push(chunk);
      callback();
    } });
    const left = wire();
    const right = wire();
    left.peer = right;
    right.peer = left;
    const settings = { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' };
    const server = new TLSSocket(right, { isServer: true, secureContext: createSecureContext({
      ...settings, key: readFileSync(join(root, file(leaf, 'key'))),
      cert: Buffer.concat([read(leaf), ...(issuer ? [read(issuer)] : [])]),
    }) });
    const client = connect({ ...settings, socket: left, servername: 'localhost', ca: read(ca) });
    try {
      await Promise.all([once(client, 'secureConnect', { signal: AbortSignal.timeout(5000) }),
        once(server, 'secure', { signal: AbortSignal.timeout(5000) })]);
      assert.equal(client.authorized, true);
      return serverAuthentication(client.getPeerCertificate(true), authenticationAnchors(read(ca)));
    } finally {
      client.destroy();
      server.destroy();
      left.destroy();
      right.destroy();
    }
  }

  const clean = await handshake('ec-leaf', 'ec-root');
  assert.equal(clean.status, 'no-rsa-observed');
  assert.deepEqual(clean.chain.map(cert => cert.role), ['leaf', 'anchor']);
  const pinned = await handshake('pinned-leaf', 'pinned-leaf');
  assert.equal(pinned.status, 'no-rsa-observed');
  assert.deepEqual(pinned.chain.map(cert => cert.role), ['leaf']);
  const rsa = await handshake('rsa-leaf', 'ec-root');
  assert.equal(rsa.status, 'rsa-observed');
  assert.deepEqual([rsa.chain[0].keyType, rsa.chain[0].rsaBits], ['rsa', 2048]);
  const pss = await handshake('pss-leaf', 'ec-root');
  assert.equal(pss.status, 'rsa-observed');
  assert.deepEqual([pss.chain[0].keyType, pss.chain[0].rsaBits], ['rsa-pss', 2048]);
  const mixed = await handshake('mixed-leaf', 'rsa-root', 'ec-issuer');
  assert.equal(mixed.complete, true);
  assert.deepEqual(mixed.chain.map(cert => [cert.role, cert.keyType]), [['leaf', 'ec'], ['issuer', 'ec'], ['anchor', 'rsa']]);
  assert.equal(mixed.chain[1].signatureOid, '1.2.840.113549.1.1.11');
  assert.equal(mixed.status, 'rsa-observed');

  const leaf = { raw: new X509Certificate(read('ec-leaf')).raw };
  const unrelated = { raw: new X509Certificate(read('rsa-root')).raw };
  const unanchored = serverAuthentication({ ...leaf, issuerCertificate: unrelated }, authenticationAnchors(read('rsa-root')));
  assert.equal(unanchored.status, 'unknown');
  assert.equal(unanchored.chain.length, 1);
});

test('enforces server authentication through the HTTPS assessment and CLI', async t => {
  function listen(id, issuer, ecdhCurve = 'X25519MLKEM768:X25519') {
    const server = createServer({
      key: readFileSync(join(root, file(id, 'key'))),
      cert: Buffer.concat([read(id), ...(issuer ? [read(issuer)] : [])]),
      minVersion: 'TLSv1.3', ecdhCurve,
    }, (req, res) => res.writeHead(200).end());
    server.listen(0);
    return once(server, 'listening').then(() => {
      t.after(() => new Promise(resolve => server.close(resolve)));
      return 'https://localhost:' + server.address().port + '/private-health?secret=query';
    });
  }
  const [clean, rsaLeaf, rsaChain, hybridOnly] = await Promise.all([
    listen('ec-leaf'), listen('rsa-leaf'), listen('mixed-leaf', 'ec-issuer'),
    listen('ec-leaf', undefined, 'X25519MLKEM768'),
  ]);

  const entries = [
    endpoint('clean', clean),
    endpoint('rsa-leaf', rsaLeaf),
    endpoint('rsa-anchor', rsaChain, 'rsa-root.pem'),
    endpoint('report-only', rsaChain, 'rsa-root.pem', 'report-only'),
    endpoint('wrong-trust', clean, 'rsa-root.pem'),
    { ...endpoint('legacy', rsaLeaf), serverAuthenticationPolicy: undefined },
    { ...endpoint('hybrid-only', hybridOnly), policy: 'hybrid-required' },
  ];
  const report = await assessHttps(entries, config);
  assert.equal(report.verdict, 'fail');
  assert.deepEqual(report.endpoints.map(row => row.verdict), ['pass', 'fail', 'fail', 'pass', 'fail', 'pass', 'pass']);
  for (const mode of ['hybrid', 'classical']) {
    const [known, leaf, anchor, observed, unknown, legacy] = report.endpoints.map(row => row[mode]);
    assert.equal(known.serverAuthentication.status, 'no-rsa-observed');
    assert.deepEqual(known.serverAuthentication.chain.map(cert => cert.role), ['leaf', 'anchor']);
    assert.equal(leaf.serverAuthentication.chain[0].rsaBits, 2048);
    assert.equal(leaf.serverAuthentication.status, 'rsa-observed');
    assert.deepEqual(anchor.serverAuthentication.chain.map(cert => [cert.role, cert.keyType, cert.rsaBits]),
      [['leaf', 'ec', null], ['issuer', 'ec', null], ['anchor', 'rsa', 2048]]);
    assert.equal(anchor.serverAuthentication.complete, true);
    assert.equal(observed.serverAuthentication.status, 'rsa-observed');
    assert.deepEqual(unknown.serverAuthentication, { status: 'unknown', complete: false, chain: [] });
    assert.equal(legacy.serverAuthentication, undefined);
  }
  assert.equal(report.endpoints.at(-1).classical.outcome, 'handshake-refused');
  assert.doesNotMatch(JSON.stringify(report), /private-health|secret=query|BEGIN CERTIFICATE|rsa-root\.pem/);

  await assert.rejects(assessHttps([{ ...endpoint('typo', clean), serverAuthenticationPolicy: 'rsa-deny' }], config),
    /Unknown server authentication policy/);

  const output = join(root, 'report.json');
  const cli = new URL('../src/assess.mjs', import.meta.url);
  writeFileSync(config, JSON.stringify({ endpoints: [endpoint('incident-gate', rsaLeaf)] }));
  await assert.rejects(run(process.execPath, [fileURLToPath(cli), '--config', fileURLToPath(config), '--output', output]),
    error => error.code === 1 && !error.stderr && JSON.parse(error.stdout).verdict === 'fail');
  assert.equal(JSON.parse(readFileSync(output)).endpoints[0].hybrid.serverAuthentication.chain[0].rsaBits, 2048);
});
