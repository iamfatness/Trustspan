import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { writeEvidence } from './evidence.mjs';
import { digest } from './operator-evidence.mjs';
import { openSslVerifier } from './openssl.mjs';
import { command } from './process.mjs';

const publicFiles = ['payment.xml', 'payment.der', 'issuer.pem', 'signer.pem', 'wrong.pem'];
const manifestName = 'manifest.json';
const fixture = new URL('../fixtures/payment.xml', import.meta.url);
const kind = 'pkcs11-command-contract';
const signatureOid = '2.16.840.1.101.3.4.3.18';

function manifestFor(directory, sourceCommit, capturedAt) {
  assert.match(sourceCommit, /^[a-f0-9]{40}$/, 'Supply the exact fixture source commit');
  return { schemaVersion: 1, kind, evidenceClass: 'fixture', signer: 'pkcs11-command-double', sourceCommit, capturedAt,
    files: Object.fromEntries(publicFiles.map(file => [file, digest(readFileSync(join(directory, file)))])) };
}

function verify(directory, sourceCommit) {
  const manifestBytes = readFileSync(join(directory, manifestName));
  const manifest = JSON.parse(manifestBytes);
  const time = Date.parse(manifest.capturedAt);
  assert.ok(Number.isFinite(time) && new Date(time).toISOString() === manifest.capturedAt && time <= Date.now(),
    'Expected a recorded fixture time at or before verification');
  assert.deepEqual(manifest, manifestFor(directory, sourceCommit, manifest.capturedAt), 'Fixture manifest or file digests differ');
  const controls = verifyPkcs11Payment(directory, readFileSync(fixture), time);
  return { evidenceClass: manifest.evidenceClass, sourceCommit, capturedAt: manifest.capturedAt,
    manifestSha256: digest(manifestBytes), ...controls };
}

export function verifyPkcs11Payment(directory, original, time) {
  const payment = join(directory, 'payment.xml');
  assert.deepEqual(readFileSync(payment), original, 'Payment differs from the expected synthetic order');
  const changed = original.toString('utf8').replace('>42.00<', '>43.00<');
  assert.notEqual(changed, original.toString('utf8'), 'Fixture amount marker is missing');
  const cms = join(directory, 'payment.der');
  const openssl = process.env.TRUSTSPAN_OPENSSL ?? 'openssl';
  const { stdout } = command(openssl, ['cms', '-cmsout', '-inform', 'DER', '-in', cms, '-print']);
  assert.match(stdout, /eContent:\s*<ABSENT>/, 'Expected a detached CMS signature');
  const algorithms = [...stdout.matchAll(/signatureAlgorithm:\s*algorithm:.*?\(([\d.]+)\)/g)];
  assert.deepEqual(algorithms.map(([, oid]) => oid), [signatureOid], 'Expected exactly one ML-DSA-65 CMS signer');

  const workspace = mkdtempSync(join(tmpdir(), 'trustspan-pkcs11-replay-'));
  try {
    const changedPayment = join(workspace, 'changed-payment.xml');
    writeFileSync(changedPayment, changed);
    const verifier = openSslVerifier(openssl, workspace, join(directory, 'issuer.pem'), join(directory, 'signer.pem'));
    const cutoff = { at: Math.floor(time / 1000) };
    assert.ok(verifier.verify(payment, cms, undefined, cutoff), 'Original detached payment did not verify');
    assert.ok(!verifier.verify(changedPayment, cms, undefined, cutoff), 'Changed payment unexpectedly verified');
    assert.ok(!verifier.verify(payment, cms, join(directory, 'wrong.pem'), cutoff),
      'Certificate for a different key unexpectedly verified the payment');
    return { signatureAlgorithm: 'ML-DSA-65',
      original: 'verified', changedPayment: 'rejected', otherCertificate: 'rejected' };
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [mode, input, revision, output, ...extra] = process.argv.slice(2);
    assert.ok(input && revision && !extra.length && ((mode === 'capture' && output) || (mode === 'verify' && !output)),
      'Usage: node src/pkcs11-fixture-evidence.mjs capture public-fixture-files source-commit output-dir\n' +
      '       node src/pkcs11-fixture-evidence.mjs verify evidence-dir source-commit');
    if (mode === 'capture') {
      const manifest = manifestFor(input, revision, new Date().toISOString());
      mkdirSync(output, { recursive: true });
      for (const file of publicFiles) copyFileSync(join(input, file), join(output, file));
      writeEvidence(join(output, manifestName), JSON.stringify(manifest, null, 2) + '\n');
    }
    console.log(JSON.stringify(verify(output ?? input, revision)));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
