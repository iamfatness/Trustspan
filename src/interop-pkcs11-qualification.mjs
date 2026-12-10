import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { canonicalJSON, digest, nonce, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verifyPkcs11Payment } from './pkcs11-fixture-evidence.mjs';
import { requireShape, sha256 } from './release-state.mjs';

const kind = 'pkcs11-module-qualification';
const certificateNames = ['issuer', 'signer', 'wrong'];
const identityFields = ['moduleSha256', 'toolSha256', 'tokenLabelSha256', 'tokenSerialSha256', 'keyIdSha256'];
const classes = ['fixture', 'owned-staging', 'live-customer'];
const requiredAccess = ['sensitive', 'always sensitive', 'never extractable', 'local'];
const template = new URL('../fixtures/payment.xml', import.meta.url);
const isoTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(Date.parse(value)).toISOString() === value;
const readJson = file => JSON.parse(readFileSync(file, 'utf8'));

function required(name) {
  const value = process.env[name];
  assert.ok(value?.trim(), 'Missing ' + name);
  return value;
}

function provider() {
  const toolPath = required('TRUSTSPAN_PKCS11_TOOL');
  assert.ok(isAbsolute(toolPath), 'Use the absolute path of the selected PKCS #11 tool');
  const tool = realpathSync(toolPath);
  const module = realpathSync(required('TRUSTSPAN_PKCS11_MODULE'));
  const token = required('TRUSTSPAN_PKCS11_TOKEN');
  const serial = required('TRUSTSPAN_PKCS11_TOKEN_SERIAL');
  const keyId = required('TRUSTSPAN_PKCS11_KEY_ID').toLowerCase();
  assert.match(keyId, /^(?:[a-f0-9]{2}){1,64}$/, 'Invalid PKCS #11 key ID');
  return { tool, module, token, serial, keyId, identity: {
    moduleSha256: digest(readFileSync(module)), toolSha256: digest(readFileSync(tool)),
    tokenLabelSha256: digest(token), tokenSerialSha256: digest(serial), keyIdSha256: digest(keyId),
  } };
}

function certificates(values) {
  requireShape(values, certificateNames);
  const certs = Object.fromEntries(certificateNames.map(name => [name, new X509Certificate(values[name])]));
  const { issuer, signer, wrong } = certs;
  assert.ok(issuer.ca && !signer.ca && !wrong.ca, 'Enroll a pilot CA and two leaf certificates');
  assert.ok([signer, wrong].every(leaf => leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey)),
    'The pilot CA must directly issue both test certificates');
  assert.ok(!signer.publicKey.equals(wrong.publicKey), 'The negative control requires a different public key');
  return { pem: Object.fromEntries(certificateNames.map(name => [name, certs[name].toString()])),
    digests: Object.fromEntries(certificateNames.map(name => [name, digest(certs[name].raw)])) };
}

function readCertificates(paths) {
  return certificates(Object.fromEntries(certificateNames.map((name, index) => [name, readFileSync(paths[index])])));
}

function validateEnrollment(expected) {
  requireShape(expected, ['schemaVersion', 'evidenceClass', 'sourceCommit', 'issuedAt', 'challenge', 'identity', 'certificates']);
  assert.equal(expected.schemaVersion, 1);
  assert.ok(classes.includes(expected.evidenceClass), 'Choose fixture, owned-staging, or live-customer evidence');
  assert.match(expected.sourceCommit, /^[a-f0-9]{40}$/, 'Supply the exact source commit');
  assert.match(expected.challenge, /^[a-f0-9]{32}$/, 'Use a fresh qualification challenge');
  assert.ok(isoTime(expected.issuedAt) && Date.parse(expected.issuedAt) <= Date.now(), 'Invalid enrollment time');
  requireShape(expected.identity, identityFields);
  requireShape(expected.certificates, certificateNames);
  for (const value of [...Object.values(expected.identity), ...Object.values(expected.certificates)]) assert.match(value, sha256);
}

function probeCommand(executable, args, env, message) {
  const result = spawnSync(executable, args, { encoding: 'utf8', timeout: 45_000, maxBuffer: 512 * 1024, windowsHide: true, env });
  assert.ok(!result.error && result.status === 0, message);
  // Provider output can include token details and diagnostics. Only return it to the local parser.
  return result.stdout;
}

function tokenUri(output) {
  const match = output.match(/^\s*uri\s*:\s*pkcs11:([^\r\n]+)$/m);
  if (!match) return null;
  const attributes = match[1].trim().split(';');
  const value = name => {
    const fields = attributes.filter(field => field.startsWith(name + '='));
    return fields.length === 1 ? decodeURIComponent(fields[0].slice(name.length + 1)) : null;
  };
  return { token: value('token'), serial: value('serial') };
}

function inspectSigner({ tool, module, token, serial, keyId }, evidenceClass) {
  const execute = (args, message) => probeCommand(tool, ['--module', module, ...args], process.env, message);
  const slots = execute(['--list-token-slots'], 'Could not list PKCS #11 tokens');
  const matches = slots.split(/\r?\n(?=Slot \d)/).filter(slot => tokenUri(slot)?.token === token);
  assert.equal(matches.length, 1, 'The enrolled token label must select one visible token');
  assert.equal(tokenUri(matches[0]).serial, serial, 'Visible token does not match the enrolled serial');
  const hardwareVersion = matches[0].match(/^\s*hardware version\s*:\s*(\d+\.\d+)\s*$/m)?.[1];
  const firmwareVersion = matches[0].match(/^\s*firmware version\s*:\s*(\d+\.\d+)\s*$/m)?.[1];
  assert.ok(hardwareVersion && firmwareVersion, 'The selected token did not report hardware and firmware versions');
  const mechanisms = execute(['--token-label', token, '--list-mechanisms'], 'Could not list the selected token mechanisms');
  const supported = mechanisms.split(/\r?\n/).map(line => line.trim().split(/,\s*/)).filter(([mechanism]) => mechanism === 'ML-DSA');
  assert.ok(supported.length === 1 && supported[0].includes('sign'), 'The selected token must expose CKM_ML_DSA signing');
  const hardwareReported = supported[0].includes('hw');
  if (evidenceClass !== 'fixture') assert.ok(hardwareReported, 'The selected token did not report hardware ML-DSA signing');
  const objects = execute(['--token-label', token, '--id', keyId, '--type', 'privkey', '--login', '--pin',
    'env:TRUSTSPAN_PKCS11_PIN', '--list-objects'], 'Could not inspect the enrolled PKCS #11 private key');
  const keys = [...objects.matchAll(/^Private Key Object; ([^\r\n]+)$/gm)];
  assert.ok(keys.length === 1 && keys[0][1].trim() === 'ML-DSA-65', 'The enrolled key ID must select one ML-DSA-65 private key');
  assert.deepEqual(tokenUri(objects), { token, serial }, 'Private key listing belongs to another token');
  const selectedId = objects.match(/^\s*ID:\s*([a-f0-9:]+)\s*$/im)?.[1]?.replaceAll(':', '').toLowerCase();
  assert.equal(selectedId, keyId, 'Private key listing differs from the enrolled key ID');
  const usage = objects.match(/^\s*Usage:\s*([^\r\n]+)$/m)?.[1]?.trim().split(/,\s*/) ?? [];
  const access = objects.match(/^\s*Access:\s*([^\r\n]+)$/m)?.[1]?.trim().split(/,\s*/) ?? [];
  assert.ok(usage.includes('sign') && requiredAccess.every(flag => access.includes(flag)) && !access.includes('extractable'),
    'The token must report a local, sensitive, never-extractable signing key');
  return { hardwareVersion, firmwareVersion, hardwareReported, mechanism: 'CKM_ML_DSA', keyType: 'ML-DSA-65',
    sensitive: true, alwaysSensitive: true, neverExtractable: true, local: true };
}

function paymentFor(expected) {
  const source = readFileSync(template, 'utf8');
  assert.equal(source.split('TRUSTSPAN-LAB-0001').length, 3, 'Missing synthetic payment identifiers');
  return Buffer.from(source.replaceAll('TRUSTSPAN-LAB-0001', 'TS-' + expected.challenge));
}

function writeInputs(directory, payment, pem) {
  writeFileSync(join(directory, 'payment.xml'), payment);
  for (const name of certificateNames) writeFileSync(join(directory, name + '.pem'), pem[name]);
}

function replay(document, expected, operator, sourceCommit) {
  validateEnrollment(expected);
  assert.equal(expected.sourceCommit, sourceCommit, 'Enrollment targets a different source commit');
  assert.equal(operator.asymmetricKeyType, 'ed25519', 'Use a trusted Ed25519 operator key');
  const { payload, signer } = openSignedEnvelope(document, kind, [operator]);
  requireShape(payload, ['schemaVersion', 'kind', 'enrollmentSha256', 'startedAt', 'capturedAt',
    'identity', 'observation', 'signingMs', 'paymentSha256', 'cms', 'certificates']);
  assert.equal(payload.enrollmentSha256, digest(canonicalJSON(expected)), 'Qualification differs from the independent enrollment');
  assert.deepEqual(payload.identity, expected.identity, 'Qualification used a different module, tool, or signing key');
  assert.ok([payload.startedAt, payload.capturedAt].every(isoTime) && expected.issuedAt <= payload.startedAt &&
    payload.startedAt <= payload.capturedAt && Date.parse(payload.capturedAt) <= Date.now(), 'Invalid qualification capture window');
  assert.ok(Number.isSafeInteger(payload.signingMs) && payload.signingMs >= 0, 'Invalid signing duration');
  const { observation } = payload;
  requireShape(observation, ['hardwareVersion', 'firmwareVersion', 'hardwareReported', 'mechanism', 'keyType',
    'sensitive', 'alwaysSensitive', 'neverExtractable', 'local']);
  for (const field of ['hardwareVersion', 'firmwareVersion']) assert.match(observation[field], /^\d+\.\d+$/);
  assert.equal(typeof observation.hardwareReported, 'boolean');
  if (expected.evidenceClass !== 'fixture') assert.equal(observation.hardwareReported, true, 'Hardware signing was not reported');
  assert.equal(observation.mechanism, 'CKM_ML_DSA');
  assert.equal(observation.keyType, 'ML-DSA-65');
  for (const field of ['sensitive', 'alwaysSensitive', 'neverExtractable', 'local']) assert.equal(observation[field], true);
  const { pem, digests } = certificates(payload.certificates);
  assert.deepEqual(digests, expected.certificates, 'Qualification certificates differ from the independent enrollment');
  const payment = paymentFor(expected);
  assert.equal(payload.paymentSha256, digest(payment), 'Qualification used a different synthetic order');
  const cms = Buffer.from(payload.cms, 'base64url');
  assert.ok(cms.length > 0 && cms.toString('base64url') === payload.cms, 'Expected detached CMS bytes');
  const workspace = mkdtempSync(join(tmpdir(), 'trustspan-pkcs11-review-'));
  try {
    writeInputs(workspace, payment, pem);
    writeFileSync(join(workspace, 'payment.der'), cms);
    const controls = verifyPkcs11Payment(workspace, payment, Date.parse(payload.capturedAt));
    return { evidenceClass: expected.evidenceClass, sourceCommit, capturedAt: payload.capturedAt, operator: signer,
      enrollmentSha256: payload.enrollmentSha256, paymentSha256: payload.paymentSha256, cmsSha256: digest(cms),
      moduleObservation: observation, signingMs: payload.signingMs, ...controls };
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

function capture(expected, certificatePaths, privateKeyPath, output) {
  validateEnrollment(expected);
  required('TRUSTSPAN_PKCS11_PIN');
  const classpath = required('TRUSTSPAN_PKCS11_JAVA_CLASSPATH');
  const config = provider();
  assert.deepEqual(config.identity, expected.identity, 'Local module, tool, or signing key differs from the enrollment');
  const { pem, digests } = readCertificates(certificatePaths);
  assert.deepEqual(digests, expected.certificates, 'Local certificates differ from the enrollment');
  const privateKey = readFileSync(privateKeyPath, 'utf8');
  const operator = createPublicKey(createPrivateKey(privateKey));
  assert.equal(operator.asymmetricKeyType, 'ed25519', 'Use an Ed25519 operator key');
  const workspace = mkdtempSync(join(tmpdir(), 'trustspan-pkcs11-capture-'));
  try {
    const startedAt = new Date().toISOString();
    const observation = inspectSigner(config, expected.evidenceClass);
    const payment = paymentFor(expected);
    writeInputs(workspace, payment, pem);
    const cmsPath = join(workspace, 'payment.der');
    const started = performance.now();
    probeCommand('java', ['-cp', classpath, 'Peer', 'sign-pkcs11', join(workspace, 'payment.xml'), join(workspace, 'signer.pem'), cmsPath],
      { ...process.env, TRUSTSPAN_PKCS11_MODULE: config.module, TRUSTSPAN_PKCS11_TOOL: config.tool }, 'PKCS #11 payment signing failed');
    const signingMs = Math.round(performance.now() - started);
    assert.deepEqual(inspectSigner(config, expected.evidenceClass), observation, 'The selected token changed during signing');
    assert.deepEqual(provider().identity, config.identity, 'The selected module changed during signing');
    const document = seal({ schemaVersion: 1, kind, enrollmentSha256: digest(canonicalJSON(expected)), startedAt,
      capturedAt: new Date().toISOString(), identity: config.identity, observation, signingMs, paymentSha256: digest(payment),
      cms: readFileSync(cmsPath).toString('base64url'), certificates: pem }, privateKey);
    const result = replay(document, expected, operator, expected.sourceCommit);
    writeFileSync(output, JSON.stringify(document) + '\n', { flag: 'wx' });
    return result;
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

try {
  const [mode, ...args] = process.argv.slice(2);
  let result;
  if (mode === 'prepare' && args.length === 5) {
    const [evidenceClass, sourceCommit, ...certificatePaths] = args;
    result = { schemaVersion: 1, evidenceClass, sourceCommit, issuedAt: new Date().toISOString(), challenge: nonce(),
      identity: provider().identity, certificates: readCertificates(certificatePaths).digests };
    validateEnrollment(result);
  } else if (mode === 'capture' && args.length === 6) {
    const [enrollment, issuer, signer, wrong, privateKey, output] = args;
    result = capture(readJson(enrollment), [issuer, signer, wrong], privateKey, output);
  } else if (mode === 'verify' && args.length === 4) {
    const [evidence, enrollment, operator, revision] = args;
    result = replay(readJson(evidence), readJson(enrollment), createPublicKey(readFileSync(operator)), revision);
  } else {
    throw new Error('Usage: node src/interop-pkcs11-qualification.mjs prepare evidence-class source-commit issuer.pem signer.pem wrong.pem\n' +
      '       node src/interop-pkcs11-qualification.mjs capture enrollment.json issuer.pem signer.pem wrong.pem operator-private.pem output.json\n' +
      '       node src/interop-pkcs11-qualification.mjs verify output.json enrollment.json operator-public.pem source-commit');
  }
  console.log(JSON.stringify(result));
} catch (error) {
  console.error(error.message.split('\n')[0]);
  process.exitCode = 2;
}
