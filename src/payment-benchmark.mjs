import assert from 'node:assert/strict';
import { cpus, release } from 'node:os';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { openSslVerifier } from './openssl.mjs';
import { command } from './process.mjs';
import { freshnessPolicy } from './payment-policy.mjs';
import { GROUP, memoryPaymentProbe, paymentFrame } from './tls.mjs';

function classicalSigner(openssl, workspace) {
  const root = join(workspace, 'classical-root.pem');
  const rootKey = join(workspace, 'classical-root-key.pem');
  const cert = join(workspace, 'classical-signer.pem');
  const key = join(workspace, 'classical-signer-key.pem');
  const request = join(workspace, 'classical.csr');
  const extensions = join(workspace, 'classical.cnf');

  command(openssl, ['req', '-x509', '-newkey', 'rsa:3072', '-noenc', '-days', '2',
    '-subj', '/CN=Trustspan Classical Lab Root', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', rootKey, '-out', root]);
  command(openssl, ['req', '-new', '-newkey', 'rsa:3072', '-noenc', '-subj', '/CN=LAB-BANK-A',
    '-keyout', key, '-out', request]);
  writeFileSync(extensions, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n');
  command(openssl, ['x509', '-req', '-in', request, '-CA', root, '-CAkey', rootKey,
    '-set_serial', '1', '-days', '1', '-extfile', extensions, '-out', cert]);

  return {
    root, cert,
    sign(output, input) {
      command(openssl, ['cms', '-sign', '-binary', '-md', 'sha512', '-in', input, '-signer', cert,
        '-inkey', key, '-keyopt', 'rsa_padding_mode:pss', '-keyopt', 'rsa_pss_saltlen:digest',
        '-outform', 'DER', '-out', output]);
    },
  };
}

function latency(values) {
  if (!values.length) return null;
  const ordered = [...values].sort((a, b) => a - b);
  const at = p => ordered[Math.ceil(p * ordered.length) - 1];
  return { p50Ms: at(0.5), p95Ms: at(0.95), p99Ms: at(0.99) };
}

function setUpArm(openssl, workspace, transport, template, suite) {
  const ledger = join(workspace, suite.name + '-ledger');
  const payloadPath = join(workspace, suite.name + '-payment.xml');
  const cmsPath = join(workspace, suite.name + '-payment.der');
  mkdirSync(ledger);
  const verifier = openSslVerifier(openssl, workspace, suite.signer.root, suite.signer.cert);
  const deliver = memoryPaymentProbe({
    ...transport, group: suite.group, codePoint: suite.codePoint, verifier,
    policy: { allowedSigners: [suite.signer.cert], ledger, receivedAtMs: freshnessPolicy.fixtureReceivedAtMs },
  });

  return async (number, inspectCms = false) => {
    const started = performance.now();
    const id = 'TRUSTSPAN-BENCH-' + String(number).padStart(6, '0');
    const payload = Buffer.from(template.replaceAll('TRUSTSPAN-LAB-0001', id));
    writeFileSync(payloadPath, payload);
    suite.signer.sign(cmsPath, payloadPath);
    const cms = readFileSync(cmsPath);
    const frame = paymentFrame(payload, cms);
    const payloadAndSigningMs = performance.now() - started;
    if (inspectCms) {
      const { stdout } = command(openssl, ['cms', '-cmsout', '-inform', 'DER', '-in', cmsPath, '-print']);
      const signatureAlgorithm = /signatureAlgorithm:\s*algorithm:.*?\(([\d.]+)\)/.exec(stdout)?.[1];
      assert.equal(signatureAlgorithm, suite.signatureOid, 'Unexpected CMS signature algorithm');
    }
    const receipt = await deliver(frame);
    assert.equal(receipt.verdict, 0, 'Expected the receiver to accept the signed benchmark payment');
    return { payloadAndSigningMs, handshakeMs: receipt.handshakeMs,
      verificationAndReceiptMs: receipt.verificationAndReceiptMs, fullPaymentMs: performance.now() - started,
      payloadBytes: payload.length, cmsBytes: cms.length, frameBytes: frame.length,
      transportBytes: receipt.wireBytes.clientToServer + receipt.wireBytes.serverToClient };
  };
}

export async function benchmarkPayments({ openssl, workspace, stack, fixture, samples, warmup }) {
  const template = fixture.toString('utf8');
  assert.ok(template.includes('TRUSTSPAN-LAB-0001'), 'Fixture payment ID marker is missing');
  const transport = { cert: readFileSync(stack.transportCert), key: readFileSync(stack.transportKey) };
  const suites = [
    { name: 'classical', group: 'X25519', codePoint: 29, signature: 'RSA-3072-PSS-SHA512',
      signatureOid: '1.2.840.113549.1.1.10', signer: classicalSigner(openssl, workspace) },
    { name: 'hybrid', group: GROUP, codePoint: 4588, signature: 'ML-DSA-65',
      signatureOid: '2.16.840.1.101.3.4.3.18',
      signer: { root: stack.root, cert: stack.credentials.current.cert,
        sign: (output, input) => stack.sign(output, stack.credentials.current, input) } },
  ];
  const arms = suites.map(suite => ({
    suite, run: setUpArm(openssl, workspace, transport, template, suite), results: [],
    elapsedMs: 0, cpu: { user: 0, system: 0 }, errors: 0, firstError: null,
  }));

  for (let i = 0; i < warmup + samples; i++) {
    // Alternate order to reduce bias from warm-up and changing host load.
    for (const arm of i % 2 === 0 ? arms : [...arms].reverse()) {
      if (i < warmup) {
        await arm.run(i, i === 0);
        continue;
      }
      const cpuStart = process.cpuUsage();
      const started = performance.now();
      try {
        arm.results.push(await arm.run(i));
      } catch (error) {
        arm.errors++;
        arm.firstError ??= error.message;
      } finally {
        arm.elapsedMs += performance.now() - started;
        const cpu = process.cpuUsage(cpuStart);
        arm.cpu.user += cpu.user;
        arm.cpu.system += cpu.system;
      }
    }
  }

  const processors = cpus();
  return {
    method: 'alternating sequential payments over fresh in-memory TLS 1.3 connections',
    path: 'Node TLS, OpenSSL CLI detached CMS, payment policy, and file-backed duplicate ledger',
    freshnessPolicyVersion: freshnessPolicy.version, fixtureReceivedAt: freshnessPolicy.fixtureReceivedAt,
    tlsAuthentication: 'same pinned RSA-3072 server certificate in both arms',
    measurement: {
      cpuScope: 'Node harness process including TLS and application checks; excludes OpenSSL child processes',
      transportBytesScope: 'TLS records emitted in both directions through receipt; excludes TCP/IP overhead',
      latencyScope: 'successful samples; full payment includes preparation, signing, handshake, verification, and receipt',
      throughputScope: 'accepted payments divided by the sum of elapsed attempt times for this arm',
    },
    osRelease: release(), cpuModel: processors[0]?.model ?? 'unknown', logicalCpus: processors.length,
    suites: arms.map(({ suite, results, elapsedMs, cpu, errors, firstError }) => ({
      name: suite.name, negotiatedGroup: suite.group, wireCodePoint: suite.codePoint,
      cmsSignature: suite.signature, cmsSignatureOid: suite.signatureOid,
      samples, accepted: results.length, errors, errorRate: errors / samples, firstError,
      elapsedMs, paymentsPerSecond: results.length * 1000 / elapsedMs,
      harnessCpuUserMs: cpu.user / 1000, harnessCpuSystemMs: cpu.system / 1000,
      payloadAndSigning: latency(results.map(result => result.payloadAndSigningMs)),
      tlsHandshake: latency(results.map(result => result.handshakeMs)),
      verificationAndReceipt: latency(results.map(result => result.verificationAndReceiptMs)),
      fullPayment: latency(results.map(result => result.fullPaymentMs)),
      bytes: Object.fromEntries(['payloadBytes', 'cmsBytes', 'frameBytes', 'transportBytes'].map(field => {
        const values = results.map(result => result[field]);
        return [field, values.length ? { min: Math.min(...values), max: Math.max(...values) } : null];
      })),
    })),
  };
}
