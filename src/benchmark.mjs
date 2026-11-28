import assert from 'node:assert/strict';
import { constants, createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { parseArgs } from 'node:util';
import { benchmarkPayments } from './payment-benchmark.mjs';
import { openSslStack } from './openssl.mjs';
import { memoryHandshakeProbe } from './tls.mjs';

const { values: args } = parseArgs({ options: { samples: { type: 'string', default: '100' }, output: { type: 'string' } } });
const samples = Number(args.samples);
assert.ok(Number.isInteger(samples) && samples >= 20 && samples <= 10_000, 'Samples must be an integer from 20 to 10,000');
const warmup = 10;
const fixture = new URL('../fixtures/payment.xml', import.meta.url);
const payload = readFileSync(fixture);

async function measure(operation) {
  for (let i = 0; i < warmup; i++) await operation();
  const durations = [];
  const baseline = process.cpuUsage();
  const start = performance.now();
  for (let i = 0; i < samples; i++) {
    const before = performance.now();
    await operation();
    durations.push(performance.now() - before);
  }
  const elapsed = performance.now() - start;
  const cpu = process.cpuUsage(baseline);
  durations.sort((a, b) => a - b);
  const percentile = fraction => durations[Math.ceil(samples * fraction) - 1];
  return {
    samples, elapsedMs: elapsed,
    p50Ms: percentile(0.5), p95Ms: percentile(0.95), p99Ms: percentile(0.99),
    operationsPerSecond: samples * 1000 / elapsed, cpuUserMs: cpu.user / 1000, cpuSystemMs: cpu.system / 1000,
    errors: 0,
  };
}

async function signatureBenchmark(name, keys, digest, options) {
  const signingKey = { key: keys.privateKey, ...options };
  const verifyingKey = { key: keys.publicKey, ...options };
  const signature = sign(digest, payload, signingKey);
  assert.ok(verify(digest, payload, verifyingKey, signature));
  return {
    name, signatureBytes: signature.length,
    signing: await measure(() => sign(digest, payload, signingKey)),
    verification: await measure(() => assert.ok(verify(digest, payload, verifyingKey, signature))),
  };
}

async function benchmark() {
  const workspace = mkdtempSync(join(tmpdir(), 'trustspan-bench-'));
  try {
    const openssl = process.env.TRUSTSPAN_OPENSSL ?? 'openssl';
    const stack = openSslStack(openssl, workspace, fixture);
    const cert = readFileSync(stack.transportCert);
    const key = readFileSync(stack.transportKey);
    const rsa = generateKeyPairSync('rsa', { modulusLength: 3072 });
    const mldsa = generateKeyPairSync('ml-dsa-65');
    const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST };
    const signatures = [
      await signatureBenchmark('RSA-3072-PSS-SHA512', rsa, 'sha512', pss),
      await signatureBenchmark('ML-DSA-65', mldsa, null, {}),
    ];
    const handshakes = [];
    for (const [group, codePoint] of [['X25519', 29], ['X25519MLKEM768', 4588]]) {
      const probe = memoryHandshakeProbe({ cert, key, group, codePoint });
      handshakes.push({ group, wireCodePoint: codePoint, ...await measure(probe) });
    }
    const payments = await benchmarkPayments({ openssl, workspace, stack, fixture: payload, samples, warmup });
    return {
      method: 'sequential in-process primitives and in-memory TLS handshakes',
      fixtureSha256: createHash('sha256').update(payload).digest('hex'), payloadBytes: payload.length,
      platform: process.platform, architecture: process.arch, node: process.version,
      openssl: process.versions.openssl, opensslCli: stack.version, warmup, signatures, handshakes, payments,
    };
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

const result = await benchmark();
const report = JSON.stringify(result, null, 2) + '\n';
if (args.output) {
  const output = resolve(args.output);
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, report);
}
process.stdout.write(report);
if (result.payments.suites.some(suite => suite.errors > 0)) process.exitCode = 1;
