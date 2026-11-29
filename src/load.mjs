import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { writeEvidence } from './evidence.mjs';
import { openSslStack } from './openssl.mjs';
import { command } from './process.mjs';
import { freshnessPolicy, freshnessPolicyPath } from './payment-policy.mjs';
import { GROUP, observedConnection, paymentFrame } from './tls.mjs';

const { values: args } = parseArgs({ options: {
  'payments-per-stage': { type: 'string', default: '30' },
  output: { type: 'string' }, 'openssl-only': { type: 'boolean' },
  adapter: { type: 'string' }, 'adapter-arg': { type: 'string', multiple: true },
  'adapter-id': { type: 'string' }, 'release-fixture': { type: 'string' },
} });
const external = args.adapter !== undefined;
const releaseFixture = args['release-fixture'];
assert.ok(releaseFixture === undefined || (!external && !args['openssl-only'] &&
  ['reference', 'retired-key-accepted'].includes(releaseFixture)), 'Release evidence requires both reference receivers');
assert.ok(external || (!args['adapter-arg'] && !args['adapter-id']), 'Adapter options require --adapter');
assert.ok(!external || !args['openssl-only'], 'Choose either --adapter or --openssl-only');
assert.ok(!external || /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(args['adapter-id'] ?? ''),
  'Supply a public implementation name and version with --adapter-id');
const adapterContract = 'trustspan-payment-adapter-1';
const perStage = Number(args['payments-per-stage']);
assert.ok(Number.isInteger(perStage) && perStage >= 10 && perStage <= 1_000, 'Payments per stage must be 10–1000');
const fixture = fileURLToPath(new URL('../fixtures/payment.xml', import.meta.url));
const receiverModule = fileURLToPath(new URL('./load-receiver.mjs', import.meta.url));

function startReceiver(program, commandArgs, options = {}) {
  const child = spawn(program, commandArgs, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    signal: AbortSignal.timeout(180_000), ...options });
  let stderr = '';
  let stdout = '';
  child.stderr.setEncoding('utf8').on('data', text => { if (!external) stderr = (stderr + text).slice(-8192); });
  const exit = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve() : reject(new Error(`Receiver exited ${code}: ${stderr}`)));
  });
  exit.catch(() => {});
  const ready = new Promise(resolve => {
    child.stdout.setEncoding('utf8').on('data', text => {
      stdout += text;
      const match = /^READY (\d{1,5}) (\d{1,10})\r?\n/m.exec(stdout);
      if (match && Number(match[1]) > 0 && Number(match[1]) <= 65535 && Number(match[2]) === child.pid) {
        resolve({ port: Number(match[1]), pid: child.pid });
      }
      stdout = stdout.slice(-8192);
    });
  });
  return {
    exit,
    ready: Promise.race([ready, exit.then(() => { throw new Error('Receiver exited before it was ready'); })]),
    async dispose() {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await exit.catch(() => {});
    },
  };
}

async function deliver(port, ca, frame) {
  if (external || releaseFixture) {
    const observed = await observedConnection(port, relayPort => exchange(relayPort, ca, frame));
    return observed.verdictCode;
  }
  return exchange(port, ca, frame);
}

async function exchange(port, ca, frame) {
  const socket = tls.connect({ port, host: '127.0.0.1', servername: 'localhost', ca,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP });
  try {
    await once(socket, 'secureConnect', { signal: AbortSignal.timeout(10_000) });
    assert.equal(socket.getProtocol(), 'TLSv1.3');
    const response = Promise.race([
      once(socket, 'data', { signal: AbortSignal.timeout(10_000) }).then(([data]) => data),
      once(socket, 'end', { signal: AbortSignal.timeout(10_000) }).then(() => { throw new Error('Truncated verdict'); }),
    ]);
    socket.write(frame);
    const bytes = await response;
    assert.equal(bytes.length, 1, 'Receiver must return one verdict byte');
    return bytes[0];
  } finally {
    socket.destroy();
  }
}

function latency(values) {
  const ordered = [...values].sort((a, b) => a - b);
  const percentile = p => ordered[Math.ceil(p * ordered.length) - 1];
  return { samples: values.length, p95Ms: percentile(0.95), p99Ms: percentile(0.99) };
}

function externalReceiver(stack, workspace, ledger, policy, requestCount) {
  const manifest = join(workspace, 'adapter-run.json');
  writeFileSync(manifest, JSON.stringify({
    contract: adapterContract,
    bindHost: '127.0.0.1', serverName: 'localhost', tlsGroup: GROUP,
    transportCertificate: stack.transportCert, transportPrivateKey: stack.transportKey,
    transportPkcs12: stack.transportStore,
    signingIssuer: stack.root, ledgerDirectory: ledger, signerPolicyFile: policy, requestCount,
    freshnessPolicyVersion: freshnessPolicy.version, receivedAt: freshnessPolicy.fixtureReceivedAt,
    maxAgeSeconds: freshnessPolicy.maxAgeSeconds, maxFutureSkewSeconds: freshnessPolicy.maxFutureSkewSeconds,
  }), { mode: 0o600 });
  return startReceiver(resolve(args.adapter), args['adapter-arg'] ?? [], {
    env: { ...process.env, TRUSTSPAN_ADAPTER_MANIFEST: manifest },
  });
}

async function exercise(stack, workspace, name, worker) {
  const ledger = join(workspace, `${name}-ledger`);
  const policy = join(workspace, `${name}-policy`);
  const payloadPath = join(workspace, 'traffic-payment.xml');
  const signaturePath = join(workspace, 'traffic-payment.der');
  mkdirSync(ledger);
  const ca = readFileSync(stack.transportCert);
  const template = readFileSync(fixture, 'utf8');
  const { current, replacement } = stack.credentials;

  function activate(signers, crl = '') {
    writeFileSync(policy + '.next', [crl, ...signers.map(signer => signer.cert)].join('\n') + '\n');
    renameSync(policy + '.next', policy);
  }

  let next = 0;
  function payment(signer) {
    const id = `TRUSTSPAN-LOAD-${++next}`;
    const body = template.replaceAll('TRUSTSPAN-LAB-0001', id);
    assert.notEqual(body, template);
    writeFileSync(payloadPath, body);
    stack.sign(signaturePath, signer, payloadPath);
    return paymentFrame(Buffer.from(body), readFileSync(signaturePath));
  }

  const stages = [
    { name: 'before', signer: current, signers: [current], ...((external || releaseFixture) && { rejectAlso: replacement }) },
    { name: 'overlap', signer: replacement, signers: [current, replacement], ...((external || releaseFixture) && { acceptAlso: current }) },
    { name: 'retired', signer: replacement, signers: releaseFixture === 'retired-key-accepted' ? [current, replacement] : [replacement], probe: current },
    { name: 'revoked', signer: replacement, signers: [current, replacement], crl: stack.revocationList, probe: current },
  ];

  activate(stages[0].signers);
  const receiver = worker(ledger, policy, stages.length * perStage + stages.filter(s => s.probe || s.acceptAlso || s.rejectAlso).length);
  let previous;
  let replay;
  const data = [];
  let acceptedOldKeys = 0;
  try {
    previous = await receiver.ready;
    for (const stage of stages) {
      activate(stage.signers, stage.crl);
      const full = [];
      const wire = [];
      const volume = { bytes: 0, rejects: 0 };
      const stageStart = performance.now();
      let oldKeyVerdict;
      for (let i = 0; i < perStage; i++) {
        const started = performance.now();
        const frame = payment(stage.signer);
        const sent = performance.now();
        assert.equal(await deliver(previous.port, ca, frame), 0, `${name} rejected valid payment in ${stage.name}`);
        const finished = performance.now();
        full.push(finished - started);
        wire.push(finished - sent);
        volume.bytes += frame.length;
        replay = frame;
        if (stage.probe && i === Math.floor(perStage / 2)) {
          oldKeyVerdict = await deliver(previous.port, ca, payment(stage.probe));
          if (!releaseFixture) assert.equal(oldKeyVerdict, 1, `${name} accepted old key in ${stage.name}`);
          if (oldKeyVerdict === 1) volume.rejects++;
          if (oldKeyVerdict === 0) acceptedOldKeys++;
        }
      }
      if (stage.rejectAlso) {
        assert.equal(await deliver(previous.port, ca, payment(stage.rejectAlso)), 1, 'Replacement must be rejected before activation');
      }
      if (stage.acceptAlso) {
        assert.equal(await deliver(previous.port, ca, payment(stage.acceptAlso)), 0, 'Current key must be accepted during overlap');
      }
      data.push({ stage: stage.name, accepted: full.length, rejectedOldKeyProbes: volume.rejects,
        ...(stage.rejectAlso && { replacementRejectedBeforeActivation: true }),
        ...(stage.acceptAlso && { currentKeyAcceptedDuringOverlap: true }),
        ...(releaseFixture && stage.probe && { oldKeyVerdict }),
        acceptedFrameBytes: volume.bytes, elapsedMs: performance.now() - stageStart,
        fullPayment: latency(full), tlsAndVerification: latency(wire) });
    }
    await receiver.exit;
  } finally {
    await receiver.dispose();
  }

  const count = stages.length * perStage + stages.filter(stage => stage.acceptAlso).length + acceptedOldKeys;
  if (!external) assert.equal(readdirSync(ledger).length, count);
  const restarted = worker(ledger, policy, 2);
  try {
    const fresh = await restarted.ready;
    assert.notEqual(fresh.pid, previous.pid, 'Restart must start a different receiver process');
    assert.equal(await deliver(fresh.port, ca, replay), 3, 'Previously accepted payment must remain a duplicate');
    assert.equal(await deliver(fresh.port, ca, payment(replacement)), 0, 'Receiver must still accept a new payment');
    await restarted.exit;
    if (!external) assert.equal(readdirSync(ledger).length, count + 1);
    return { receiver: name, stages: data, restart: { oldPid: previous.pid, newPid: fresh.pid,
      replayVerdict: 'duplicate', newPaymentVerdict: 'accepted', ...(!external && { finalLedgerEntries: count + 1 }) } };
  } finally {
    await restarted.dispose();
  }
}

const workspace = mkdtempSync(join(tmpdir(), 'trustspan-traffic-'));
try {
  const openssl = process.env.TRUSTSPAN_OPENSSL ?? 'openssl';
  const stack = openSslStack(openssl, workspace, fixture);
  const receivers = external
    ? [await exercise(stack, workspace, 'external', (ledger, policy, count) =>
      externalReceiver(stack, workspace, ledger, policy, count))]
    : [await exercise(stack, workspace, 'OpenSSL', (ledger, policy, count) =>
    startReceiver(process.execPath, [receiverModule, workspace, stack.transportCert, stack.transportKey,
      stack.root, ledger, policy, String(count)]))];
  if (!external && !args['openssl-only']) {
    const jars = process.env.TRUSTSPAN_BC_CLASSPATH;
    assert.ok(jars, 'Set TRUSTSPAN_BC_CLASSPATH to the pinned Bouncy Castle dependencies');
    const sources = ['Peer.java', 'PaymentPolicy.java', 'PaymentSigner.java', 'Pkcs11PaymentSigner.java'].map(name => fileURLToPath(new URL(`../java/${name}`, import.meta.url)));
    command(process.env.TRUSTSPAN_JAVAC ?? 'javac', ['-cp', jars, '-d', workspace, ...sources]);
    receivers.push(await exercise(stack, workspace, 'Bouncy-Castle', (ledger, policy, count) =>
      startReceiver(process.env.TRUSTSPAN_JAVA ?? 'java', [`-Dtrustspan.freshness.policy=${freshnessPolicyPath}`,
        '-Dtrustspan.freshness.fixtureClock=true', '-cp', workspace + delimiter + jars, 'Peer', 'traffic',
        stack.transportStore, stack.root, ledger, policy, String(count)])));
  }
  const result = JSON.stringify({ paymentsPerStage: perStage, offeredLoad: 'continuous sequential localhost connections',
    fullPaymentInterval: 'XML preparation and CMS signing through a fresh TLS handshake, recipient verification, and acknowledgment',
    sender: 'Node TLS and OpenSSL CMS', freshnessPolicyVersion: freshnessPolicy.version,
    fixtureReceivedAt: freshnessPolicy.fixtureReceivedAt, node: process.version, openssl: stack.version, receivers,
    ...(releaseFixture && { observedTlsGroup: GROUP }),
    ...(external && { adapterContract, implementation: args['adapter-id'],
      fixtureSha256: createHash('sha256').update(readFileSync(fixture)).digest('hex'),
      observedTlsGroup: GROUP, wireCodePoint: 4588, verdict: 'pass' }) }, null, 2) + '\n';
  writeEvidence(args.output, result);
  process.stdout.write(result);
} catch (error) {
  if (external) {
    writeEvidence(args.output, JSON.stringify({
      adapterContract, implementation: args['adapter-id'], verdict: 'fail',
    }, null, 2) + '\n');
  }
  throw error;
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
