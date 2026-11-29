import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import net from 'node:net';
import tls from 'node:tls';
import { Duplex } from 'node:stream';
import { paymentDecision } from './payment-policy.mjs';

export const GROUP = 'X25519MLKEM768';
export const GROUP_ID = 0x11ec;
const MAX_HELLO_BUFFER = 128 * 1024;
const options = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP };
const MAX_FIELD_BYTES = 65_536;
const retryRandom = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

function serverHelloGroup(message) {
  assert.ok(message.length >= 40, 'Truncated ServerHello');
  if (message.subarray(2, 34).toString('hex') === retryRandom) return undefined;
  const extensions = 38 + message[34];
  assert.ok(extensions + 2 <= message.length, 'Truncated ServerHello extensions');
  assert.equal(extensions + 2 + message.readUInt16BE(extensions), message.length);
  for (let cursor = extensions + 2; cursor + 4 <= message.length;) {
    const type = message.readUInt16BE(cursor);
    const size = message.readUInt16BE(cursor + 2);
    cursor += 4;
    assert.ok(cursor + size <= message.length, 'Truncated ServerHello extension');
    if (type === 51) {
      assert.ok(size >= 4, 'Truncated TLS key share');
      assert.equal(message.readUInt16BE(cursor + 2), size - 4);
      return message.readUInt16BE(cursor);
    }
    cursor += size;
  }
  throw new Error('ServerHello omitted the TLS key share');
}

function observeServerHello(state, chunk) {
  if (state.group !== undefined || state.error) return;
  assert.ok(state.records.length + state.handshakes.length + chunk.length <= MAX_HELLO_BUFFER,
    'TLS ServerHello exceeded the observation buffer');
  state.records = Buffer.concat([state.records, chunk]);
  while (state.records.length >= 5) {
    const end = 5 + state.records.readUInt16BE(3);
    if (end > state.records.length) return;
    const type = state.records[0];
    if (type === 22) {
      state.handshakes = Buffer.concat([state.handshakes, state.records.subarray(5, end)]);
      while (state.handshakes.length >= 4) {
        const messageEnd = 4 + state.handshakes.readUIntBE(1, 3);
        if (messageEnd > state.handshakes.length) break;
        if (state.handshakes[0] === 2) {
          state.group = serverHelloGroup(state.handshakes.subarray(4, messageEnd));
          if (state.group !== undefined) return;
        }
        state.handshakes = state.handshakes.subarray(messageEnd);
      }
    }
    state.records = state.records.subarray(end);
  }
}

export async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

export async function observedConnection(targetPort, connect, { host = '127.0.0.1', expectedGroup = GROUP_ID } = {}) {
  const state = { records: Buffer.alloc(0), handshakes: Buffer.alloc(0) };
  const sockets = new Set();
  const relay = net.createServer(downstream => {
    const upstream = net.connect(targetPort, host);
    sockets.add(downstream).add(upstream);
    downstream.on('error', () => upstream.destroy());
    upstream.on('error', () => downstream.destroy());
    upstream.on('data', chunk => {
      try {
        observeServerHello(state, chunk);
      } catch (error) {
        state.error = error;
        upstream.destroy(error);
      }
    });
    downstream.pipe(upstream).pipe(downstream);
  });
  try {
    const verdictCode = await connect(await listen(relay));
    if (state.error) throw state.error;
    assert.ok(Number.isInteger(state.group), 'ServerHello did not provide an observable TLS group');
    assert.equal(state.group, expectedGroup, 'ServerHello negotiated an unexpected TLS group');
    return { negotiatedGroup: ({ 29: 'X25519', [GROUP_ID]: GROUP })[state.group] ?? `group-${state.group}`, wireCodePoint: state.group, verdictCode };
  } finally {
    for (const socket of sockets) socket.destroy();
    if (relay.listening) await new Promise(resolve => relay.close(resolve));
  }
}

function receive(socket, frameSize) {
  return new Promise((resolve, reject) => {
    let buffered = Buffer.alloc(0);
    const timer = setTimeout(() => socket.destroy(new Error('TLS data exchange timed out')), 10_000);
    socket.once('error', error => {
      clearTimeout(timer);
      reject(error);
    });
    socket.once('end', () => {
      clearTimeout(timer);
      reject(new Error('Truncated TLS application data'));
    });
    socket.on('data', chunk => {
      buffered = Buffer.concat([buffered, chunk]);
      try {
        const expected = frameSize(buffered);
        if (expected === null || buffered.length < expected) return;
        clearTimeout(timer);
        assert.equal(buffered.length, expected, 'Unexpected TLS application data');
        resolve(buffered);
      } catch (error) {
        clearTimeout(timer);
        reject(error);
      }
    });
  });
}

function paymentFrameSize(buffer) {
  if (buffer.length < 8) return null;
  const sizes = [buffer.readUInt32BE(0), buffer.readUInt32BE(4)];
  assert.ok(sizes.every(size => size > 0 && size <= MAX_FIELD_BYTES), 'Invalid payment frame lengths');
  return 8 + sizes[0] + sizes[1];
}

export function paymentFrame(payload, signature) {
  const header = Buffer.alloc(8);
  header.writeUInt32BE(payload.length, 0);
  header.writeUInt32BE(signature.length, 4);
  paymentFrameSize(header);
  return Buffer.concat([header, payload, signature]);
}

export async function handlePayment(socket, stack, { allowedSigners, ledger, crl, receivedAtMs }) {
  const frame = await receive(socket, paymentFrameSize);
  const receiptTime = receivedAtMs ?? Date.now();
  const boundary = 8 + frame.readUInt32BE(0);
  const payload = frame.subarray(8, boundary);
  const valid = stack.verifyBytes(payload, frame.subarray(boundary), allowedSigners, crl);
  const verdict = valid ? paymentDecision(payload, ledger, receiptTime) : 1;
  socket.end(Buffer.from([verdict]));
}

async function nodeClient(connection, certificate, test) {
  const socket = tls.connect({ ...options, ...connection, host: '127.0.0.1',
    servername: 'localhost', ca: readFileSync(certificate) });
  try {
    await once(socket, 'secureConnect', { signal: AbortSignal.timeout(10_000) });
    assert.equal(socket.getProtocol(), 'TLSv1.3');
    const result = receive(socket, () => 1);
    socket.write(readFileSync(test.frame));
    const verdict = (await result)[0];
    socket.end();
    return verdict;
  } finally {
    socket.destroy();
  }
}

async function withNodeListener(stack, currentTest, run) {
  const sockets = new Set();
  const server = tls.createServer({ ...options, cert: readFileSync(stack.transportCert),
    key: readFileSync(stack.transportKey) }, socket => {
    sockets.add(socket);
    handlePayment(socket, stack, currentTest()).catch(() => socket.destroy());
  });
  try {
    return await run(await listen(server));
  } finally {
    for (const socket of sockets) socket.destroy();
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
}

function javaChild(java, args) {
  const child = spawn(java.program, [...java.base, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'], signal: AbortSignal.timeout(args[0] === 'cutover' ? 45_000 : 15_000), windowsHide: true,
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  const finished = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', code => code === 0 ? resolve() : reject(new Error(`Java ${args[0]} failed: ${stderr}`)));
  });
  // The caller may still be waiting for the server to announce its port.
  finished.catch(() => {});
  return { child, finished };
}

function memoryChannel(state) {
  const memoryStream = (peer, observe, direction) => new Duplex({
    read() {},
    write(chunk, _encoding, callback) {
      try {
        if (observe) observeServerHello(state, chunk);
        if (state.wireBytes) state.wireBytes[direction] += chunk.length;
        peer().push(Buffer.from(chunk));
        callback();
      } catch (error) {
        callback(error);
      }
    },
    final(callback) {
      peer().push(null);
      callback();
    },
  });
  const clientWire = memoryStream(() => serverWire, false, 'clientToServer');
  const serverWire = memoryStream(() => clientWire, true, 'serverToClient');
  return { clientWire, serverWire };
}

async function memoryTlsEvidence(stack, test) {
  const state = { records: Buffer.alloc(0), handshakes: Buffer.alloc(0) };
  const { clientWire, serverWire } = memoryChannel(state);
  const secureContext = tls.createSecureContext({ ...options, cert: readFileSync(stack.transportCert),
    key: readFileSync(stack.transportKey) });
  const server = new tls.TLSSocket(serverWire, { isServer: true, secureContext });
  const replied = handlePayment(server, stack, test);
  try {
    const [, verdictCode] = await Promise.all([replied, nodeClient({ socket: clientWire }, stack.transportCert, test)]);
    assert.equal(state.group, GROUP_ID, 'ServerHello negotiated an unexpected TLS group');
    return { transport: 'in-memory duplex', negotiatedGroup: GROUP, wireCodePoint: state.group, verdictCode };
  } finally {
    server.destroy();
    clientWire.destroy();
    serverWire.destroy();
  }
}

function waitForJavaPort(peer) {
  let stdout = '';
  const portReady = new Promise(resolve => {
    peer.child.stdout.setEncoding('utf8').on('data', chunk => {
      stdout += chunk;
      const match = /^READY (\d+)\r?\n/m.exec(stdout);
      if (match) resolve(Number(match[1]));
    });
  });
  return Promise.race([portReady, peer.finished.then(() => { throw new Error('Java exited before listen'); })]);
}

async function toBouncyCastle(stack, java, test) {
  const peer = javaChild(java, ['server', stack.transportStore, stack.root, test.ledger ?? '', test.crl ?? '', ...test.allowedSigners]);
  try {
    const port = await waitForJavaPort(peer);
    const observed = await observedConnection(port, relayPort => nodeClient({ port: relayPort }, stack.transportCert, test));
    await peer.finished;
    return observed;
  } finally {
    if (peer.child.exitCode === null) peer.child.kill();
    await peer.finished.catch(() => {});
  }
}

async function bouncyCastleClient(stack, java, test, port) {
  const peer = javaChild(java, ['client', stack.transportCert, String(port), test.frame]);
  let stdout = '';
  peer.child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
  await peer.finished;
  const result = /^VERDICT (\d+)\r?$/m.exec(stdout);
  if (!result) throw new Error('Bouncy Castle client omitted the payment verdict');
  return Number(result[1]);
}

async function testConnection(stack, java, test) {
  if (!java) return memoryTlsEvidence(stack, test);
  if (test.direction !== 'Bouncy Castle → OpenSSL') return toBouncyCastle(stack, java, test);
  return withNodeListener(stack, () => test,
    port => observedConnection(port, relayPort => bouncyCastleClient(stack, java, test, relayPort)));
}

export async function tlsEvidence(stack, java, tests) {
  const results = [];
  const verdicts = ['accepted', 'signature or key rejected', 'business envelope rejected', 'duplicate', 'freshness rejected'];
  for (const test of tests) {
    const expected = Array.isArray(test.expected) ? test.expected : [test.expected];
    const observed = await Promise.all(expected.map(() => testConnection(stack, java, test)));
    assert.deepEqual(observed.map(result => result.verdictCode).sort(), expected,
      `${test.direction}: ${test.scenario}`);
    for (const result of observed) {
      results.push({ direction: test.direction, scenario: test.scenario, stage: test.stage, signingKey: test.key,
        verdict: verdicts[result.verdictCode], ...result });
    }
  }
  return results;
}

async function cutoverSequence(tests, send) {
  const steps = [];
  for (const test of tests) {
    const evidence = await send(test);
    assert.equal(evidence.verdictCode, test.expected, `${test.direction}: ${test.scenario}`);
    steps.push({ stage: test.stage, scenario: test.scenario, signingKey: test.key,
      verdict: evidence.verdictCode === 0 ? 'accepted' : 'signature or key rejected', ...evidence });
  }
  return steps;
}

async function cutoverBouncyCastle(stack, java, tests, workspace) {
  const path = join(workspace, 'live-cutover-policy');
  function activate(allowedSigners) {
    const next = path + '.next';
    writeFileSync(next, allowedSigners.join('\n') + '\n');
    renameSync(next, path);
  }
  activate(tests[0].allowedSigners);
  const peer = javaChild(java, ['cutover', stack.transportStore, stack.root, path, String(tests.length)]);
  try {
    const port = await waitForJavaPort(peer);
    const steps = await cutoverSequence(tests, test => {
      activate(test.allowedSigners);
      return observedConnection(port, relayPort => nodeClient({ port: relayPort }, stack.transportCert, test));
    });
    await peer.finished;
    return steps;
  } finally {
    if (peer.child.exitCode === null) peer.child.kill();
    await peer.finished.catch(() => {});
  }
}

export async function liveCutoverEvidence(stack, java, tests, workspace) {
  if (!java) return [];
  const selected = direction => tests.filter(test => test.direction === direction
    && ['before', 'overlap', 'after'].includes(test.stage));
  const toOpenSsl = 'Bouncy Castle → OpenSSL';
  const toBouncy = 'OpenSSL → Bouncy Castle';
  let active;
  const openssl = await withNodeListener(stack, () => active, port => cutoverSequence(selected(toOpenSsl), test => {
    active = test;
    return observedConnection(port, relayPort => bouncyCastleClient(stack, java, test, relayPort));
  }));
  const bouncyCastle = await cutoverBouncyCastle(stack, java, selected(toBouncy), workspace);
  return [{ direction: toOpenSsl, receiverRestarts: 0, steps: openssl },
    { direction: toBouncy, receiverRestarts: 0, steps: bouncyCastle }];
}

export function memoryPaymentProbe({ cert, key, group, codePoint, verifier, policy }) {
  const settings = { ...options, ecdhCurve: group };
  const serverContext = tls.createSecureContext({ ...settings, cert, key });
  const clientContext = tls.createSecureContext({ ...settings, ca: cert });

  return async frame => {
    const wireBytes = { clientToServer: 0, serverToClient: 0 };
    const state = { records: Buffer.alloc(0), handshakes: Buffer.alloc(0), wireBytes };
    const { clientWire, serverWire } = memoryChannel(state);
    const started = performance.now();
    const server = new tls.TLSSocket(serverWire, { isServer: true, secureContext: serverContext });
    const client = tls.connect({ socket: clientWire, secureContext: clientContext, servername: 'localhost' });
    try {
      const deadline = AbortSignal.timeout(10_000);
      await Promise.all([once(client, 'secureConnect', { signal: deadline }),
        once(server, 'secure', { signal: deadline })]);
      assert.equal(client.getProtocol(), 'TLSv1.3');
      assert.equal(state.group, codePoint, 'Unexpected payment benchmark handshake group');
      const handshakeMs = performance.now() - started;

      const received = receive(client, () => 1);
      const replied = handlePayment(server, verifier, policy);
      const sent = performance.now();
      client.write(frame);
      const [verdict] = await Promise.all([received, replied]);
      return { verdict: verdict[0], handshakeMs, verificationAndReceiptMs: performance.now() - sent,
        wireBytes: { ...wireBytes } };
    } finally {
      client.destroy();
      server.destroy();
      clientWire.destroy();
      serverWire.destroy();
    }
  };
}

export function memoryHandshakeProbe({ cert, key, group, codePoint, clientGroup = group }) {
  const settings = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: group };
  const serverContext = tls.createSecureContext({ ...settings, cert, key });
  const clientContext = tls.createSecureContext({ ...settings, ecdhCurve: clientGroup, ca: cert });
  return async () => {
    const state = { records: Buffer.alloc(0), handshakes: Buffer.alloc(0) };
    const { clientWire, serverWire } = memoryChannel(state);
    const server = new tls.TLSSocket(serverWire, { isServer: true, secureContext: serverContext });
    const client = tls.connect({ socket: clientWire, secureContext: clientContext, servername: 'localhost' });
    try {
      const deadline = AbortSignal.timeout(10_000);
      await Promise.all([once(client, 'secureConnect', { signal: deadline }),
        once(server, 'secure', { signal: deadline })]);
      assert.equal(client.getProtocol(), 'TLSv1.3');
      if (state.error) throw state.error;
      assert.equal(state.group, codePoint, 'Unexpected benchmark handshake group');
    } finally {
      client.destroy();
      server.destroy();
      clientWire.destroy();
      serverWire.destroy();
    }
  };
}

export async function strictGroupEvidence(stack) {
  const connect = memoryHandshakeProbe({ cert: readFileSync(stack.transportCert), key: readFileSync(stack.transportKey),
    group: GROUP, codePoint: GROUP_ID, clientGroup: 'X25519' });
  let reason;
  await assert.rejects(connect, error => {
    reason = error.code;
    return ['ERR_SSL_NO_SUITABLE_KEY_SHARE', 'ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE'].includes(reason);
  });
  return { scope: 'OpenSSL in-memory', clientOffered: 'X25519', serverRequired: GROUP, verdict: 'rejected', reason };
}
