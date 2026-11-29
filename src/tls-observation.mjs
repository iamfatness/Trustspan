import assert from 'node:assert/strict';
import { once } from 'node:events';
import net from 'node:net';

export const GROUP = 'X25519MLKEM768';
export const GROUP_ID = 0x11ec;
const MAX_HELLO_BUFFER = 128 * 1024;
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

export function observeServerHello(state, chunk) {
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
