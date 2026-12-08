import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { request } from 'node:http';
import { isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { signConsumerEvidence } from './trust-consumers.mjs';
import { inspectTrustBundle } from './trust-bundles.mjs';

const fields = ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage', 'consumer'];
const endpoint = '/trustspan/v1/consumer-state';
const timestamp = time => new Date(time).toISOString();
const unavailable = new Set(['ENOENT', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE']);

function inspectProcess(socketPath, challenge, timeout) {
  const socket = lstatSync(socketPath);
  assert.ok(socket.isSocket(), 'Process attestation requires a Unix-domain socket');
  assert.equal(socket.mode & 0o007, 0, 'Restrict the process attestation socket to the workload owner or its collector group');
  return new Promise((resolve, reject) => {
    const connection = request({ socketPath, path: endpoint, agent: false, signal: AbortSignal.timeout(timeout),
      headers: { accept: 'application/json', 'x-trustspan-challenge': challenge } }, response => {
      if (response.statusCode !== 200) {
        response.resume();
        resolve(null);
        return;
      }
      const parts = [];
      let bytes = 0;
      response.on('error', reject);
      response.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 132 * 1024) connection.destroy(new Error('Process attestation exceeds the response limit'));
        else parts.push(chunk);
      });
      response.on('end', () => {
        try {
          resolve(JSON.parse(Buffer.concat(parts).toString('utf8')));
        } catch (error) {
          reject(error);
        }
      });
    });
    connection.on('error', reject);
    connection.end();
  });
}

export function runtimeConsumerEvents(binding, snapshot, now = Date.now()) {
  requireShape(binding, fields);
  if (snapshot !== null) requireShape(snapshot, ['loaded', 'exercised']);
  return ['loaded', 'exercised'].map(stage => {
    const state = snapshot?.[stage] ?? null;
    let bundleMembers;
    let operationSha256;
    if (state !== null) {
      requireShape(state, ['digest', 'stateAt', ...(Object.hasOwn(state, 'bundlePem') ? ['bundlePem'] : []),
        ...(stage === 'exercised' && Object.hasOwn(state, 'operationSha256') ? ['operationSha256'] : [])]);
      assert.match(state.digest, sha256);
      assert.ok(typeof state.stateAt === 'string' && Date.parse(state.stateAt) <= now && state.stateAt === timestamp(Date.parse(state.stateAt)),
        'Process state time must be UTC and cannot be in the future');
      if (Object.hasOwn(state, 'bundlePem')) {
        const bundle = inspectTrustBundle(state.bundlePem);
        assert.equal(bundle.digest, state.digest, 'The reported CA bundle does not match the effective digest');
        bundleMembers = bundle.members;
      }
      if (Object.hasOwn(state, 'operationSha256')) {
        assert.match(state.operationSha256, sha256);
        operationSha256 = state.operationSha256;
      }
    }
    return { ...binding, stage, digest: state?.digest ?? null, stateAt: state?.stateAt ?? null, observedAt: timestamp(now), validUntil: null,
      ...(bundleMembers && { bundleMembers }), ...(operationSha256 && { operationSha256 }) };
  });
}

export async function collectRuntimeConsumer(binding, socketPath, { timeout = 5000, clock = Date.now } = {}) {
  assert.ok(typeof socketPath === 'string' && isAbsolute(socketPath), 'Configure an absolute local socket path');
  assert.ok(Number.isSafeInteger(timeout) && timeout >= 1 && timeout <= 10_000, 'Use an attestation timeout from 1 to 10000 ms');
  requireShape(binding, fields);
  const challenge = randomBytes(32).toString('hex');
  let reply;
  try {
    reply = await inspectProcess(socketPath, challenge, timeout);
  } catch (error) {
    if (!unavailable.has(error.code) && error.code !== 'ABORT_ERR') throw error;
    reply = null;
  }
  if (reply === null) return runtimeConsumerEvents(binding, null, clock());
  requireShape(reply, ['challenge', 'bindingSha256', 'state']);
  assert.equal(reply.challenge, challenge, 'Process attestation did not answer the current challenge');
  assert.equal(reply.bindingSha256, hash(binding), 'Process attestation belongs to another enrollment');
  return runtimeConsumerEvents(binding, reply.state, clock());
}

export function processConsumerResponder(binding, readState) {
  requireShape(binding, fields);
  const bindingSha256 = hash(binding);
  return async (incoming, outgoing) => {
    if (incoming.method !== 'GET' || incoming.url !== endpoint) {
      outgoing.writeHead(404).end();
      return;
    }
    const challenge = incoming.headers['x-trustspan-challenge'];
    if (typeof challenge !== 'string' || !sha256.test(challenge)) {
      outgoing.writeHead(400).end();
      return;
    }
    try {
      const state = await readState();
      runtimeConsumerEvents(binding, state);
      outgoing.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      outgoing.end(JSON.stringify({ challenge, bindingSha256, state }));
    } catch {
      outgoing.writeHead(503).end();
    }
  };
}

async function main() {
  const [filename, ...extra] = process.argv.slice(2);
  assert.ok(filename && !extra.length, 'Usage: node src/trust-consumer-collector.mjs process-consumer.json');
  const config = JSON.parse(readFileSync(filename, 'utf8'));
  requireShape(config, ['binding', 'signingKeyFile', 'socketPath', ...(Object.hasOwn(config, 'coordinator') ? ['coordinator'] : [])]);
  const key = readFileSync(config.signingKeyFile);
  const documents = (await collectRuntimeConsumer(config.binding, config.socketPath)).map(event => signConsumerEvidence(event, key));
  if (!config.coordinator) {
    for (const document of documents) process.stdout.write(JSON.stringify(document) + '\n');
    return;
  }
  requireShape(config.coordinator, ['origin', 'target', 'tokenEnv']);
  const base = new URL(config.coordinator.origin);
  assert.ok((base.protocol === 'https:' || (base.protocol === 'http:' && base.hostname === '127.0.0.1')) &&
    base.href === base.origin + '/', 'Use a coordinator HTTPS origin or loopback');
  assert.match(config.coordinator.target, identifier);
  const credential = process.env[config.coordinator.tokenEnv];
  assert.ok(typeof credential === 'string' && credential.length > 0, 'Coordinator token is unavailable');
  const route = '/api/v1/trust-workflows/' + config.coordinator.target + '/' + config.binding.workflow + '/consumer-runtime';
  const response = await fetch(new URL(route, base), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
    headers: { authorization: 'Bearer ' + credential, 'content-type': 'application/json' }, body: JSON.stringify(documents) });
  assert.ok(response.ok, 'Coordinator rejected the process observations with HTTP ' + response.status);
  process.stdout.write('Submitted process load and use observations\n');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(error => {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  });
}
