import assert from 'node:assert/strict';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [command, state] = process.argv.slice(2);
const file = name => join(state, name);
const read = name => JSON.parse(readFileSync(file(name), 'utf8'));
const write = (name, content) => writeFileSync(file(name), JSON.stringify(content), { mode: 0o600 });
const encode = bytes => Buffer.from(bytes).toString('base64');
const decode = string => Buffer.from(string, 'base64');
const text = new TextEncoder();
const parameters = { name: 'ECDH', namedCurve: 'P-256' };
const context = request => text.encode(['trustspan-website-pilot-v1', request.run, request.attempt, request.source].join(':'));
const { subtle } = crypto;

if (command === 'request') {
  const request = { version: 1, run: process.env.GITHUB_RUN_ID, attempt: process.env.GITHUB_RUN_ATTEMPT,
    source: process.env.PILOT_SOURCE };
  assert.match(request.run, /^[0-9]+$/);
  assert.match(request.attempt, /^[0-9]+$/);
  assert.match(request.source, /^[0-9a-f]{40}$/);
  const keys = await subtle.generateKey(parameters, true, ['deriveBits']);
  request.publicKey = encode(await subtle.exportKey('raw', keys.publicKey));
  write('handoff-private.json', await subtle.exportKey('jwk', keys.privateKey));
  write('handoff-request.json', request);
} else if (command === 'receive') {
  const request = read('handoff-request.json');
  const response = read('handoff-response.json');
  assert.deepEqual([response.version, response.run, response.attempt, response.source],
    [request.version, request.run, request.attempt, request.source], 'Handoff context differs from this run');
  const privateKey = await subtle.importKey('jwk', read('handoff-private.json'), parameters, false, ['deriveBits']);
  const sender = await subtle.importKey('raw', decode(response.publicKey), parameters, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: sender }, privateKey, 256);
  const keyMaterial = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const salt = decode(response.salt);
  const iv = decode(response.iv);
  assert.equal(salt.length, 32);
  assert.equal(iv.length, 12);
  const info = context(request);
  const key = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const token = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: info }, key, decode(response.ciphertext)));
  assert.ok(/^[A-Za-z0-9_+/=-]{80,1024}$/.test(new TextDecoder().decode(token)), 'Invalid connector credential format');
  writeFileSync(file('tunnel.token'), token, { mode: 0o600 });
  rmSync(file('handoff-private.json'));
} else throw new Error('Choose request or receive');
