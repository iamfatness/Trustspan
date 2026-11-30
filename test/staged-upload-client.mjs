import assert from 'node:assert/strict';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { join } from 'node:path';
import { contentDigest, createCredentials, sha256, uploadFixture } from '../src/transfer-fixture.mjs';
import { GROUP, observedConnection } from '../src/tls-observation.mjs';

const [command, path] = process.argv.slice(2);
const file = name => join(path, name);
const nonce = () => randomBytes(16).toString('hex');
if (command === 'credentials') {
  const issuer = createCredentials(path, 'ca', 'ca', { keyType: 'ec' });
  createCredentials(path, 'server', 'serverAuth', { issuer, identity: 'localhost', keyType: 'ec' });
  for (const role of ['a', 'b']) {
    const { pem } = createCredentials(path, role, 'clientAuth', { issuer, identity: 'uploader.trustspan.test', keyType: 'ec' });
    const allowed = [new X509Certificate(pem).fingerprint256.replaceAll(':', '').toLowerCase()];
    const revision = createHash('sha256').update(JSON.stringify(allowed)).digest('hex');
    writeFileSync(file(role + '.json'), JSON.stringify({ revision, allowed }));
  }
  writeFileSync(file('upload.json'), JSON.stringify({ id: nonce(), attempt: nonce() }));
  process.exit(0);
}
const { id, attempt } = JSON.parse(readFileSync(file('upload.json')));
const address = '/objects/' + id;
const credentials = role => ({ cert: readFileSync(file(role + '.crt')), key: readFileSync(file(role + '.key')),
  ca: readFileSync(file('ca.crt')) });

async function request(role, method = 'GET', url = address, { interrupt, attemptId = nonce(), payload = uploadFixture } = {}) {
  return observedConnection(28446, port => new Promise((resolve, reject) => {
    const headers = method === 'PUT' ? { 'content-length': payload.length, 'content-digest': contentDigest(payload),
      'x-trustspan-attempt': attemptId } : {};
    const req = https.request({ hostname: '127.0.0.1', port, servername: 'localhost', path: url, method, headers,
      ...credentials(role), agent: false, minVersion: 'TLSv1.3', ecdhCurve: GROUP,
      signal: AbortSignal.timeout(8000),
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => resolve({ status: res.statusCode, revision: res.headers['x-trustspan-revision'],
        digest: res.headers['content-digest'], body: Buffer.concat(chunks) }));
    });
    let timer;
    req.on('error', error => {
      clearTimeout(timer);
      if (interrupt && error.code === 'ECONNRESET') resolve({ status: null });
      else reject(error);
    });
    if (interrupt) {
      req.write(uploadFixture.subarray(0, 512 * 1024), () => { timer = setTimeout(() => req.destroy(), 250); });
    } else req.end(method === 'PUT' ? payload : undefined);
  })).then(row => row.verdictCode).catch(error => {
    throw new Error(command + ': ' + method + ' using credential ' + role + ' failed', { cause: error });
  });
}

if (['ready-a', 'ready-b'].includes(command)) {
  const role = command.at(-1);
  const observer = await request(role);
  assert.ok([200, 404].includes(observer.status));
  assert.equal(observer.revision, JSON.parse(readFileSync(file(role + '.json'))).revision);
} else if (command === 'interruption') {
  assert.equal((await request('a', 'PUT', address, { interrupt: true, attemptId: attempt })).status, null);
  assert.equal((await request('a')).status, 404);
  let observation;
  for (let retry = 0; retry < 12; retry++) {
    const record = await request('a', 'GET', '/attempts/' + attempt);
    if (record.status === 200) { observation = JSON.parse(record.body); break; }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(observation?.outcome, 'interrupted');
  assert.ok(observation.bytes > 0 && observation.bytes < uploadFixture.length);
  console.log('The deployed receiver observed a partial interruption and returned no committed object.');
} else if (command === 'rotated') {
  // The receiver rejects credentials before reading a body. An empty PUT lets
  // the client verify the authorization response without racing a large write.
  assert.equal((await request('a', 'PUT', address, { payload: Buffer.alloc(0) })).status, 403);
  assert.equal((await request('b', 'PUT')).status, 201);
  assert.equal((await request('b', 'PUT')).status, 200);
  const readback = await request('b');
  assert.equal(readback.status, 200);
  assert.equal(readback.digest, contentDigest(uploadFixture));
  assert.equal(sha256(readback.body), sha256(uploadFixture));
  assert.equal(readback.revision, JSON.parse(readFileSync(file('b.json'))).revision);
  console.log('The replacement credential committed exactly once and verified the durable content digest.');
} else if (command === 'recovered') {
  assert.equal((await request('b')).status, 403);
  const readback = await request('a');
  assert.equal(readback.status, 200);
  assert.equal(sha256(readback.body), sha256(uploadFixture));
  assert.equal(readback.revision, JSON.parse(readFileSync(file('a.json'))).revision);
  assert.equal((await request('a', 'PUT')).status, 200);
  console.log('Recovery restored the approved credential while preserving the one committed object.');
} else throw new Error('Choose credentials, interruption, rotated, or recovered');
