import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { test } from 'node:test';
import { createPublicPqProbe } from '../src/public-pq-probe.mjs';

test('reports separate TLS outcomes for approved public endpoints only', async t => {
  const token = randomBytes(32).toString('base64url');
  const measurements = [];
  const server = createPublicPqProbe({
    hosts: ['www.example.com', 'private.example.com', 'mixed.example.com'],
    token,
    resolve: async host => host === 'private.example.com' ? ['127.0.0.1'] :
      host === 'mixed.example.com' ? ['8.8.8.8', '169.254.169.254'] : ['8.8.8.8'],
    measure: async (host, ip) => {
      measurements.push({ host, ip });
      return { hybrid: { outcome: 'http-response', group: 'X25519MLKEM768' },
        classical: { outcome: 'handshake-refused' } };
    },
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const get = query => fetch(base + '/v1/post-quantum?' + query, {
    headers: { authorization: 'Bearer ' + token },
  });
  assert.equal((await fetch(base + '/v1/post-quantum?host=www.example.com')).status, 401);
  assert.equal((await get('host=unknown.example.com')).status, 404);
  assert.equal((await get('host=www.example.com&host=private.example.com')).status, 400);
  assert.equal((await get('host=www.example.com%3A8443')).status, 400);
  for (const host of ['private.example.com', 'mixed.example.com']) {
    const result = await (await get('host=' + host)).json();
    assert.equal(result.hybrid.state, 'unknown');
    assert.equal(result.classical.state, 'unknown');
  }
  assert.deepEqual(measurements, []);
  const [first, second] = await Promise.all([
    get('host=www.example.com').then(result => result.json()),
    get('host=www.example.com').then(result => result.json()),
  ]);
  assert.deepEqual(first, second);
  assert.equal(first.port, 443);
  assert.equal(first.host, 'www.example.com');
  assert.deepEqual(first.hybrid, { state: 'observed', group: 'X25519MLKEM768' });
  assert.deepEqual(first.classical, { state: 'refused' });
  assert.deepEqual(measurements, [{ host: 'www.example.com', ip: '8.8.8.8' }]);
});
