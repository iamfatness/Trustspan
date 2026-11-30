import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { identifier } from './release-state.mjs';
import { signGraphSnapshot } from './trust-graph.mjs';

try {
  const [filename, ...extra] = process.argv.slice(2);
  assert.ok(filename && !extra.length, 'Usage: node src/trust-graph-collector.mjs graph-source.json');
  const { signingKeyFile, snapshot, coordinator } = JSON.parse(readFileSync(filename, 'utf8'));
  const document = signGraphSnapshot(snapshot, readFileSync(signingKeyFile));
  if (!coordinator) process.stdout.write(JSON.stringify(document) + '\n');
  else {
    const url = new URL(coordinator.origin);
    assert.ok((url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === '127.0.0.1')) &&
      url.href === url.origin + '/', 'Use a coordinator HTTPS origin or loopback');
    assert.match(coordinator.target, identifier);
    assert.match(coordinator.tokenEnv, /^[A-Z][A-Z0-9_]{1,100}$/);
    const token = process.env[coordinator.tokenEnv];
    assert.ok(token && !/[\r\n]/.test(token), 'Collector credential unavailable');
    const path = '/api/v1/trust-workflows/' + coordinator.target + '/' + snapshot.workflow + '/graph-source';
    const response = await fetch(new URL(path, url), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(document) });
    assert.ok(response.ok, 'Coordinator rejected graph snapshot with HTTP ' + response.status);
    process.stdout.write('Submitted signed graph snapshot\n');
  }
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
