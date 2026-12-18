import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { identifier } from './release-state.mjs';
import { signGraphSnapshot, validateGraphSnapshot } from './trust-graph.mjs';

async function collect(filename, includeSubmission) {
  const { signingKeyFile, snapshot, coordinator } = JSON.parse(readFileSync(filename, 'utf8'));
  const document = signGraphSnapshot(snapshot, readFileSync(signingKeyFile));
  if (!coordinator) {
    assert.ok(!includeSubmission, 'Ingestion evidence requires an enrolled coordinator');
    process.stdout.write(JSON.stringify(document) + '\n');
    return;
  }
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
  const { applied, coverage, disposition, receipt } = await response.json();
  assert.equal(typeof applied, 'boolean', 'Coordinator did not return a graph ingestion result');
  assert.ok(disposition === undefined || ['applied', 'duplicate', 'older'].includes(disposition) && applied === (disposition === 'applied'),
    'Coordinator returned an inconsistent graph ingestion result');
  if (includeSubmission) assert.ok(receipt && disposition, 'Coordinator did not return a signed ingestion receipt');
  process.stdout.write(JSON.stringify({ applied, coverage, disposition: disposition ?? (applied ? 'applied' : 'ignored'),
    ...(receipt && { receipt }), ...(includeSubmission && { submission: document }) }) + '\n');
}

try {
  const [mode, input, ...extra] = process.argv.slice(2);
  const check = mode === '--check';
  assert.ok(mode && !extra.length && (check ? input : input === undefined || input === '--include-submission'),
    'Usage: node src/trust-graph-collector.mjs graph-source.json [--include-submission] | --check snapshot.json');
  if (check) {
    const snapshot = validateGraphSnapshot(JSON.parse(readFileSync(input, 'utf8')));
    console.log(JSON.stringify({ schemaVersion: snapshot.schemaVersion, kind: snapshot.kind,
      source: snapshot.source, coverage: snapshot.coverage, relationships: snapshot.edges.length }));
  } else await collect(mode, input === '--include-submission');
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
