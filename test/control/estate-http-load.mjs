import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { digest, seal } from '../../src/operator-evidence.mjs';

export async function runEstateHttp({ dir, database, targets, observer, coordinator, bindings, targetDigest, policy, seconds }) {
  const operatorToken = randomBytes(32).toString('hex');
  const probeTokens = Array.from({ length: 4 }, () => randomBytes(32).toString('hex'));
  const keyPath = join(dir, 'coordinator.pem');
  const configPath = join(dir, 'coordinator.json');
  writeFileSync(keyPath, coordinator.privateKey, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ schemaVersion: 1,
    targets: targets.map(row => ({ ...row.configuration, coordinatorKeyPath: keyPath })),
    principals: [
      { id: 'estate-operator', role: 'operator', targets: targets.filter(row => row.target !== 'restricted').map(row => row.target),
        tokenSha256: digest(operatorToken), approvalKeyId: null },
      ...probeTokens.map((token, index) => ({ id: 'estate-probe-' + index, role: 'operator', targets: ['external'],
        tokenSha256: digest(token), approvalKeyId: null })),
    ] }), { mode: 0o600 });
  const server = spawn(process.execPath, [fileURLToPath(new URL('../../src/release-server.mjs', import.meta.url)), configPath, database], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_INTEGRATIONS_CONFIG: '', TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: '' },
  });
  const closed = once(server, 'close');
  let output = '';
  for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => { output = (output + chunk).slice(-2000); });
  try {
    const deadline = Date.now() + 10_000;
    let port;
    do {
      if (server.exitCode !== null || server.signalCode !== null) throw new Error('Estate coordinator did not start: ' + output);
      port = /listening on port (\d+)/.exec(output)?.[1];
      if (!port) await delay(50);
    } while (!port && Date.now() < deadline);
    assert.ok(port, 'The estate coordinator did not report its loopback port');
    const request = (route, check, token = operatorToken) => fetch('http://127.0.0.1:' + port + '/api/v1/' + route, {
      headers: { authorization: 'Bearer ' + token,
        ...(check && { 'content-type': 'application/json' }) }, signal: AbortSignal.timeout(5000),
      ...(check && { method: 'POST', body: JSON.stringify(check) }),
    });
    const read = async path => {
      const result = await request(path);
      const answer = await result.json();
      assert.ok(result.ok, answer.error);
      return answer;
    };
    const post = async (binding, time, token) => {
      const check = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: targetDigest,
        ...binding, policy, lane: 'live', observedAt: new Date(time).toISOString(), identitySha256: null,
        trust: 'rejected', operation: 'unverified', detail: 'Fixture client rejected the connection' }, observer.privateKey);
      const response = await request('trust-workflows/external/' + binding.workflow + '/check', check, token);
      const payload = await response.json();
      assert.ok(response.ok, payload.error);
    };
    async function postBatch(eligible, token = probeTokens[0]) {
      const time = Date.now();
      const results = await Promise.allSettled(eligible.map(binding => post(binding, time, token)));
      for (const result of results) if (result.status === 'rejected') throw result.reason;
    }
    await postBatch(bindings);
    await postBatch(bindings);
    assert.equal((await request('estate?target=restricted')).status, 403);
    assert.equal((await read('estate?search=restricted')).results.length, 0);
    assert.equal((await read('estate?kind=kubernetes&search=fulfillment')).results.length, 6);
    const desktop = 'desktop-15000.internal.example';
    const windowsQuery = 'estate?kind=windows&coverage=current&search=' + desktop;
    const indexed = await read(windowsQuery);
    assert.deepEqual(indexed.results.map(row => [row.name, row.source]), [[desktop, 'desktop-29']]);
    const first = await read('estate?kind=windows&search=server-');
    const second = await read('estate?kind=windows&search=server-&offset=' + first.next);
    assert.equal(first.results.length, 25);
    assert.equal(second.results[0].name, 'server-00026.internal.example');
    assert.equal((await read(windowsQuery + '&target=internal')).results.length, 0);
    const started = performance.now();
    const until = started + seconds * 1000;
    const timings = [];
    async function collect(index) {
      const own = bindings.filter((_, position) => position % 4 === index);
      let checks = 0;
      do {
        await postBatch(own, probeTokens[index]);
        checks += own.length;
        await delay(15);
      } while (performance.now() < until);
      return checks;
    }
    async function observe() {
      do {
        const before = performance.now();
        const [estate, windows, fleet, inbox] = await Promise.all([
          read('estate?search=site-180.example'),
          read(windowsQuery),
          read('trust-settings/external/windows-fleet-search?search=desktop-15000'),
          read('trust-incidents?target=external&owner=payments&search=checkout-'),
        ]);
        assert.equal(estate.results.length, 2);
        assert.equal(windows.results[0].id, indexed.results[0].id);
        assert.equal(fleet.results[0].source, 'desktop-29');
        assert.equal(inbox.incidents.length, bindings.length);
        timings.push(performance.now() - before);
        await delay(25);
      } while (performance.now() < until);
    }
    const outcomes = await Promise.allSettled([0, 1, 2, 3].map(collect).concat([observe(), observe(), observe()]));
    const checks = outcomes.slice(0, 4).reduce((total, item) => {
      if (item.status === 'rejected') throw item.reason;
      return total + item.value;
    }, 0);
    for (const item of outcomes.slice(4)) if (item.status === 'rejected') throw item.reason;
    timings.sort((a, b) => a - b);
    const p95 = Math.round(timings[Math.ceil(timings.length * 0.95) - 1]);
    return { checks, samples: timings.length, elapsedMs: Math.round(performance.now() - started), readP95Ms: p95 };
  } finally {
    if (server.exitCode === null && server.signalCode === null) server.kill();
    await closed;
  }
}
