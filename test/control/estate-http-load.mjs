import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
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
    const send = async (path, document, token) => {
      const response = await request(path, document, token);
      const payload = await response.json();
      assert.ok(response.ok, payload.error);
    };
    const post = async (binding, time, token, passing) => {
      const check = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: targetDigest,
        ...binding, policy, lane: 'live', observedAt: new Date(time).toISOString(), identitySha256: passing ? targetDigest : null,
        trust: passing ? 'accepted' : 'rejected', operation: passing ? 'passed' : 'unverified',
        detail: passing ? 'Fixture checkout completed' : 'Fixture client rejected the connection' }, observer.privateKey);
      await send('trust-workflows/external/' + binding.workflow + '/check', check, token);
    };
    async function postBatch(eligible, token = probeTokens[0], recovery = new Set()) {
      const time = Date.now();
      const results = await Promise.allSettled(eligible.map(binding => post(binding, time, token, recovery.has(binding.workflow))));
      for (const result of results) if (result.status === 'rejected') throw result.reason;
    }
    await postBatch(bindings);
    await postBatch(bindings);
    assert.equal((await request('estate?target=restricted')).status, 403);
    assert.equal((await request('estate/export?target=restricted')).status, 403);
    assert.equal((await request('estate/export?offset=25')).status, 400);
    const scopedReply = await request('estate/export?kind=certificate&coverage=current&search=site-', undefined, probeTokens[0]);
    assert.equal(scopedReply.status, 200);
    const scopedExport = await scopedReply.json();
    assert.equal(scopedExport.count, 180);
    assert.ok(scopedExport.assets.every(row => row.target === 'external' && row.kind === 'certificate' && row.coverage === 'current'));
    assert.equal((await read('estate?search=restricted')).results.length, 0);
    assert.equal((await read('estate?kind=kubernetes&coverage=enrolled&search=fulfillment')).results.length, 6);
    const workload = await read('estate?kind=kubernetes&target=kube-7&search=worker-7-job');
    assert.deepEqual(workload.results.map(row => row.details), ['Job · fulfillment · OutOfSync · Missing']);
    assert.equal((await read('estate?kind=kubernetes&search=secret-worker')).results.length, 0);
    const desktop = 'desktop-15000.internal.example';
    const windowsQuery = 'estate?kind=windows&coverage=current&search=' + desktop;
    const indexed = await read(windowsQuery);
    assert.deepEqual(indexed.results.map(row => [row.name, row.source]), [[desktop, 'desktop-29']]);
    const first = await read('estate?kind=windows&search=server-');
    const second = await read('estate?kind=windows&search=server-&offset=' + first.next);
    assert.equal(first.results.length, 25);
    assert.equal(second.results[0].name, 'server-00026.internal.example');
    assert.equal((await read(windowsQuery + '&target=internal')).results.length, 0);
    const scopedSelection = await request('estate/export', { ids: [scopedExport.assets[0].id, indexed.results[0].id] }, probeTokens[0]);
    assert.equal(scopedSelection.status, 200);
    assert.deepEqual((await scopedSelection.json()).assets.map(row => row.kind), ['certificate', 'windows']);
    const rejectedSelection = await request('estate/export', { ids: [scopedExport.assets[0].id, '0'.repeat(64)] }, probeTokens[0]);
    assert.equal(rejectedSelection.status, 409);
    assert.match((await rejectedSelection.json()).error, /no longer available/);
    const unauthorizedSelection = await request('estate/export', { ids: [workload.results[0].id] }, probeTokens[0]);
    assert.equal(unauthorizedSelection.status, 409);
    assert.match((await unauthorizedSelection.json()).error, /no longer available/);
    const inboxQuery = 'trust-incidents?target=external&owner=payments&search=checkout-';
    const initial = (await read(inboxQuery)).incidents;
    assert.equal(initial.length, bindings.length);
    const recovering = new Set(bindings.slice(0, bindings.length / 2).map(row => row.workflow));
    const heldIncident = initial.find(row => !recovering.has(row.workflow));
    const heldPath = 'trust-workflows/external/' + heldIncident.workflow + '/incident';
    const mitigation = 'Operator staged the approved replacement and is waiting for a passing check.';
    const started = performance.now();
    const recoverAt = started + seconds * 500;
    const until = started + seconds * 1000;
    const timings = [];
    let visibleRecoveries = 0;
    async function collect(index) {
      const own = bindings.filter((_, position) => position % 4 === index);
      let checks = 0;
      let recoverySent = false;
      do {
        const recoveringNow = performance.now() >= recoverAt;
        await postBatch(own, probeTokens[index], recoveringNow ? recovering : undefined);
        recoverySent ||= recoveringNow;
        checks += own.length;
        await delay(15);
      } while (performance.now() < until || !recoverySent);
      return checks;
    }
    async function observe(index) {
      do {
        const before = performance.now();
        const recovered = index === 2 && before >= recoverAt;
        const [estate, windows, fleet, inbox] = await Promise.all([
          read('estate?search=site-180.example'),
          read(windowsQuery),
          read('trust-settings/external/windows-fleet-search?search=desktop-15000'),
          read(inboxQuery + (recovered ? '&state=recovered' : '')),
        ]);
        assert.equal(estate.results.length, 2);
        assert.equal(windows.results[0].id, indexed.results[0].id);
        assert.equal(fleet.results[0].source, 'desktop-29');
        assert.ok(inbox.incidents.length <= (recovered ? recovering.size : bindings.length));
        assert.ok(inbox.incidents.every(row => recovered ? recovering.has(row.workflow) && !row.open : row.open));
        if (recovered) visibleRecoveries = Math.max(visibleRecoveries, inbox.incidents.length);
        timings.push(performance.now() - before);
        await delay(25);
      } while (performance.now() < until);
    }
    async function respond() {
      const response = { incident: heldIncident.id, request: randomUUID(), type: 'acknowledged', note: '' };
      await send(heldPath, response);
      await send(heldPath, { ...response, request: randomUUID(), type: 'mitigation', note: mitigation });
      await send(heldPath, response);
    }
    async function exportDuringTriage() {
      const began = performance.now();
      const result = await read('estate/export');
      const exportMs = Math.round(performance.now() - began);
      assert.equal(result.count, 20_832);
      assert.equal(result.assets.length, result.count);
      assert.equal(new Set(result.assets.map(row => row.id)).size, result.count);
      assert.ok(result.assets.every(row => row.target !== 'restricted'));
      const anchors = [indexed.results[0], workload.results[0]];
      const chosen = anchors.concat(result.assets.filter(row => anchors.every(anchor => anchor.id !== row.id)).slice(0, 998));
      const selectionBegan = performance.now();
      const reply = await request('estate/export', { ids: chosen.map(row => row.id) });
      const selection = await reply.json();
      assert.equal(reply.status, 200, selection.error);
      assert.deepEqual(selection.assets.map(row => row.id), chosen.map(row => row.id));
      return { exportMs, exportedAssets: result.count, selectedExportMs: Math.round(performance.now() - selectionBegan),
        selectedAssets: selection.count };
    }
    const outcomes = await Promise.allSettled([0, 1, 2, 3].map(collect).concat([0, 1, 2].map(observe), respond(), exportDuringTriage()));
    const checks = outcomes.slice(0, 4).reduce((total, item) => {
      if (item.status === 'rejected') throw item.reason;
      return total + item.value;
    }, 0);
    for (const item of outcomes.slice(4)) if (item.status === 'rejected') throw item.reason;
    const elapsedMs = Math.round(performance.now() - started);
    const [open, recovered, held] = await Promise.all([
      read(inboxQuery), read(inboxQuery + '&state=recovered'), read(heldPath + '?id=' + heldIncident.id),
    ]);
    assert.deepEqual(new Set(recovered.incidents.map(row => row.workflow)), recovering);
    assert.deepEqual(new Set(open.incidents.map(row => row.workflow)),
      new Set(bindings.filter(row => !recovering.has(row.workflow)).map(row => row.workflow)));
    assert.equal(open.incidents.find(row => row.id === heldIncident.id).acknowledged, true);
    assert.deepEqual(held.actions.map(row => [row.type, row.note]), [['acknowledged', ''], ['mitigation', mitigation]]);
    for (const row of recovered.incidents) {
      const report = await read('trust-workflows/external/' + row.workflow + '/incident?id=' + row.id);
      assert.equal(report.events.at(-1).open, false);
      assert.ok(report.response.requirements.length && report.response.requirements.every(item => item.status === 'verified'));
    }
    timings.sort((a, b) => a - b);
    const p95 = Math.round(timings[Math.ceil(timings.length * 0.95) - 1]);
    return { checks, samples: timings.length, elapsedMs, readP95Ms: p95,
      recovered: recovered.incidents.length, visibleRecoveries, open: open.incidents.length, operatorActions: held.actions.length,
      ...outcomes.at(-1).value };
  } finally {
    if (server.exitCode === null && server.signalCode === null) server.kill();
    await closed;
  }
}
