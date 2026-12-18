import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createPublicKey, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { digest, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { readCoordinatorBuild } from '../../src/coordinator-build.mjs';
import { restoreDatabase, snapshotDatabase } from '../../src/release-backup.mjs';
import { hash } from '../../src/release-state.mjs';
import { prepareEstateReconciliation, startEstateNotificationReceiver } from './estate-restore.mjs';
import { verifyEstateFailover } from './verify-estate-failover.mjs';

async function startEstateCoordinator(configPath, database, operatorToken, receiver) {
  const server = spawn(process.execPath, [fileURLToPath(new URL('../../src/release-server.mjs', import.meta.url)), configPath, database], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_INTEGRATIONS_CONFIG: receiver?.integrations ?? '', TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: '',
      ...(receiver && { NODE_EXTRA_CA_CERTS: receiver.ca }),
      KUBECONFIG: join(dirname(configPath), 'kubeconfig.json') },
  });
  const closed = once(server, 'close');
  const stop = async signal => {
    if (server.exitCode === null && server.signalCode === null) server.kill(signal);
    await closed;
  };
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
    const origin = 'http://127.0.0.1:' + port;
    const request = (route, check, token = operatorToken) => fetch(origin + '/api/v1/' + route, {
      headers: { authorization: 'Bearer ' + token,
        ...(check && { 'content-type': 'application/json' }) }, signal: AbortSignal.timeout(5000),
      ...(check && { method: 'POST', body: JSON.stringify(check) }),
    });
    return { origin, request, read: path => request(path).then(readResponse), stop };
  } catch (error) {
    await stop();
    throw error;
  }
}

async function readResponse(response) {
  const answer = await response.json();
  assert.ok(response.ok, answer.error);
  return answer;
}

async function verifyEstateBrowser(origin, operatorToken, scopedToken) {
  const { chromium } = await import(pathToFileURL(process.env.TRUSTSPAN_PLAYWRIGHT).href);
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    async function open(token, width) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(15_000);
      await page.goto(origin);
      await page.getByLabel('Role token').fill(token);
      await page.getByRole('button', { name: 'Connect', exact: true }).click();
      if (width < 960) await page.getByRole('button', { name: 'Menu', exact: true }).click();
      await page.getByRole('navigation', { name: 'Trustspan workspace' }).getByRole('button', { name: 'Estate inventory' }).click();
      const inventory = page.locator('#inventory');
      const filters = inventory.locator('#estate-filters');
      const term = filters.getByLabel('Find assets');
      const results = inventory.locator('#estate-results');
      const target = filters.locator('select[name=target]');
      const find = async (kind, value, targetId = '', coverage = '') => {
        await filters.getByLabel('Asset type').selectOption(kind);
        await target.selectOption(targetId);
        await filters.locator('select[name=coverage]').selectOption(coverage);
        await term.fill(value);
        await term.press('Enter');
      };
      return { page, inventory, target, term, results, find };
    }
    const { page, inventory, term, results, find } = await open(operatorToken, 1440);
    const selectedIds = [];
    async function choose(kind, query, name, target, coverage) {
      await find(kind, query, target, coverage);
      const choice = results.getByRole('checkbox', { name, exact: true });
      await choice.focus();
      await choice.press('Space');
      assert.ok(await choice.isChecked());
      selectedIds.push(await choice.getAttribute('value'));
    }
    await choose('domain', 'site-180.example', 'site-180.example', 'external', 'current');
    await choose('certificate', 'site-180.example', 'CN=site-180.example', 'external', 'current');
    await choose('certificate', 'printer-259.corp.example', 'CN=printer-259.corp.example', 'internal');
    await choose('windows', 'desktop-15000', 'desktop-15000.internal.example', 'external', 'current');
    // The loopback coordinator has cached fixture workloads and an empty kubeconfig.
    // A background refresh can mark the cached workload stale before the browser reaches it.
    await choose('kubernetes', 'worker-7-job', 'worker-7-job', 'kube-7');
    await results.getByText(/Job.*fulfillment.*OutOfSync.*Missing/).waitFor();
    await find('windows', 'server-', 'external');
    await results.getByRole('checkbox', { name: 'server-00001.internal.example', exact: true }).waitFor();
    const firstPage = await results.getByRole('checkbox').evaluateAll(inputs => inputs.map(input => input.value));
    assert.equal(firstPage.length, 25);
    await inventory.getByRole('button', { name: 'Select all on page', exact: true }).click();
    await term.fill('unapplied query');
    await inventory.getByRole('navigation', { name: 'Inventory pages' }).getByRole('button', { name: 'Next', exact: true }).click();
    const secondPage = results.getByRole('checkbox', { name: 'server-00026.internal.example', exact: true });
    await secondPage.check();
    assert.equal(await term.inputValue(), 'unapplied query');
    selectedIds.push(...firstPage, await secondPage.getAttribute('value'));
    await inventory.getByText('31 assets selected', { exact: true }).waitFor();
    async function download(name) {
      const started = page.waitForEvent('download');
      await inventory.getByRole('button', { name, exact: true }).click();
      return JSON.parse(readFileSync(await (await started).path(), 'utf8'));
    }
    const selected = await download('Export selected assets');
    assert.equal(selected.count, 31);
    assert.deepEqual(selected.assets.map(row => row.id), selectedIds);
    assert.deepEqual(new Set(selected.assets.map(row => row.kind)), new Set(['domain', 'certificate', 'windows', 'kubernetes']));
    await find('certificate', 'site-', 'external', 'current');
    await inventory.getByText('Showing assets 1–25', { exact: true }).waitFor();
    await term.fill('unapplied export query');
    const filtered = await download('Export search results');
    assert.equal(filtered.count, 180);
    assert.equal(new Set(filtered.assets.map(row => row.id)).size, 180);
    assert.ok(filtered.assets.every(row => row.target === 'external' && row.kind === 'certificate' && row.coverage === 'current'));
    const phone = await open(scopedToken, 390);
    const targets = await phone.target.locator('option').evaluateAll(options => options.map(option => option.value));
    assert.deepEqual(targets, ['', 'external']);
    await phone.find('certificate', 'printer-259.corp.example');
    await phone.inventory.getByText('No assets match these filters.', { exact: true }).waitFor();
    await phone.find('windows', 'desktop-15000', 'external');
    await phone.results.getByRole('checkbox', { name: 'desktop-15000.internal.example', exact: true }).waitFor();
    assert.ok(await phone.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    console.log('Chrome verified unmocked estate search, 31 selected exports across asset types and pages, 180 filtered certificates, and scoped phone access.');
  } finally {
    await browser.close();
  }
}

function readEstateSnapshot(path, scope) {
  const snapshot = new DatabaseSync(path, { readOnly: true });
  try {
    const events = new Map();
    const actions = new Map();
    for (const { document } of snapshot.prepare('SELECT document FROM trust_incident_events WHERE scope=? ORDER BY rowid').iterate(scope)) {
      const event = JSON.parse(document);
      if (!events.has(event.id)) events.set(event.id, []);
      events.get(event.id).push(event);
    }
    for (const { incident, document } of snapshot.prepare('SELECT incident, document FROM trust_incident_actions WHERE scope=? ORDER BY rowid').iterate(scope)) {
      if (!actions.has(incident)) actions.set(incident, []);
      actions.get(incident).push(JSON.parse(document));
    }
    const checks = new Map(snapshot.prepare('SELECT event, document FROM trust_incident_checks WHERE scope=?').all(scope)
      .map(({ event, document }) => [event, JSON.parse(document)]));
    const alerts = snapshot.prepare('SELECT id FROM trust_notifications WHERE scope=? ORDER BY id').all(scope).map(row => row.id);
    return { events, actions, checks, alerts };
  } finally {
    snapshot.close();
  }
}

async function verifyEstateStandby({ dir, backup, configPath, operatorToken, restrictedToken, inboxQuery, initial, heldPath,
  held, windowsQuery, indexedId, workloadId, acknowledgment, mitigation, recoveryChecks, verification, targetDigest, assetIdsSha256, reconcile }) {
  const evidenceFile = process.env.TRUSTSPAN_ESTATE_FAILOVER_EVIDENCE;
  const sourceRevision = evidenceFile && readCoordinatorBuild()?.sourceRevision;
  if (evidenceFile) assert.ok(sourceRevision, 'Use an exact CLI package with SOURCE_COMMIT when capturing failover evidence');
  const receiver = await startEstateNotificationReceiver(dir, held.id, sourceRevision);
  let standby;
  try {
    const began = performance.now();
    const database = join(dir, 'estate-standby.sqlite');
    await restoreDatabase(backup.path, backup.sha256, database);
    standby = await startEstateCoordinator(configPath, database, operatorToken, receiver);
    const readyMs = Math.round(performance.now() - began);
    const expected = readEstateSnapshot(backup.path, targetDigest);
    const verificationKey = createPublicKey(verification.coordinatorKey);
    const { read, request } = standby;
    const reportQuery = '?id=' + held.id;
    const [estate, windows, inbox, report] = await Promise.all([
      read('estate/export'),
      read(windowsQuery),
      read(inboxQuery),
      read(heldPath + reportQuery),
    ]);
    assert.equal(estate.count, 20_832);
    assert.equal(new Set(estate.assets.map(row => row.id)).size, estate.count);
    assert.ok(estate.assets.every(row => row.target !== 'restricted'));
    assert.equal(estateAssetIds(estate), assetIdsSha256, 'Restored assets differ from the authorized primary export');
    assert.equal(windows.results[0].id, indexedId);
    const selection = await request('estate/export', { ids: [workloadId, indexedId] }).then(readResponse);
    assert.deepEqual(selection.assets.map(row => row.id), [workloadId, indexedId]);
    assert.equal((await request('estate/export?target=restricted')).status, 403);
    assert.equal((await request('estate/export', { ids: [workloadId] }, restrictedToken)).status, 409);
    assert.deepEqual(new Set(inbox.incidents.map(row => row.id)), new Set(initial.map(row => row.id)));
    assert.equal(report.response.reconcileOnly, true);
    assert.equal(report.events.at(-1).open, true);
    assert.deepEqual(report.events, held.events.slice(0, report.events.length));
    assert.deepEqual(report.actions, held.actions);
    assert.deepEqual(new Set(expected.events.keys()), new Set(initial.map(row => row.id)));
    let signedIncidentEvents = 0;
    const heldReports = new Map();
    for (const incident of initial) {
      const path = 'trust-workflows/external/' + incident.workflow + '/incident';
      const query = '?id=' + incident.id;
      const [detail, signed] = await Promise.all([read(path + query), read(path + '-export' + query)]);
      const evidence = openSignedEnvelope(signed, 'trust-incident', [verificationKey]).payload;
      const events = expected.events.get(incident.id);
      const actions = expected.actions.get(incident.id) ?? [];
      assert.equal(evidence.id, incident.id);
      assert.equal(evidence.workflow, incident.workflow);
      assert.equal(evidence.targetSha256, targetDigest);
      assert.equal(detail.response.reconcileOnly, true);
      assert.equal(detail.events.at(-1).open, true);
      assert.deepEqual(detail.events, events);
      assert.deepEqual(detail.actions, actions);
      assert.deepEqual(evidence.events, events);
      assert.deepEqual(evidence.actions, actions);
      const checks = events.map(event => expected.checks.get(hash(event)));
      assert.ok(checks.every(Boolean), 'The snapshot is missing an incident evidence record');
      assert.deepEqual(evidence.checks, checks);
      signedIncidentEvents += events.length;
      if (evidenceFile) heldReports.set(incident.id, signed);
    }
    const heldCheckPath = heldPath.replace(/incident$/, 'check');
    for (const [path, document] of [[heldPath, acknowledgment], [heldCheckPath, recoveryChecks.get(heldCheckPath)()]]) {
      const denied = await request(path, document);
      assert.equal(denied.status, 409);
      assert.match((await denied.json()).error, /reconcile-only/);
    }
    const databaseView = new DatabaseSync(database, { readOnly: true });
    try {
      const queued = databaseView.prepare(`SELECT id, sent_at, json_extract(document,'$.workflow') AS workflow,
        json_extract(document,'$.kind') AS kind FROM trust_notifications WHERE scope=?`).all(targetDigest);
      assert.deepEqual(new Set(queued.map(row => row.workflow)), new Set(initial.map(row => row.workflow)));
      assert.equal(queued.length, initial.length);
      assert.deepEqual(queued.map(row => row.id).sort(), expected.alerts, 'Opening alert delivery IDs changed on restore');
      assert.ok(queued.every(row => row.kind === 'trust-incident-opened' && row.sent_at === null));
      await delay(1_100);
      assert.equal(receiver.attempts.length, 0, 'The held standby must not attempt delivery');
      const reconciledTargets = await reconcile(database);
      for (const action of [acknowledgment, mitigation]) await request(heldPath, action).then(readResponse);
      for (const [path, check] of recoveryChecks) await request(path, check()).then(readResponse);
      const confirmation = databaseView.prepare('SELECT count(*) AS count FROM trust_notifications WHERE scope=? AND sent_at IS NOT NULL');
      // The receiver drops one response so the coordinator must wait for its normal first retry.
      const deadline = Date.now() + 75_000;
      const expectedReceipts = initial.length * 2;
      while (confirmation.get(targetDigest).count < expectedReceipts && Date.now() < deadline) {
        assert.equal(receiver.errors.length, 0, receiver.errors[0]?.message);
        await delay(100);
      }
      assert.equal(confirmation.get(targetDigest).count, expectedReceipts, 'Every opening and recovery must reach the receiver');
      assert.equal(receiver.receipts.size, expectedReceipts);
      assert.equal(receiver.attempts.length, expectedReceipts + 1, 'Only the lost response should be retried');
      const openings = new Map(queued.map(row => [row.workflow, hash({ event: row.id, destination: 'webhook:estate-receiver' })]));
      const attemptsByIncident = Map.groupBy(receiver.attempts, row => row.incident);
      const incidents = [];
      for (const incident of initial) {
        const path = 'trust-workflows/external/' + incident.workflow + '/incident';
        const query = '?id=' + incident.id;
        const detail = await read(path + query);
        assert.equal(detail.response.reconcileOnly, false);
        assert.equal(detail.events.at(-1).open, false);
        assert.deepEqual(detail.events.slice(0, -1), expected.events.get(incident.id));
        assert.ok(detail.response.requirements.length && detail.response.requirements.every(item => item.status === 'verified'));
        assert.deepEqual(detail.actions, expected.actions.get(incident.id) ?? []);
        const { events, status } = detail.response.notification;
        assert.equal(status, 'delivered');
        assert.deepEqual(events.map(item => item.kind), ['trust-incident-opened', 'trust-incident-recovered']);
        const attempts = attemptsByIncident.get(incident.id);
        const receipt = openings.get(incident.workflow);
        const expectedOpeningAttempts = incident.id === held.id ? [receipt, receipt] : [receipt];
        assert.deepEqual(attempts.slice(0, -1).map(row => [row.kind, row.id]),
          expectedOpeningAttempts.map(id => ['trust-incident-opened', id]));
        assert.equal(attempts.at(-1).kind, 'trust-incident-recovered');
        if (evidenceFile) incidents.push({ held: heldReports.get(incident.id), recovered: await read(path + '-export' + query) });
      }
      if (evidenceFile) {
        const packet = { schemaVersion: 1, evidenceClass: 'fixture', verification, receiverKey: receiver.receiverKey,
          incidents, attempts: receiver.signedAttempts };
        verifyEstateFailover(packet, sourceRevision);
        writeFileSync(evidenceFile, JSON.stringify(packet) + '\n');
      }
      return { snapshotMs: backup.snapshotMs, standbyReadyMs: readyMs, restoredAssets: estate.count,
        preservedIncidents: inbox.incidents.length, signedIncidentEvents, preservedOperatorActions: report.actions.length,
        openingAlertsQueued: queued.length, reconciledTargets, standbyRecoveries: initial.length,
        receiverRecords: receiver.receipts.size, retriedDeliveries: receiver.attempts.length - receiver.receipts.size };
    } finally {
      databaseView.close();
    }
  } finally {
    try {
      await standby?.stop();
    } finally {
      await receiver.stop();
    }
  }
}

const estateAssetIds = estate => digest(JSON.stringify(estate.assets.map(row => row.id).sort()));

export async function runEstateHttp({ dir, database, targets, observer, approver, coordinator, bindings, targetDigest, policy, seconds, failover }) {
  const operatorToken = randomBytes(32).toString('hex');
  const probeTokens = Array.from({ length: 4 }, () => randomBytes(32).toString('hex'));
  const keyPath = join(dir, 'coordinator.pem');
  const configPath = join(dir, 'coordinator.json');
  writeFileSync(join(dir, 'kubeconfig.json'), JSON.stringify({ apiVersion: 'v1', kind: 'Config', clusters: [], contexts: [], users: [] }),
    { mode: 0o600 });
  writeFileSync(keyPath, coordinator.privateKey, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({ schemaVersion: 1,
    targets: targets.map(row => ({ ...row.configuration, coordinatorKeyPath: keyPath })),
    principals: [
      { id: 'estate-operator', role: 'operator', targets: targets.filter(row => row.target !== 'restricted').map(row => row.target),
        tokenSha256: digest(operatorToken), approvalKeyId: null },
      ...probeTokens.map((token, index) => ({ id: 'estate-probe-' + index, role: 'operator', targets: ['external'],
        tokenSha256: digest(token), approvalKeyId: null })),
    ] }), { mode: 0o600 });
  const reconcile = failover ? prepareEstateReconciliation(configPath, database, observer, approver) : null;
  const primary = await startEstateCoordinator(configPath, database, operatorToken);
  const { request, read } = primary;
  try {
    const send = async (path, document, token) => {
      const response = await request(path, document, token);
      const payload = await response.json();
      assert.ok(response.ok, payload.error);
    };
    const checkFor = (binding, time, passing) =>
      seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: targetDigest,
        ...binding, policy, lane: 'live', observedAt: new Date(time).toISOString(), identitySha256: passing ? targetDigest : null,
        trust: passing ? 'accepted' : 'rejected', operation: passing ? 'passed' : 'unverified',
        detail: passing ? 'Fixture checkout completed' : 'Fixture client rejected the connection' }, observer.privateKey);
    let activeBatches = 0;
    async function postBatch(eligible, token = probeTokens[0], recovery = new Set()) {
      const time = Date.now();
      activeBatches++;
      try {
        const results = await Promise.allSettled(eligible.map(binding => send('trust-workflows/external/' + binding.workflow + '/check',
          checkFor(binding, time, recovery.has(binding.workflow)), token)));
        for (const result of results) if (result.status === 'rejected') throw result.reason;
      } finally {
        activeBatches--;
      }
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
    if (process.env.TRUSTSPAN_PLAYWRIGHT) await verifyEstateBrowser(primary.origin, operatorToken, probeTokens[0]);
    const recovering = new Set(bindings.slice(0, bindings.length / 2).map(row => row.workflow));
    const heldIncident = initial.find(row => !recovering.has(row.workflow));
    const heldPath = 'trust-workflows/external/' + heldIncident.workflow + '/incident';
    const mitigation = 'Operator staged the approved replacement and is waiting for a passing check.';
    const acknowledgment = { incident: heldIncident.id, request: randomUUID(), type: 'acknowledged', note: '' };
    const mitigationAction = { ...acknowledgment, request: randomUUID(), type: 'mitigation', note: mitigation };
    const started = performance.now();
    const recoverAt = started + seconds * 500;
    const until = started + seconds * 1000;
    const timings = [];
    let visibleRecoveries = 0;
    let backupFinished = !failover;
    async function collect(index) {
      const own = bindings.filter((_, position) => position % 4 === index);
      let checks = 0;
      let recoverySent = false;
      do {
        const recoveringNow = backupFinished && performance.now() >= recoverAt;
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
        const recovered = index === 2 && backupFinished && before >= recoverAt;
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
      await send(heldPath, acknowledgment);
      await send(heldPath, mitigationAction);
      await send(heldPath, acknowledgment);
    }
    async function captureDuringTraffic(actions) {
      try {
        await actions;
        await delay(seconds * 250);
        const deadline = performance.now() + 5000;
        while (!activeBatches && performance.now() < deadline) await delay(5);
        assert.ok(activeBatches > 0, 'No signed ingestion requests were in flight at snapshot start');
        const path = join(dir, 'estate-snapshot.sqlite');
        const capture = performance.now();
        const snapshot = await snapshotDatabase(database, path);
        return { path, sha256: snapshot.sha256, snapshotMs: Math.round(performance.now() - capture) };
      } finally {
        backupFinished = true;
      }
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
        selectedAssets: selection.count, ...(failover && { assetIdsSha256: estateAssetIds(result) }) };
    }
    const actions = respond();
    const capture = failover ? captureDuringTraffic(actions) : Promise.resolve(null);
    const outcomes = await Promise.allSettled([0, 1, 2, 3].map(collect).concat([0, 1, 2].map(observe), actions, capture, exportDuringTriage()));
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
    const { assetIdsSha256, ...exportStats } = outcomes.at(-1).value;
    const stats = { checks, samples: timings.length, elapsedMs, readP95Ms: p95,
      recovered: recovered.incidents.length, visibleRecoveries, open: open.incidents.length, operatorActions: held.actions.length,
      ...exportStats };
    if (!failover) return stats;
    const backup = outcomes.at(-2).value;
    const recoveryChecks = new Map(bindings.map(binding => [
      'trust-workflows/external/' + binding.workflow + '/check', () => checkFor(binding, Date.now(), true),
    ]));
    await primary.stop('SIGKILL');
    const recoveredEstate = await verifyEstateStandby({ dir, backup, configPath, operatorToken, restrictedToken: probeTokens[0],
      inboxQuery, initial, heldPath, held, windowsQuery, indexedId: indexed.results[0].id, workloadId: workload.results[0].id,
      acknowledgment, mitigation: mitigationAction, recoveryChecks,
      verification: targets.find(row => row.target === 'external').configuration.verification, targetDigest, assetIdsSha256, reconcile });
    return { ...stats, failover: recoveredEstate };
  } finally {
    await primary.stop();
  }
}
