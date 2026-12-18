// Records the operator console's API traffic against the real local coordinator started by
// fixtures/enterprise-operator-demo.mjs, for the public console replay at /demo/console/.
//
//   TRUSTSPAN_PLAYWRIGHT=/path/to/playwright/index.mjs node site/demo/console-replay/record.mjs
//
// A recording proxy sits between Chrome and the coordinator. Every /api/v1 exchange is saved with
// its coordinator response time and the scenario step it was observed in. Steps advance after each
// operator POST and after the fixture restores authorization. The role token and the connector
// token never reach the recording: the proxy drops request headers and the coordinator does not
// echo either token. The script fails if the operator token or a local path appears in the output.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { createEnterpriseDemo } from '../../../fixtures/enterprise-operator-demo.mjs';

assert.ok(process.env.TRUSTSPAN_PLAYWRIGHT, 'Set TRUSTSPAN_PLAYWRIGHT to the installed Playwright index.mjs');
const { chromium } = await import(pathToFileURL(process.env.TRUSTSPAN_PLAYWRIGHT).href);
const output = new URL('recording.json', import.meta.url);

const steps = [
  { id: 0, label: 'Shared revoked authorization: three incidents open, refund control still passing' },
  { id: 1, label: 'Checkout incident acknowledged' },
  { id: 2, label: 'Mitigation recorded on the checkout incident' },
  { id: 3, label: 'Authorization restored: workflows verified recovered with signed evidence' },
];
const exchanges = [];
let step = 0;
let coordinator;

const proxy = createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const body = Buffer.concat(chunks);
  const url = new URL(req.url, 'http://recorder');
  const headers = { ...req.headers };
  delete headers.host;
  const started = performance.now();
  const upstream = await fetch(coordinator + url.pathname + url.search, {
    method: req.method, headers, body: body.length ? body : undefined, redirect: 'manual',
  });
  const payload = Buffer.from(await upstream.arrayBuffer());
  const durationMs = Math.round(performance.now() - started);
  if (url.pathname.startsWith('/api/v1/')) {
    const exchange = { step, method: req.method, path: url.pathname.slice('/api/v1'.length) + url.search,
      status: upstream.status, durationMs, response: JSON.parse(payload.toString('utf8')) };
    if (body.length) exchange.request = JSON.parse(body.toString('utf8'));
    exchanges.push(exchange);
    if (req.method === 'POST' && upstream.ok) {
      exchange.advancesTo = ++step;
    }
  }
  const responseHeaders = Object.fromEntries([...upstream.headers].filter(([name]) =>
    !['content-encoding', 'content-length', 'transfer-encoding', 'connection'].includes(name)));
  res.writeHead(upstream.status, responseHeaders);
  res.end(payload);
});

const demo = await createEnterpriseDemo();
let browser;
let restore;
let operatorToken;
try {
  const started = await demo.reset();
  operatorToken = started.token;
  coordinator = new URL(started.url).origin;
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  const base = 'http://127.0.0.1:' + proxy.address().port;
  browser = await chromium.launch({ channel: 'chrome', headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
  page.setDefaultTimeout(20_000);
  const detail = page.locator('#incident-detail');
  const facts = detail.locator('.incident-facts');
  const group = page.locator('.incident-confirmed-group');
  const nav = name => page.locator('#console-views').getByRole('button', { name, exact: true });
  const settle = () => page.waitForLoadState('networkidle');
  async function openIncident(name, state = /./) {
    await page.locator('#incident-list').getByRole('button', { name }).filter({ hasText: state }).click();
    await detail.getByRole('heading', { name: name.source ?? name, exact: true }).waitFor();
    await facts.getByText('Delivery by destination', { exact: true }).click();
    await settle();
  }
  async function visitViews() {
    for (const name of ['Trust health', 'Releases', 'Estate inventory', 'CA retirement', 'Trust setup']) {
      await nav(name).click();
      await settle();
      await page.waitForTimeout(500);
      await settle();
    }
    await nav('Incidents').click();
    await settle();
  }
  async function download() {
    const file = page.waitForEvent('download');
    await detail.getByRole('button', { name: 'Download signed incident' }).click();
    await (await file).path();
  }
  async function filtered(search) {
    await page.locator('#incident-filters input[name=search]').fill(search);
    await page.getByRole('button', { name: 'Apply filters' }).click();
    await settle();
  }

  // Step 0: the outage as the operator first sees it.
  await page.goto(base + '/incidents');
  await page.getByLabel('Role token').fill(started.token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await group.getByRole('heading', { name: 'Confirmed shared cause · Revoked credential' }).waitFor();
  await settle();
  for (const name of ['Invoice approval', 'Shipment release', 'Customer checkout']) await openIncident(name);
  await filtered('checkout');
  await filtered('');
  await visitViews();
  await openIncident('Customer checkout');
  await download();

  // Steps 1 and 2: the operator responds.
  await detail.getByRole('button', { name: 'Acknowledge incident' }).click();
  await detail.getByText('Acknowledged by demo-operator', { exact: true }).waitFor();
  await settle();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.locator('#incident-list').getByText('Payments support · Acknowledged').waitFor();
  await settle();
  await openIncident('Customer checkout');
  await detail.getByLabel('Mitigation note').fill('Payments support verified the revoked grant. Prepare the approved replacement.');
  await detail.getByRole('button', { name: 'Add mitigation note' }).click();
  await detail.getByText('Mitigation by demo-operator', { exact: true }).waitFor();
  await settle();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await group.getByRole('heading').first().waitFor();
  await settle();
  for (const name of ['Invoice approval', 'Shipment release', 'Customer checkout']) await openIncident(name);
  await download();

  // Step 3: the fixture restores the shared authorization; workflows recover with signed outcomes.
  const restoring = performance.now();
  const recovered = await demo.recover();
  restore = { fromStep: step, toStep: step + 1, durationMs: Math.round(performance.now() - restoring),
    verifiedRecoveries: recovered.verifiedRecoveries, notifications: recovered.notifications };
  step += 1;
  // Let the inbox poll observe the change, as an operator watching the list would.
  await page.locator('#incident-notice').filter({ hasText: 'Incident list updates available' }).waitFor({ timeout: 25_000 });
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.getByText('No incidents match these filters.', { exact: true }).waitFor();
  await settle();
  await page.locator('#incident-filters select[name=state]').selectOption('recovered');
  await filtered('');
  await filtered('checkout');
  await filtered('');
  for (const name of ['Invoice approval', 'Shipment release', 'Customer checkout']) await openIncident(name, /Verified recovery/);
  await detail.getByText('Recovered with passing workflow evidence', { exact: true }).waitFor();
  await download();
  await visitViews();
} finally {
  await browser?.close();
  proxy.close();
  await demo.close();
}

const commit = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const recording = {
  schemaVersion: 1,
  kind: 'trustspan-console-replay',
  simulated: true,
  notice: 'Replay of a simulated environment. Data is recorded from a local test coordinator.',
  source: {
    fixture: 'fixtures/enterprise-operator-demo.mjs',
    coordinator: 'src/release-server.mjs',
    recorder: 'site/demo/console-replay/record.mjs',
    commit,
    recordedAt: new Date().toISOString(),
    timing: 'durationMs is the local loopback coordinator response time measured at the recording proxy.',
  },
  steps,
  restore,
  exchanges,
};
const text = JSON.stringify(recording, null, 1) + '\n';
for (const secret of [operatorToken, process.env.USERPROFILE, process.env.HOME, tmpdir(), 'Bearer '].filter(Boolean)) {
  assert.ok(!text.includes(secret) && !text.includes(JSON.stringify(secret).slice(1, -1)), 'The recording contains a local path or credential');
}
writeFileSync(output, text);
console.log('Recorded ' + exchanges.length + ' exchanges across ' + steps.length + ' steps to ' + output.pathname);
