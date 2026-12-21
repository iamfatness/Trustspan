import assert from 'node:assert/strict';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createEnterpriseDemo } from '../../fixtures/enterprise-operator-demo.mjs';
import { scoreOperatorTrial } from '../../fixtures/enterprise-operator-trial.mjs';

const correct = { workflow: true, owner: true, nextAction: true };
assert.equal(scoreOperatorTrial(59_999, true, correct), true);
assert.equal(scoreOperatorTrial(60_000, true, correct), false);
assert.equal(scoreOperatorTrial(1, false, correct), false);
for (const item of Object.keys(correct)) {
  assert.equal(scoreOperatorTrial(1, true, { ...correct, [item]: false }), false);
}

assert.ok(process.env.TRUSTSPAN_PLAYWRIGHT, 'Set TRUSTSPAN_PLAYWRIGHT to the installed Playwright index.mjs');
const { chromium } = await import(pathToFileURL(process.env.TRUSTSPAN_PLAYWRIGHT).href);
const demo = await createEnterpriseDemo();

async function checkOperatorOverview(browser, url, token) {
  const page = await browser.newPage({ reducedMotion: 'reduce' });
  page.setDefaultTimeout(10_000);
  const focused = selector => page.locator(selector + ':focus').waitFor();
  const checkWidth = async width => {
    await page.setViewportSize({ width, height: 840 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      'Console overflow at ' + width + 'px');
  };
  const overview = async () => {
    const menu = page.locator('#mobile-navigation');
    if (await menu.isVisible()) await menu.press('Enter');
    await page.locator('#show-overview').press('Enter');
    await focused('#overview-title');
    await page.locator('.workflow-list').waitFor();
  };
  try {
    await page.goto(new URL('/', url).href);
    await checkWidth(320);
    assert.equal(await page.locator('#release-view').isVisible(), false);
    await page.locator('#token').fill(token);
    await page.locator('#token').press('Enter');
    await page.getByText(/3 open incidents across 4 workflows/).waitFor();
    assert.equal(await page.locator('#token').inputValue(), '');
    assert.equal(await page.locator('.workflow-list li').count(), 4);
    await checkWidth(390);
    await page.getByRole('button', { name: /Investigate · Customer checkout/ }).press('Enter');
    await focused('#incident-detail-title');
    assert.equal(await page.locator('#incident-detail-title').innerText(), 'Customer checkout');
    assert.equal(await page.locator('#incident-list').isVisible(), false);
    await page.keyboard.press('Escape');
    await focused('.incident-choice');
    const search = page.locator('#incident-filters input[name=search]');
    await search.fill('no matching workflow');
    await search.press('Enter');
    await page.getByText('No incidents match these filters.').waitFor();
    await page.locator('#reset-incident').press('Space');
    await focused('#incident-filters input[name=search]');
    await page.locator('.incident-choice').first().waitFor();
    assert.equal(await search.inputValue(), '');

    await checkWidth(768);
    await overview();
    await page.getByRole('button', { name: /Review checks · Refund control/ }).press('Enter');
    await focused('.trust-workflow h3');
    assert.equal(await page.locator('h3:focus').innerText(), 'Refund control');
    await page.locator('#workflow-choice').selectOption('enterprise-demo/checkout');
    assert.equal(await page.locator('h3:focus').innerText(), 'Customer checkout');
    await overview();
    await page.getByRole('button', { name: 'Checks and rollouts' }).press('Enter');
    await focused('.trust-target h2');
    await checkWidth(1366);
    for (const [label, value] of [['Workflow impact', 'impact'], ['Issuer lifecycle', 'issuers'],
      ['Service and certificate map', 'topology']]) {
      await overview();
      await page.getByRole('button', { name: label }).press('Enter');
      await page.locator('#trust-settings-content > *').first().waitFor();
      assert.equal(await page.locator('#trust-settings-target').inputValue(), 'enterprise-demo');
      assert.equal(await page.locator('#trust-settings-view').inputValue(), value);
      await checkWidth(390);
      await checkWidth(1366);
    }
    await page.route('**/api/v1/trust-workflows', route => route.fulfill({
      json: { targets: [{ target: 'enterprise-demo', discovery: { configured: false }, workflows: [] }] },
    }), { times: 1 });
    await page.locator('#show-overview').click();
    await page.getByText(/No workflows yet/).waitFor();
    assert.equal(await page.locator('.workflow-list').count(), 0);
    await page.locator('#refresh-overview').click();
    await page.getByText(/3 open incidents across 4 workflows/).waitFor();
  } finally {
    await page.close();
  }
}

let browser;
try {
  const { url, token, incidents } = await demo.reset();
  browser = await chromium.launch({ channel: 'chrome', headless: true });
  await checkOperatorOverview(browser, url, token);
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, permissions: ['clipboard-read', 'clipboard-write'] });
  page.setDefaultTimeout(15_000);
  const started = performance.now();
  await page.goto(url);
  await page.getByLabel('Role token').fill(token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  const group = page.locator('.incident-confirmed-group');
  await group.getByRole('heading', { name: 'Confirmed shared cause · Revoked credential' }).waitFor();
  assert.equal(await group.getByRole('button').count(), incidents.length);
  await group.getByRole('button', { name: /Customer checkout/ }).click();
  const detail = page.locator('#incident-detail');
  await detail.getByRole('heading', { name: 'Customer checkout', exact: true }).waitFor();
  const facts = detail.locator('.incident-facts');
  await facts.getByText('Payments support', { exact: true }).waitFor();
  await facts.getByText('A required business operation failed', { exact: true }).waitFor();
  await facts.getByText('Ask the support group to verify the credential denial and prepare an approved replacement.', { exact: true }).waitFor();
  const triageMs = Math.round(performance.now() - started);
  assert.ok(triageMs < 60_000, 'The automated triage path took ' + triageMs + ' ms');
  await facts.getByText('Delivery by destination', { exact: true }).click();
  await facts.getByText('Opening alert', { exact: true }).waitFor();
  await facts.getByText(/Webhook.*Delivered/).waitFor();
  await detail.getByRole('button', { name: 'Acknowledge incident' }).click();
  await detail.getByText('Acknowledged by demo-operator', { exact: true }).waitFor();
  await detail.getByLabel('Mitigation note').fill('Payments support verified the revoked grant. Prepare the approved replacement.');
  await detail.getByRole('button', { name: 'Add mitigation note' }).click();
  await detail.getByText('Mitigation by demo-operator', { exact: true }).waitFor();
  await detail.getByRole('button', { name: 'Copy incident link' }).click();
  await detail.getByText('Incident link copied.', { exact: true }).waitFor();
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await detail.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-links-' + width + '.png') });
    }
  }
  const checkoutLink = await page.evaluate(() => navigator.clipboard.readText());
  const checkoutUrl = new URL(checkoutLink);
  assert.equal(checkoutUrl.pathname, '/incidents');
  assert.deepEqual(Object.fromEntries(checkoutUrl.searchParams), {
    target: 'enterprise-demo', workflow: 'checkout', incident: incidents.find(row => row.workflow === 'checkout').id,
  });
  const scoped = await browser.newPage();
  scoped.setDefaultTimeout(15_000);
  try {
    const deniedUrl = new URL(checkoutLink);
    deniedUrl.searchParams.set('target', 'restricted');
    await scoped.goto(deniedUrl.href);
    await scoped.getByLabel('Role token').fill(token);
    await scoped.getByRole('button', { name: 'Connect', exact: true }).click();
    await scoped.getByText(/Unable to open this incident/).waitFor();
    assert.equal(await scoped.locator('#incident-detail').isVisible(), false);
  } finally {
    await scoped.close();
  }
  const workflowFilter = page.locator('#incident-filters input[name=search]');
  await workflowFilter.fill('checkout');
  await page.getByRole('button', { name: 'Apply filters' }).click();
  await group.getByRole('button', { name: /Customer checkout/ }).click();
  assert.equal(await page.locator('#incident-list').getByRole('button', { name: /Invoice approval/ }).count(), 0);
  await detail.getByRole('link', { name: 'Invoice approval', exact: true }).click();
  await detail.getByRole('heading', { name: 'Invoice approval', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await detail.getByRole('heading', { name: 'Invoice approval', exact: true }).waitFor();
  assert.equal(await workflowFilter.inputValue(), 'checkout');
  const draftFilter = 'editing without applying';
  const draftNote = 'Waiting for the operator to finish writing this note.';
  await workflowFilter.fill(draftFilter);
  const mitigationDraft = detail.getByLabel('Mitigation note');
  await mitigationDraft.fill(draftNote);
  const updateRequest = page.waitForRequest(request => {
    const url = new URL(request.url());
    return url.pathname === '/api/v1/trust-incidents' && url.searchParams.get('search') === 'checkout';
  });
  assert.equal((await demo.recover()).verifiedRecoveries, 3);
  await updateRequest;
  const update = page.locator('#incident-notice').filter({ hasText: 'Incident list updates available. Refresh when ready.' });
  await update.waitFor();
  assert.equal(await workflowFilter.inputValue(), draftFilter);
  assert.equal(await mitigationDraft.inputValue(), draftNote);
  assert.ok(await mitigationDraft.evaluate(node => node === document.activeElement));
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    const notice = page.locator('#incident-notice');
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await notice.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'incident-list-updates-' + width + '.png') });
    }
  }
  await mitigationDraft.fill('');
  await workflowFilter.fill('checkout');
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.getByText('No incidents match these filters.', { exact: true }).waitFor();
  await detail.getByText('Recovered with passing workflow evidence', { exact: true }).waitFor();
  assert.equal(await update.count(), 0);
  await page.goto(checkoutLink);
  await page.getByLabel('Role token').fill(token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await detail.getByRole('heading', { name: 'Customer checkout', exact: true }).waitFor();
  await detail.getByText('Recovered with passing workflow evidence', { exact: true }).waitFor();
  await detail.getByText('Mitigation by demo-operator', { exact: true }).waitFor();
  await page.locator('#incident-filters select[name=state]').selectOption('recovered');
  await page.getByRole('button', { name: 'Apply filters' }).click();
  await page.getByRole('button', { name: /Customer checkout.*Verified recovery/ }).click();
  await detail.getByText('Recovered with passing workflow evidence', { exact: true }).waitFor();
  await detail.getByText('Verified after the break', { exact: false }).waitFor();
  await facts.getByText('Delivery by destination', { exact: true }).click();
  await facts.getByText('Recovery alert', { exact: true }).waitFor();
  const reset = await demo.reset();
  const checkout = reset.incidents.find(row => row.workflow === 'checkout');
  const candidate = { id: 'f'.repeat(64), hostname: 'checkout.demo.example', port: 443, listener: 'iis',
    replacing: 'b'.repeat(64), restoring: 'a'.repeat(64) };
  const rollback = { id: 'd'.repeat(64), binding: { hostname: candidate.hostname },
    reason: 'Return the checkout listener to its approved certificate.' };
  let proposal;
  let reconcileOnly = false;
  await page.route('**/trust-workflows/enterprise-demo/checkout/incident?id=' + checkout.id, async route => {
    const response = await route.fetch();
    const data = await response.json();
    await route.fulfill({ response, json: { ...data, response: { ...data.response,
      reconcileOnly,
      notification: { status: 'retrying', attempts: 1, events: [{ kind: 'trust-incident-opened', routes: [
        { kind: 'webhook', name: 'helpdesk', status: 'delivered', attempts: 1 },
        { kind: 'webhook', name: 'on-call', status: 'destination-rejected', attempts: 1 },
        { kind: 'teams', name: 'payments', status: 'confirmation-missing', attempts: 1 },
      ] }] },
      windowsRollbacks: proposal ? [] : [candidate], rollbackRequests: proposal ? [{ status: 'pending', proposal: rollback }] : [],
    } } });
  });
  await page.route('**/trust-workflows/enterprise-demo/checkout/incident-rollback', async route => {
    proposal = route.request().postDataJSON();
    await route.fulfill({ status: 201, json: { proposal: rollback, status: 'pending' } });
  });
  await page.locator('#incident-filters select[name=state]').selectOption('open');
  await page.getByRole('button', { name: 'Apply filters' }).click();
  await group.getByRole('button', { name: /Customer checkout/ }).click();
  await detail.getByRole('button', { name: 'Acknowledge incident' }).waitFor();
  assert.equal(await detail.getByText('Acknowledged by demo-operator', { exact: true }).count(), 0);
  const destinationDetails = facts.getByText('Delivery by destination', { exact: true });
  await destinationDetails.focus();
  await destinationDetails.press('Enter');
  await facts.getByText('Webhook · on-call · Rejected by destination · 1 attempt', { exact: true }).waitFor();
  await facts.getByText('Microsoft Teams · payments · Delivery unconfirmed · 1 attempt', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await facts.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-notification-routes-' + width + '.png'),
    });
  }
  await detail.getByText('IIS · checkout.demo.example · Port 443', { exact: true }).click();
  await detail.getByLabel('Rollback reason').fill('Return the checkout listener to its approved certificate.');
  await detail.getByRole('button', { name: 'Request rollback approval' }).click();
  await detail.getByText('Rollback requested · Awaiting independent approval', { exact: true }).waitFor();
  assert.deepEqual(proposal, { incident: checkout.id, deployment: candidate.id, reason: 'Return the checkout listener to its approved certificate.' });
  const download = page.waitForEvent('download');
  await detail.getByRole('button', { name: 'Download rollback approval request' }).click();
  assert.equal((await download).suggestedFilename(), 'iis-approval-' + rollback.id.slice(0, 12) + '.json');
  reconcileOnly = true;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await group.getByRole('button', { name: /Customer checkout/ }).click();
  await detail.getByText(candidate.hostname + ' · Awaiting independent approval', { exact: true }).waitFor();
  const restoreStatus = facts.getByText(/Coordinator restore in progress/);
  await restoreStatus.waitFor();
  assert.equal(await detail.getByRole('button', { name: 'Acknowledge incident' }).count(), 0);
  assert.equal(await detail.getByRole('button', { name: 'Add mitigation note' }).count(), 0);
  assert.equal(await detail.getByRole('button', { name: 'Request rollback approval' }).count(), 0);
  await detail.getByRole('button', { name: 'Download signed incident' }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await facts.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-restore-hold-' + width + '.png'),
    });
  }
  reconcileOnly = false;
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await group.getByRole('button', { name: /Customer checkout/ }).click();
  await detail.getByRole('button', { name: 'Acknowledge incident' }).waitFor();
  assert.equal(await restoreStatus.count(), 0);
  console.log('Scripted browser triage surfaced the workflow, support group, and safe action in ' + triageMs +
    ' ms. Verified business recovery and a clean reset.');
} finally {
  await browser?.close();
  await demo.close();
}
