import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { discoverWorkflows, discoveryFailureIssues, fetchDiscovery } from './trust-discovery.mjs';
import { hash, identifier, sha256 } from './release-state.mjs';
import { seal } from './operator-evidence.mjs';
import { discoveryCoverage, discoveryCredentialError, discoveryFailure, discoveryHealthKind } from './trust-discovery-health.mjs';
import { incidentDestinationFingerprint, normalizeIncidentOrigin, notificationHealthKind, validateIncidentBackup,
  validateIncidentDestination } from './trust-notification-status.mjs';

const parallelDeliveryTargets = 4;
const discoveryRevision = config => config ? hash({ revision: config.revision ?? null, refreshSeconds: config.refreshSeconds,
  entries: config.entries, bindings: config.bindings ?? null, dynatrace: config.dynatrace ?? null, serviceNow: config.serviceNow ?? null }) : null;

export function loadTrustIntegrations(filename, targets) {
  const integrations = new Map();
  if (!filename) return integrations;
  const raw = JSON.parse(readFileSync(filename, 'utf8'));
  assert.equal(raw.schemaVersion, 1);
  assert.ok(raw.targets && !Array.isArray(raw.targets), 'Expected trust integration targets');
  for (const [target, config] of Object.entries(raw.targets)) {
    assert.ok(targets.has(target), 'Trust integration refers to an unknown release target');
    assert.ok(config.serviceNow && config.dynatrace, 'Both discovery connectors are required');
    assert.ok(Array.isArray(config.entries) && config.entries.length > 0 && config.entries.length <= 100,
      'Configure at least one scoped business entry');
    const ids = new Set();
    for (const entry of config.entries) {
      assert.match(entry.id, identifier);
      assert.ok(!ids.has(entry.id), 'Duplicate workflow entry ID');
      assert.ok(typeof entry.name === 'string' && entry.name.length > 0 && entry.name.length <= 160,
        'Every workflow entry requires a display name');
      ids.add(entry.id);
    }
    const refreshSeconds = config.refreshSeconds ?? 300;
    assert.ok(Number.isSafeInteger(refreshSeconds) && refreshSeconds >= 60 && refreshSeconds <= 86400,
      'Invalid discovery refresh interval');
    const incidentOrigin = normalizeIncidentOrigin(config.notifications?.incidentOrigin);
    validateIncidentBackup(config.notifications?.routes);
    for (const route of config.notifications?.routes ?? []) {
      if (Object.hasOwn(route, 'receiptSigner')) validateIncidentDestination({ route: route.id, type: route.type,
        endpointSha256: incidentDestinationFingerprint(route.url), receiptSigner: route.receiptSigner }, targets.get(target));
    }
    integrations.set(target, { ...config, refreshSeconds,
      ...(incidentOrigin && { notifications: { ...config.notifications, incidentOrigin } }) });
  }
  return integrations;
}

export function discoveryWorker(trust, targetIds, integration, writable, collect = fetchDiscovery) {
  const active = new Map();
  const refreshAgain = new Set();
  const delivering = new Set();
  let deliveryCursor = 0;
  let deliveryDeferred = false;
  async function refresh(target) {
    if (active.has(target)) return active.get(target);
    assert.ok(writable(), 'Restored coordinator is in reconcile-only mode');
    const config = integration(target);
    assert.ok(config, 'Configure Dynatrace and ServiceNow for this target');
    assert.ok(!config.credentialsUnavailable, discoveryCredentialError);
    const revision = discoveryRevision(config);
    const isCurrent = () => {
      if (!writable()) return false;
      const current = integration(target);
      return !current?.credentialsUnavailable && discoveryRevision(current) === revision;
    };
    const operation = Promise.resolve().then(async () => {
      try {
        const data = await collect(config, { env: config.env ?? process.env });
        if (!isCurrent()) return null;
        const bindings = { ...config.bindings, ...trust.bindings(target) };
        const resolved = data.resolvedEntry ? { ...config, entries: [data.resolvedEntry], bindings } : { ...config, bindings };
        const previous = data.traceCoverage ? trust.rawDiscovery(target) : null;
        return trust.recordDiscoveryAttempt(target, revision, discoverWorkflows(resolved, data, previous));
      } catch (error) {
        if (isCurrent()) trust.recordDiscoveryAttempt(target, revision, null, Date.now(), discoveryFailureIssues(error));
        throw new Error(discoveryFailure);
      } finally {
        active.delete(target);
        if (refreshAgain.delete(target)) void refresh(target).catch(() => {});
      }
    });
    active.set(target, operation);
    return operation;
  }
  function health(target, config, now) {
    const revision = discoveryRevision(config);
    const { snapshotAt, attempts } = trust.discoveryRecord(target);
    const project = attempt => {
      if (!attempt) return null;
      const { configuration, ...value } = attempt;
      return { ...value, currentConfiguration: configuration === revision };
    };
    const success = project(attempts?.success);
    const failure = project(attempts?.failure);
    const successfulAt = success?.currentConfiguration ? success.at : null;
    const failedAt = failure?.currentConfiguration ? failure.at : null;
    const lastAttempt = [successfulAt, failedAt].filter(Boolean).sort().at(-1) ?? null;
    const lastResult = lastAttempt === null ? null : failedAt === successfulAt ? attempts.latest :
      lastAttempt === successfulAt ? 'succeeded' : 'failed';
    const result = { refreshSeconds: config?.refreshSeconds ?? null, snapshotAt, success, failure, lastAttempt, lastResult,
      ...(sha256.test(config?.revision ?? '') && { configurationRevision: config.revision }),
      ...(revision && { configurationSha256: revision }),
      ...(config?.credentialsUnavailable && { credentialsUnavailable: true }) };
    return { ...result, coverage: discoveryCoverage(result, new Date(now).toISOString()) };
  }
  function notificationHealth(target, now = Date.now()) {
    const config = integration(target);
    const notices = config?.notifications;
    const configured = notices?.webhook || notices?.url || notices?.slackDefaultEnv ||
      Object.keys(notices?.slackByGroup ?? {}).length || notices?.routes?.length;
    const routing = !writable() ? 'reconcile-only' : config?.credentialsUnavailable ? 'credentials-unavailable' :
      configured ? 'configured' : 'not-configured';
    return { at: new Date(now).toISOString(), routing, backlog: trust.notificationBacklog(target, now) };
  }

  function dispatch(targets) {
    // Advance past each examined target so a busy target cannot monopolize the next free slot.
    for (let checked = 0; checked < targets.length && delivering.size < parallelDeliveryTargets; checked++) {
      const { target, notifications } = targets[deliveryCursor % targets.length];
      deliveryCursor = (deliveryCursor + 1) % targets.length;
      if (!notifications || delivering.has(target)) continue;
      delivering.add(target);
      void Promise.resolve().then(() => {
        if (writable()) return trust.deliver(target, notifications);
      }).catch(() => {
        deliveryDeferred = true;
      }).finally(() => delivering.delete(target));
    }
  }
  return {
    refresh,
    notificationHealth,
    notificationReport(target, now = Date.now()) {
      const scope = trust.scope(target);
      return seal({ schemaVersion: 1, kind: notificationHealthKind, targetSha256: scope.selected.targetSha256,
        ...notificationHealth(target, now),
        ...(trust.coordinatorBuild && { coordinatorBuild: trust.coordinatorBuild }) }, scope.privateKey);
    },
    health(target, now) {
      return health(target, integration(target), now);
    },
    reconfigure(target) {
      if (active.has(target)) refreshAgain.add(target);
      else void refresh(target).catch(() => {});
    },
    status(target, now = Date.now()) {
      const config = integration(target);
      const record = health(target, config, now);
      return { ...record, configured: Boolean(config), refreshing: active.has(target),
        error: record.credentialsUnavailable ? discoveryCredentialError : record.lastResult === 'failed' ? discoveryFailure : null };
    },
    report(target, now = Date.now()) {
      const scope = trust.scope(target);
      return seal({ schemaVersion: 1, kind: discoveryHealthKind, at: new Date(now).toISOString(),
        targetSha256: scope.selected.targetSha256, ...health(target, integration(target), now),
        ...(trust.coordinatorBuild && { coordinatorBuild: trust.coordinatorBuild }) }, scope.privateKey);
    },
    async tick() {
      if (!writable()) return;
      const targets = [];
      let monitoringDeferred = false;
      for (const target of targetIds()) {
        const row = { target, notifications: null };
        targets.push(row);
        try {
          trust.tick(target);
          const config = integration(target);
          if (!config || config.credentialsUnavailable) continue;
          const due = (Date.parse(health(target, config, Date.now()).lastAttempt) || 0) + config.refreshSeconds * 1000;
          if (Date.now() >= due) void refresh(target).catch(() => {});
          if (config.notifications && !delivering.has(target) && trust.hasDueNotifications(target)) row.notifications = config.notifications;
        } catch {
          monitoringDeferred = true;
        }
      }
      dispatch(targets);
      if (monitoringDeferred || deliveryDeferred) {
        deliveryDeferred = false;
        throw new Error('Trust monitoring or notification dispatch deferred');
      }
    },
  };
}
