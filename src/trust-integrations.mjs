import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { discoverWorkflows, fetchDiscovery } from './trust-discovery.mjs';
import { identifier } from './release-state.mjs';
import { normalizeIncidentOrigin, validateIncidentBackup } from './trust-notification-status.mjs';

const parallelDeliveryTargets = 4;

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
    integrations.set(target, { ...config, refreshSeconds,
      ...(incidentOrigin && { notifications: { ...config.notifications, incidentOrigin } }) });
  }
  return integrations;
}

export function discoveryWorker(trust, targetIds, integration, writable, collect = fetchDiscovery) {
  const active = new Map();
  const states = new Map();
  const delivering = new Set();
  let deliveryCursor = 0;
  let deliveryDeferred = false;
  async function refresh(target) {
    if (active.has(target)) return active.get(target);
    assert.ok(writable(), 'Restored coordinator is in reconcile-only mode');
    const config = integration(target);
    assert.ok(config, 'Configure Dynatrace and ServiceNow for this target');
    const operation = (async () => {
      try {
        const data = await collect(config, { env: config.env ?? process.env });
        assert.ok(writable(), 'Restored coordinator is in reconcile-only mode');
        if (integration(target)?.revision !== config.revision) return null;
        const bindings = { ...config.bindings, ...trust.bindings(target) };
        const resolved = data.resolvedEntry ? { ...config, entries: [data.resolvedEntry], bindings } : { ...config, bindings };
        const previous = data.traceCoverage ? trust.rawDiscovery(target) : null;
        const graph = trust.discover(target, discoverWorkflows(resolved, data, previous));
        states.set(target, { lastAttempt: Date.now(), error: null });
        return graph;
      } catch {
        states.set(target, { lastAttempt: Date.now(), error: 'Discovery failed. Check connector access, query results, and configured scope.' });
        throw new Error(states.get(target).error);
      } finally {
        active.delete(target);
      }
    })();
    active.set(target, operation);
    return operation;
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
    reconfigure(target) {
      states.delete(target);
      if (!active.has(target)) void refresh(target).catch(() => {});
    },
    status(target) {
      const value = states.get(target);
      return { configured: Boolean(integration(target)), refreshing: active.has(target),
        lastAttempt: value ? new Date(value.lastAttempt).toISOString() : null, error: value?.error ?? null };
    },
    async tick() {
      if (!writable()) return;
      const targets = [];
      let monitoringDeferred = false;
      for (const target of targetIds()) {
        const row = { target, notifications: null };
        targets.push(row);
        try {
          const config = integration(target);
          trust.tick(target);
          if (!config) continue;
          const due = (states.get(target)?.lastAttempt ?? 0) + config.refreshSeconds * 1000;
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
