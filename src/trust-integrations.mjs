import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { discoverWorkflows, fetchDiscovery } from './trust-discovery.mjs';
import { identifier } from './release-state.mjs';
import { normalizeIncidentOrigin } from './trust-notification-status.mjs';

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
    integrations.set(target, { ...config, refreshSeconds,
      ...(incidentOrigin && { notifications: { ...config.notifications, incidentOrigin } }) });
  }
  return integrations;
}

export function discoveryWorker(trust, targetIds, integration, writable) {
  const active = new Map();
  const states = new Map();
  async function refresh(target) {
    if (active.has(target)) return active.get(target);
    assert.ok(writable(), 'Restored coordinator is in reconcile-only mode');
    const config = integration(target);
    assert.ok(config, 'Configure Dynatrace and ServiceNow for this target');
    const operation = (async () => {
      try {
        const data = await fetchDiscovery(config, { env: config.env ?? process.env });
        assert.ok(writable(), 'Restored coordinator is in reconcile-only mode');
        if (integration(target)?.revision !== config.revision) return null;
        const bindings = { ...config.bindings, ...trust.bindings(target) };
        const resolved = data.resolvedEntry ? { ...config, entries: [data.resolvedEntry], bindings } : { ...config, bindings };
        const graph = trust.discover(target, discoverWorkflows(resolved, data));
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
  let running = false;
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
      if (running || !writable()) return;
      running = true;
      try {
        for (const target of targetIds()) {
          const config = integration(target);
          trust.tick(target);
          if (!config) continue;
          if (config.notifications) await trust.deliver(target, config.notifications);
          const due = (states.get(target)?.lastAttempt ?? 0) + config.refreshSeconds * 1000;
          if (Date.now() >= due) void refresh(target).catch(() => {});
        }
      } finally {
        running = false;
      }
    },
  };
}
