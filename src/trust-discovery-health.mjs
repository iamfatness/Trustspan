import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { requireShape, sha256 } from './release-state.mjs';

export const discoveryHealthKind = 'trust-discovery-health';
export const discoveryFailure = 'Discovery failed. Check connector access, query results, and configured scope.';
export const discoveryCredentialError = 'Stored integration credentials are unavailable. Restore the integration storage key.';
const traceGaps = ['empty', 'access-denied', 'sampled', 'partial', 'unavailable'];
const issueStages = ['dynatrace-authentication', 'dynatrace-topology', 'dynatrace-traces', 'dynatrace-synthetics',
  'servicenow-authentication', 'servicenow-cmdb', 'workflow-entry', 'workflow-refresh'];
const issueReasons = ['access-denied', 'rate-limited', 'unavailable', 'request-rejected', 'incomplete-result', 'invalid-data', 'unclassified'];

export function validateDiscoveryIssues(issues) {
  assert.ok(Array.isArray(issues) && issues.length > 0 && issues.length <= issueStages.length,
    'Discovery failure requires a bounded list of connector issues');
  const seen = new Set();
  for (const issue of issues) {
    requireShape(issue, ['stage', 'reason']);
    assert.ok(issueStages.includes(issue.stage) && issueReasons.includes(issue.reason), 'Unknown discovery issue stage or reason');
    assert.ok(!seen.has(issue.stage), 'Duplicate discovery issue stage');
    seen.add(issue.stage);
  }
}
const validTime = (value, at) => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString() === value && value <= at;

export function discoveryCoverage({ refreshSeconds, snapshotAt, success, lastResult, credentialsUnavailable }, at) {
  if (refreshSeconds === null) return { status: 'unconfigured', reason: 'no-connection' };
  if (credentialsUnavailable) return { status: snapshotAt ? 'stale' : 'unknown', reason: 'credentials-unavailable' };
  if (!snapshotAt) return { status: 'unknown', reason: lastResult === 'failed' ? 'refresh-failed' : 'no-snapshot' };
  if (!success || success.at !== snapshotAt) return { status: 'unknown', reason: 'unverified-snapshot' };
  if (!success.currentConfiguration) return { status: 'stale', reason: 'configuration-changed' };
  if (lastResult === 'failed') return { status: 'stale', reason: 'refresh-failed' };
  if (Date.parse(at) - Date.parse(snapshotAt) >= refreshSeconds * 2000) return { status: 'stale', reason: 'snapshot-expired' };
  if (success.traceGap) return { status: 'partial', reason: success.traceGap };
  return { status: 'current', reason: null };
}

export function currentDiscoveryCoverage(health) {
  return ['current', 'partial'].includes(health?.coverage?.status);
}

export function verifyDiscoveryHealth(payload, scope) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'at', 'refreshSeconds', 'snapshotAt',
    'success', 'failure', 'lastAttempt', 'lastResult', 'coverage',
    ...(Object.hasOwn(payload, 'configurationRevision') ? ['configurationRevision'] : []),
    ...(Object.hasOwn(payload, 'configurationSha256') ? ['configurationSha256'] : []),
    ...(Object.hasOwn(payload, 'credentialsUnavailable') ? ['credentialsUnavailable'] : []),
    ...(Object.hasOwn(payload, 'coordinatorBuild') ? ['coordinatorBuild'] : [])]);
  const { at, refreshSeconds, snapshotAt, success, failure, lastAttempt, lastResult, coverage } = payload;
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.kind, discoveryHealthKind);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Discovery belongs to another target');
  if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
  assert.ok(validTime(at, at), 'Invalid discovery report time');
  assert.ok(refreshSeconds === null || Number.isSafeInteger(refreshSeconds) && refreshSeconds >= 60 && refreshSeconds <= 86400);
  if (Object.hasOwn(payload, 'configurationRevision')) {
    assert.match(payload.configurationRevision, sha256);
    assert.notEqual(refreshSeconds, null, 'An integration revision requires an enrolled connection');
  }
  if (Object.hasOwn(payload, 'configurationSha256')) {
    assert.match(payload.configurationSha256, sha256);
    assert.notEqual(refreshSeconds, null, 'A discovery configuration digest requires an enrolled connection');
  }
  if (Object.hasOwn(payload, 'credentialsUnavailable')) {
    assert.ok(payload.credentialsUnavailable === true && refreshSeconds !== null, 'Credential availability requires an enrolled connection');
  }
  assert.ok(snapshotAt === null || validTime(snapshotAt, at), 'Invalid topology snapshot time');
  if (success !== null) {
    requireShape(success, ['at', 'traceGap', 'snapshotSha256', 'currentConfiguration']);
    assert.match(success.snapshotSha256, sha256);
    assert.ok(success.traceGap === null || traceGaps.includes(success.traceGap));
  }
  if (failure !== null) {
    const hasIssues = Object.hasOwn(failure, 'issues');
    requireShape(failure, ['at', 'currentConfiguration', ...(hasIssues ? ['issues'] : [])]);
    if (hasIssues) validateDiscoveryIssues(failure.issues);
  }
  for (const checkpoint of [success, failure]) {
    if (checkpoint === null) continue;
    assert.ok(validTime(checkpoint.at, at) && typeof checkpoint.currentConfiguration === 'boolean',
      'Invalid discovery attempt');
    if (refreshSeconds === null) assert.equal(checkpoint.currentConfiguration, false);
  }
  const successfulAt = success?.currentConfiguration ? success.at : null;
  const failedAt = failure?.currentConfiguration ? failure.at : null;
  const latestAt = [successfulAt, failedAt].filter(Boolean).sort().at(-1) ?? null;
  assert.equal(lastAttempt, latestAt, 'Discovery attempt does not match the recorded results');
  if (!latestAt) assert.equal(lastResult, null);
  else assert.ok(lastResult === 'succeeded' && lastAttempt === successfulAt ||
    lastResult === 'failed' && lastAttempt === failedAt, 'Discovery result does not match the latest attempt');
  assert.deepEqual(coverage, discoveryCoverage(payload, at), 'Discovery status differs from the retained evidence');
  return payload;
}
