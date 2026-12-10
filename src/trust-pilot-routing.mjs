import assert from 'node:assert/strict';
import { assertCoordinatorBuildContinuity, validateCoordinatorBuild } from './coordinator-build.mjs';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { incidentDestinationFingerprint } from './trust-notification-status.mjs';

const kind = 'trust-pilot-routing-preflight';

function approvedRoutes(approval) {
  const destinations = approval?.destinations ?? approval?.approvedDestinations;
  assert.ok(destinations, 'Approve notification destinations before checking pilot routing');
  return [
    { role: 'primary', ...destinations.primary, group: approval.enrollment.supportGroup },
    ...(destinations.backup ? [{ role: 'backup', ...destinations.backup, group: null }] : []),
    ...(destinations.handoff ? [{ role: 'handoff', ...destinations.handoff.destination, group: destinations.handoff.group }] : []),
  ];
}

export function signPilotRoutingPreflight(document, approval, workflow, { config, writable, scope, coordinatorBuild, now = Date.now() }) {
  const { targetSha256 } = scope.selected;
  const { id, version, policy, monitoringSince } = workflow;
  assert.ok(id === approval.enrollment.workflow && version === approval.enrollment.version && policy === approval.enrollment.policy &&
    monitoringSince, 'Current monitoring does not match the approved pilot workflow');
  const configuration = !writable ? 'reconcile-only' : config?.notifications?.routes && !config.credentialsUnavailable ? 'current' : 'unavailable';
  const routes = approvedRoutes(approval).map(({ route }) => {
    if (configuration !== 'current') return null;
    const matching = config.notifications.routes.filter(item => item.id === route);
    if (matching.length !== 1) return matching.length ? { ambiguous: true } : null;
    const configured = matching[0];
    const endpoint = URL.parse(configured.url);
    const endpointSha256 = endpoint?.protocol === 'https:' && !endpoint.username && !endpoint.password && !endpoint.hash ?
      incidentDestinationFingerprint(endpoint) : null;
    return { type: configured.type, endpointSha256, group: configured.group || null, backup: configured.backup === true,
      receiptSigner: configured.receiptSigner ?? null };
  });
  return seal({ schemaVersion: 1, kind, targetSha256, workflow: id, version, policy, monitoringSince,
    approvalSha256: hash(document), at: new Date(now).toISOString(), configuration, routes,
    ...(coordinatorBuild && { coordinatorBuild }) }, scope.privateKey);
}

export function verifyPilotRoutingPreflight(document, approval, approvalSha256, scope, baseline, before) {
  const expected = approvedRoutes(approval);
  const { payload } = openSignedEnvelope(document, kind, [scope.coordinator]);
  const { at, configuration, routes } = payload;
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'policy', 'monitoringSince',
    'approvalSha256', 'at', 'configuration', 'routes', ...(Object.hasOwn(payload, 'coordinatorBuild') ? ['coordinatorBuild'] : [])]);
  assert.equal(payload.schemaVersion, 1, 'Unsupported pilot routing preflight version');
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Pilot routing preflight belongs to another target');
  for (const field of ['workflow', 'version', 'policy']) {
    assert.equal(payload[field], approval.enrollment[field], 'Pilot routing preflight belongs to another workflow revision or policy');
  }
  assert.equal(payload.approvalSha256, approvalSha256, 'Pilot routing preflight belongs to another signed approval');
  assert.equal(payload.monitoringSince, baseline.since, 'Pilot routing preflight belongs to another monitoring session');
  assert.ok(typeof at === 'string' && Number.isFinite(Date.parse(at)) && new Date(at).toISOString() === at && baseline.at <= at &&
    Date.parse(at) < Date.parse(baseline.at) + baseline.maxAgeSeconds * 1000 && (!before || at <= before) &&
    (!approval.approvedOrder || at <= approval.approvedOrder.to), 'Pilot routing preflight is outside the baseline window');
  const build = Object.hasOwn(payload, 'coordinatorBuild') ? validateCoordinatorBuild(payload.coordinatorBuild) : undefined;
  const expectedBuild = approval.coordinatorBuild ?? baseline.coordinatorBuild;
  if (expectedBuild) assert.deepEqual(build, expectedBuild, 'Pilot routing preflight differs from the baseline coordinator build');
  if (approval.requireCoordinatorBuildContinuity) assertCoordinatorBuildContinuity(payload, baseline, 'Pilot routing preflight');
  assert.ok(['current', 'unavailable', 'reconcile-only'].includes(configuration), 'Invalid pilot routing configuration state');
  assert.ok(Array.isArray(routes) && routes.length === expected.length, 'Pilot routing preflight must check every approved destination');
  const checks = expected.map(({ role, route, group, type, endpointSha256, receiptSigner }, index) => {
    const configured = routes[index];
    if (configuration !== 'current') assert.equal(configured, null, 'Unavailable pilot routing cannot attest to a configured destination');
    let issues = configuration !== 'current' ? [configuration] : !configured ? ['route-missing'] : [];
    if (configured && Object.hasOwn(configured, 'ambiguous')) {
      requireShape(configured, ['ambiguous']);
      assert.equal(configured.ambiguous, true);
      issues = ['route-ambiguous'];
    } else if (configured) {
      requireShape(configured, ['type', 'endpointSha256', 'group', 'backup', 'receiptSigner']);
      assert.ok(typeof configured.type === 'string' && (configured.endpointSha256 === null || sha256.test(configured.endpointSha256)) &&
        (configured.group === null || typeof configured.group === 'string') && typeof configured.backup === 'boolean' &&
        (configured.receiptSigner === null || sha256.test(configured.receiptSigner)), 'Invalid configured pilot route');
      if (configured.type !== type) issues.push('route-type');
      if (configured.endpointSha256 !== endpointSha256) issues.push('endpoint-fingerprint');
      if (configured.group !== group) issues.push('support-group');
      if (configured.backup !== (role === 'backup')) issues.push('backup-role');
      if (receiptSigner && configured.receiptSigner !== receiptSigner) issues.push('receiver-signing-key');
    }
    return { role, route, group, status: issues.length ? 'hold' : 'matched', issues };
  });
  return { at, configuration, status: checks.every(item => item.status === 'matched') ? 'matched' : 'hold',
    checks, receiptSha256: hash(document) };
}

export function assertPilotRoutingReady(report) {
  const holds = report.checks.filter(item => item.status === 'hold').map(item => item.route + ' (' + item.issues.join(', ') + ')');
  assert.ok(!holds.length, 'Pilot routing preflight held: ' + holds.join('. '));
}
