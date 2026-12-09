import assert from 'node:assert/strict';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';

export const runtimeNoticeKinds = ['trust-runtime-anomaly', 'trust-runtime-coverage-gap',
  'trust-runtime-within-threshold', 'trust-runtime-compromise-reported'];
export const runtimeDispatchKind = 'trust-runtime-notice-dispatch';
export const runtimeRoutingLimit = 16;
export const runtimeRoutingByteLimit = 512 * 1024;

export const runtimeRouteKey = (routeSha256, group, endpointSha256) =>
  hash({ routeSha256, group, endpointSha256 });

const validTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString() === value;

export function verifyRuntimeRouting(routing, report, scope) {
  requireShape(routing, ['schemaVersion', 'notices', 'truncated']);
  assert.equal(routing.schemaVersion, 1, 'Unsupported runtime routing evidence version');
  assert.ok(typeof routing.truncated === 'boolean' && Array.isArray(routing.notices) && routing.notices.length <= runtimeRoutingLimit &&
    Buffer.byteLength(JSON.stringify(routing.notices)) <= runtimeRoutingByteLimit, 'Runtime routing evidence exceeds the report limit');
  const rules = new Map(report.sources.map(row => [row.rule.source, row.rule]));
  const noticeIds = new Set();
  return { ...routing, notices: routing.notices.map(notice => {
    requireShape(notice, ['id', 'kind', 'source', 'path', 'observer', 'queuedAt', 'queuedSupportGroup', 'deliveries']);
    const { id, kind, source, path, observer, queuedAt, queuedSupportGroup, deliveries } = notice;
    assert.ok(sha256.test(id) && !noticeIds.has(id) && runtimeNoticeKinds.includes(kind), 'Invalid or repeated runtime notice');
    noticeIds.add(id);
    const rule = rules.get(source);
    assert.ok(rule && rule.path === path && rule.vantage === observer, 'Runtime notice is outside its enrolled source or observer');
    if (kind === 'trust-runtime-compromise-reported') assert.equal(rule.allowCompromiseReports, true);
    assert.ok(validTime(queuedAt) && queuedAt >= report.since && queuedAt <= report.at &&
      typeof queuedSupportGroup === 'string' && queuedSupportGroup.length > 0 && Array.isArray(deliveries), 'Invalid queued runtime routing');
    const deliveryIds = new Set();
    return { ...notice, deliveries: deliveries.map(delivery => {
      requireShape(delivery, ['deliveryId', 'attemptedAt', 'acceptedAt', 'endpointSha256', 'group', 'routeSha256', 'dispatchProof']);
      const { deliveryId, attemptedAt, acceptedAt, endpointSha256, group, routeSha256, dispatchProof } = delivery;
      assert.ok(sha256.test(deliveryId) && !deliveryIds.has(deliveryId) && sha256.test(endpointSha256) && sha256.test(routeSha256),
        'Invalid or repeated runtime delivery');
      deliveryIds.add(deliveryId);
      assert.ok(validTime(attemptedAt) && validTime(acceptedAt) && queuedAt <= attemptedAt && attemptedAt <= acceptedAt &&
        acceptedAt <= report.at, 'Runtime delivery is outside the reporting window');
      const { payload } = openSignedEnvelope(dispatchProof, runtimeDispatchKind, [scope.coordinator]);
      requireShape(payload, ['schemaVersion', 'kind', 'notificationSha256', 'targetSha256', 'workflow', 'version', 'policy', 'since',
        'at', 'source', 'path', 'observer', 'owner', 'ownerSource']);
      assert.equal(payload.schemaVersion, 1);
      for (const [key, value] of Object.entries({ notificationSha256: id, targetSha256: report.targetSha256, workflow: report.workflow,
        version: report.version, policy: report.policy, since: report.since, at: attemptedAt, source, path, observer })) {
        assert.equal(payload[key], value, 'Runtime dispatch proof differs from the signed notice scope');
      }
      requireShape(payload.owner, ['id', 'name']);
      assert.ok(typeof payload.owner.id === 'string' && payload.owner.id.length > 0 &&
        typeof payload.owner.name === 'string' && payload.owner.name.length > 0 &&
        ['path', 'workflow-fallback'].includes(payload.ownerSource), 'Invalid runtime dispatch support group');
      assert.ok(group === null || group === payload.owner.id, 'Runtime delivery differs from the dispatch support group');
      const destination = runtimeRouteKey(routeSha256, group, endpointSha256);
      assert.equal(deliveryId, hash({ event: id, destination }), 'Runtime delivery ID differs from its dispatch route');
      return { deliveryId, attemptedAt, acceptedAt, endpointSha256, group, owner: payload.owner, ownerSource: payload.ownerSource };
    }) };
  }) };
}
