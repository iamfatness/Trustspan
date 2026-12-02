import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { digest } from './operator-evidence.mjs';
import { hash, requireShape } from './release-state.mjs';
import { cloudflareId, cloudflareRequest, providerName } from './trust-cloudflare-dns.mjs';
import { deploymentScope } from './trust-certificate-deployment.mjs';
import { probeLinuxListener } from './trust-linux-deployment.mjs';
import { regularFile, runRemoteDeployment } from './trust-deployment-journal.mjs';

const resourceId = /^(?:[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/;
const tokenEnv = /^[A-Z][A-Z0-9_]{2,100}$/;
const slotName = /^[a-z][a-z0-9-]{0,62}$/;
const mode = 'legacy-custom-priority';

function enclosedBinding(local) {
  requireShape(local, ['accountId', 'zoneId', 'zoneName', 'caFile', 'readTokenEnv', 'writeTokenEnv', 'stateDirectory',
    'exclusiveWriter', 'mode', 'versions']);
  assert.match(local.accountId, cloudflareId);
  assert.match(local.zoneId, cloudflareId);
  assert.equal(providerName(local.zoneName, false, false), local.zoneName);
  assert.match(local.readTokenEnv, tokenEnv);
  assert.match(local.writeTokenEnv, tokenEnv);
  assert.notEqual(local.readTokenEnv, local.writeTokenEnv);
  assert.equal(local.exclusiveWriter, true, 'Enroll an exclusive Cloudflare writer during the change window');
  assert.equal(local.mode, mode, 'Only enrolled standalone Legacy custom certificates qualify for priority rollout');
  assert.ok(Array.isArray(local.versions) && local.versions.length === 2, 'Enroll two pre-uploaded Legacy custom certificates');
  for (const row of local.versions) {
    requireShape(row, ['name', 'id', 'certificateFile']);
    assert.match(row.name, slotName);
    assert.match(row.id, resourceId);
    assert.ok(typeof row.certificateFile === 'string' && row.certificateFile.startsWith('/'));
  }
  assert.equal(new Set(local.versions.map(row => row.name)).size, 2);
  assert.equal(new Set(local.versions.map(row => row.id)).size, 2);
  return { accountId: local.accountId, zoneId: local.zoneId, zoneName: local.zoneName, mode, exclusiveWriter: true,
    customIds: local.versions.map(row => row.id).sort() };
}

export const cloudflareEdgeBinding = local => hash(enclosedBinding(local));

function createAdapter(enrollment, local, { fetcher = fetch, probe, writing = false } = {}) {
  deploymentScope(enrollment);
  assert.equal(enrollment.adapter, 'cloudflare-edge');
  const binding = enclosedBinding(local);
  assert.equal(hash(binding), enrollment.bindingSha256, 'The Cloudflare zone or pre-enrolled certificate IDs changed');
  assert.ok(enrollment.hostname === binding.zoneName || enrollment.hostname.endsWith('.' + binding.zoneName));
  assert.equal(enrollment.port, 443, 'Cloudflare edge rollover uses port 443');
  const ca = regularFile(local.caFile);
  assert.equal(digest(ca), enrollment.caSha256, 'The trusted client anchors changed');
  const reader = process.env[local.readTokenEnv];
  const writer = process.env[local.writeTokenEnv];
  assert.ok(reader && /^[A-Za-z0-9_-]{4,4096}$/.test(reader), 'Set the zone-scoped read token');
  if (writing) assert.ok(writer && writer !== reader && /^[A-Za-z0-9_-]{4,4096}$/.test(writer), 'Set a separate zone-scoped write token');
  const base = '/zones/' + binding.zoneId;
  const read = path => cloudflareRequest(path, reader, fetcher);
  const sample = async () => (await (probe ?? probeLinuxListener)(enrollment, enrollment.observers[0].address, ca)).leafSha256;

  function describe(slot, provider, usable) {
    const certificate = new X509Certificate(regularFile(slot.certificateFile));
    assert.ok(!certificate.ca && certificate.checkHost(enrollment.hostname, { subject: 'never', wildcards: false }),
      'The uploaded certificate must contain the exact enrolled hostname');
    if (usable) assert.ok(certificate.validFromDate <= Date.now() && certificate.validToDate > Date.now(),
      'The uploaded candidate is outside its validity window');
    const leafSha256 = digest(certificate.raw);
    const expiration = certificate.validToDate.getTime();
    assert.equal(Date.parse(provider.expires_on), expiration, 'The Cloudflare upload expiry differs from its enrolled public certificate');
    const uploadedAt = new Date(provider.uploaded_on).toISOString();
    return { leafSha256, bundleSha256: hash({ binding, upload: provider.id, uploadedAt, expiration, leafSha256 }) };
  }

  async function current() {
    const [{ result: zone }, { result: uploads, result_info: page }] = await Promise.all([
      read(base), read(base + '/custom_certificates?page=1&per_page=10'),
    ]);
    assert.ok(zone.id === binding.zoneId && zone.name === binding.zoneName && zone.account?.id === binding.accountId && zone.status === 'active',
      'The Cloudflare zone or account changed');
    assert.equal((zone.plan?.legacy_id ?? zone.plan?.name)?.toLowerCase(), 'enterprise',
      'Qualify an Enterprise zone with capacity for two Legacy certificate packs');
    assert.ok(Array.isArray(uploads) && uploads.length === 2 && (page?.total_pages ?? 1) <= 1 &&
      (page?.total_count === undefined || page.total_count === 2), 'Use a dedicated zone containing exactly two uploaded certificates');
    const slots = local.versions.map(version => {
      const participants = uploads.filter(row => row.id === version.id && row.zone_id === binding.zoneId);
      assert.equal(participants.length, 1, 'The enrolled upload is missing or ambiguous');
      const [upload] = participants;
      assert.deepEqual(upload.hosts, [enrollment.hostname], 'Only one exact enrolled hostname may be affected');
      assert.ok(upload.type === undefined || upload.type === 'legacy_custom', 'Use Legacy certificate packs only');
      assert.ok(!upload.keyless_server && !upload.policy_restrictions && !upload.geo_restrictions?.label,
        'Geo-restricted Cloudflare keys require a separate policy');
      assert.ok(upload.status === 'active' && Number.isSafeInteger(upload.priority), 'Both custom certificates must be active with explicit priorities');
      return { version, upload, ref: describe(version, upload, false) };
    });
    slots.sort((a, b) => b.upload.priority - a.upload.priority);
    assert.notEqual(slots[0].upload.priority, slots[1].upload.priority, 'Cloudflare certificate selection is ambiguous');
    const revision = hash(slots.map(({ upload, ref }) => ({ ref, priority: upload.priority, modified: upload.modified_on ?? null })));
    return { slots, revision };
  }

  return {
    async candidate(name) {
      const { slots } = await current();
      const slot = slots.find(item => item.version.name === name);
      assert.ok(slot, 'Select an enrolled Cloudflare certificate');
      return describe(slot.version, slot.upload, true);
    },
    async preflight(intent) {
      const [{ slots, revision }, live] = await Promise.all([current(), sample()]);
      const [predecessor, candidate] = slots;
      assert.deepEqual(predecessor.ref, intent.before, 'The Cloudflare priority winner changed');
      assert.deepEqual(describe(candidate.version, candidate.upload, true), intent.after, 'The standby certificate changed');
      assert.ok(live === intent.before.leafSha256 || intent.action === 'rollback' && (live === null || live === intent.after.leafSha256),
        'The externally served certificate is outside the approved rollout');
      return { revision, certificates: [
        { id: candidate.upload.id, priority: predecessor.upload.priority },
        { id: predecessor.upload.id, priority: candidate.upload.priority },
      ] };
    },
    async guard(prepared) {
      const observed = await current();
      assert.equal(observed.revision, prepared.revision, 'The Cloudflare uploads changed just before dispatch');
    },
    async activate({ certificates }) {
      await cloudflareRequest(base + '/custom_certificates/prioritize', writer, fetcher, null, { certificates }, 'PUT');
    },
    async observe() {
      const [configured, served] = await Promise.all([
        current().then(state => state.slots[0].ref).catch(() => null),
        sample().catch(() => null),
      ]);
      return { configured, served };
    },
  };
}

export function inspectCloudflareEdgeCandidate(enrollment, local, name, options) {
  return createAdapter(enrollment, local, options).candidate(name);
}

export function runCloudflareEdgeDeployment(operation, enrollment, local, input, key, options) {
  return runRemoteDeployment(operation, enrollment, local.stateDirectory, input, key,
    createAdapter(enrollment, local, { ...options, writing: operation === 'apply' }));
}
