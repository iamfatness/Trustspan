import assert from 'node:assert/strict';
import { request as httpsRequest } from 'node:https';
import { digest } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { deploymentScope } from './trust-certificate-deployment.mjs';
import { probeLinuxListener } from './trust-linux-deployment.mjs';
import { regularFile, runRemoteDeployment } from './trust-deployment-journal.mjs';

const objectPath = /^\/[A-Za-z0-9_-]+\/[A-Za-z0-9_.-]+$/;
const slotName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const certificateFingerprint = value => String(value ?? '').replace(/^sha256:/i, '').replaceAll(':', '').toLowerCase();
const equal = (before, after) => hash(before) === hash(after);

function resource(object) {
  assert.match(object, objectPath);
  return object.replaceAll('/', '~');
}

function completeItems(document, limit = 40) {
  assert.ok(Array.isArray(document?.items) && document.items.length <= limit && !document.nextLink &&
    (document.totalItems === undefined || document.totalItems === document.items.length),
  'BIG-IP inventory is incomplete or the dedicated device limit was exceeded');
  return document.items;
}

function binding(local) {
  requireShape(local, ['origin', 'managementCaFile', 'managementCaSha256', 'caFile', 'tokenEnv',
    'stateDirectory', 'virtualServer', 'profile', 'exclusiveWriter', 'versions']);
  const origin = new URL(local.origin);
  assert.ok(origin.protocol === 'https:' && origin.href === origin.origin + '/', 'Use an HTTPS BIG-IP management origin');
  assert.match(local.managementCaSha256, sha256);
  assert.match(local.tokenEnv, /^[A-Z][A-Z0-9_]{2,100}$/);
  assert.equal(local.exclusiveWriter, true, 'Enroll a single writer for the BIG-IP binding');
  const [, partition] = local.profile.split('/');
  for (const name of [local.virtualServer, local.profile]) {
    assert.match(name, objectPath);
    assert.equal(name.split('/')[1], partition);
  }
  assert.ok(Array.isArray(local.versions) && local.versions.length >= 2 && local.versions.length <= 8);
  for (const version of local.versions) {
    requireShape(version, ['name', 'cert', 'key', 'chain']);
    assert.match(version.name, slotName);
    for (const path of [version.cert, version.key, version.chain]) {
      assert.match(path, objectPath);
      assert.equal(path.split('/')[1], partition, 'Stage certificate objects inside the enrolled partition');
    }
    assert.notEqual(version.cert, version.chain);
  }
  return { origin: origin.origin, virtualServer: local.virtualServer, profile: local.profile,
    managementCaSha256: local.managementCaSha256, exclusiveWriter: true };
}

export const bigipBinding = local => hash(binding(local));

function managementRequest(origin, token, ca, method, endpoint, body) {
  assert.ok(endpoint.startsWith('/mgmt/tm/'));
  return new Promise((resolve, reject) => {
    const input = body === undefined ? undefined : JSON.stringify(body);
    const req = httpsRequest(new URL(endpoint, origin), { method, ca, minVersion: 'TLSv1.2', agent: false,
      signal: AbortSignal.timeout(8000), headers: { 'X-F5-Auth-Token': token,
        ...(input && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(input) }) } }, res => {
      if (res.statusCode < 200 || res.statusCode >= 300) {
        res.resume();
        reject(new Error('BIG-IP returned HTTP ' + res.statusCode));
        return;
      }
      const chunks = [];
      let size = 0;
      res.on('data', chunk => {
        size += chunk.length;
        if (size > 2 * 1024 * 1024) res.destroy(new Error('BIG-IP response exceeded the inventory limit'));
        else chunks.push(chunk);
      });
      res.on('aborted', () => reject(new Error('BIG-IP response interrupted')));
      res.on('error', reject);
      res.on('end', () => {
        try { resolve(size > 0 ? JSON.parse(Buffer.concat(chunks)) : null); }
        catch { reject(new Error('Invalid BIG-IP response')); }
      });
    });
    req.on('error', reject);
    req.end(input);
  });
}

function createAdapter(enrollment, local, { request, probe } = {}) {
  deploymentScope(enrollment);
  assert.equal(enrollment.adapter, 'bigip');
  const selected = binding(local);
  assert.equal(hash(selected), enrollment.bindingSha256, 'The BIG-IP management identity or binding changed');
  const ca = regularFile(local.managementCaFile);
  assert.equal(digest(ca), selected.managementCaSha256, 'The BIG-IP management trust anchors changed');
  const serviceCa = regularFile(local.caFile);
  assert.equal(digest(serviceCa), enrollment.caSha256, 'The service trust anchors changed');
  const token = process.env[local.tokenEnv];
  assert.ok(token && /^[A-Za-z0-9._-]{4,4096}$/.test(token), 'Set the separate BIG-IP runner token');
  const read = endpoint => send('GET', endpoint);
  const send = request ?? ((method, endpoint, body) => managementRequest(selected.origin, token, ca, method, endpoint, body));
  const sample = async () => (await (probe ?? probeLinuxListener)(enrollment, enrollment.observers[0].address, serviceCa)).leafSha256;
  const profilePath = '/mgmt/tm/ltm/profile/client-ssl/' + resource(local.profile);
  const vp = '/mgmt/tm/ltm/virtual';
  const start = '/mgmt/tm/sys/file/ssl-';

  async function describe(version) {
    const [cert, key, chain] = await Promise.all([
      read(start + 'cert/' + resource(version.cert)),
      read(start + 'key/' + resource(version.key)),
      read(start + 'cert/' + resource(version.chain)),
    ]);
    for (const [record, fullPath] of [[cert, version.cert], [key, version.key], [chain, version.chain]]) {
      assert.equal(record.fullPath, fullPath, 'BIG-IP returned a different certificate object path');
      assert.match(record.checksum, /^(?:(?:SHA256:)?[A-Fa-f0-9]{64}|(?:SHA1:)?[A-Fa-f0-9]{40})$/i, 'BIG-IP did not return a staged file checksum');
    }
    assert.ok(Number(cert.expirationDate) * 1000 > Date.now(), 'The staged BIG-IP certificate has expired');
    const leafSha256 = certificateFingerprint(cert.fingerprint);
    assert.match(leafSha256, sha256, 'BIG-IP did not report the staged SHA-256 fingerprint');
    return { leafSha256, bundleSha256: hash({ version, certChecksum: cert.checksum, keyChecksum: key.checksum,
      chainChecksum: chain.checksum }) };
  }

  async function topology() {
    const devices = completeItems(await read('/mgmt/tm/cm/device'), 2);
    assert.ok(devices.length === 1 && ['true', true].includes(devices[0].selfDevice), 'Only standalone BIG-IP is qualified by this profile');
    const virtuals = completeItems(await read(vp + '?$top=40'));
    assert.equal(new Set(virtuals.map(item => item.fullPath)).size, virtuals.length);
    const members = await Promise.all(virtuals.map(async item => {
      const profiles = completeItems(await read(vp + '/' + resource(item.fullPath) + '/profiles'));
      return profiles.filter(row => row.fullPath === local.profile).map(row => ({ virtual: item.fullPath, context: row.context }));
    }));
    assert.deepEqual(members.flat(), [{ virtual: local.virtualServer, context: 'clientside' }],
      'Use a dedicated Client SSL profile attached to exactly one enrolled virtual server');
  }

  async function current() {
    const profile = await read(profilePath);
    assert.equal(profile.fullPath, local.profile, 'BIG-IP returned a different Client SSL profile');
    assert.equal(profile.serverName, enrollment.hostname, 'The Client SSL SNI name changed');
    assert.ok(profile.sniDefault === undefined || ['false', false].includes(profile.sniDefault), 'Default Client SSL profiles require wider enrollment');
    assert.ok(!profile.appService || profile.appService === 'none', 'Application-owned profiles require a separate writer');
    assert.ok(Number.isSafeInteger(profile.generation), 'BIG-IP did not return the profile generation');
    assert.ok(Array.isArray(profile.certKeyChain) && profile.certKeyChain.length === 1, 'Enroll exactly one Client SSL certificate tuple');
    const row = profile.certKeyChain[0];
    assert.ok(!row.passphrase || row.passphrase === 'none', 'Use a key version without a profile passphrase');
    assert.ok(!row.usage || row.usage === 'SERVER' || row.usage === 'server', 'Use a server TLS certificate tuple');
    const version = local.versions.find(item => ['name', 'cert', 'key', 'chain'].every(field => item[field] === row[field]));
    assert.ok(version, 'The configured certificate tuple is outside enrollment');
    return { version, ref: await describe(version), generation: profile.generation };
  }

  return {
    async candidate(name) {
      const version = local.versions.find(item => item.name === name);
      assert.ok(version, 'Choose an enrolled staged BIG-IP certificate version');
      await topology();
      return describe(version);
    },
    async preflight(intent) {
      await topology();
      const [prior, live, versions] = await Promise.all([
        current(), sample(),
        Promise.all(local.versions.map(async version => ({ version, ref: await describe(version).catch(() => null) }))),
      ]);
      assert.deepEqual(prior.ref, intent.before, 'The BIG-IP binding changed');
      assert.ok(live === intent.before.leafSha256 || intent.action === 'rollback' && (live === null || live === intent.after.leafSha256),
        'The served certificate is outside the approved rollout');
      const candidate = versions.find(item => item.ref && equal(item.ref, intent.after));
      assert.ok(candidate, 'The staged BIG-IP tuple no longer matches approval');
      return { prior, candidate };
    },
    async guard({ prior, candidate }) {
      await topology();
      const actual = await current();
      assert.deepEqual(actual, prior, 'The Client SSL profile changed immediately before dispatch');
      assert.deepEqual(await describe(candidate.version), candidate.ref, 'The staged certificate objects changed immediately before dispatch');
    },
    async activate({ candidate }) {
      // BIG-IP validates the certificate and key pair when it applies the tuple.
      await send('PATCH', profilePath, { certKeyChain: [candidate.version] });
    },
    async observe() {
      const [configured, served] = await Promise.all([
        topology().then(current).then(value => value.ref).catch(() => null),
        sample().catch(() => null),
      ]);
      return { configured, served };
    },
  };
}

export function inspectBigipCandidate(enrollment, local, name, options) {
  return createAdapter(enrollment, local, options).candidate(name);
}

export function runBigipDeployment(operation, enrollment, local, input, key, options) {
  return runRemoteDeployment(operation, enrollment, local.stateDirectory, input, key, createAdapter(enrollment, local, options));
}
