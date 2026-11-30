import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { connect, createServer } from 'node:tls';
import { evidenceKeyId, openSignedEnvelope, seal, target as scopeTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { assessImpact } from '../../src/trust-impact.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { signWindowsFleet, WindowsFleet } from '../../src/trust-windows-fleet.mjs';
import { signWindowsStores } from '../../src/trust-windows-store.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-windows-fleet-'));
const write = (name, body) => { const path = join(dir, name); writeFileSync(path, body); return path; };
const read = name => readFileSync(join(dir, name), 'utf8');
const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, reviewer, directory, hostAKey, hostBKey, observer] = Array.from({ length: 6 }, keys);
const manifest = { schemaVersion: 1, targetId: 'fleet-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Fleet fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: scopeTarget(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, approvalKeys: [reviewer.publicKey],
  evidenceKeys: [directory, hostAKey, hostBKey, observer].map(key => key.publicKey),
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const target = manifest.targetId;
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, targets);
const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'f'.repeat(64) });
const topology = new TrustTopology(trust, () => null);
trust.topology = topology;
const fleet = new WindowsFleet(trust, setup, topology);
const domain = 'corp.example';
const searchBase = 'ou=web,dc=corp,dc=example';
const hostA = 'gateway-a.' + domain;
const hostB = 'gateway-b.' + domain;
const unlinked = 'maintenance.' + domain;
const service = 'SERVICE-checkout';
const owner = { id: 'payments', name: 'Payments support' };
const from = { id: 'entry:checkout', name: 'Customer' };
const to = { id: service, name: 'Checkout gateway', ci: { id: 'e'.repeat(32), name: 'Windows checkout', fqdn: hostA, owner, support: owner } };
const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['trace', 'cmdb'] };

function makeCertificate(name) {
  execFileSync('openssl', ['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
    '-subj', '/CN=' + hostA, '-addext', 'subjectAltName=DNS:' + hostA, '-keyout', name + '.key', '-out', name + '.pem'],
  { cwd: dir, stdio: 'ignore' });
  const cert = new X509Certificate(read(name + '.pem'));
  return { sha256: cert.fingerprint256.replaceAll(':', '').toLowerCase(), raw: cert.raw.toString('base64') };
}

async function localLeaf(name, expected, winrmCertificate = null) {
  const server = createServer({ cert: read(name + '.pem'), key: read(name + '.key') });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  try {
    if (winrmCertificate && process.env.TRUSTSPAN_TEST_WINDOWS_TLS_HELPER === '1') {
      const collector = fileURLToPath(new URL('../../src/trust-windows-store.ps1', import.meta.url));
      const fixture = write('winrm-observation.ps1', `
        param($Collector, $Port, $PublicLeaf, $FixtureHost)
        $ErrorActionPreference = 'Stop'
        function Get-WSManInstance {
          param($ResourceURI, [switch]$Enumerate)
          if ($ResourceURI -ne 'winrm/config/listener' -or -not $Enumerate) { throw 'Expected local WSMan enumeration' }
          [pscustomobject]@{ Address = 'IP:127.0.0.1'; Transport = 'HTTPS'; Port = $Port; Hostname = $FixtureHost;
            CertificateThumbprint = 'a' * 40; Enabled = 'true'; ListeningOn = @('127.0.0.1', '192.0.2.1') }
          [pscustomobject]@{ Address = '*'; Transport = 'HTTPS'; Port = 5986; Hostname = ''; Enabled = 'false';
            CertificateThumbprint = ''; ListeningOn = @('127.0.0.1') }
          [pscustomobject]@{ Address = '*'; Transport = 'HTTP'; Port = 5985; Hostname = ''; Enabled = 'true';
            CertificateThumbprint = ''; ListeningOn = @('127.0.0.1') }
        }
        function Get-Item {
          param($LiteralPath)
          if ($LiteralPath -ne ('Cert:\\LocalMachine\\My\\' + ('a' * 40))) { throw 'Unexpected store lookup' }
          [pscustomobject]@{ RawData = [Convert]::FromBase64String($PublicLeaf) }
        }
        & $Collector -ProbeWinRm -MaximumProbes 1
      `);
      const child = spawn('pwsh', ['-NoProfile', '-NonInteractive', '-File', fixture, '-Collector', collector, '-Port', String(port),
        '-PublicLeaf', winrmCertificate, '-FixtureHost', hostA], { windowsHide: true });
      let output = '';
      let errors = '';
      child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk; });
      child.stderr.setEncoding('utf8').on('data', chunk => { errors += chunk; });
      const [status] = await once(child, 'close');
      assert.equal(status, 0, errors);
      const result = JSON.parse(output).winrm;
      assert.equal(result.state, 'current');
      assert.equal(result.bindings.length, 2, 'Disabled HTTPS is retained and HTTP is excluded');
      assert.equal(result.bindings[0].configured, winrmCertificate);
      assert.equal(result.bindings[0].local, expected);
      assert.equal(result.bindings[0].probeAddress, '127.0.0.1');
      assert.equal(result.bindings[1].enabled, false);
      assert.equal(result.bindings[1].local, null);
      return result;
    }
    if (process.env.TRUSTSPAN_TEST_WINDOWS_TLS_HELPER === '1') {
      const script = readFileSync(new URL('../../src/trust-windows-store.ps1', import.meta.url), 'utf8');
      const source = script.match(/Add-Type -TypeDefinition @'\r?\n([\s\S]+?)\r?\n'@/)[1];
      const compile = write('local-probe.ps1', "$ErrorActionPreference = 'Stop'\nAdd-Type -TypeDefinition @'\n" + source +
        "\n'@\nif ([Trustspan.LocalTlsObservation]::Read('192.0.2.1', 443, 'ignored.example')) { throw 'Unexpected outbound connection' }\n" +
        "[Trustspan.LocalTlsObservation]::Read('127.0.0.1', " + port + ", '" + hostA + "')");
      const child = spawn('pwsh', ['-NoProfile', '-NonInteractive', '-File', compile], { windowsHide: true });
      let output = '';
      let errors = '';
      child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk; });
      child.stderr.setEncoding('utf8').on('data', chunk => { errors += chunk; });
      const [status] = await once(child, 'close');
      assert.equal(status, 0, errors);
      assert.equal(output.trim(), expected);
      return output.trim();
    }
    const client = connect({ host: '127.0.0.1', port, servername: hostA, ca: read(name + '.pem') });
    await once(client, 'secureConnect');
    assert.equal(client.authorized, true);
    const result = client.getPeerCertificate().raw.toString('base64');
    client.end();
    assert.equal(result, expected);
    if (winrmCertificate) return { state: 'current', bindings: [{ site: 'WinRM HTTPS', ip: '127.0.0.1', port, hostname: hostA,
      mode: 'ip', store: 'My', enabled: true, configured: winrmCertificate, probeAddress: '127.0.0.1', local: result }] };
    return result;
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

try {
  const old = makeCertificate('old');
  const successor = makeCertificate('successor');
  const workflow = 'checkout';
  trust.discover(target, { workflows: [{ id: workflow, name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  topology.edit(target, 'operator', { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow, path: path.id, config: { name: hostB, zone: domain, recordType: 'A', resolverUrl: '',
      requireDnssec: false, expectedAddresses: [] } } });
  const id = 'web-servers';
  const config = { domain, searchBase, signer: evidenceKeyId(directory.publicKey), maxAgeSeconds: 3600 };
  assert.throws(() => fleet.configure(target, 'admin', { id, revision: null, configuration: { ...config, searchBase: 'dc=other,' + searchBase } }));
  fleet.configure(target, 'admin', { id, revision: null, configuration: config });
  const view = () => fleet.view(target, true);
  const directoryConfig = { ...config, targetSha256: scope.selected.targetSha256, source: id, revision: view().sources[0].revision };
  const inventory = { domain, searchBase, state: 'partial', hosts: [hostB, hostA, unlinked] };
  assert.throws(() => fleet.publish(target, signWindowsFleet(directoryConfig, inventory, hostAKey.privateKey)), /signing key changed/);
  assert.throws(() => signWindowsFleet(directoryConfig, { ...inventory, hosts: ['host.other.example'] }, directory.privateKey), /outside the enrolled/);
  const signedDirectory = signWindowsFleet(directoryConfig, inventory, directory.privateKey);
  fleet.publish(target, signedDirectory);
  fleet.publish(target, signedDirectory);
  const source = view().sources[0];
  assert.equal(source.state, 'partial');
  assert.deepEqual(source.hosts.map(item => item.candidates), [
    [{ service, basis: ['ServiceNow CI FQDN'] }], [{ service, basis: ['Workflow DNS policy'] }], [],
  ]);
  const enrollment = { source: id, revision: source.revision, topologyRevision: view().revision, observedAt: source.observedAt,
    hosts: [hostA, hostB].map((host, index) => ({ host, service, signer: evidenceKeyId([hostAKey, hostBKey][index].publicKey), maxAgeSeconds: 3600 })) };
  assert.throws(() => fleet.enroll(target, 'operator', { ...enrollment, hosts: [enrollment.hosts[0],
    { ...enrollment.hosts[1], signer: enrollment.hosts[0].signer }] }), /separate signing key/);
  assert.equal(view().enrolled.length, 0);
  assert.throws(() => fleet.enroll(target, 'operator', enrollment, Date.now() + 3600_001), /Refresh the signed directory/);
  fleet.enroll(target, 'operator', enrollment);
  assert.equal(view().enrolled.length, 2);
  const rows = new Map(view().enrolled.map(row => [row.host, row]));
  const hostReceipt = (host, key, served, includeIis = true, winrm = null, ldaps = null) => {
    const row = rows.get(host);
    return signWindowsStores({ targetSha256: scope.selected.targetSha256, enrollment: row.id, revision: row.revision },
      { host, ...(winrm && { winrm }), ...(ldaps && { ldaps }),
        stores: [{ state: 'current', name: 'My', certificates: [old.raw, successor.raw] }, { state: 'current', name: 'Root', certificates: [] },
          ...(ldaps ? [{ state: 'current', name: 'NTDS-My', certificates: [successor.raw] }] : [])],
        ...(includeIis && { iis: { state: 'current', bindings: [{ site: 'Checkout', ip: '*', port: 443, hostname: hostA, mode: 'sni',
          store: 'My', configured: successor.raw, local: served }] } }) }, key.privateKey);
  };
  const oldServed = await localLeaf('old', old.raw);
  const nextServed = await localLeaf('successor', successor.raw);
  assert.throws(() => topology.publishWindowsStores(target, hostReceipt(hostA, hostBKey, oldServed), Date.now(), true), /pinned Windows signing key/);
  topology.publishWindowsStores(target, hostReceipt(hostA, hostAKey, oldServed), Date.now(), true);
  const beforeSecondHost = fleet.report(target, old.sha256);
  assert.equal(beforeSecondHost.findings.find(row => row.host === hostB).coverage, 'unverified');
  topology.publishWindowsStores(target, hostReceipt(hostB, hostBKey, nextServed), Date.now(), true);
  const oldEvidence = fleet.report(target, old.sha256);
  const findings = oldEvidence.findings;
  assert.deepEqual(findings.map(row => [row.host, row.owner.id, row.stores[0].certificate, row.listeners[0].configured, row.listeners[0].local]), [
    [hostA, owner.id, 'found', 'other-certificate', 'match'], [hostB, owner.id, 'found', 'other-certificate', 'other-certificate'],
  ]);
  const independently = document => verifyTrustExport(document, 'windows-fleet-report', scope);
  assert.equal(independently(oldEvidence.evidence).matchingLocalListeners, 1);
  const body = openSignedEnvelope(oldEvidence.evidence, 'windows-fleet-report', [scope.coordinator]).payload;
  body.findings[1].listeners[0].local = 'match';
  assert.throws(() => independently(seal(body, coordinator.privateKey)), /differ from the signed host receipts/);
  assert.equal(topology.map(target).certificates.find(row => row.sha256 === old.sha256).paths.length, 0,
    'Host evidence must not fabricate an external workflow observation');
  const impact = assessImpact(topology.map(target), trust.view(target).workflows, { kind: 'certificate', id: old.sha256 });
  assert.ok(impact.workflows[0].matches.some(row => row.confidence === 'potential' && row.basis.includes('windows-local-tls')));
  const stale = fleet.report(target, old.sha256, Date.now() + 3600_001);
  assert.equal(verifyTrustExport(stale.evidence, 'windows-fleet-report', scope, new Map(), Date.now() + 3600_001).matchingLocalListeners, 0);
  topology.publishWindowsStores(target, hostReceipt(hostA, hostAKey, nextServed), Date.now(), true);
  const updated = fleet.report(target, old.sha256);
  assert.equal(independently(updated.evidence).matchingLocalListeners, 0);
  assert.ok(updated.findings.every(row => row.stores[0].certificate === 'found'));
  if (process.env.TRUSTSPAN_WINDOWS_FLEET_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_WINDOWS_FLEET_EVIDENCE, JSON.stringify({
    source: 'Signed AD directory and IIS configuration fixtures with real loopback TLS',
    verification, directory: signedDirectory, missingHost: beforeSecondHost.evidence, oldLeafStillServed: oldEvidence.evidence,
    afterLocalCutover: updated.evidence,
  }, null, 2) + '\n');
  const winrm = await localLeaf('old', old.raw, successor.raw);
  assert.throws(() => hostReceipt(hostA, hostAKey, null, false, { ...winrm,
    bindings: [{ ...winrm.bindings[0], enabled: false }] }), /enabled listener address/);
  assert.throws(() => hostReceipt(hostA, hostAKey, null, false, { ...winrm,
    bindings: [{ ...winrm.bindings[0], probeAddress: '192.0.2.1' }] }), /enabled listener address/);
  const receipt = hostReceipt(hostA, hostAKey, nextServed, true, winrm);
  assert.throws(() => topology.publishWindowsStores(target, hostReceipt(hostA, hostBKey, null, false, winrm)), /pinned Windows signing key/);
  topology.publishWindowsStores(target, receipt);
  const winrmBefore = fleet.report(target, old.sha256);
  const firstHost = winrmBefore.findings.find(row => row.host === hostA);
  assert.equal(firstHost.listeners.length, winrm.bindings.length + 1);
  const [binding] = firstHost.listeners.filter(item => item.site === 'WinRM HTTPS');
  assert.equal(binding.configured, 'other-certificate');
  assert.equal(binding.local, 'match');
  assert.equal(independently(winrmBefore.evidence).matchingLocalListeners, 1);
  assert.equal(view().enrolled.find(row => row.host === hostA).winrm.state, 'current');
  assert.ok(assessImpact(topology.map(target), trust.view(target).workflows, { kind: 'certificate', id: old.sha256 })
    .workflows[0].matches.some(row => row.confidence === 'potential' && row.basis.includes('windows-winrm-local-tls')));
  const winrmStale = fleet.report(target, old.sha256, Date.now() + 3600_001);
  assert.equal(verifyTrustExport(winrmStale.evidence, 'windows-fleet-report', scope, new Map(), Date.now() + 3600_001).matchingLocalListeners, 0);
  const winrmUpdated = await localLeaf('successor', successor.raw, successor.raw);
  topology.publishWindowsStores(target, hostReceipt(hostA, hostAKey, nextServed, true, winrmUpdated));
  const winrmAfter = fleet.report(target, old.sha256);
  assert.equal(independently(winrmAfter.evidence).matchingLocalListeners, 0);
  if (process.env.TRUSTSPAN_WINDOWS_WINRM_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_WINDOWS_WINRM_EVIDENCE, JSON.stringify({
    source: 'Signed Windows fleet fixture with simulated WinRM configuration and real loopback TLS',
    verification, oldLeafStillServed: winrmBefore.evidence, afterLocalCutover: winrmAfter.evidence,
  }, null, 2) + '\n');

  const adDsObservation = (ldaps, catalog) => ({
    state: ldaps && catalog ? 'current' : 'partial',
    bindings: [[636, 'AD DS LDAPS', ldaps], [3269, 'AD DS Global Catalog', catalog]].map(([port, site, local]) =>
      ({ site, ip: '*', port, hostname: hostA, mode: 'ip', store: null, configured: null, local, probeAddress: local ? '127.0.0.1' : null })),
  });
  const oldAdDs = adDsObservation(oldServed, null);
  const receiptForAdDs = (observation, key = hostAKey) => hostReceipt(hostA, key, null, false, null, observation);
  assert.throws(() => topology.publishWindowsStores(target, receiptForAdDs(oldAdDs, hostBKey)), /pinned Windows signing key/);
  const incorrect = structuredClone(oldAdDs);
  incorrect.bindings[0].hostname = hostB;
  assert.throws(() => receiptForAdDs(incorrect), /enrolled domain controller/);
  incorrect.bindings[0].hostname = hostA;
  incorrect.bindings[0].probeAddress = '192.0.2.1';
  assert.throws(() => receiptForAdDs(incorrect), /loopback observation/);
  assert.throws(() => receiptForAdDs({ ...oldAdDs, state: 'current' }), /requires both TLS observations/);
  topology.publishWindowsStores(target, receiptForAdDs(oldAdDs));
  const adDsBefore = fleet.report(target, old.sha256);
  const adDsHost = report => report.findings.find(row => row.host === hostA);
  assert.equal(adDsHost(adDsBefore).owner.id, owner.id);
  assert.equal(adDsHost(adDsBefore).coverage, 'partial');
  assert.deepEqual(adDsHost(adDsBefore).listeners.map(row => [row.port, row.local]), [[636, 'match'], [3269, 'unverified']]);
  assert.equal(adDsHost(adDsBefore).stores.find(row => row.name === 'NTDS-My').certificate, 'absent');
  assert.equal(independently(adDsBefore.evidence).matchingLocalListeners, 1);
  const adDsMap = topology.map(target);
  assert.ok(adDsMap.certificates.find(row => row.sha256 === old.sha256).services.some(link =>
    link.id === service && link.source === 'windows-ldaps-local-tls' && link.port === 636));
  assert.equal(adDsMap.certificates.find(row => row.sha256 === old.sha256).paths.length, 0);
  const adDsStale = fleet.report(target, old.sha256, Date.now() + 3600_001);
  assert.equal(verifyTrustExport(adDsStale.evidence, 'windows-fleet-report', scope, new Map(), Date.now() + 3600_001).matchingLocalListeners, 0);
  topology.publishWindowsStores(target, receiptForAdDs(adDsObservation(nextServed, nextServed)));
  const adDsAfter = fleet.report(target, old.sha256);
  const adDsReplacement = fleet.report(target, successor.sha256);
  assert.equal(adDsHost(adDsAfter).coverage, 'current');
  assert.equal(independently(adDsAfter.evidence).matchingLocalListeners, 0);
  assert.equal(independently(adDsReplacement.evidence).matchingLocalListeners, 3);
  assert.deepEqual(adDsHost(adDsReplacement).listeners.map(row => [row.port, row.local]), [[636, 'match'], [3269, 'match']]);
  assert.equal(adDsHost(adDsReplacement).stores.find(row => row.name === 'NTDS-My').certificate, 'found');
  if (process.env.TRUSTSPAN_WINDOWS_LDAPS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_WINDOWS_LDAPS_EVIDENCE, JSON.stringify({
    source: 'Signed AD DS and NTDS store fixture with real loopback TLS on fixture-mapped ports',
    verification, oldLeafStillServed: adDsBefore.evidence, afterLocalCutover: adDsAfter.evidence, replacement: adDsReplacement.evidence,
  }, null, 2) + '\n');
  console.log('Verified pinned Windows fleet evidence for IIS, WinRM and AD DS, local TLS, and stale coverage.');
} finally {
  db.close();
}
