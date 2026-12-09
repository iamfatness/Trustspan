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
import { assessImpact, impactReport } from '../../src/trust-impact.mjs';
import { TrustGraph } from '../../src/trust-graph.mjs';
import { inventoryCbom, signCbom } from '../../src/trust-cbom.mjs';
import { verifyCbomCoverage } from '../../src/trust-cbom-coverage.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { signWindowsFleet, WindowsFleet } from '../../src/trust-windows-fleet.mjs';
import { signWindowsStores } from '../../src/trust-windows-store.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-windows-fleet-'));
const write = (name, body) => { const path = join(dir, name); writeFileSync(path, body); return path; };
const read = name => readFileSync(join(dir, name), 'utf8');
const keys = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, reviewer, directory, hostAKey, hostBKey, observer, secondObserver] = Array.from({ length: 7 }, keys);
const manifest = { schemaVersion: 1, targetId: 'fleet-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('Fleet fixture') };
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: scopeTarget(manifest).targetSha256,
  maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, approvalKeys: [reviewer.publicKey],
  evidenceKeys: [directory, hostAKey, hostBKey, observer, secondObserver].map(key => key.publicKey),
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

function makeCertificate(name, extensions = []) {
  execFileSync('openssl', ['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
    '-subj', '/CN=' + hostA, '-addext', 'subjectAltName=DNS:' + hostA, ...extensions, '-keyout', name + '.key', '-out', name + '.pem'],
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

  const field = (tag, bytes) => Buffer.concat([Buffer.from([tag, bytes.length]), Buffer.from(bytes)]);
  const sequence = (tag, ...fields) => field(tag, Buffer.concat(fields));
  const str = value => field(0x04, value);
  const message = operation => sequence(0x30, field(0x02, [1]), operation);
  const attribute = (name, value) => sequence(0x30, str(name), sequence(0x31, str(value)));
  const done = message(sequence(0x65, field(0x0a, [0]), str(''), str('')));
  const anchor = makeCertificate('directory-ca', ['-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign']);
  const unrelatedAnchor = makeCertificate('unrelated-ca', ['-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign']);
  write('directory-leaf.ext', 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:' + hostA + '\n');
  execFileSync('openssl', ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
    '-subj', '/CN=' + hostA, '-keyout', 'directory-leaf.key', '-out', 'directory-leaf.csr'], { cwd: dir, stdio: 'ignore' });
  execFileSync('openssl', ['x509', '-req', '-in', 'directory-leaf.csr', '-CA', 'directory-ca.pem', '-CAkey', 'directory-ca.key',
    '-CAcreateserial', '-days', '1', '-extfile', 'directory-leaf.ext', '-out', 'directory-leaf.pem'], { cwd: dir, stdio: 'ignore' });
  const leaf = new X509Certificate(read('directory-leaf.pem')).fingerprint256.replaceAll(':', '').toLowerCase();
  let directoryName = hostA;
  const directoryServer = createServer({ cert: read('directory-leaf.pem'), key: read('directory-leaf.key'),
    ecdhCurve: 'X25519MLKEM768' }, socket => {
    let request = Buffer.alloc(0);
    socket.on('data', chunk => {
      request = Buffer.concat([request, chunk]);
      if (request.length < 2 || request.length < request[1] + 2) return;
      const entry = message(sequence(0x64, str(''), sequence(0x30,
        attribute('dnsHostName', directoryName), attribute('defaultNamingContext', 'DC=corp,DC=example'))));
      assert.equal(request[5], 0x63, 'Expected an LDAP search');
      assert.ok(request.includes(Buffer.from('dnsHostName')) && request.includes(Buffer.from('defaultNamingContext')));
      socket.write(entry.subarray(0, 3));
      socket.end(Buffer.concat([entry.subarray(3), done]));
    });
  }).listen(0, '127.0.0.1');
  try {
    await once(directoryServer, 'listening');
    const endpoint = { hostname: hostA, port: directoryServer.address().port, operation: 'ldaps-root-dse' };
    const entry = { id: 'entry:directory', name: 'Client network' };
    const directoryPath = { id: hash({ from: entry.id, to: to.id }), from: entry, to, sources: ['configured-entry'] };
    trust.discover(target, { workflows: [{ id: 'directory', name: 'Directory metadata', entry: to, edges: [directoryPath] }], unmatched: [] });
    const locations = [['east', observer], ['west', secondObserver]];
    const workflow = trust.confirm(target, 'directory', 'operator', {
      snapshot: hash(trust.snapshot(target)), requiredPaths: [directoryPath.id], successCriterion: 'Read the enrolled AD DS root DSE',
      maxAgeSeconds: 60, vantages: { [directoryPath.id]: locations.map(([id, key]) => ({ id, signer: evidenceKeyId(key.publicKey), endpoint })) },
    });
    const policy = hash('Directory TLS policy');
    trust.monitor(target, workflow.id, 'operator', { version: workflow.version, policy });
    const config = { ...endpoint, url: 'ldaps://' + hostA + ':' + endpoint.port, lane: 'live', policy,
      targetSha256: scope.selected.targetSha256, version: workflow.version, workflow: workflow.id, path: directoryPath.id,
      expectedIdentity: leaf, disallowedIdentities: [old.sha256], caFile: join(dir, 'directory-ca.pem'), trustAnchorSha256: anchor.sha256,
      dns: { name: hostA, zone: domain, recordType: 'A', requireDnssec: false, expectedAddresses: ['127.0.0.1'] } };
    const observerKeys = new Map(locations.map(([id, key]) => [id, write(id + '-ldaps.pem', key.privateKey)]));
    const probe = (id, extra = {}) => runTrustProbe({ ...config, signingKeyFile: observerKeys.get(id), vantage: id, ...extra },
      { networkLookup: async () => [{ address: '127.0.0.1' }] });
    const observe = async (id, extra) => trust.observe(target, workflow.id, await probe(id, extra));
    const report = at => trust.healthReport(target, workflow.id, at);
    const verify = document => verifyTrustExport(document, 'workflow-health', scope);
    await assert.rejects(probe('east', { trustAnchorSha256: unrelatedAnchor.sha256 }), /only the pinned TLS CA/);
    const caBundle = write('directory-bundle.pem', read('directory-ca.pem') + read('unrelated-ca.pem'));
    await assert.rejects(probe('east', { caFile: caBundle }), /only the pinned TLS CA/);
    const { trustAnchorSha256, ...unpinnedConfig } = config;
    const probeWithoutAnchorPin = () => runTrustProbe({ ...unpinnedConfig, caFile: caBundle,
      signingKeyFile: observerKeys.get('east'), vantage: 'east' }, { networkLookup: async () => [{ address: '127.0.0.1' }] });
    const unpinnedResult = openSignedEnvelope(await probeWithoutAnchorPin(), 'workflow-check', scope.trust.evidenceKeys).payload;
    assert.equal(unpinnedResult.trust, 'accepted');
    assert.equal(unpinnedResult.transport.trustAnchorSha256, undefined);
    await assert.rejects(probe('east', { retiredChallenge: { caFile: caBundle } }), /CA retirement controls require HTTPS/);
    const accepted = await observe('east');
    assert.equal(accepted.operation, 'passed');
    assert.equal(accepted.identitySha256, leaf);
    assert.equal(accepted.transport.trustAnchorSha256, anchor.sha256);
    const incorrectSigner = seal(accepted, secondObserver.privateKey);
    assert.throws(() => trust.observe(target, workflow.id, incorrectSigner), /enrolled LDAPS observer/);
    const wrongPort = endpoint.port === 636 ? 3269 : 636;
    const wrongAcceptedEndpoint = seal({ ...accepted, endpoint: { ...endpoint, port: wrongPort } }, observer.privateKey);
    assert.throws(() => trust.observe(target, workflow.id, wrongAcceptedEndpoint), /enrolled LDAPS endpoint/);
    const missing = report();
    assert.equal(verify(missing).status, 'unverified');
    const wrongCa = { caFile: join(dir, 'unrelated-ca.pem'), trustAnchorSha256: unrelatedAnchor.sha256 };
    const rejected = await observe('west', wrongCa);
    assert.equal(rejected.trust, 'rejected');
    assert.equal(rejected.transport?.trustAnchorSha256, undefined);
    assert.equal((await observe('west', wrongCa)).trust, 'rejected');
    const trustBroken = report();
    assert.equal(verify(trustBroken).status, 'broken');
    const incident = document => openSignedEnvelope(document, 'workflow-health', [scope.coordinator]).payload.incident;
    assert.equal(incident(trustBroken).open, true);
    const wrongEndpoint = seal({ ...rejected, endpoint: { ...endpoint, port: wrongPort } }, secondObserver.privateKey);
    assert.throws(() => trust.observe(target, workflow.id, wrongEndpoint), /enrolled LDAPS endpoint/);
    directoryName = hostB;
    const wrongDirectory = await observe('west');
    assert.equal(wrongDirectory.trust, 'accepted');
    assert.equal(wrongDirectory.operation, 'failed');
    assert.equal(wrongDirectory.transport.trustAnchorSha256, anchor.sha256);
    const forgedRetirement = seal({ ...wrongDirectory, retirement: { identitySha256: unrelatedAnchor.sha256, outcome: 'rejected',
      anchorControl: { leafSha256: leaf, endpointSha256: hash(endpoint), candidateAnchorSha256: anchor.sha256 } } }, secondObserver.privateKey);
    assert.throws(() => trust.observe(target, workflow.id, forgedRetirement), /CA retirement controls require HTTPS/);
    const at = Date.now();
    const operationFailed = report(at);
    assert.equal(verify(operationFailed).status, 'broken');
    assert.deepEqual(incident(operationFailed), incident(trustBroken));
    const graph = new TrustGraph(trust, topology);
    const view = graph.view(target, workflow.id, at);
    const subject = view.nodes.find(item => item.kind === 'certificate' && item.ref === anchor.sha256);
    const graphEvidence = graph.report(target, workflow.id, { revision: view.revision, subject: subject.id,
      direction: 'consumers', action: 'revoke' }, at).evidence;
    assert.ok(verifyTrustExport(graphEvidence, 'trust-graph-impact', scope).matchesByConfidence.confirmed > 0);
    const graphPayload = openSignedEnvelope(graphEvidence, 'trust-graph-impact', [scope.coordinator]).payload;
    const edge = graphPayload.graph.edges.find(item => item.to === subject.id && item.relation === 'trusts');
    assert.ok(edge.sources.some(source => source.status === 'observed' && source.fromRef === entry.id && source.vantage === 'west'));
    const graphRevision = ({ revision, at, name, configuration, evidenceSources, documents, ...projection }) => hash(projection);
    delete graphPayload.graph.requiredLdapsLocations;
    graphPayload.graph.revision = graphPayload.input.revision = graphRevision(graphPayload.graph);
    assert.throws(() => verifyTrustExport(seal(graphPayload, scope.privateKey), 'trust-graph-impact', scope), /enrolled LDAPS observer/);
    const impact = impactReport(trust, topology, target, { kind: 'certificate', id: anchor.sha256 }, at).evidence;
    assert.equal(verifyTrustExport(impact, 'trust-impact', scope).observed, 2);
    const impactPayload = openSignedEnvelope(impact, 'trust-impact', [scope.coordinator]).payload;
    const west = impactPayload.workflows[0].matches.find(match => match.vantage === 'west');
    assert.equal(west.certificateRole, 'trust-anchor');
    assert.notEqual(west.status, 'healthy');
    assert.equal(west.owner.id, owner.id);
    delete west.ldapsLocation;
    assert.throws(() => verifyTrustExport(seal(impactPayload, scope.privateKey), 'trust-impact', scope), /enrolled LDAPS observer/);
    const { bom, mtlsReceipts } = inventoryCbom(trust, topology, target, at, undefined, [], true, { workflowId: workflow.id });
    const cbom = signCbom(bom, scope, mtlsReceipts, undefined, { workflowHealthSha256: hash(operationFailed) });
    const coverage = verifyCbomCoverage(cbom, operationFailed, scope);
    assert.ok(coverage.pairs.some(item => item.observer === 'west' && item.certificateSha256 === leaf &&
      item.transport.trustAnchorSha256 === anchor.sha256));
    const transition = transitionReport(trust, target, { workflow: workflow.id, purpose: 'tls-key-establishment', lane: 'live',
      policy: null, from: new Date(at - 10_000).toISOString(), to: new Date(at).toISOString(),
      selections: { legacy: ['x25519'], successor: ['mlkem768'], hybrid: ['x25519mlkem768'] }, includeReceipts: true }, at).evidence;
    const transitionPayload = openSignedEnvelope(transition, 'trust-transition', [scope.coordinator]).payload;
    assert.equal(transitionPayload.cohorts.length, 2);
    for (const cohort of transitionPayload.cohorts) assert.deepEqual(cohort.ldapsEndpoint, endpoint);
    const transitionReview = verifyTransitionCoverage(transition, operationFailed, scope, at);
    const group = accepted.transport.keyExchange?.toLowerCase() ?? null;
    assert.ok(group === null || group === 'x25519mlkem768');
    assert.equal(transitionReview.totals.hybrid, group ? 2 : 0);
    assert.equal(transitionReview.totals.inconclusive, group ? 0 : 2);
    transitionPayload.cohorts[0].ldapsEndpoint.port = wrongPort;
    assert.throws(() => verifyTrustExport(seal(transitionPayload, scope.privateKey), 'trust-transition', scope), /enrolled LDAPS endpoint/);
    delete transitionPayload.cohorts[0].ldapsEndpoint;
    assert.throws(() => verifyTrustExport(seal(transitionPayload, scope.privateKey), 'trust-transition', scope), /enrolled LDAPS observer/);
    const later = at + 2;
    const empty = transitionReport(trust, target, { workflow: workflow.id, purpose: transitionPayload.purpose, lane: 'live',
      policy: null, from: new Date(at + 1).toISOString(), to: new Date(later).toISOString(),
      selections: transitionPayload.selections, includeReceipts: true }, later).evidence;
    const laterHealth = report(later);
    assert.equal(verifyTransitionCoverage(empty, laterHealth, scope, later).totals.attempts, 0);
    const emptyPayload = openSignedEnvelope(empty, 'trust-transition', [scope.coordinator]).payload;
    const missingPin = structuredClone(emptyPayload);
    delete missingPin.cohorts[0].ldapsEndpoint;
    const missingEndpoint = seal(missingPin, scope.privateKey);
    assert.equal(verifyTrustExport(missingEndpoint, 'trust-transition', scope, new Map(), later).totals.attempts, 0);
    assert.throws(() => verifyTransitionCoverage(missingEndpoint, laterHealth, scope, later), /LDAPS endpoint differs from the signed workflow/);
    emptyPayload.cohorts[0].ldapsEndpoint.port = wrongPort;
    const changedEndpoint = seal(emptyPayload, scope.privateKey);
    verifyTrustExport(changedEndpoint, 'trust-transition', scope);
    assert.throws(() => verifyTransitionCoverage(changedEndpoint, laterHealth, scope, later), /LDAPS endpoint differs from the signed workflow/);
    directoryName = hostA;
    assert.equal((await observe('west')).operation, 'passed');
    const recovered = report();
    assert.equal(verify(recovered).status, 'healthy');
    assert.deepEqual(incident(recovered), { id: incident(trustBroken).id, open: false });
    const timeline = trust.incident(target, workflow.id, incident(recovered).id);
    assert.equal(timeline.events[0].findings[0].supportGroup.id, owner.id);
    assert.deepEqual(timeline.deliveries.map(item => item.kind).sort(), ['trust-incident-opened', 'trust-incident-recovered']);
    trust.observe(target, workflow.id, await probeWithoutAnchorPin());
    const unpinnedAt = Date.now();
    const unpinnedHealth = report(unpinnedAt);
    const unpinnedInventory = inventoryCbom(trust, topology, target, unpinnedAt, undefined, [], true, { workflowId: workflow.id });
    const binding = { workflowHealthSha256: hash(unpinnedHealth) };
    const unpinnedCbom = signCbom(unpinnedInventory.bom, scope, unpinnedInventory.mtlsReceipts, undefined, binding);
    const reviewed = verifyCbomCoverage(unpinnedCbom, unpinnedHealth, scope);
    assert.equal(reviewed.observedTrustAnchorPairs, 1);
    assert.equal(reviewed.unknownTrustAnchorPairs, 1);
    assert.equal(reviewed.pairs.find(item => item.observer === 'east').tlsCoverage, 'observed');
    assert.equal(reviewed.pairs.find(item => item.observer === 'east').tlsTrustAnchorCoverage, 'unknown');
    const altered = structuredClone(unpinnedInventory.bom);
    const gap = altered.services.flatMap(service => service.properties).find(item =>
      item.name === 'trustspan:tls-trust-anchor-coverage' && item.value === 'unknown');
    gap.value = 'observed';
    assert.throws(() => verifyCbomCoverage(signCbom(altered, scope, unpinnedInventory.mtlsReceipts, undefined, binding), unpinnedHealth, scope),
      /Invalid CBOM TLS trust anchor coverage/);
    const unpinnedView = graph.view(target, workflow.id, unpinnedAt);
    const unpinnedGraph = graph.report(target, workflow.id, { revision: unpinnedView.revision, subject: subject.id,
      direction: 'consumers', action: 'revoke' }, unpinnedAt).evidence;
    const unpinnedGraphReview = verifyTrustExport(unpinnedGraph, 'trust-graph-impact', scope);
    assert.deepEqual(unpinnedGraphReview.tlsTrustAnchorGaps.map(gap => gap.vantage), ['east']);
    const alteredGraph = openSignedEnvelope(unpinnedGraph, 'trust-graph-impact', [scope.coordinator]).payload;
    alteredGraph.graph.tlsTrustAnchorGaps = [];
    alteredGraph.graph.revision = alteredGraph.input.revision = graphRevision(alteredGraph.graph);
    assert.throws(() => verifyTrustExport(seal(alteredGraph, scope.privateKey), 'trust-graph-impact', scope),
      /TLS trust anchor gaps differ from signed client observations/);
    const omitted = openSignedEnvelope(unpinnedGraph, 'trust-graph-impact', [scope.coordinator]).payload;
    omitted.graph.edges = omitted.graph.edges.filter(item => item.id !== edge.id);
    omitted.graph.revision = omitted.input.revision = graphRevision(omitted.graph);
    assert.throws(() => verifyTrustExport(seal(omitted, scope.privateKey), 'trust-graph-impact', scope), /Graph omitted a signed TLS trust anchor/);
    if (process.env.TRUSTSPAN_LDAPS_WORKFLOW_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_LDAPS_WORKFLOW_EVIDENCE, JSON.stringify({
      source: 'Disposable LDAP response fixture using actual TLS, two signed client locations and a pinned endpoint',
      evidenceClass: 'fixture', sourceRevision: process.env.GITHUB_SHA ?? null,
      verification, missing, trustBroken, operationFailed, recovered, graph: graphEvidence, impact, cbom, transition,
      unpinnedHealth, unpinnedCbom, unpinnedGraph,
    }, null, 2) + '\n');
  } finally {
    await new Promise(resolve => directoryServer.close(resolve));
  }
  const estateStarted = performance.now();
  const signingKey = evidenceKeyId(directory.publicKey);
  for (const [type, count] of [['server', 5000], ['desktop', 15000]]) {
    for (let offset = 0; offset < count; offset += 500) {
      const id = type + '-' + (offset / 500);
      const base = 'ou=' + id + ',dc=corp,dc=example';
      fleet.configure(target, 'admin', { id, revision: null,
        configuration: { domain, searchBase: base, signer: signingKey, maxAgeSeconds: 300 } });
      const enrolled = fleet.view(target, false, Date.now(), false).sources.find(item => item.id === id);
      const hosts = Array.from({ length: 500 }, (_, index) =>
        type + '-' + String(offset + index + 1).padStart(5, '0') + '.' + domain);
      fleet.publish(target, signWindowsFleet({ targetSha256: scope.selected.targetSha256, source: id,
        revision: enrolled.revision, domain, searchBase: base }, { domain, searchBase: base, state: 'current', hosts }, directory.privateKey));
    }
  }
  const indexed = fleet.view(target, false, Date.now(), false);
  assert.equal(indexed.sources.filter(item => /^(server|desktop)-/.test(item.id)).reduce((count, item) => count + item.hostCount, 0), 20_000);
  assert.ok(indexed.sources.every(item => !Object.hasOwn(item, 'hosts')), 'The setup response does not contain the fleet host lists');
  const find = (search, source = '', offset = 0, now = Date.now()) => fleet.searchHosts(target, { search, source, offset }, now);
  const page = find('desktop-');
  assert.equal(page.results.length, 25);
  assert.equal(page.next, 25);
  assert.equal(find('desktop-', '', page.next).results[0].host, 'desktop-00026.' + domain);
  assert.equal(find('desktop-15000').results[0].source, 'desktop-29');
  assert.equal(find('server-05000').results[0].source, 'server-9');
  assert.deepEqual(find('desktop-', 'server-9').results, []);
  assert.equal(find('server-05000', '', 0, Date.now() + 301_000).results[0].state, 'stale');
  const last = indexed.sources.find(item => item.id === 'server-9');
  db.prepare('DELETE FROM trust_windows_directory_indexed WHERE scope=? AND id=?').run(scope.selected.targetSha256, last.id);
  assert.equal(find('server-05000', 'server-9').results[0].state, 'current', 'An existing signed observation can be indexed on first use');
  fleet.configure(target, 'admin', { id: last.id, revision: last.revision, configuration: null });
  assert.deepEqual(find('server-05000').results, []);
  console.log('Indexed and paginated 5,000 signed server names and 15,000 signed desktop names in ' +
    Math.round(performance.now() - estateStarted) + ' ms in the Windows directory fixture.');
  console.log('Verified pinned Windows fleet evidence for IIS, WinRM and AD DS, local TLS, and stale coverage.');
} finally {
  db.close();
}
