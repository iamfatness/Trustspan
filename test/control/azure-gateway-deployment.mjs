import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { azureGatewayBinding, inspectAzureGatewayCandidate, runAzureGatewayDeployment } from '../../src/trust-azure-gateway-deployment.mjs';
import { approveDeployment, openDeploymentReceipt, prepareDeploymentReport, proposeDeployment, sealDeploymentCheck,
  verifyDeployment } from '../../src/trust-certificate-deployment.mjs';
import { probeLinuxListener } from '../../src/trust-linux-deployment.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-azure-gateways-'));
const file = name => join(directory, name);
const openssl = (...args) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore', timeout: 8000 });
const hostname = 'orders.azure.fixture';
const response = 'order lookup passed\n';
const subscription = '12345678-1234-4321-8765-123456789abc';
const group = 'gateway-lab';
const base = '/subscriptions/' + subscription + '/resourceGroups/' + group + '/providers/';
const identityResourceId = base + 'Microsoft.ManagedIdentity/userAssignedIdentities/gateway-keys';
const identityClientId = 'e1104f6e-66f0-4b0d-aa72-cac861a70021';
const identity = { type: 'UserAssigned', userAssignedIdentities: { [identityResourceId]: { clientId: identityClientId } } };
const names = ['before', 'replacement', 'failed'];
const versions = names.map((name, index) => ({ name, secret: 'https://fixture-gateway.vault.azure.net/secrets/orders/' + String(index + 1).repeat(32) }));
const identities = ['operator', 'approver', 'runner', 'observe-east', 'observe-west'].map(id => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  return { privateKey, identity: { id, publicKey } };
});
const [operator, approver, runner, ...observers] = identities;

try {
  openssl('req', '-new', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-subj',
    '/CN=Trustspan Azure gateway fixture CA', '-days', '4', '-keyout', 'ca.key', '-out', 'ca.pem');
  writeFileSync(file('leaf.cnf'), 'subjectAltName=DNS:' + hostname + '\nextendedKeyUsage=serverAuth\n');
  const ca = readFileSync(file('ca.pem'));
  const staged = new Map();
  for (const [index, name] of names.entries()) {
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + hostname,
      '-keyout', name + '.key', '-out', name + '.csr');
    openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial',
      String(index + 1), '-days', '3', '-extfile', 'leaf.cnf', '-out', name + '.pem');
    staged.set(name, { cert: readFileSync(file(name + '.pem')), key: readFileSync(file(name + '.key')) });
  }

  for (const adapter of ['azure-app-gateway', 'azure-apim']) {
    const gateway = adapter === 'azure-app-gateway';
    const resourceId = base + (gateway ? 'Microsoft.Network/applicationGateways/orders' : 'Microsoft.ApiManagement/service/orders');
    const builtin = { type: 'Proxy', hostName: 'orders.azure-api.net', certificateSource: 'BuiltIn' };
    const adjacent = { type: 'Proxy', hostName: 'unrelated.azure.fixture', certificateSource: 'KeyVault',
      keyVaultId: 'https://fixture-gateway.vault.azure.net/secrets/unrelated',
      identityClientId, defaultSslBinding: false, negotiateClientCertificate: false };
    const hostnameRow = version => ({ type: 'Proxy', hostName: hostname, certificateSource: 'KeyVault',
      defaultSslBinding: false, negotiateClientCertificate: false, identityClientId, keyVaultId: version.secret });
    const sslId = name => resourceId + '/sslCertificates/' + name;
    const listenerId = resourceId + '/httpListeners/orders';
    const portId = resourceId + '/frontendPorts/https';
    const vip = (port, version) => ({ id: listenerId, properties: { protocol: 'Https', hostName: hostname,
      frontendPort: { id: portId }, requireServerNameIndication: true, sslCertificate: { id: sslId(version.name) } } });
    let active = versions[0];
    let pending;
    let state = 'Succeeded';
    let writes = 0;
    let lose = true;
    let noVault = false;
    let driftReads = 0;
    let generation = 1;
    const service = createServer(staged.get(active.name), (req, res) => {
      assert.equal(req.url, '/orders');
      res.writeHead(active.name === 'failed' ? 503 : 200).end(active.name === 'failed' ? 'dependency unavailable' : response);
    });
    service.listen(0, '0.0.0.0');
    await once(service, 'listening');
    try {
      // The APIM enrollment requires 443. Only the loopback fixture uses an OS-assigned port.
      const fixturePort = service.address().port;
      const port = gateway ? fixturePort : 443;
      const probe = (target, address, anchor) => probeLinuxListener({ ...target, port: fixturePort }, address, anchor);
      const stateDirectory = file(adapter);
      mkdirSync(stateDirectory, { mode: 0o700 });
      const local = { resourceId, listener: gateway ? 'orders' : null, identityResourceId, identityClientId,
        exclusiveWriter: true, az: '/usr/bin/az', caFile: file('ca.pem'), stateDirectory, versions };
      const enrollment = { schemaVersion: 1, target: adapter + '-fixture', adapter, revision: 1, hostname, port, path: '/orders',
        bindingSha256: azureGatewayBinding(adapter, local), caSha256: digest(ca), responseSha256: digest(response),
        deniedLeaves: [], operator: operator.identity, approver: approver.identity, runner: runner.identity,
        observers: observers.map((actor, index) => ({ ...actor.identity, address: '127.0.0.' + (index + 1) })) };
      const armUrl = 'https://management.azure.com' + resourceId + '?api-version=' + (gateway ? '2025-05-01' : '2024-05-01');
      const invoke = async args => {
        if (args[0] === 'keyvault') {
          const version = versions.find(item => item.secret.replace('/secrets/', '/certificates/') === args[4]);
          assert.ok(version);
          assert.deepEqual(args, ['keyvault', 'certificate', 'show', '--id', version.secret.replace('/secrets/', '/certificates/'),
            '--subscription', subscription]);
          if (noVault && version.name === 'replacement') throw new Error('Key Vault read denied');
          const leaf = new X509Certificate(staged.get(version.name).cert);
          return { id: args[4], sid: version.secret, cer: leaf.raw.toString('base64url'), attributes: { enabled: true } };
        }
        if (args[0] === 'rest' && args[2] === 'get') {
          assert.deepEqual(args, ['rest', '--method', 'get', '--url', armUrl, '--subscription', subscription]);
          if (driftReads > 0 && --driftReads === 0) generation++;
          return { id: resourceId, etag: 'generation-' + generation, identity, sku: { name: 'Developer' },
            properties: { provisioningState: state, ...(gateway ? { sku: { tier: 'Standard_v2' },
              httpListeners: [vip(port, active)], frontendPorts: [{ id: portId, properties: { port } }],
              sslCertificates: versions.map(row => ({ id: sslId(row.name), properties:
                { provisioningState: 'Succeeded', keyVaultSecretId: row.secret } })),
            } : { hostnameConfigurations: [builtin, adjacent, hostnameRow(active)] }) } };
        }
        if (gateway) {
          const version = versions.find(row => sslId(row.name) === args.at(-2));
          assert.ok(version);
          assert.deepEqual(args, ['network', 'application-gateway', 'http-listener', 'update', '--subscription', subscription,
            '--resource-group', group, '--gateway-name', 'orders', '--name', 'orders', '--ssl-cert', sslId(version.name), '--no-wait']);
          pending = version;
        } else {
          assert.deepEqual(args.slice(0, -1), ['rest', '--method', 'patch', '--url', armUrl, '--subscription', subscription, '--body']);
          const patch = JSON.parse(args.at(-1));
          const version = versions.find(row => row.secret === patch.properties.hostnameConfigurations[1]?.keyVaultId);
          assert.ok(version);
          assert.deepEqual(patch, { properties: { hostnameConfigurations: [adjacent, hostnameRow(version)] } });
          pending = version;
        }
        writes++;
        state = 'Updating';
        if (lose) {
          lose = false;
          throw new Error('The response was lost after Azure accepted the operation');
        }
        return null;
      };
      const settle = (terminal = 'Succeeded') => {
        generation++;
        active = pending;
        pending = null;
        state = terminal;
        service.setSecureContext(staged.get(active.name));
      };
      const check = document => verifyDeployment(enrollment, document);
      const [before, replacement, failed] = await Promise.all(names.map(name =>
        inspectAzureGatewayCandidate(enrollment, local, name, { invoke })));
      const request = (baseline, next, previousReport = null, predecessor = null) => {
        const proposal = proposeDeployment(enrollment, { action: predecessor ? 'rollback' : 'deploy',
          before: baseline, after: next, predecessor: predecessor && hash(predecessor) }, operator.privateKey);
        return { proposal, approval: approveDeployment(enrollment, proposal, approver.privateKey), predecessor, previousReport };
      };
      const run = (operation, input) => runAzureGatewayDeployment(operation, enrollment, local, input, runner.privateKey, { invoke, probe });
      const inspect = document => openDeploymentReceipt(enrollment, document);
      const collect = async (input, receipt) => {
        const checks = [];
        for (const [index, actor] of enrollment.observers.entries()) {
          const observation = await probe(enrollment, actor.address, ca);
          await delay(2);
          checks.push(sealDeploymentCheck(enrollment, receipt, actor.id, observation, observers[index].privateKey));
        }
        return prepareDeploymentReport(enrollment, input, receipt, checks);
      };

      noVault = true;
      assert.equal(inspect(await run('apply', request(before, replacement))).execution, 'held');
      assert.equal(writes, 0);
      noVault = false;
      driftReads = 2;
      assert.equal(inspect(await run('apply', request(before, replacement))).execution, 'held');
      assert.equal(writes, 0);
      const first = request(before, replacement);
      assert.equal(inspect(await run('apply', first)).execution, 'uncertain');
      await assert.rejects(run('apply', first), /Resolve the most recent deployment/);
      assert.equal(check(await collect(first, await run('inspect', first))).status, 'held');
      assert.equal(writes, 1);
      settle();
      const verified = await collect(first, await run('inspect', first));
      assert.equal(check(verified).status, 'verified');
      assert.equal(writes, 1);

      const second = request(replacement, failed, verified);
      await run('apply', second);
      settle(gateway ? 'Succeeded' : 'Failed');
      const held = await collect(second, await run('inspect', second));
      assert.equal(check(held).status, 'held');
      assert.equal(check(held).configured, true);
      assert.ok(check(held).checks.every(row => row.outcome === 'failed'));
      await assert.rejects(run('apply', request(failed, before, held)), /Verify or roll back/);
      const rollback = request(failed, replacement, null, held);
      await run('apply', rollback);
      settle();
      const restored = await collect(rollback, await run('inspect', rollback));
      assert.equal(check(restored).status, 'rollback-verified');
      assert.equal(writes, 3);
      if (process.argv[2]) writeFileSync(join(process.argv[2], adapter + '-deployment.json'), JSON.stringify({
        evidenceClass: 'provider-response-fixture', enrollment, verified, held, restored,
      }, null, 2) + '\n');
      console.log('Verified ' + adapter + ' fixture version pinning, drift guard, deferred read-back, client hold and exact rollback');
    } finally { await new Promise(resolve => service.close(resolve)); }
  }
} finally { rmSync(directory, { recursive: true }); }
