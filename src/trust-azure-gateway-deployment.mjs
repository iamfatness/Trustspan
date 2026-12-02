import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { promisify } from 'node:util';
import { digest } from './operator-evidence.mjs';
import { hash, requireShape } from './release-state.mjs';
import { deploymentScope } from './trust-certificate-deployment.mjs';
import { probeLinuxListener } from './trust-linux-deployment.mjs';
import { regularFile, runRemoteDeployment } from './trust-deployment-journal.mjs';

const arm = 'https://management.azure.com';
const appGateway = 'azure-app-gateway';
const apiManagement = 'azure-apim';
const azureGuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const armId = /^\/subscriptions\/([^/]+)\/resourceGroups\/([A-Za-z0-9_.()-]{1,90})\/providers\/(Microsoft\.Network\/applicationGateways|Microsoft\.ApiManagement\/service)\/([A-Za-z0-9][A-Za-z0-9-]{0,79})$/i;
const identityId = /^\/subscriptions\/[a-f0-9-]{36}\/resourceGroups\/[A-Za-z0-9_.()-]{1,90}\/providers\/Microsoft.ManagedIdentity\/userAssignedIdentities\/[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/i;
const listenerName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const vaultSecret = /^https:\/\/[a-z0-9][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net\/secrets\/[A-Za-z0-9-]{1,127}\/[a-f0-9]{32}$/;
const command = promisify(execFile);
const sameId = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
const suffix = value => value.split('/').at(-1).toLowerCase();

function configuration(adapter, local) {
  assert.ok([appGateway, apiManagement].includes(adapter));
  requireShape(local, ['resourceId', 'listener', 'identityResourceId', 'identityClientId', 'exclusiveWriter',
    'az', 'caFile', 'stateDirectory', 'versions']);
  assert.match(local.az, /^\/[a-zA-Z0-9_/-]+$/);
  const parsed = armId.exec(local.resourceId);
  assert.ok(parsed, 'Use an exact Azure gateway resource ID');
  const [, subscription, resourceGroup, provider, name] = parsed;
  assert.match(subscription, azureGuid);
  assert.equal(provider.toLowerCase(), adapter === appGateway ? 'microsoft.network/applicationgateways' : 'microsoft.apimanagement/service');
  if (adapter === appGateway) assert.match(local.listener, listenerName);
  else assert.equal(local.listener, null);
  assert.match(local.identityResourceId, identityId);
  assert.match(local.identityClientId, azureGuid);
  assert.equal(local.exclusiveWriter, true, 'Enroll one writer for the Azure gateway during the rollout');
  assert.ok(Array.isArray(local.versions) && local.versions.length >= 2 && local.versions.length <= 8);
  for (const row of local.versions) {
    requireShape(row, ['name', 'secret']);
    assert.match(row.name, listenerName);
    assert.match(row.secret, vaultSecret, 'Use an exact versioned Azure Key Vault secret ID');
  }
  assert.equal(new Set(local.versions.map(row => row.name.toLowerCase())).size, local.versions.length);
  assert.equal(new Set(local.versions.map(row => row.secret.toLowerCase())).size, local.versions.length);
  return { binding: { adapter, resourceId: local.resourceId.toLowerCase(), listener: local.listener?.toLowerCase() ?? null,
    identityResourceId: local.identityResourceId.toLowerCase(), identityClientId: local.identityClientId.toLowerCase(), exclusiveWriter: true },
  subscription, resourceGroup, name };
}

export const azureGatewayBinding = (adapter, local) => hash(configuration(adapter, local).binding);

async function azureCommand(binary, args) {
  let result;
  try {
    result = await command(binary, [...args, '--only-show-errors', '--output', 'json'], { timeout: 40_000, maxBuffer: 4 * 1024 * 1024 });
  } catch {
    // Azure CLI stderr and the full command can carry account or credential context.
    throw new Error('Azure CLI did not confirm the gateway request');
  }
  return result.stdout.trim() ? JSON.parse(result.stdout) : null;
}

function pickAppGateway(document, enrollment, local) {
  assert.ok(['Standard_v2', 'WAF_v2'].includes(document.properties?.sku?.tier), 'Select an Application Gateway v2 SKU');
  const listeners = document.properties.httpListeners;
  assert.ok(Array.isArray(listeners) && listeners.length <= 100);
  const target = listeners.filter(row => sameId(row.id, local.resourceId + '/httpListeners/' + local.listener));
  assert.equal(target.length, 1, 'Select one enrolled HTTPS listener');
  const listener = target[0].properties;
  const hostnames = [...new Set([listener.hostName, ...(listener.hostNames ?? [])].filter(Boolean))];
  assert.deepEqual(hostnames, [enrollment.hostname], 'A shared listener cannot be changed by this profile');
  assert.equal(listener.protocol, 'Https');
  assert.ok(listener.requireServerNameIndication, 'Use an exact SNI listener');
  const port = document.properties.frontendPorts?.find(row => sameId(row.id, listener.frontendPort?.id));
  assert.equal(port?.properties?.port, enrollment.port, 'The enrolled frontend port changed');
  const certificates = document.properties.sslCertificates;
  assert.ok(Array.isArray(certificates) && certificates.length <= 100);
  const current = certificates.find(row => sameId(row.id, listener.sslCertificate?.id));
  assert.ok(current, 'The selected listener has no staged certificate resource');
  function resource(version) {
    const id = local.resourceId + '/sslCertificates/' + version.name;
    const row = certificates.find(item => sameId(item.id, id));
    assert.equal(row?.properties?.keyVaultSecretId, version.secret, 'Application Gateway staged certificate reference changed');
    assert.equal(row?.properties?.provisioningState, 'Succeeded', 'The staged SSL certificate resource is not ready');
    return id;
  }
  const version = local.versions.find(row => sameId(current.id, local.resourceId + '/sslCertificates/' + row.name) &&
    current.properties?.keyVaultSecretId === row.secret);
  assert.ok(version, 'The existing listener certificate is outside the enrolled versions');
  return { version, candidate: resource };
}

function writableHostname(row) {
  assert.ok(typeof row.hostName === 'string' && ['Proxy', 'Portal', 'DeveloperPortal', 'Management', 'Scm'].includes(row.type));
  assert.equal(row.certificateSource, 'KeyVault', 'Unsupported adjacent APIM certificate custody');
  assert.ok(typeof row.keyVaultId === 'string' && row.keyVaultId.startsWith('https://'));
  assert.ok(typeof row.identityClientId === 'string' && azureGuid.test(row.identityClientId));
  for (const field of ['defaultSslBinding', 'negotiateClientCertificate']) {
    assert.ok(row[field] === undefined || typeof row[field] === 'boolean');
  }
  return { type: row.type, hostName: row.hostName, certificateSource: 'KeyVault', keyVaultId: row.keyVaultId,
    identityClientId: row.identityClientId, defaultSslBinding: row.defaultSslBinding ?? false,
    negotiateClientCertificate: row.negotiateClientCertificate ?? false };
}

function pickApim(document, enrollment, local) {
  assert.ok(['Developer', 'Basic', 'Standard', 'Premium', 'StandardV2', 'PremiumV2'].includes(document.sku?.name),
    'Select a supported APIM Gateway SKU for qualification');
  assert.equal(enrollment.port, 443, 'The APIM Gateway binds HTTPS on port 443');
  assert.ok(!document.properties.additionalLocations?.length, 'Qualify multi-region APIM separately');
  const hostnames = document.properties.hostnameConfigurations;
  assert.ok(Array.isArray(hostnames) && hostnames.length <= 40);
  const targets = hostnames.filter(row => row.type === 'Proxy' && row.hostName === enrollment.hostname);
  assert.equal(targets.length, 1, 'Select one exact enrolled APIM Gateway hostname');
  const row = targets[0];
  assert.ok(row.certificateStatus !== 'InProgress', 'APIM is still updating the custom hostname');
  assert.ok(row.negotiateClientCertificate !== true && row.defaultSslBinding !== true, 'Enroll a dedicated SNI-only APIM hostname');
  assert.equal(row.certificateSource, 'KeyVault');
  assert.ok(sameId(row.identityClientId, local.identityClientId), 'The APIM hostname uses a different Key Vault identity');
  const version = local.versions.find(item => item.secret === row.keyVaultId);
  assert.ok(version, 'The existing APIM Key Vault reference is outside the enrolled versions');
  const builtin = suffix(local.resourceId) + '.azure-api.net';
  const writable = hostnames.filter(item => item !== row &&
    !(item.type === 'Proxy' && item.hostName.toLowerCase() === builtin && ['BuiltIn', undefined].includes(item.certificateSource)))
    .map(writableHostname);
  return { version, failed: row.certificateStatus === 'Failed',
    candidate: next => ({ properties: { hostnameConfigurations: [
      ...writable, { ...writableHostname(row), keyVaultId: next.secret },
    ] } }) };
}

function createAdapter(enrollment, local, { invoke, probe } = {}) {
  deploymentScope(enrollment);
  const { binding, subscription, resourceGroup, name } = configuration(enrollment.adapter, local);
  assert.equal(hash(binding), enrollment.bindingSha256, 'The Azure gateway or managed identity changed');
  const ca = regularFile(local.caFile);
  assert.equal(digest(ca), enrollment.caSha256, 'The service trust anchors changed');
  const run = invoke ?? (args => azureCommand(local.az, args));
  const gateway = enrollment.adapter === appGateway;
  const endpoint = arm + local.resourceId + '?api-version=' + (gateway ? '2025-05-01' : '2024-05-01');
  const sample = async () => (await (probe ?? probeLinuxListener)(enrollment, enrollment.observers[0].address, ca)).leafSha256;
  const getResource = () => run(['rest', '--method', 'get', '--url', endpoint, '--subscription', subscription]);

  async function describe(version, usable = true) {
    const certificateId = version.secret.replace('/secrets/', '/certificates/');
    const response = await run(['keyvault', 'certificate', 'show', '--id', certificateId, '--subscription', subscription]);
    assert.ok(sameId(response?.id, certificateId) && sameId(response?.sid, version.secret), 'Key Vault returned a different certificate version');
    assert.match(response.cer, /^[A-Za-z0-9+/=_-]{1,24000}$/);
    const cert = new X509Certificate(Buffer.from(response.cer, 'base64url'));
    assert.ok(!cert.ca && cert.checkHost(enrollment.hostname, { subject: 'never', wildcards: false }), 'The Key Vault leaf does not match the enrolled hostname');
    if (usable) assert.ok(response.attributes?.enabled === true && cert.validFromDate <= Date.now() && cert.validToDate > Date.now(),
      'The Key Vault certificate is disabled or outside its validity window');
    const leafSha256 = digest(cert.raw);
    return { leafSha256, bundleSha256: hash({ binding, version, leafSha256 }) };
  }

  async function current(action) {
    const document = await getResource();
    assert.ok(sameId(document.id, local.resourceId), 'Azure returned a different resource ID');
    const state = document.properties?.provisioningState;
    assert.ok(state === 'Succeeded' || (action !== 'deploy' && state === 'Failed'), 'Azure is still provisioning the gateway');
    const identity = Object.entries(document.identity?.userAssignedIdentities ?? {}).find(([id]) => sameId(id, local.identityResourceId));
    assert.ok(identity && sameId(identity[1]?.clientId, local.identityClientId), 'The gateway Key Vault identity changed');
    const target = gateway ? pickAppGateway(document, enrollment, local) : pickApim(document, enrollment, local);
    if (action === 'deploy') assert.ok(!target.failed, 'The APIM hostname is in a failed state');
    return { ...target, ready: state === 'Succeeded' && !target.failed,
      ref: await describe(target.version, action === 'deploy'), generation: hash(document) };
  }

  return {
    async candidate(name) {
      const version = local.versions.find(row => row.name === name);
      assert.ok(version, 'Select an enrolled Azure certificate version');
      const prior = await current('deploy');
      prior.candidate(version);
      return describe(version);
    },
    async preflight(intent) {
      const [prior, served, versions] = await Promise.all([
        current(intent.action), sample(),
        Promise.all(local.versions.map(async version => ({ version, ref: await describe(version).catch(() => null) }))),
      ]);
      assert.deepEqual(prior.ref, intent.before, 'The configured gateway certificate changed');
      assert.ok(served === intent.before.leafSha256 || intent.action === 'rollback' && (served === null || served === intent.after.leafSha256),
        'The served certificate is outside the approved rollout');
      const candidate = versions.find(item => item.ref && hash(item.ref) === hash(intent.after));
      assert.ok(candidate, 'The staged Azure Key Vault certificate is outside approval');
      return { prior, candidate, payload: prior.candidate(candidate.version), action: intent.action };
    },
    async guard(prepared) {
      const actual = await current(prepared.action);
      assert.equal(actual.generation, prepared.prior.generation, 'The Azure resource changed before dispatch');
      assert.deepEqual(await describe(prepared.candidate.version), prepared.candidate.ref, 'The Azure Key Vault candidate changed');
    },
    async activate({ payload }) {
      if (gateway) {
        await run(['network', 'application-gateway', 'http-listener', 'update', '--subscription', subscription,
          '--resource-group', resourceGroup, '--gateway-name', name, '--name', local.listener,
          '--ssl-cert', payload, '--no-wait']);
      } else {
        await run(['rest', '--method', 'patch', '--url', endpoint, '--subscription', subscription, '--body', JSON.stringify(payload)]);
      }
    },
    async observe() {
      const configured = await current('observe').catch(() => null);
      const served = configured?.ready ? await sample().catch(() => null) : null;
      return { configured: configured?.ref ?? null, served };
    },
  };
}

export function inspectAzureGatewayCandidate(enrollment, local, name, options) {
  return createAdapter(enrollment, local, options).candidate(name);
}

export function runAzureGatewayDeployment(operation, enrollment, local, input, key, options) {
  return runRemoteDeployment(operation, enrollment, local.stateDirectory, input, key, createAdapter(enrollment, local, options));
}
