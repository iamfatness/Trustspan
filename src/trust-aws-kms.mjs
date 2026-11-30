import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { DescribeKeyCommand, DisableKeyCommand, GetPublicKeyCommand, KMSClient, ListAliasesCommand, paginateListAliases, UpdateAliasCommand } from '@aws-sdk/client-kms';
import { fromTemporaryCredentials } from '@aws-sdk/credential-providers';
import { calculateJwkThumbprint } from 'jose';
import { digest } from './operator-evidence.mjs';
import { identifier, requireShape } from './release-state.mjs';

const rolePattern = /^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}):role\/[A-Za-z0-9+=,.@_/-]{1,256}$/;
const regionPattern = /^(?:af|ap|ca|cn|eu|il|me|mx|sa|us)-[a-z]+(?:-[a-z]+)?-[1-9][0-9]?$/;
const keyId = /^(?:mrk-[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/;
const alias = /^alias\/(?!aws(?:\/|$))[A-Za-z0-9/_-]{1,250}$/;
const keyStates = new Set(['Creating', 'Enabled', 'Disabled', 'PendingDeletion', 'PendingImport', 'PendingReplicaDeletion', 'Unavailable', 'Updating']);
const discoveryLimit = 500;
const watchedHistoricalKeys = 8;
const keyTypes = new Map([
  ['ECC_NIST_P256', ['ec', 'prime256v1']], ['ECC_NIST_P384', ['ec', 'secp384r1']], ['ECC_NIST_P521', ['ec', 'secp521r1']],
  ['ECC_SECG_P256K1', ['ec', 'secp256k1']], ['ECC_NIST_EDWARDS25519', ['ed25519']],
  ['RSA_2048', ['rsa', 2048]], ['RSA_3072', ['rsa', 3072]], ['RSA_4096', ['rsa', 4096]],
  ['ML_DSA_44', ['ml-dsa-44']], ['ML_DSA_65', ['ml-dsa-65']], ['ML_DSA_87', ['ml-dsa-87']],
]);

const partition = region => region.startsWith('us-gov-') ? 'aws-us-gov' : region.startsWith('cn-') ? 'aws-cn' : 'aws';
const hostname = (service, region) => 'https://' + service + '.' + region + '.amazonaws.com' + (partition(region) === 'aws-cn' ? '.cn' : '');
const clientConfig = (service, region) => ({ region, endpoint: hostname(service, region), maxAttempts: 2,
  requestHandler: { connectionTimeout: 4000, requestTimeout: 10_000, throwOnRequestTimeout: true } });
const prefix = (region, account) => 'arn:' + partition(region) + ':kms:' + region + ':' + account + ':';
const send = (client, command, abortSignal) => client.send(command, { abortSignal });

function sdkClient({ region, roleArn, externalId, write = false }) {
  const credentials = fromTemporaryCredentials({
    params: { RoleArn: roleArn, RoleSessionName: write ? 'TrustspanKmsChange' : 'TrustspanKmsInventory',
      DurationSeconds: 900, ...(externalId && { ExternalId: externalId }) },
    clientConfig: clientConfig('sts', region),
  });
  return new KMSClient({ ...clientConfig('kms', region), ...(write && { maxAttempts: 1 }), credentials });
}

function physicalArn(metadata, scope) {
  const { Arn, KeyId } = metadata ?? {};
  assert.ok(keyId.test(KeyId ?? '') && Arn === scope + 'key/' + KeyId, 'KMS returned a key outside the enrolled account or Region');
  return Arn;
}

async function identity(value, spec) {
  const [type, detail] = keyTypes.get(spec);
  assert.ok(value instanceof Uint8Array && value.byteLength > 0 && value.byteLength <= 8192, 'KMS did not return valid public-key bytes');
  const key = createPublicKey({ key: Buffer.from(value), type: 'spki', format: 'der' });
  assert.equal(key.asymmetricKeyType, type, 'KMS public key differs from its declared algorithm');
  if (type === 'ec') assert.equal(key.asymmetricKeyDetails.namedCurve, detail);
  if (type === 'rsa') assert.equal(key.asymmetricKeyDetails.modulusLength, detail);
  const fingerprint = digest(key.export({ format: 'der', type: 'spki' }));
  const jwkThumbprint = type.startsWith('ml-dsa-') ? null :
    Buffer.from(await calculateJwkThumbprint(key.export({ format: 'jwk' })), 'base64url').toString('hex');
  return { fingerprint, jwkThumbprint };
}

function configuredRoles(encoded) {
  const targets = new Map();
  const configuration = encoded ? JSON.parse(encoded) : {};
  assert.ok(configuration && typeof configuration === 'object' && !Array.isArray(configuration), 'Set AWS KMS roles by target');
  for (const [target, roles] of Object.entries(configuration)) {
    assert.match(target, identifier);
    assert.ok(Array.isArray(roles) && roles.length <= 16, 'Choose up to sixteen AWS roles per target');
    const allowed = new Map();
    for (const entry of roles) {
      requireShape(entry, ['roleArn', ...(entry && Object.hasOwn(entry, 'externalId') ? ['externalId'] : [])]);
      assert.match(entry.roleArn, rolePattern, 'Expected the full IAM role ARN');
      assert.ok(!allowed.has(entry.roleArn), 'Duplicate AWS KMS role on a target');
      if (entry.externalId !== undefined) assert.match(entry.externalId, /^[A-Za-z0-9+=,.@:/_-]{2,1224}$/, 'Invalid STS external ID');
      allowed.set(entry.roleArn, entry.externalId ?? null);
    }
    targets.set(target, allowed);
  }
  return targets;
}

export class AwsKmsInventory {
  constructor(encoded, makeClient = sdkClient, writeRoles) {
    this.makeClient = makeClient;
    this.clients = new Map();
    this.targets = configuredRoles(encoded);
    this.writers = configuredRoles(writeRoles);
    const readers = new Set([...this.targets.values()].flatMap(roles => [...roles.keys()]));
    for (const roles of this.writers.values()) {
      for (const role of roles.keys()) assert.ok(!readers.has(role), 'Use distinct AWS KMS inventory and action roles');
    }
  }

  roles(target) {
    return [...(this.targets.get(target)?.keys() ?? [])];
  }

  #context(target, roleArn, region, write = false) {
    const role = rolePattern.exec(roleArn);
    const entries = (write ? this.writers : this.targets).get(target);
    assert.ok(role && entries?.has(roleArn), 'Choose an AWS role approved for this Trustspan target');
    assert.ok(typeof region === 'string' && regionPattern.test(region) && role[1] === partition(region) && !/^us-iso/.test(region),
      'Choose an AWS Region in the enrolled role’s partition');
    return { scope: prefix(region, role[2]), externalId: entries.get(roleArn) };
  }

  validate(target, { roleArn, region, reference }) {
    const { scope } = this.#context(target, roleArn, region);
    assert.ok(typeof reference === 'string' && (alias.test(reference) ||
      (reference.startsWith(scope + 'key/') && keyId.test(reference.slice(scope.length + 4)))),
    'Choose a customer alias or exact KMS key ARN in the enrolled AWS account and Region');
    return { roleArn, region, reference };
  }

  actionRoles(target, config) {
    if (!alias.test(config.reference) || !this.targets.get(target)?.has(config.roleArn)) return [];
    const reader = rolePattern.exec(config.roleArn);
    return [...(this.writers.get(target)?.keys() ?? [])].filter(role => {
      const writer = rolePattern.exec(role);
      return reader && writer[1] === reader[1] && writer[2] === reader[2];
    });
  }

  #client(target, roleArn, region, write = false) {
    const { scope, externalId } = this.#context(target, roleArn, region, write);
    const key = JSON.stringify([target, roleArn, region, write]);
    let client = this.clients.get(key);
    if (!client) {
      client = this.makeClient({ roleArn, region, externalId, ...(write && { write }) });
      if (this.clients.size >= 64) {
        const oldest = this.clients.keys().next().value;
        this.clients.delete(oldest);
      }
      this.clients.set(key, client);
    }
    return { client, scope };
  }

  async requireDetached(target, config, keyArn) {
    this.validate(target, { ...config, reference: keyArn });
    const { client } = this.#client(target, config.roleArn, config.region);
    const response = await send(client, new ListAliasesCommand({ KeyId: keyArn, Limit: 1 }), AbortSignal.timeout(25_000));
    assert.ok(Array.isArray(response.Aliases) && !response.Aliases.length && !response.Truncated && !response.NextMarker,
      'AWS KMS still reports an alias on the predecessor, or alias coverage is incomplete');
  }

  async confirmAlias(target, config, keyArn) {
    assert.match(config.reference, alias);
    const { client, scope } = this.#client(target, config.roleArn, config.region);
    const { KeyMetadata } = await send(client, new DescribeKeyCommand({ KeyId: scope + config.reference }), AbortSignal.timeout(25_000));
    assert.equal(physicalArn(KeyMetadata, scope), keyArn, 'AWS KMS alias target changed during verification');
    assert.equal(KeyMetadata.KeyState, 'Enabled', 'AWS KMS alias target is no longer enabled');
  }

  async write(target, config, roleArn, proposal) {
    assert.ok(this.actionRoles(target, config).includes(roleArn), 'Choose a separate AWS action role from the enrolled account and Region');
    assert.equal(proposal.before.alias, config.reference);
    assert.ok(['cutover', 'disable'].includes(proposal.action), 'Choose a supported AWS KMS write');
    const reference = proposal.action === 'cutover' ? proposal.before.successor.version : proposal.before.previous.version;
    this.validate(target, { ...config, reference });
    const { client } = this.#client(target, roleArn, config.region, true);
    const command = proposal.action === 'cutover' ? new UpdateAliasCommand({ AliasName: config.reference, TargetKeyId: reference }) :
      new DisableKeyCommand({ KeyId: reference });
    const output = await send(client, command, AbortSignal.timeout(30_000));
    const requestId = output?.$metadata?.requestId;
    return typeof requestId === 'string' && /^[A-Za-z0-9-]{1,128}$/.test(requestId) ? requestId : null;
  }

  async discover(target, input) {
    requireShape(input, ['roleArn', 'region', 'prefix']);
    assert.ok(typeof input.prefix === 'string' && (input.prefix === 'alias/' || alias.test(input.prefix)), 'Enter a customer alias prefix');
    const { client, scope } = this.#client(target, input.roleArn, input.region);
    const results = new Map();
    const abortSignal = AbortSignal.timeout(45_000);
    let scanned = 0;
    let pages = 0;
    let partial = false;
    for await (const page of paginateListAliases({ client, pageSize: 100, stopOnSameToken: true }, {}, { abortSignal })) {
      assert.ok(Array.isArray(page.Aliases) || !page.Truncated, 'KMS alias page is incomplete');
      const aliases = page.Aliases ?? [];
      const capacity = discoveryLimit - scanned;
      for (const item of aliases.slice(0, capacity)) {
        scanned++;
        if (!item.AliasName?.startsWith(input.prefix) || !alias.test(item.AliasName) || !item.TargetKeyId) continue;
        assert.equal(item.AliasArn, scope + item.AliasName, 'KMS returned an alias outside the enrolled account or Region');
        assert.ok(keyId.test(item.TargetKeyId), 'KMS returned an invalid alias target');
        assert.ok(!results.has(item.AliasName) || results.get(item.AliasName) === scope + 'key/' + item.TargetKeyId,
          'The alias changed during KMS discovery. Refresh and retry.');
        results.set(item.AliasName, scope + 'key/' + item.TargetKeyId);
      }
      partial = Boolean(page.Truncated || page.NextMarker) || aliases.length > capacity;
      if (scanned >= discoveryLimit || ++pages >= 10) break;
    }
    return { aliases: [...results].sort(([a], [b]) => a.localeCompare(b)).map(([name, keyArn]) => ({ name, keyArn })), scanned, partial };
  }

  async read(target, config, prior = null) {
    this.validate(target, config);
    const { client, scope } = this.#client(target, config.roleArn, config.region);
    const keyRef = config.reference.startsWith('alias/') ? scope + config.reference : config.reference;
    const abortSignal = AbortSignal.timeout(40_000);
    const describe = () => send(client, new DescribeKeyCommand({ KeyId: keyRef }), abortSignal).then(output => output.KeyMetadata);
    const metadata = await describe();
    const keyArn = physicalArn(metadata, scope);
    if (!config.reference.startsWith('alias/')) assert.equal(keyArn, config.reference, 'KMS changed the enrolled key ARN');
    assert.equal(metadata.KeyManager, 'CUSTOMER', 'Choose a customer-managed KMS key');
    assert.ok(keyStates.has(metadata.KeyState), 'KMS returned an unknown key state');
    assert.match(metadata.KeySpec, /^[A-Z0-9_]{1,48}$/);
    assert.match(metadata.KeyUsage, /^[A-Z_]{1,48}$/);
    const publicSigning = metadata.KeyUsage === 'SIGN_VERIFY' && keyTypes.has(metadata.KeySpec);
    let publicKey = { fingerprint: null, jwkThumbprint: null };
    let algorithms = [];
    if (publicSigning && metadata.KeyState === 'Enabled') {
      const result = await send(client, new GetPublicKeyCommand({ KeyId: keyArn }), abortSignal);
      assert.equal(result.KeyId, keyArn, 'KMS returned public material for a different key');
      assert.equal(result.KeySpec, metadata.KeySpec, 'KMS public key differs from the enrolled key specification');
      assert.equal(result.KeyUsage, metadata.KeyUsage, 'KMS public key usage changed during collection');
      assert.ok(Array.isArray(result.SigningAlgorithms) && result.SigningAlgorithms.length > 0 &&
        result.SigningAlgorithms.every(value => /^[A-Z0-9_]{1,64}$/.test(value)), 'KMS did not return valid signing algorithms');
      algorithms = [...new Set(result.SigningAlgorithms)].sort();
      publicKey = await identity(result.PublicKey, metadata.KeySpec);
      const confirmed = await describe();
      assert.equal(physicalArn(confirmed, scope), keyArn, 'KMS alias changed during key collection. Refresh and retry.');
      assert.equal(confirmed.KeyState, metadata.KeyState, 'KMS key state changed during collection. Refresh and retry.');
    }
    const history = config.reference.startsWith('alias/') ? (prior?.versions ?? []).filter(item => item.version !== keyArn) : [];
    const older = [];
    for (let start = 0; start < Math.min(history.length, watchedHistoricalKeys); start += 4) {
      older.push(...await Promise.all(history.slice(start, start + 4).map(async item => {
        try {
          const previous = (await send(client, new DescribeKeyCommand({ KeyId: item.version }), abortSignal)).KeyMetadata;
          assert.equal(physicalArn(previous, scope), item.version);
          assert.equal(previous.KeySpec, item.algorithm);
          assert.ok(keyStates.has(previous.KeyState));
          return { ...item, retained: true, providerState: previous.KeyState, stateCoverage: 'current' };
        } catch {
          return { ...item, retained: true, stateCoverage: 'unverified' };
        }
      })));
    }
    return { keyArn, algorithm: metadata.KeySpec, keyState: metadata.KeyState, usage: metadata.KeyUsage, algorithms, publicSigning,
      versions: [{ version: keyArn, algorithm: metadata.KeySpec, ...publicKey,
        providerState: metadata.KeyState, stateCoverage: 'current' }, ...older],
      partial: history.length > watchedHistoricalKeys || older.some(item => item.stateCoverage !== 'current') };
  }
}
