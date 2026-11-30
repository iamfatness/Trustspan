import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { calculateJwkThumbprint } from 'jose';
import { digest } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { vaultMountRequest } from './trust-issuers.mjs';
import { pathChecks } from './trust-vantages.mjs';

const component = /^[a-zA-Z0-9_-]{1,96}$/;
const mount = /^(?:[a-zA-Z0-9_-]{1,64}\/){0,5}[a-zA-Z0-9_-]{1,64}$/;
const operationProfiles = ['signed-webhook', 'federated-session', 'artifact-signature'];
const date = now => new Date(now).toISOString();
const maxVersions = 128;
const within = (value, low, high) => Number.isSafeInteger(value) && value >= low && value <= high;
const endpoint = name => '/keys/' + name;

async function publicIdentities(encoded, type) {
  assert.ok(typeof encoded === 'string' && encoded.length <= 8192, 'Vault did not return a public signing key');
  const publicPem = /^-----BEGIN (?:RSA )?PUBLIC KEY-----\r?\n/.test(encoded);
  const rawEd25519 = type === 'ed25519' && /^[A-Za-z0-9+/]{43}=$/.test(encoded);
  assert.ok(publicPem || rawEd25519, 'Vault did not return a public signing key');
  const key = publicPem ? createPublicKey(encoded) :
    createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(encoded, 'base64').toString('base64url') } });
  assert.equal(key.asymmetricKeyType, type.startsWith('ecdsa-') ? 'ec' : type.startsWith('rsa-') ? 'rsa' : type,
    'Public key does not match the reported Vault algorithm');
  if (key.asymmetricKeyType === 'ec') assert.equal(key.asymmetricKeyDetails.namedCurve,
    { 'ecdsa-p256': 'prime256v1', 'ecdsa-p384': 'secp384r1', 'ecdsa-p521': 'secp521r1' }[type]);
  if (key.asymmetricKeyType === 'rsa') assert.equal(key.asymmetricKeyDetails.modulusLength, Number(type.slice(4)));
  return { fingerprint: digest(key.export({ type: 'spki', format: 'der' })),
    jwkThumbprint: Buffer.from(await calculateJwkThumbprint(key.export({ format: 'jwk' })), 'base64url').toString('hex') };
}

export async function readVaultKey(config, token, fetcher = fetch) {
  const { data } = await vaultMountRequest(config, token, endpoint(config.name), fetcher);
  assert.equal(data?.name, config.name, 'Vault response is outside the enrolled key');
  const latest = data.latest_version;
  const minAvailable = data.min_available_version;
  const minVerify = data.min_decryption_version;
  const minSign = data.min_encryption_version;
  assert.ok(within(latest, 1, Number.MAX_SAFE_INTEGER) && within(minAvailable, 0, latest) &&
    within(minVerify, Math.max(1, minAvailable), latest) && within(minSign, 0, latest), 'Vault returned invalid version bounds');
  assert.ok(typeof data.type === 'string' && /^[a-z0-9-]{1,64}$/.test(data.type) && typeof data.supports_signing === 'boolean' &&
    typeof data.supports_encryption === 'boolean', 'Vault returned invalid algorithm support');
  const publicSigning = data.supports_signing && !data.derived && /^(ecdsa-p(256|384|521)|ed25519|rsa-(2048|3072|4096))$/.test(data.type);
  const values = Object.entries(data.keys ?? {});
  assert.ok(values.every(([version]) => /^[1-9]\d{0,15}$/.test(version) && within(Number(version), 1, latest)), 'Vault returned invalid key versions');
  const visible = values.sort(([a], [b]) => Number(b) - Number(a)).slice(0, maxVersions);
  const versions = await Promise.all(visible.map(async ([raw, value]) => {
    const version = Number(raw);
    const publicKey = publicSigning && version >= minVerify ? await publicIdentities(value?.public_key, data.type) :
      { fingerprint: null, jwkThumbprint: null };
    const created = Number.isSafeInteger(value) ? value * 1000 : Date.parse(value?.creation_time);
    return { version, ...publicKey, createdAt: Number.isFinite(created) && Math.abs(created) <= 8.64e15 ? date(created) : null };
  }));
  if (publicSigning) assert.ok(versions.some(item => item.version === latest && item.fingerprint), 'Vault did not return the latest public signing version');
  return { algorithm: data.type, latest, minAvailable: Math.max(1, minAvailable), minVerify, minSign,
    publicSigning, supportsSigning: data.supports_signing, supportsEncryption: data.supports_encryption,
    exportable: data.exportable === true, imported: data.imported === true, autoRotate: data.auto_rotate_period ?? null,
    versions, partial: values.length > maxVersions };
}

function preserveVersions(current, prior) {
  const versions = new Map(current.versions.map(item => [item.version, item]));
  for (const saved of prior?.versions ?? []) {
    const found = versions.get(saved.version);
    if (found?.fingerprint && saved.fingerprint) assert.equal(found.fingerprint, saved.fingerprint, 'Vault reused a key version with different public material');
    if (!found?.fingerprint && saved.fingerprint) versions.set(saved.version, { ...saved, retained: true });
  }
  return { ...current, versions: [...versions.values()].sort((a, b) => b.version - a.version).slice(0, maxVersions),
    partial: current.partial || versions.size > maxVersions };
}

function preserveCloudIdentities(current, prior) {
  const versions = new Map(current.versions.map(item => [item.version, item]));
  for (const item of prior?.versions ?? []) {
    const fresh = versions.get(item.version);
    if (fresh?.fingerprint && item.fingerprint) assert.equal(item.fingerprint, fresh.fingerprint, 'KMS returned new public material for a pinned key ARN');
    if (!fresh) versions.set(item.version, { ...item, retained: true, stateCoverage: 'unverified' });
    else if (!fresh.fingerprint && item.fingerprint) versions.set(item.version,
      { ...fresh, fingerprint: item.fingerprint, jwkThumbprint: item.jwkThumbprint, retained: true });
  }
  return { ...current, versions: [...versions.values()].slice(0, maxVersions), partial: current.partial || versions.size > maxVersions };
}

export class ManagedKeys {
  constructor(trust, setup, writable, fetcher = fetch, kms = null) {
    this.trust = trust;
    this.setup = setup;
    this.writable = writable;
    this.fetcher = fetcher;
    this.kms = kms;
    this.db = trust.db;
    this.running = new Map();
    this.nextTickAt = 0;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_key_connections (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      ' config TEXT NOT NULL,secret TEXT NOT NULL, PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_key_inventory (scope TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,' +
      ' checked_at INTEGER NOT NULL,error TEXT,document TEXT,PRIMARY KEY(scope,id));');
  }

  sources(target) {
    return this.db.prepare('SELECT id,revision,config,secret FROM trust_key_connections WHERE scope=? ORDER BY id').all(this.setup.scope(target))
      .map(row => ({ ...row, config: JSON.parse(row.config) }));
  }

  readSource(target, source, prior) {
    if (source.config.kind === 'aws-kms') return this.kms.read(target, source.config, prior);
    return readVaultKey(source.config, this.setup.open(target, source.secret).token, this.fetcher);
  }

  discover(target, input) {
    assert.ok(this.kms, 'AWS KMS discovery is not configured');
    return this.kms.discover(target, input);
  }

  configure(target, actor, input) {
    requireShape(input, ['id', 'revision', 'configuration', 'token']);
    assert.match(input.id, identifier);
    const scope = this.setup.scope(target);
    this.trust.transaction(() => {
      const sources = this.sources(target);
      const prior = sources.find(item => item.id === input.id);
      assert.equal(input.revision, prior?.revision ?? null, 'Managed key connection changed. Reload before editing.');
      if (input.configuration === null) {
        assert.ok(prior, 'Unknown managed key connection');
        this.db.prepare('DELETE FROM trust_key_inventory WHERE scope=? AND id=?').run(scope, input.id);
        this.db.prepare('DELETE FROM trust_key_connections WHERE scope=? AND id=?').run(scope, input.id);
      } else {
        assert.ok(prior || sources.length < 64, 'A target can enroll up to 64 named keys');
        const aws = input.configuration.kind === 'aws-kms';
        requireShape(input.configuration, ['label', 'intervalMinutes', 'bindings',
          ...(aws ? ['kind', 'roleArn', 'region', 'reference'] : ['origin', 'namespace', 'scope', 'name'])]);
        assert.ok(!prior || (prior.config.kind === 'aws-kms') === aws, 'Create a new connection when changing provider');
        const { label, intervalMinutes, bindings } = input.configuration;
        assert.ok(typeof label === 'string' && label.trim() && label.length <= 100 && !/[\r\n\0]/.test(label), 'Enter a connection name');
        assert.ok(within(intervalMinutes, 1, 1440), 'Enter a refresh interval of 1–1440 minutes');
        assert.ok(Array.isArray(bindings) && bindings.length <= 32, 'Select up to 32 verifier paths');
        const available = new Set(this.#paths(this.trust.list(target)).map(item => hash({ workflow: item.workflow, path: item.path })));
        for (const binding of bindings) {
          requireShape(binding, ['workflow', 'path']);
          assert.match(binding.workflow, identifier);
          assert.match(binding.path, sha256);
          assert.ok(available.has(hash(binding)), 'Manual key link is outside the target verifier paths');
        }
        assert.equal(new Set(bindings.map(hash)).size, bindings.length, 'Select each verifier path once');
        let location;
        if (aws) {
          assert.ok(this.kms, 'AWS KMS is not configured');
          location = { kind: 'aws-kms', ...this.kms.validate(target, input.configuration) };
          assert.equal(input.token, '', 'AWS KMS uses the deployed role enrollment');
        } else {
          const { origin, namespace, scope: path, name } = input.configuration;
          const url = new URL(origin);
          assert.ok(url.protocol === 'https:' && url.href === url.origin + '/' && this.setup.allowed.has(url.origin),
            'Use an allowlisted HTTPS Vault origin');
          assert.ok(typeof namespace === 'string' && (namespace === '' || mount.test(namespace)), 'Enter a Vault namespace or leave it blank');
          assert.match(path, mount, 'Enter the exact Transit mount');
          assert.match(name, component, 'Enter the exact Transit key name');
          location = { origin: url.origin, namespace, scope: path, name };
        }
        const sameKey = source => Object.entries(location).every(([field, value]) => source.config[field] === value);
        assert.ok(!sources.some(source => source.id !== input.id && sameKey(source)), 'This ' + (aws ? 'KMS reference' : 'Transit key') + ' is already enrolled on the target');
        const same = prior && sameKey(prior);
        if (!aws) assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token) &&
          (input.token || same), 'Enter the scoped Vault Transit read credential');
        const config = { label: label.trim(), ...location, intervalMinutes, bindings };
        const secret = aws ? '' : input.token ? this.setup.secretBox(target, { token: input.token }) : prior.secret;
        const revision = hash({ config, secret, prior: prior?.revision ?? null });
        this.db.prepare('INSERT INTO trust_key_connections VALUES (?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET' +
          ' revision=excluded.revision,config=excluded.config,secret=excluded.secret').run(scope, input.id, revision, JSON.stringify(config), secret);
        if (same) this.db.prepare("UPDATE trust_key_inventory SET revision=?,checked_at=0,error='Refresh required after editing' WHERE scope=? AND id=?")
          .run(revision, scope, input.id);
        else this.db.prepare('DELETE FROM trust_key_inventory WHERE scope=? AND id=?').run(scope, input.id);
      }
      this.setup.audit(target, actor, input.configuration ? 'configure-managed-key' : 'remove-managed-key', input.id);
    });
  }

  #paths(workflows) {
    return workflows.flatMap(workflow => workflow.paths.filter(path => operationProfiles.includes(workflow.decisions?.[path.id]?.profile))
      .map(path => ({ workflow: workflow.id, name: workflow.name, path: path.id, from: path.from.name, to: path.to.name })));
  }

  #inventory(target, source) {
    const row = this.db.prepare('SELECT checked_at,error,document FROM trust_key_inventory WHERE scope=? AND id=? AND revision=?')
      .get(this.setup.scope(target), source.id, source.revision);
    return { checkedAt: row?.checked_at ? date(row.checked_at) : null, error: row?.error ?? null,
      observation: row?.document ? JSON.parse(row.document) : null };
  }

  #matches(source, observation, workflows) {
    const identities = new Map();
    for (const item of observation?.versions ?? []) {
      for (const id of [item.fingerprint, item.jwkThumbprint].filter(Boolean)) {
        if (!identities.has(id)) identities.set(id, new Set());
        identities.get(id).add(item.version);
      }
    }
    const bindings = new Set(source.config.bindings.map(hash));
    return workflows.flatMap(workflow => workflow.health.paths.flatMap(path => {
      if (!operationProfiles.includes(workflow.decisions?.[path.path.id]?.profile)) return [];
      const declared = bindings.has(hash({ workflow: workflow.id, path: path.path.id }));
      return pathChecks(path).flatMap(check => {
        const receipt = check.decisions?.find(item => item.purpose === 'operation' && ['accepted', 'denied', 'policy-violation'].includes(item.status));
        const versions = [...(identities.get(receipt?.decision?.credentialSha256) ?? [])];
        const observed = versions.length > 0;
        if (!observed && !declared) return [];
        return [{ workflow: workflow.id, workflowVersion: workflow.version, name: workflow.name, path: path.path.id, vantage: check.vantage ?? null,
          from: path.path.from.name, to: path.path.to.name, owner: path.owner ?? path.path.to.ci?.support ?? null,
          basis: observed ? 'signed-verifier' : 'declared', version: versions.length === 1 ? versions[0] : null,
          ...(versions.length > 1 && { versions }), client: observed ? receipt.status : 'unverified',
          observedAt: observed ? receipt.decision.observedAt : null }];
      });
    }));
  }

  affected(source, observation, workflows) {
    const linked = new Set(this.#matches(source, observation, workflows).map(item => hash([item.workflow, item.path])));
    for (const item of source.config.bindings) linked.add(hash([item.workflow, item.path]));
    const covered = new Set();
    const result = workflows.flatMap(workflow => workflow.health.paths.flatMap(path => {
      const key = hash([workflow.id, path.path.id]);
      if (!linked.has(key) || !operationProfiles.includes(workflow.decisions?.[path.path.id]?.profile)) return [];
      covered.add(key);
      return pathChecks(path).map(check => ({ workflow: workflow.id, version: workflow.version, policy: workflow.policy,
        path: path.path.id, vantage: check.vantage ?? null, owner: path.owner?.id ?? null }));
    }));
    assert.ok(linked.size === covered.size && result.length && result.every(item => item.policy && item.owner),
      'Resolve ownership and enroll live monitoring for every linked verifier path');
    return result.sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  view(target, now = Date.now()) {
    const workflows = this.trust.view(target, now).workflows;
    return { storageReady: Boolean(this.setup.key), awsRoles: this.kms?.roles(target) ?? [], paths: this.#paths(this.trust.list(target)),
      sources: this.sources(target).map(source => {
        const inventory = this.#inventory(target, source);
        const current = inventory.observation;
        const coverage = !current ? 'unverified' : inventory.error ||
          Date.parse(current.observedAt) + source.config.intervalMinutes * 120_000 <= now ? 'stale' : current.partial ? 'partial' : 'current';
        return { id: source.id, revision: source.revision, kind: 'vault-pki', ...source.config, ...inventory, coverage,
          matches: this.#matches(source, current, workflows) };
      }) };
  }

  refresh(target, id) {
    const scope = this.setup.scope(target);
    const runKey = scope + ':' + id;
    if (this.running.has(runKey)) return this.running.get(runKey);
    const source = this.sources(target).find(item => item.id === id);
    assert.ok(source, 'Unknown managed key connection');
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    const previous = this.#inventory(target, source);
    const run = (async () => {
      let current;
      let error;
      const aws = source.config.kind === 'aws-kms';
      try {
        const collected = await this.readSource(target, source, previous.observation);
        const snapshot = aws ? preserveCloudIdentities(collected, previous.observation) : preserveVersions(collected, previous.observation);
        current = { ...snapshot, observedAt: date(Date.now()) };
      } catch (cause) {
        if (aws) error = cause.name === 'NotFoundException' ? 'The enrolled KMS reference could not be resolved.' :
          ['AccessDeniedException', 'UnrecognizedClientException', 'ExpiredTokenException'].includes(cause.name) ? 'AWS KMS denied access to the enrolled reference.' :
            'Could not verify the enrolled KMS reference.';
        else error = cause.status ? 'Vault returned HTTP ' + cause.status + '.' : 'Could not read the enrolled Transit key.';
      }
      return this.trust.transaction(() => {
        if (!this.writable() || !this.sources(target).some(item => item.id === id && item.revision === source.revision)) return;
        const at = Date.now();
        this.db.prepare('INSERT INTO trust_key_inventory VALUES (?,?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET' +
          ' revision=excluded.revision,checked_at=excluded.checked_at,error=excluded.error,document=excluded.document')
          .run(scope, id, source.revision, at, error ?? null, JSON.stringify(current ?? previous.observation));
        this.#notify(target, source, current, previous, at);
      });
    })().finally(() => this.running.delete(runKey));
    this.running.set(runKey, run);
    return run;
  }

  #notify(target, source, current, previous, at) {
    const before = previous.observation;
    const aws = source.config.kind === 'aws-kms';
    const provider = aws ? 'AWS KMS' : 'Vault';
    const signals = new Map();
    if (!current && !previous.error) signals.set('coverage-lost', provider + ' key coverage lost');
    if (current && previous.error && previous.checkedAt) signals.set('coverage-restored', provider + ' key coverage restored');
    if (aws && current && current.keyArn !== before?.keyArn && before) {
      signals.set('alias-target-changed', 'KMS alias target changed from …' + before.keyArn.slice(-12) + ' to …' + current.keyArn.slice(-12));
    }
    if (aws && current && current.keyState !== before?.keyState && (before || current.keyState !== 'Enabled')) {
      signals.set('provider-state-changed', 'KMS key state is ' + current.keyState);
    }
    if (aws && current && before) {
      const priorStates = new Map(before.versions.map(item => [item.version, item.providerState]));
      const changed = current.versions.filter(item => item.version !== current.keyArn && item.stateCoverage === 'current' &&
        priorStates.has(item.version) && priorStates.get(item.version) !== item.providerState);
      if (changed.length) signals.set('prior-key-state-changed', changed.map(item => 'Prior KMS key …' + item.version.slice(-12) + ' is ' + item.providerState).join(', '));
      if (current.partial && !before.partial) signals.set('history-coverage-lost', 'Some prior KMS key states are unverified');
      if (!current.partial && before.partial) signals.set('history-coverage-restored', 'Prior KMS key state coverage restored');
    }
    if (!aws && before && current && current.minVerify !== before.minVerify) {
      const kind = current.supportsSigning ? 'verification' : 'decryption';
      signals.set(kind + '-floor-changed', 'Vault ' + kind + ' floor changed from ' + before.minVerify + ' to ' + current.minVerify);
    }
    if (!aws && before && current && current.latest !== before.latest) {
      signals.set('version-changed', 'Vault latest version changed from ' + before.latest + ' to ' + current.latest);
    }
    if (!signals.size) return;
    const scope = this.setup.scope(target);
    const workflows = this.trust.view(target, at).workflows;
    const matches = this.#matches(source, current ?? before, workflows);
    for (const workflow of new Set(matches.map(item => item.workflow))) {
      const paths = matches.filter(item => item.workflow === workflow && item.owner?.id);
      if (!paths.length) continue;
      const recipients = [...new Set(paths.map(item => item.owner.id))].sort();
      for (const [signal, detail] of signals) {
        const eventId = hash({ scope, source: source.id, signal, previous: previous.checkedAt, workflow, recipients });
        const message = { id: eventId, kind: 'managed-key-' + signal, target, name: paths[0].name, workflow, at: date(at), recipients,
          findings: paths.map(path => ({ from: path.from, to: path.to, vantage: path.vantage, status: signal,
            detail: source.config.label + ' · ' + detail, supportGroup: path.owner })) };
        this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
          .run(eventId, scope, at, JSON.stringify(message));
      }
    }
  }

  tick(targets, now = Date.now()) {
    if (!this.writable() || now < this.nextTickAt || this.running.size >= 8) return;
    this.nextTickAt = now + 5000;
    const due = [];
    const checkedAt = this.db.prepare('SELECT checked_at FROM trust_key_inventory WHERE scope=? AND id=? AND revision=?');
    for (const target of targets) {
      const scope = this.setup.scope(target);
      for (const source of this.sources(target)) {
        if (this.running.has(scope + ':' + source.id)) continue;
        const checked = checkedAt.get(scope, source.id, source.revision)?.checked_at ?? 0;
        if (!checked || checked + source.config.intervalMinutes * 60_000 <= now) due.push({ target, id: source.id, checked });
      }
    }
    due.sort((a, b) => a.checked - b.checked);
    for (const { target, id } of due.slice(0, 8 - this.running.size)) void this.refresh(target, id).catch(() => {});
  }
}
