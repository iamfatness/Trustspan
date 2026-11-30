import assert from 'node:assert/strict';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { vaultMountRequest } from './trust-issuers.mjs';
import { pathChecks } from './trust-vantages.mjs';

const date = time => new Date(time).toISOString();
const liveStatuses = ['dispatching', 'uncertain'];
const stableType = /^(ed25519|ecdsa-p(256|384|521))$/;
const awsAction = action => ['cutover', 'disable'].includes(action);
export const retiresKey = action => ['retire', 'disable'].includes(action);
const supported = value => value.publicSigning && stableType.test(value.algorithm) && !value.supportsEncryption &&
  !value.imported && !value.exportable && value.autoRotate === 0 && !value.partial;
const exact = (snapshot, version) => snapshot.versions.find(item => item.version === version && item.fingerprint);
const keyIds = key => [key?.fingerprint, key?.jwkThumbprint].filter(Boolean);
const authority = config => config.kind === 'aws-kms' ? hash({ account: config.roleArn.split(':')[4], region: config.region, alias: config.reference }) :
  hash({ origin: config.origin, namespace: config.namespace, scope: config.scope, name: config.name });
const appends = (previous, next) => next && !keyIds(previous).includes(next.fingerprint) &&
  !keyIds(previous).includes(next.jwkThumbprint);
const floor = (snapshot, retired) => Math.max(snapshot.minSign, retired + 1);
const awsKey = snapshot => {
  const { version, fingerprint, jwkThumbprint } = snapshot.versions[0];
  return { version, fingerprint, jwkThumbprint };
};
const awsEnabled = snapshot => snapshot.publicSigning && snapshot.keyState === 'Enabled' &&
  Boolean(snapshot.versions[0].fingerprint) && !snapshot.keyArn.includes(':key/mrk-');
export const keyPreparationSince = proposal => proposal.before.admittedAfter ?? proposal.before.successor?.createdAt;

function binding(snapshot, action) {
  assert.ok(supported(snapshot), 'Use a complete, dedicated signing-only Vault key with automatic rotation and export disabled');
  const successor = exact(snapshot, snapshot.latest);
  assert.ok(successor?.createdAt, 'Vault did not report the current signing key and its creation time');
  const previous = exact(snapshot, action === 'retire' ? snapshot.minVerify : snapshot.latest);
  assert.ok(previous, 'Vault did not return the signing version selected for the change');
  if (action === 'retire') assert.ok(snapshot.minVerify < snapshot.latest && appends(previous, successor), 'Enroll a distinct newer key before retiring the oldest enabled version');
  return { algorithm: snapshot.algorithm, latest: snapshot.latest, minAvailable: snapshot.minAvailable,
    minVerify: snapshot.minVerify, minSign: snapshot.minSign, previous, ...(action === 'retire' && { successor }) };
}

export function managedKeyApproval(proposal, at) {
  const { id, ...body } = proposal;
  assert.equal(hash(body), id, 'Managed key proposal digest does not match');
  assert.match(body.targetSha256, sha256);
  assert.ok(['rotate', 'retire'].includes(body.action) || awsAction(body.action));
  return { schemaVersion: 1, kind: 'managed-key-approval', action: body.action, actionId: id, targetSha256: body.targetSha256,
    proposalSha256: hash(proposal), at };
}

function validateApproval(document, proposal, scope, now) {
  const { payload, signer } = openSignedEnvelope(document, 'managed-key-approval', scope.trust.approvalKeys);
  freshness(payload.at, now, scope.trust.maxApprovalAgeSeconds);
  assert.deepEqual(payload, managedKeyApproval(proposal, payload.at), 'Approval is for another managed key action');
  assert.ok(payload.at >= proposal.at, 'Approval predates the managed key proposal');
  return signer;
}

function providerResult(proposal, snapshot, dispatchedAt, at) {
  const { before, action } = proposal;
  if (!supported(snapshot) || snapshot.algorithm !== before.algorithm || snapshot.minAvailable !== before.minAvailable) return null;
  const active = exact(snapshot, snapshot.latest);
  if (!active?.createdAt) return null;
  if (action === 'rotate') {
    if (snapshot.latest !== before.latest + 1 || snapshot.minVerify !== before.minVerify || snapshot.minSign !== before.minSign ||
        exact(snapshot, before.latest)?.fingerprint !== before.previous.fingerprint || !appends(before.previous, active) ||
        Date.parse(active.createdAt) < Date.parse(dispatchedAt) - 1000 || Date.parse(active.createdAt) > at + 5000) return null;
  } else if (snapshot.latest !== before.latest || hash(active) !== hash(before.successor) ||
    snapshot.minVerify !== before.minVerify + 1 || snapshot.minSign !== floor(before, before.minVerify) ||
    exact(snapshot, before.previous.version)) return null;
  return { at: date(at), latest: snapshot.latest, minAvailable: snapshot.minAvailable,
    minVerify: snapshot.minVerify, minSign: snapshot.minSign, active };
}

function findCheck(impact, observations) {
  const proof = observations.find(item => item.workflow === impact.workflow && item.version === impact.version && item.policy === impact.policy);
  const path = proof?.paths.find(item => item.path.id === impact.path);
  const check = path && pathChecks(path).find(item => (item.vantage ?? null) === impact.vantage);
  return { proof, check };
}

function successfulOperation(check, proof, scope) {
  if (!check?.evidence || ['policy-violation', 'broken'].includes(check.status) || check.outcome && check.outcome.status !== 'passed') return false;
  const { payload } = openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys);
  return payload.trust === 'accepted' && payload.operation === 'passed' && (!payload.dns || payload.dns.status === 'resolved') &&
    payload.retirement?.outcome !== 'accepted' &&
    Date.parse(payload.observedAt) + proof.maxAgeSeconds * 1000 > Date.parse(proof.at);
}

export function readyToRetire(proposal, observations, scope) {
  const { before } = proposal;
  return retiresKey(proposal.action) && proposal.impact.length > 0 && proposal.impact.every(item => {
    const { proof, check } = findCheck(item, observations);
    if (!successfulOperation(check, proof, scope)) return false;
    const live = check.decisions?.find(row => row.purpose === 'operation');
    const retired = proof.requiredDecisions?.[item.path]?.retiredCredentialSha256;
    const after = keyPreparationSince(proposal);
    return keyIds(before.previous).includes(retired) && check.observedAt >= after && live?.status === 'accepted' &&
      live.observedAt >= after && keyIds(before.successor).includes(live.decision?.credentialSha256);
  });
}

export function managedKeyClient(record, observations, scope) {
  const { proposal, result } = record;
  if (record.status !== 'provider-observed' || !result || !proposal.impact.length) return 'unverified';
  return proposal.impact.every(item => {
    const { proof, check } = findCheck(item, observations);
    const live = check?.decisions?.find(row => row.purpose === 'operation');
    if (!check?.evidence || !live?.evidence || check.observedAt <= result.at || live.observedAt <= result.at ||
      live.status !== 'accepted' || !keyIds(result.active).includes(live.decision?.credentialSha256)) return false;
    if (!successfulOperation(check, proof, scope)) return false;
    if (!retiresKey(proposal.action)) return true;
    const old = check.decisions.find(row => row.purpose === 'retirement');
    return check.status === 'healthy' && old?.status === 'rejected' && old.observedAt > result.at &&
      keyIds(proposal.before.previous).includes(old.decision?.credentialSha256);
  }) ? 'verified' : 'unverified';
}

export class ManagedKeyActions {
  constructor(trust, setup, keys, writable, fetcher = fetch) {
    this.trust = trust;
    this.setup = setup;
    this.keys = keys;
    this.writable = writable;
    this.fetcher = fetcher;
    this.db = trust.db;
    this.reconciling = new Set();
    this.nextTick = 0;
    this.cursor = 0;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_key_action_access (scope TEXT NOT NULL,source TEXT NOT NULL,document TEXT NOT NULL,' +
      ' secret TEXT NOT NULL,PRIMARY KEY(scope,source));' +
      'CREATE TABLE IF NOT EXISTS trust_key_actions (scope TEXT NOT NULL,source TEXT NOT NULL,id TEXT NOT NULL,status TEXT NOT NULL,' +
      ' document TEXT NOT NULL,PRIMARY KEY(scope,id));');
  }

  #source(target, id) {
    assert.match(id, identifier);
    const source = this.keys.sources(target).find(item => item.id === id);
    assert.ok(source, 'Unknown managed key connection');
    return source;
  }

  #access(target, id) {
    const row = this.db.prepare('SELECT document,secret FROM trust_key_action_access WHERE scope=? AND source=?').get(this.setup.scope(target), id);
    return row && { ...JSON.parse(row.document), secret: row.secret };
  }

  access(target, canEdit = false) {
    return Object.fromEntries(this.keys.sources(target).flatMap(source => {
      const access = this.#access(target, source.id);
      if (source.config.kind === 'aws-kms') {
        const roles = this.keys.kms?.actionRoles(target, source.config) ?? [];
        return [[source.id, { revision: access?.revision ?? null, active: access?.sourceRevision === source.revision && roles.includes(access.roleArn),
          cutover: access?.cutover ?? false, disable: access?.disable ?? false, ...(canEdit && { roles, roleArn: access?.roleArn ?? null }) }]];
      }
      if (!access) return [];
      return [[source.id, { revision: access.revision, active: source.revision === access.sourceRevision,
        rotate: access.rotate, retire: access.retire }]];
    }));
  }

  configure(target, actor, input) {
    requireShape(input, ['source', 'sourceRevision', 'revision', 'configuration', 'token']);
    this.trust.transaction(() => {
      const source = this.#source(target, input.source);
      const scope = this.setup.scope(target);
      const prior = this.#access(target, source.id);
      assert.equal(input.sourceRevision, source.revision, 'Managed key connection changed');
      assert.equal(input.revision, prior?.revision ?? null, 'Managed key action enrollment changed');
      if (input.configuration === null) {
        this.db.prepare('DELETE FROM trust_key_action_access WHERE scope=? AND source=?').run(scope, source.id);
      } else {
        const aws = source.config.kind === 'aws-kms';
        requireShape(input.configuration, aws ? ['roleArn', 'cutover', 'disable'] : ['rotate', 'retire']);
        let secret = '';
        if (aws) {
          const { roleArn, cutover, disable } = input.configuration;
          assert.ok(typeof cutover === 'boolean' && typeof disable === 'boolean' && (cutover || disable), 'Enable a KMS action');
          assert.ok(this.keys.kms.actionRoles(target, source.config).includes(roleArn), 'Choose a separate AWS action role approved for the enrolled alias');
          assert.equal(input.token, '', 'AWS KMS uses the deployed action role');
        } else {
          const { rotate, retire } = input.configuration;
          assert.ok(typeof rotate === 'boolean' && typeof retire === 'boolean' && (rotate || retire), 'Enable at least one key action');
          assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token) &&
            (input.token || prior?.sourceRevision === source.revision), 'Enter the separate Vault action credential');
          const saved = input.token || this.setup.open(target, prior.secret).token;
          assert.notEqual(saved, this.setup.open(target, source.secret).token, 'Use separate Vault inventory and action credentials');
          secret = input.token ? this.setup.secretBox(target, { token: saved }) : prior.secret;
        }
        const settings = { sourceRevision: source.revision, ...input.configuration };
        const revision = hash({ settings, secret, prior: prior?.revision ?? null });
        this.db.prepare('INSERT INTO trust_key_action_access VALUES (?,?,?,?) ON CONFLICT(scope,source) DO UPDATE SET' +
          ' document=excluded.document, secret=excluded.secret').run(scope, source.id, JSON.stringify({ revision, ...settings }), secret);
      }
      this.setup.audit(target, actor, 'configure-managed-key-actions', input.source);
    });
  }

  #connection(target, id, action, proposal) {
    const source = this.#source(target, id);
    const access = this.#access(target, id);
    assert.equal(source.config.kind === 'aws-kms', awsAction(action), 'Choose an action supported by the enrolled provider');
    assert.ok(access?.sourceRevision === source.revision && access[action], 'Enroll action access for this managed key revision');
    if (awsAction(action)) assert.ok(this.keys.kms.actionRoles(target, source.config).includes(access.roleArn), 'The AWS action role is no longer approved');
    if (proposal) {
      assert.equal(source.revision, proposal.sourceRevision, 'Managed key connection changed after review');
      assert.equal(access.revision, proposal.accessRevision, 'Managed key action access changed after review');
    }
    return { source, access };
  }

  #observations(target, proposal, now, since) {
    const workflows = new Map(this.trust.list(target).map(item => [item.id, item]));
    return [...new Set(proposal.impact.map(item => item.workflow))].flatMap(id => {
      const workflow = workflows.get(id);
      const binding = proposal.impact.find(item => item.workflow === id);
      if (workflow?.version !== binding.version || workflow.policy !== binding.policy) return [];
      const start = [workflow.monitoringSince, since].sort().at(-1);
      return [{ workflow: id, version: workflow.version, policy: workflow.policy, maxAgeSeconds: workflow.maxAgeSeconds,
        since: start, at: date(now), lane: 'live', ...this.trust.evaluate(target, workflow, workflow.policy, now, start) }];
    });
  }

  #impact(target, source, snapshot, now) {
    const history = this.db.prepare("SELECT document FROM trust_key_actions WHERE scope=? AND source=? AND status='provider-observed' ORDER BY rowid DESC LIMIT 40")
      .all(this.setup.scope(target), source.id);
    const ongoing = new Map(source.config.bindings.map(item => [hash(item), item]));
    const available = new Set(snapshot.versions.map(item => item.fingerprint).filter(Boolean));
    for (const row of history) {
      const record = JSON.parse(row.document);
      if (record.proposal.authority !== authority(source.config) || !available.has(record.result.active.fingerprint)) continue;
      for (const { workflow, path } of record.proposal.impact) ongoing.set(hash({ workflow, path }), { workflow, path });
    }
    return this.keys.affected({ ...source, config: { ...source.config, bindings: [...ongoing.values()] } },
      snapshot, this.trust.view(target, now).workflows);
  }

  #cutover(target, source, active) {
    const row = this.db.prepare("SELECT document FROM trust_key_actions WHERE scope=? AND source=? AND status='provider-observed' " +
      "AND json_extract(document,'$.proposal.action')='cutover' AND json_extract(document,'$.proposal.authority')=? ORDER BY rowid DESC LIMIT 1")
      .get(this.setup.scope(target), source.id, authority(source.config));
    const last = row ? JSON.parse(row.document) : null;
    assert.ok(last && last.result.active.version === active, 'Record an approved cutover to the current alias target before retiring its predecessor');
    return last;
  }

  async #awsBefore(target, source, action, successor, related = null) {
    const kms = this.keys.kms;
    const config = source.config;
    const alias = await this.keys.readSource(target, source);
    assert.ok(awsEnabled(alias), 'Use an enabled single-Region customer-managed KMS signing key');
    if (action === 'disable') related ??= this.#cutover(target, source, alias.keyArn);
    const other = action === 'cutover' ? successor : related.proposal.before.previous.version;
    const pinned = await kms.read(target, { ...config, reference: other });
    assert.ok(awsEnabled(pinned) && pinned.keyArn !== alias.keyArn && pinned.algorithm === alias.algorithm &&
      hash(pinned.algorithms) === hash(alias.algorithms) && awsKey(pinned).fingerprint !== awsKey(alias).fingerprint,
    'Use distinct enabled KMS signing keys with the same key specification and algorithms');
    let previous = awsKey(alias);
    let next = awsKey(pinned);
    if (related) {
      previous = awsKey(pinned);
      next = awsKey(alias);
      assert.deepEqual(related.result.active, next, 'The approved successor changed after cutover');
      assert.deepEqual(related.proposal.before.previous, previous, 'The approved predecessor changed after cutover');
      await kms.requireDetached(target, config, previous.version);
    }
    await kms.confirmAlias(target, config, alias.keyArn);
    return { before: { alias: config.reference, algorithm: alias.algorithm, algorithms: alias.algorithms, previous, successor: next,
      ...(related && { cutoverId: related.proposal.id, admittedAfter: related.result.at }) },
      snapshot: { versions: [previous, next] }, related };
  }

  #noConflict(proposal) {
    const active = this.db.prepare("SELECT document FROM trust_key_actions WHERE status IN ('pending','approved','dispatching','uncertain')").all();
    for (const row of active) {
      const open = JSON.parse(row.document).proposal;
      assert.ok(open.targetSha256 !== proposal.targetSha256 || open.source !== proposal.source, 'This key already has an open action');
      if (awsAction(proposal.action) && awsAction(open.action)) {
        const keys = [open.before.previous.version, open.before.successor.version];
        assert.ok(!keys.includes(proposal.before.previous.version) && !keys.includes(proposal.before.successor.version),
          'A related AWS KMS key already has an open action');
      }
    }
  }

  async propose(target, principal, input) {
    requireShape(input, ['source', 'action', 'reason', ...(input?.action === 'cutover' ? ['successor'] : [])]);
    assert.equal(principal.role, 'operator');
    assert.ok(['rotate', 'retire'].includes(input.action) || awsAction(input.action), 'Choose a managed key action');
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1200, 'Record the reason for this key change');
    const { source, access } = this.#connection(target, input.source, input.action);
    const aws = awsAction(input.action);
    if (input.action === 'cutover') assert.ok(typeof input.successor === 'string' && input.successor.startsWith('arn:'), 'Use the exact successor KMS key ARN');
    const context = aws ? await this.#awsBefore(target, source, input.action, input.successor) : null;
    const snapshot = context?.snapshot ?? await this.keys.readSource(target, source);
    const now = Date.now();
    const body = { targetSha256: this.setup.scope(target), source: source.id, sourceRevision: source.revision, accessRevision: access.revision,
      authority: authority(source.config), action: input.action, reason: input.reason.trim(), operator: principal.id, at: date(now),
      before: context?.before ?? binding(snapshot, input.action),
      impact: this.#impact(target, source, snapshot, now) };
    const proposal = { id: hash(body), ...body };
    if (retiresKey(input.action)) assert.ok(readyToRetire(proposal, this.#observations(target, proposal, now, keyPreparationSince(proposal)), this.trust.scope(target)),
      'Every affected verifier needs a fresh successful operation with the successor and an enrolled negative control for the prior key');
    return this.trust.transaction(() => {
      this.#connection(target, source.id, input.action, proposal);
      this.#noConflict(proposal);
      const record = { proposal, status: 'pending', ...(context?.related && { related: context.related }) };
      this.db.prepare('INSERT INTO trust_key_actions VALUES (?,?,?,?,?)').run(proposal.targetSha256, source.id, proposal.id, record.status, JSON.stringify(record));
      return record;
    });
  }

  #read(target, id) {
    assert.match(id, sha256);
    const row = this.db.prepare('SELECT document FROM trust_key_actions WHERE scope=? AND id=?').get(this.setup.scope(target), id);
    assert.ok(row, 'Unknown managed key action for this target');
    return JSON.parse(row.document);
  }

  #save(record) {
    this.db.prepare('UPDATE trust_key_actions SET document=?,status=? WHERE scope=? AND id=?')
      .run(JSON.stringify(record), record.status, record.proposal.targetSha256, record.proposal.id);
    return record;
  }

  approve(target, id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const record = this.#read(target, id);
      assert.ok(principal.role === 'approver' && principal.id !== record.proposal.operator, 'Use an independent key action approver');
      assert.equal(validateApproval(document, record.proposal, this.trust.scope(target), now), principal.approvalKeyId,
        'Managed key action was signed by another approver');
      assert.ok(['pending', 'approved'].includes(record.status), 'Managed key action is outside approval');
      return this.#save({ ...record, status: 'approved', approval: { actor: principal.id, at: date(now), document } });
    });
  }

  #operator(record, principal) {
    assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Use the requesting key action operator');
  }

  cancel(target, id, principal) {
    return this.trust.transaction(() => {
      const record = this.#read(target, id);
      this.#operator(record, principal);
      assert.ok(['pending', 'approved'].includes(record.status), 'A provider write may already have occurred');
      return this.#save({ ...record, status: 'cancelled' });
    });
  }

  async execute(target, id, principal) {
    const initial = this.#read(target, id);
    const { proposal } = initial;
    this.#operator(initial, principal);
    if ([...liveStatuses, 'provider-observed', 'provider-rejected'].includes(initial.status)) return this.#summary(initial);
    assert.equal(initial.status, 'approved', 'Independent approval is required');
    const { source, access } = this.#connection(target, proposal.source, proposal.action, proposal);
    const aws = awsAction(proposal.action);
    const context = aws ? await this.#awsBefore(target, source, proposal.action, proposal.before.successor.version, initial.related ?? null) : null;
    const snapshot = context?.snapshot ?? await this.keys.readSource(target, source);
    assert.deepEqual(context?.before ?? binding(snapshot, proposal.action), proposal.before, aws ?
      'AWS KMS identities changed after review' : 'Vault signing versions changed after review');
    const claim = this.trust.transaction(() => {
      const current = this.#read(target, id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#connection(target, proposal.source, proposal.action, proposal);
      const now = Date.now();
      validateApproval(current.approval.document, proposal, this.trust.scope(target), now);
      assert.deepEqual(this.#impact(target, source, snapshot, now), proposal.impact, 'Affected verifier paths or owners changed after review');
      const preparation = retiresKey(proposal.action) ? this.#observations(target, proposal, now, keyPreparationSince(proposal)) : [];
      if (retiresKey(proposal.action)) assert.ok(readyToRetire(proposal, preparation, this.trust.scope(target)),
        'Successor admission proof changed or expired before retirement');
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), preparation });
      return true;
    });
    if (!claim) return this.#summary(this.#read(target, id));
    let acknowledged = false;
    let rejected = false;
    let requestId;
    try {
      if (aws) requestId = await this.keys.kms.write(target, source.config, access.roleArn, proposal);
      else {
        const token = this.setup.open(target, access.secret).token;
        const retire = proposal.action === 'retire';
        await vaultMountRequest(source.config, token, '/keys/' + source.config.name + (retire ? '/config' : '/rotate'), this.fetcher,
          retire ? { min_decryption_version: proposal.before.minVerify + 1, min_encryption_version: floor(proposal.before, proposal.before.minVerify) } : {});
      }
      acknowledged = true;
    } catch (error) {
      // A transport failure can happen after the provider has applied a change.
      rejected = aws ? ['AccessDeniedException', 'KMSAccessDeniedException', 'UnrecognizedClientException'].includes(error.name) :
        [401, 403].includes(error.status);
    }
    this.trust.transaction(() => {
      const current = this.#read(target, id);
      const receipt = { acknowledged, ...(requestId && { requestId }) };
      if (current.status === 'dispatching') this.#save({ ...current, status: rejected ? 'provider-rejected' : 'uncertain', ...receipt });
      else if (current.status === 'provider-observed' && current.acknowledged === undefined) this.#save({ ...current, ...receipt });
    });
    const result = await this.#reconcile(target, id).catch(() => this.#read(target, id));
    return this.#summary(result);
  }

  async reconcile(target, id, principal) {
    const record = this.#read(target, id);
    this.#operator(record, principal);
    if (['provider-observed', 'provider-rejected'].includes(record.status)) return this.#summary(record);
    assert.ok(liveStatuses.includes(record.status), 'No provider action is awaiting confirmation');
    return this.#summary(await this.#reconcile(target, id));
  }

  async #awsResult(target, source, proposal, snapshot) {
    if (!awsEnabled(snapshot) || snapshot.algorithm !== proposal.before.algorithm || hash(snapshot.algorithms) !== hash(proposal.before.algorithms) ||
      hash(awsKey(snapshot)) !== hash(proposal.before.successor)) return null;
    if (proposal.action === 'disable') {
      const old = await this.keys.kms.read(target, { ...source.config, reference: proposal.before.previous.version });
      if (old.keyState !== 'Disabled' || old.algorithm !== proposal.before.algorithm || !old.publicSigning) return null;
      await this.keys.kms.requireDetached(target, source.config, old.keyArn);
      await this.keys.kms.confirmAlias(target, source.config, snapshot.keyArn);
    }
    return { at: date(Date.now()), active: awsKey(snapshot), alias: source.config.reference, ...(proposal.action === 'disable' &&
      { retired: { version: proposal.before.previous.version, state: 'Disabled', aliases: [] } }) };
  }

  async #reconcile(target, id) {
    const record = this.#read(target, id);
    if (!liveStatuses.includes(record.status)) return record;
    const { proposal } = record;
    const source = this.#source(target, proposal.source);
    assert.equal(authority(source.config), proposal.authority, 'The approved key connection changed before read-back');
    const snapshot = await this.keys.readSource(target, source);
    const observed = awsAction(proposal.action) ? await this.#awsResult(target, source, proposal, snapshot) :
      providerResult(proposal, snapshot, record.dispatchedAt, Date.now());
    if (!observed) return record;
    const latest = this.trust.transaction(() => {
      const current = this.#read(target, id);
      if (!liveStatuses.includes(current.status)) return current;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      const readFrom = this.#source(target, proposal.source);
      assert.equal(readFrom.revision, source.revision, 'Connection settings changed during read-back');
      return this.#save({ ...current, status: 'provider-observed', result: observed });
    });
    if (latest.status === 'provider-observed') void this.keys.refresh(target, proposal.source).catch(() => {});
    return latest;
  }

  tick(targets, now = Date.now()) {
    if (!this.writable() || now < this.nextTick || this.reconciling.size >= 4) return;
    this.nextTick = now + 60_000;
    const scopes = new Map([...targets].map(target => [this.setup.scope(target), target]));
    const rows = this.db.prepare("SELECT id,scope,rowid AS sequence FROM trust_key_actions WHERE rowid>? AND status IN ('dispatching','uncertain') ORDER BY rowid LIMIT 16")
      .all(this.cursor);
    if (!rows.length) this.cursor = 0;
    for (const { id, scope, sequence } of rows) {
      if (this.reconciling.size >= 4) break;
      this.cursor = sequence;
      if (!scopes.has(scope) || this.reconciling.has(id)) continue;
      this.reconciling.add(id);
      void this.#reconcile(scopes.get(scope), id).catch(() => {}).finally(() => this.reconciling.delete(id));
    }
  }

  #summary(record) {
    const { preparation, related, ...summary } = record;
    return summary;
  }

  list(target) {
    return this.db.prepare('SELECT document FROM trust_key_actions WHERE scope=? ORDER BY rowid DESC LIMIT 30').all(this.setup.scope(target))
      .map(row => this.#summary(JSON.parse(row.document)));
  }

  report(target, id, now = Date.now()) {
    const record = this.#read(target, id);
    const observations = record.result ? this.#observations(target, record.proposal, now, record.result.at) : [];
    const scope = this.trust.scope(target);
    const report = { schemaVersion: 1, kind: 'managed-key-action-report', at: date(now), ...record,
      observations, client: managedKeyClient(record, observations, scope) };
    return { ...this.#summary(record), client: report.client, evidence: seal(report, scope.privateKey) };
  }
}

export function verifyManagedKeyAction(record, scope) {
  const { proposal, approval, dispatchedAt, result } = record;
  managedKeyApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256);
  assert.match(proposal.authority, sha256);
  assert.ok(['pending', 'approved', 'cancelled', ...liveStatuses, 'provider-observed', 'provider-rejected'].includes(record.status));
  assert.ok(proposal.at <= record.at);
  assert.ok(proposal.impact.length && new Set(proposal.impact.map(hash)).size === proposal.impact.length);
  if (approval) {
    assert.notEqual(approval.actor, proposal.operator);
    validateApproval(approval.document, proposal, scope, Date.parse(dispatchedAt ?? approval.at));
  }
  if (dispatchedAt) assert.ok(approval && approval.at >= proposal.at && approval.at <= dispatchedAt && dispatchedAt <= record.at);
  if (result) {
    assert.equal(record.status, 'provider-observed');
    assert.ok(dispatchedAt && result.at >= dispatchedAt && result.at <= record.at);
  } else assert.notEqual(record.status, 'provider-observed');
  if (awsAction(proposal.action)) {
    verifyKmsChange(record, scope);
    return;
  }
  assert.match(proposal.before.algorithm, stableType);
  assert.equal(proposal.before.previous.version, proposal.action === 'rotate' ? proposal.before.latest : proposal.before.minVerify);
  assert.match(proposal.before.previous.fingerprint, sha256);
  assert.match(proposal.before.previous.jwkThumbprint, sha256);
  if (proposal.action === 'retire') {
    assert.equal(proposal.before.successor.version, proposal.before.latest);
    assert.ok(proposal.before.latest > proposal.before.minVerify && appends(proposal.before.previous, proposal.before.successor));
    assert.match(proposal.before.successor.fingerprint, sha256);
    assert.match(proposal.before.successor.jwkThumbprint, sha256);
    assert.ok(Number.isFinite(Date.parse(proposal.before.successor.createdAt)));
  }
  if (result) {
    assert.equal(result.minAvailable, proposal.before.minAvailable);
    assert.equal(result.active.version, result.latest);
    for (const id of keyIds(result.active)) assert.match(id, sha256);
    assert.ok(result.active.fingerprint && result.active.jwkThumbprint);
    if (proposal.action === 'rotate') {
      assert.equal(result.latest, proposal.before.latest + 1);
      assert.equal(result.minVerify, proposal.before.minVerify);
      assert.equal(result.minSign, proposal.before.minSign);
      assert.ok(appends(proposal.before.previous, result.active) && Date.parse(result.active.createdAt) >= Date.parse(dispatchedAt) - 1000 &&
        Date.parse(result.active.createdAt) <= Date.parse(result.at) + 5000);
    } else {
      assert.equal(result.latest, proposal.before.latest);
      assert.equal(result.minVerify, proposal.before.minVerify + 1);
      assert.equal(result.minSign, floor(proposal.before, proposal.before.minVerify));
      assert.deepEqual(result.active, proposal.before.successor);
    }
  }
}

function verifyKmsChange(record, scope) {
  const { proposal, result, related } = record;
  if (record.requestId !== undefined) {
    assert.equal(record.acknowledged, true);
    assert.ok(record.dispatchedAt);
    assert.match(record.requestId, /^[A-Za-z0-9-]{1,128}$/);
  }
  const { before } = proposal;
  assert.match(before.alias, /^alias\/(?!aws(?:\/|$))[A-Za-z0-9/_-]{1,250}$/);
  assert.match(before.algorithm, /^[A-Z0-9_]{1,48}$/);
  assert.ok(Array.isArray(before.algorithms) && before.algorithms.length > 0 && new Set(before.algorithms).size === before.algorithms.length &&
    before.algorithms.every(item => /^[A-Z0-9_]{1,64}$/.test(item)), 'AWS KMS approval needs its exact signing algorithms');
  const arn = /^arn:(aws|aws-cn|aws-us-gov):kms:([a-z0-9-]+):([0-9]{12}):key\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
  const accounts = [before.previous, before.successor].map(item => {
    assert.match(item.fingerprint, sha256);
    if (item.jwkThumbprint !== null) assert.match(item.jwkThumbprint, sha256);
    const matched = arn.exec(item.version);
    assert.ok(matched, 'Invalid AWS KMS physical key ARN');
    return matched.slice(1, 4);
  });
  assert.deepEqual(accounts[0], accounts[1], 'AWS KMS change crosses an account or Region');
  const [, region, account] = accounts[0];
  assert.equal(proposal.authority, hash({ region, account, alias: before.alias }));
  assert.ok(before.previous.version !== before.successor.version && appends(before.previous, before.successor));
  if (proposal.action === 'disable') {
    assert.ok(related?.proposal.action === 'cutover' && related.status === 'provider-observed' && related.result, 'AWS KMS retirement lacks an approved cutover');
    verifyManagedKeyAction({ ...related, at: record.at }, scope);
    assert.equal(related.proposal.id, before.cutoverId);
    assert.equal(related.proposal.source, proposal.source);
    assert.equal(related.proposal.authority, proposal.authority);
    assert.equal(related.proposal.before.algorithm, before.algorithm);
    assert.deepEqual(related.proposal.before.algorithms, before.algorithms);
    assert.deepEqual(related.proposal.before.previous, before.previous);
    assert.deepEqual(related.result.active, before.successor);
    assert.equal(related.result.at, before.admittedAfter);
    assert.ok(related.result.at <= proposal.at, 'KMS cutover evidence is newer than the retirement request');
    if (result) assert.deepEqual(result.retired, { version: before.previous.version, state: 'Disabled', aliases: [] });
  } else {
    assert.equal(related, undefined);
    assert.equal(result?.retired, undefined);
  }
  if (result) {
    assert.equal(result.alias, before.alias);
    assert.deepEqual(result.active, before.successor);
  }
}
