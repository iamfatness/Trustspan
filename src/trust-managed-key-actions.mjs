import assert from 'node:assert/strict';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { vaultMountRequest } from './trust-issuers.mjs';
import { pathChecks } from './trust-vantages.mjs';

const date = time => new Date(time).toISOString();
const liveStatuses = ['dispatching', 'uncertain'];
const stableType = /^(ed25519|ecdsa-p(256|384|521))$/;
const supported = value => value.publicSigning && stableType.test(value.algorithm) && !value.supportsEncryption &&
  !value.imported && !value.exportable && value.autoRotate === 0 && !value.partial;
const exact = (snapshot, version) => snapshot.versions.find(item => item.version === version && item.fingerprint);
const keyIds = key => [key?.fingerprint, key?.jwkThumbprint].filter(Boolean);
const authority = ({ origin, namespace, scope, name }) => hash({ origin, namespace, scope, name });
const appends = (previous, next) => next && !keyIds(previous).includes(next.fingerprint) &&
  !keyIds(previous).includes(next.jwkThumbprint);
const floor = (snapshot, retired) => Math.max(snapshot.minSign, retired + 1);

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
  assert.ok(['rotate', 'retire'].includes(body.action));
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
  return proposal.action === 'retire' && proposal.impact.length > 0 && proposal.impact.every(item => {
    const { proof, check } = findCheck(item, observations);
    if (!successfulOperation(check, proof, scope)) return false;
    const live = check.decisions?.find(row => row.purpose === 'operation');
    const retired = proof.requiredDecisions?.[item.path]?.retiredCredentialSha256;
    return keyIds(before.previous).includes(retired) && check.observedAt >= before.successor.createdAt && live?.status === 'accepted' &&
      live.observedAt >= before.successor.createdAt && keyIds(before.successor).includes(live.decision?.credentialSha256);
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
    if (proposal.action === 'rotate') return true;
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
    assert.notEqual(source.config.kind, 'aws-kms', 'Signing-key change requests require Vault Transit');
    return source;
  }

  #access(target, id) {
    const row = this.db.prepare('SELECT document,secret FROM trust_key_action_access WHERE scope=? AND source=?').get(this.setup.scope(target), id);
    return row && { ...JSON.parse(row.document), secret: row.secret };
  }

  access(target) {
    return Object.fromEntries(this.keys.sources(target).filter(source => source.config.kind !== 'aws-kms').flatMap(source => {
      const access = this.#access(target, source.id);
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
        requireShape(input.configuration, ['rotate', 'retire']);
        const { rotate, retire } = input.configuration;
        assert.ok(typeof rotate === 'boolean' && typeof retire === 'boolean' && (rotate || retire), 'Enable at least one key action');
        assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token) &&
          (input.token || prior?.sourceRevision === source.revision), 'Enter the separate Vault action credential');
        const saved = input.token || this.setup.open(target, prior.secret).token;
        assert.notEqual(saved, this.setup.open(target, source.secret).token, 'Use separate Vault inventory and action credentials');
        const secret = input.token ? this.setup.secretBox(target, { token: saved }) : prior.secret;
        const settings = { sourceRevision: source.revision, rotate, retire };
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
    assert.ok(access?.sourceRevision === source.revision && access[action], 'Enroll action access for this managed key revision');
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

  async propose(target, principal, input) {
    requireShape(input, ['source', 'action', 'reason']);
    assert.equal(principal.role, 'operator');
    assert.ok(['rotate', 'retire'].includes(input.action), 'Choose rotation or retirement');
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1200, 'Record the reason for this key change');
    const { source, access } = this.#connection(target, input.source, input.action);
    const snapshot = await this.keys.readSource(target, source);
    const now = Date.now();
    const body = { targetSha256: this.setup.scope(target), source: source.id, sourceRevision: source.revision, accessRevision: access.revision,
      authority: authority(source.config), action: input.action, reason: input.reason.trim(), operator: principal.id, at: date(now), before: binding(snapshot, input.action),
      impact: this.#impact(target, source, snapshot, now) };
    const proposal = { id: hash(body), ...body };
    if (input.action === 'retire') assert.ok(readyToRetire(proposal, this.#observations(target, proposal, now, body.before.successor.createdAt), this.trust.scope(target)),
      'Every affected verifier needs a fresh successful operation with the successor and an enrolled negative control for the prior key');
    return this.trust.transaction(() => {
      this.#connection(target, source.id, input.action, proposal);
      const active = this.db.prepare("SELECT document FROM trust_key_actions WHERE scope=? AND source=? AND status IN ('pending','approved','dispatching','uncertain')")
        .get(proposal.targetSha256, source.id);
      assert.ok(!active, 'This key already has an open action');
      const record = { proposal, status: 'pending' };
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
    const snapshot = await this.keys.readSource(target, source);
    assert.deepEqual(binding(snapshot, proposal.action), proposal.before, 'Vault signing versions changed after review');
    const claim = this.trust.transaction(() => {
      const current = this.#read(target, id);
      if (current.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#connection(target, proposal.source, proposal.action, proposal);
      const now = Date.now();
      validateApproval(current.approval.document, proposal, this.trust.scope(target), now);
      assert.deepEqual(this.#impact(target, source, snapshot, now), proposal.impact, 'Affected verifier paths or owners changed after review');
      const preparation = proposal.action === 'retire' ? this.#observations(target, proposal, now, proposal.before.successor.createdAt) : [];
      if (proposal.action === 'retire') assert.ok(readyToRetire(proposal, preparation, this.trust.scope(target)),
        'Successor admission proof changed or expired before retirement');
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(now), preparation });
      return true;
    });
    if (!claim) return this.#summary(this.#read(target, id));
    let acknowledged = false;
    let rejected = false;
    try {
      const token = this.setup.open(target, access.secret).token;
      const retire = proposal.action === 'retire';
      await vaultMountRequest(source.config, token, '/keys/' + source.config.name + (retire ? '/config' : '/rotate'), this.fetcher,
        retire ? { min_decryption_version: proposal.before.minVerify + 1, min_encryption_version: floor(proposal.before, proposal.before.minVerify) } : {});
      acknowledged = true;
    } catch (error) {
      // A transport failure can happen after Vault has applied the policy change.
      rejected = [401, 403].includes(error.status);
    }
    this.trust.transaction(() => {
      const current = this.#read(target, id);
      if (current.status === 'dispatching') this.#save({ ...current, status: rejected ? 'provider-rejected' : 'uncertain', acknowledged });
      else if (current.status === 'provider-observed' && current.acknowledged === undefined) this.#save({ ...current, acknowledged });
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

  async #reconcile(target, id) {
    const record = this.#read(target, id);
    if (!liveStatuses.includes(record.status)) return record;
    const { proposal } = record;
    const source = this.#source(target, proposal.source);
    assert.equal(authority(source.config), proposal.authority, 'The approved Vault key address changed before read-back');
    const snapshot = await this.keys.readSource(target, source);
    const observed = providerResult(proposal, snapshot, record.dispatchedAt, Date.now());
    if (!observed) return record;
    const latest = this.trust.transaction(() => {
      const current = this.#read(target, id);
      if (!liveStatuses.includes(current.status)) return current;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      const readFrom = this.#source(target, proposal.source);
      assert.equal(readFrom.revision, source.revision, 'Vault settings changed during read-back');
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
    const { preparation, ...summary } = record;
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
  assert.ok(proposal.at <= record.at && stableType.test(proposal.before.algorithm));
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
  assert.ok(proposal.impact.length && new Set(proposal.impact.map(hash)).size === proposal.impact.length);
  if (approval) {
    assert.notEqual(approval.actor, proposal.operator);
    validateApproval(approval.document, proposal, scope, Date.parse(dispatchedAt ?? approval.at));
  }
  if (dispatchedAt) assert.ok(approval && approval.at >= proposal.at && approval.at <= dispatchedAt && dispatchedAt <= record.at);
  if (result) {
    assert.equal(record.status, 'provider-observed');
    assert.ok(dispatchedAt && result.at >= dispatchedAt && result.at <= record.at);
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
  } else assert.notEqual(record.status, 'provider-observed');
}
