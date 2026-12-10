import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { nonce, openSignedEnvelope, rsaRetirementProfile, seal } from './operator-evidence.mjs';
import { assertIncidentDispatch, finished, hash, reduceRelease, sha256 } from './release-state.mjs';
import { checkpoint, replay, summary, verificationScope } from './release-journal.mjs';
import { assertPolicyAllowsDispatch, holdSchema, listHolds, recordHold } from './release-policy-hold.mjs';
import { restoreGuard, restoreSchema } from './restore-guard.mjs';

const visibleTargets = 'releases.target IN (SELECT value FROM json_each(?))';

export class ReleaseStore {
  constructor(path, targets) {
    this.targets = targets;
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS releases (id TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL, active INTEGER NOT NULL, verification TEXT NOT NULL, checkpoint TEXT NOT NULL);' +
      'CREATE UNIQUE INDEX IF NOT EXISTS one_active_release ON releases (target) WHERE active = 1;' +
      'CREATE TABLE IF NOT EXISTS events (release_id TEXT NOT NULL REFERENCES releases(id), sequence INTEGER NOT NULL,' +
      ' idempotency TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY (release_id, sequence));' +
      'CREATE TABLE IF NOT EXISTS observations (target TEXT NOT NULL, challenge TEXT NOT NULL, PRIMARY KEY (target, challenge));'
    );
    this.db.exec(restoreSchema);
    this.db.exec(holdSchema);
    this.db.exec('CREATE TABLE IF NOT EXISTS policy_epochs (target TEXT PRIMARY KEY, epoch INTEGER NOT NULL, verification_hash TEXT NOT NULL)');
    try {
      this.#registerPolicyEpochs();
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  #registerPolicyEpochs() {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const select = this.db.prepare('SELECT epoch, verification_hash FROM policy_epochs WHERE target=?');
      const write = this.db.prepare('INSERT INTO policy_epochs (target,epoch,verification_hash) VALUES (?,?,?)' +
        ' ON CONFLICT(target) DO UPDATE SET epoch=excluded.epoch, verification_hash=excluded.verification_hash');
      for (const [id, scope] of this.targets) {
        const next = scope.policyEpoch ?? 0;
        const saved = select.get(id);
        const fingerprint = hash(scope.verification);
        if (saved) {
          assert.ok(next >= saved.epoch, 'Enrolled policy epoch went backwards for ' + id);
          if (next === saved.epoch) {
            assert.equal(fingerprint, saved.verification_hash, 'Policy or enrollment changed without a new epoch for ' + id);
          }
        }
        if (next > (saved?.epoch ?? 0)) write.run(id, next, fingerprint);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  #currentPolicy(target, scope) {
    const saved = this.db.prepare('SELECT epoch, verification_hash FROM policy_epochs WHERE target=?').get(target);
    return saved ? saved.epoch === scope.policyEpoch && saved.verification_hash === hash(scope.verification) : !scope.policyEpoch;
  }

  assertDispatch(state, now = Date.now()) {
    this.db.exec('BEGIN IMMEDIATE');
    let denial;
    try {
      if (this.recordWorkflowDispatchHold) this.db.exec('SAVEPOINT dispatch_gate');
      try {
        this.#assertDispatch(state, now);
      } catch (error) {
        if (!this.recordWorkflowDispatchHold) throw error;
        this.db.exec('ROLLBACK TO dispatch_gate');
        if (!this.recordWorkflowDispatchHold(state, now, error)) throw error;
        denial = error;
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    if (denial) throw denial;
  }

  #assertDispatch(state, now) {
    const guard = this.restoration();
    assert.ok(!guard || guard.reconciled_at, 'Restored coordinator is in reconcile-only mode');
    const scope = this.targets.get(state.target);
    assert.ok(scope && this.#currentPolicy(state.target, scope), 'Target policy epoch was superseded');
    assertPolicyAllowsDispatch(this.db, scope, now);
    assertIncidentDispatch(state, scope, now);
    if (state.intent.direction === 'promotion') {
      if (state.artifact) this.#assertArtifactWorkflow(state);
      this.checkWorkflowPromotion?.(state, now, 'dispatch');
    }
  }

  #assertArtifactWorkflow(state) {
    assert.ok(this.checkArtifactWorkflow, 'Artifact release requires an enrolled workflow');
    this.checkArtifactWorkflow(state.target, state.artifact.workflow);
  }

  policyHolds(target) {
    const scope = this.targets.get(target);
    assert.ok(scope, 'Target configuration is unavailable');
    return listHolds(this.db, scope);
  }

  applyPolicyHold({ target, actor, principals, hold, idempotency, now = Date.now() }) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const scope = this.targets.get(target);
      assert.ok(scope && this.#currentPolicy(target, scope), 'Target policy epoch was superseded');
      const result = recordHold(this.db, scope, actor, principals, hold, idempotency, now);
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  restoration() {
    return restoreGuard(this.db);
  }

  close() {
    this.db.close();
  }

  read(id, targets, options) {
    const scopeFilter = targets === undefined ? '' : ' AND ' + visibleTargets;
    const params = targets === undefined ? [id] : [id, JSON.stringify(targets)];
    const rows = this.db.prepare('SELECT verification, checkpoint, document FROM releases JOIN events ON releases.id=events.release_id' +
      ' WHERE releases.id=?' + scopeFilter + ' ORDER BY sequence').all(...params);
    if (!rows.length) return null;
    const scope = verificationScope(JSON.parse(rows[0].verification));
    const documents = rows.map(row => JSON.parse(row.document));
    return { ...replay(documents, scope, options), documents, scope, checkpoint: JSON.parse(rows[0].checkpoint) };
  }

  list(targets) {
    const scopeFilter = targets === undefined ? '' : ' WHERE ' + visibleTargets;
    const params = targets === undefined ? [] : [JSON.stringify(targets)];
    return this.db.prepare('SELECT id FROM releases' + scopeFilter + ' ORDER BY rowid DESC')
      .all(...params).map(({ id }) => summary(this.read(id).state));
  }

  incidentArtifactHistory(target, workflow) {
    const current = this.targets.get(target);
    if (!current?.artifactPolicy) return null;
    const limit = 32;
    const rows = this.db.prepare("SELECT id FROM releases WHERE target=? AND json_type(verification,'$.artifactPolicy')='object'" +
      ' ORDER BY rowid DESC LIMIT ?').all(target, limit + 1);
    const configuration = hash(current.verification);
    let truncated = rows.length > limit;
    const releases = [];
    for (const { id } of rows.slice(0, limit)) {
      const history = this.read(id, undefined, { includeArtifactDeployments: true });
      if (history.state.artifact?.workflow.id !== workflow) continue;
      if (hash(history.scope.verification) !== configuration) {
        truncated = true;
        continue;
      }
      releases.push(history);
    }
    return { releases, truncated };
  }

  artifactInventory(target, now = Date.now(), { includeEvidence = false } = {}) {
    const current = this.targets.get(target);
    assert.ok(current, 'Target configuration is unavailable');
    const limit = 100;
    const rows = this.db.prepare("SELECT id FROM releases WHERE target=? AND json_type(verification,'$.artifactPolicy')='object'" +
      ' ORDER BY rowid DESC LIMIT ?').all(target, limit + 1);
    const releases = rows.slice(0, limit).map(({ id }) => this.read(id));
    const latestDeployment = releases.find(({ state }) => state.intent)?.state.releaseId;
    return { truncated: rows.length > limit, releases: releases.map(({ state, scope, documents, checkpoint }) => {
      const { artifact, deployedArtifact, releaseId } = state;
      let deployment = null;
      if (state.intent) {
        const latest = releaseId === latestDeployment && scope.deploymentBinding === current.deploymentBinding &&
          scope.artifactPolicy?.digest === current.artifactPolicy?.digest;
        const status = !latest ? 'historical' : !deployedArtifact ? 'unverified' : deployedArtifact.status === 'mismatch' ? 'mismatch' :
          Date.parse(deployedArtifact.observedAt) + scope.trust.maxObservationAgeSeconds * 1000 <= now ? 'stale' : 'observed';
        const expected = state.intent.direction === 'rollback' ? artifact.recovery : artifact.candidate;
        deployment = { ...deployedArtifact, status, expected: expected.sha256, signer: expected.signer };
      }
      let receipt = null;
      if (includeEvidence && ['observed', 'stale'].includes(deployment?.status) &&
          Date.parse(deployment.observedAt) <= now && hash(scope.verification) === hash(current.verification)) {
        const { payload } = openSignedEnvelope(checkpoint, 'release-checkpoint', [scope.coordinator]);
        if (Date.parse(payload.exportedAt) <= now) receipt = { schemaVersion: 1, events: documents, checkpoint };
      }
      return { id: releaseId, workflow: artifact.workflow, candidate: artifact.candidate, recovery: artifact.recovery, deployment,
        ...(receipt && { receipt }) };
    }) };
  }

  pending() {
    const guard = this.restoration();
    if (guard && !guard.reconciled_at) return [];
    return this.db.prepare("SELECT id FROM releases WHERE status='deploying' ORDER BY rowid").all()
      .map(({ id }) => this.read(id)).filter(item => {
        const current = this.targets.get(item.state.target);
        return current && this.#currentPolicy(item.state.target, current) && hash(current.verification) === hash(item.scope.verification);
      }).map(item => item.state);
  }

  append({ id = null, target, actor, action, data, idempotency, now = Date.now() }) {
    assert.match(idempotency, sha256, 'An idempotency key must be a SHA-256 hex value');
    const scope = this.targets.get(target);
    assert.ok(scope, 'Target configuration is unavailable');
    const requestHash = hash({ id, target, actor, action, data });
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const guard = this.restoration();
      assert.ok(!guard || guard.reconciled_at, 'Restored coordinator is in reconcile-only mode');
      const prior = this.db.prepare('SELECT release_id, request_hash FROM events WHERE idempotency=?').get(idempotency);
      if (prior) {
        assert.equal(prior.request_hash, requestHash, 'Idempotency key was reused for a different request');
        const result = summary(this.read(prior.release_id).state);
        this.db.exec('COMMIT');
        return result;
      }
      assert.ok(this.#currentPolicy(target, scope), 'Target policy epoch was superseded');
      if (['promote', 'rollback'].includes(action)) assertPolicyAllowsDispatch(this.db, scope, now);
      const creating = action === 'propose';
      assert.equal(creating, id === null, 'Proposal/release ID mismatch');
      const releaseIdentifier = id ?? nonce();
      const before = creating ? null : this.read(id);
      let eventScope = scope;
      if (!creating) {
        assert.ok(before, 'Unknown release');
        assert.equal(before.state.target, target, 'Wrong release target');
        if (hash(scope.verification) !== hash(before.scope.verification)) {
          assert.equal(action, 'expire', 'Active target enrollment changed');
          assert.ok(scope.coordinator.equals(before.scope.coordinator), 'Original journal signer is required to close an old release');
          eventScope = before.scope;
        }
      }
      const at = new Date(now).toISOString();
      assert.ok(!before || at >= before.timeline.at(-1).at, 'Clock moved behind the last event');
      const event = { schemaVersion: 1, kind: 'release-event', releaseId: releaseIdentifier, targetSha256: eventScope.selected.targetSha256,
        sequence: (before?.documents.length ?? 0) + 1, previous: before?.head ?? null, action, actor, at, data };
      if (action === 'withdraw') {
        assert.ok(this.checkWorkflowWithdrawal, 'Queued withdrawal requires a planned rollout');
        this.checkWorkflowWithdrawal(before.state, data);
      }
      const after = reduceRelease(before?.state ?? null, event, eventScope);
      if (after.artifact && (creating || action === 'promote')) this.#assertArtifactWorkflow(after);
      if (action === 'promote' && this.checkWorkflowPromotion) {
        if (this.recordWorkflowPromotionHold) this.db.exec('SAVEPOINT promotion_gate');
        try {
          this.checkWorkflowPromotion(before.state, now, true);
        } catch (error) {
          if (!this.recordWorkflowPromotionHold) throw error;
          this.db.exec('ROLLBACK TO promotion_gate');
          const checkpoint = { sequence: event.sequence - 1, head: before.head };
          if (this.recordWorkflowPromotionHold(before.state, now, error, { actor, checkpoint })) this.db.exec('COMMIT');
          throw error;
        }
      }
      const strict = eventScope.selected.profile === rsaRetirementProfile;
      const challenges = strict ? after.observations.slice(before?.state?.observations.length ?? 0)
        : creating || action === 'observe' ? [after.observations.at(-1)] : [];
      for (const challenge of challenges) {
        const inserted = this.db.prepare('INSERT OR IGNORE INTO observations (target,challenge) VALUES (?,?)')
          .run(target, challenge);
        assert.equal(inserted.changes, 1, 'Observation challenge was already used for this target');
      }
      const active = finished.has(after.status) ? 0 : 1;
      const document = seal(event, scope.privateKey);
      const signedCheckpoint = JSON.stringify(seal(checkpoint(after, event.sequence, hash(document), at), scope.privateKey));
      if (creating) {
        const current = this.db.prepare('SELECT id FROM releases WHERE target=? AND active=1').get(target);
        assert.ok(!active || !current, 'This target already has an active release');
        this.db.prepare('INSERT INTO releases (id,target,status,active,verification,checkpoint) VALUES (?,?,?,?,?,?)')
          .run(releaseIdentifier, target, after.status, active, JSON.stringify(scope.verification), signedCheckpoint);
      } else {
        this.db.prepare('UPDATE releases SET status=?, active=?, checkpoint=? WHERE id=?').run(after.status, active, signedCheckpoint, id);
      }
      this.db.prepare('INSERT INTO events (release_id,sequence,idempotency,request_hash,document) VALUES (?,?,?,?,?)')
        .run(releaseIdentifier, event.sequence, idempotency, requestHash, JSON.stringify(document));
      this.db.exec('COMMIT');
      return summary(after);
    } catch (error) {
      if (this.db.isTransaction) this.db.exec('ROLLBACK');
      throw error;
    }
  }

  export(id) {
    const history = this.read(id);
    assert.ok(history, 'Unknown release');
    return { schemaVersion: 1, events: history.documents, checkpoint: history.checkpoint };
  }
}
