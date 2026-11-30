import assert from 'node:assert/strict';
import { seal } from './operator-evidence.mjs';
import { hash, releaseId, requireShape, sha256 } from './release-state.mjs';
import { verifiedRetirement } from './trust-vantages.mjs';
import { consumerTargets } from './trust-consumers.mjs';

export class TrustRollouts {
  constructor(store, trust) {
    this.store = store;
    this.trust = trust;
    this.db = store.db;
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS trust_rollouts (id TEXT PRIMARY KEY, scope TEXT NOT NULL, document TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_rollout_members (release_id TEXT PRIMARY KEY, rollout_id TEXT NOT NULL REFERENCES trust_rollouts(id), position INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_rollout_completions (id TEXT PRIMARY KEY REFERENCES trust_rollouts(id), document TEXT NOT NULL, at TEXT NOT NULL, retired INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_wave_decisions (release_id TEXT PRIMARY KEY, document TEXT NOT NULL);'
    );
  }

  #checkArtifactWave(release, target, workflowId, version) {
    if (!release.artifact) return;
    const binding = release.artifact.workflow;
    assert.equal(binding.id, workflowId, 'Approved artifact belongs to another rollout workflow');
    if (release.target === target) assert.equal(binding.version, version, 'Approved artifact belongs to another workflow revision');
    this.trust.assertArtifactWorkflow(release.target, binding);
  }

  create(target, workflowId, principal, input, now = Date.now()) {
    requireShape(input, ['version', 'policy', 'since', 'waves', 'retiredIdentity',
      ...(Object.hasOwn(input, 'consumerTargets') ? ['consumerTargets'] : [])]);
    assert.match(input.policy, sha256);
    if (input.retiredIdentity !== null) assert.match(input.retiredIdentity, sha256);
    const start = Date.parse(input.since);
    assert.ok(Number.isFinite(start) && new Date(start).toISOString() === input.since && start <= now, 'Invalid rehearsal start time');
    assert.ok(Array.isArray(input.waves) && input.waves.length > 0 && input.waves.length <= 20 &&
      input.waves.every(id => releaseId.test(id)) && new Set(input.waves).size === input.waves.length, 'Provide distinct release IDs in wave order');
    return this.trust.transaction(() => {
      const workflow = this.trust.workflow(target, workflowId);
      assert.equal(workflow.version, input.version, 'Workflow changed; review the required paths');
      let targets = null;
      if (workflow.consumers?.length && (input.retiredIdentity !== null || input.consumerTargets !== undefined)) {
        targets = consumerTargets(input.consumerTargets, workflow.consumers);
        assert.ok(Object.values(targets).every(digest => digest !== input.retiredIdentity), 'A replacement cannot be the retired identity');
      } else assert.equal(input.consumerTargets, undefined, 'Enroll consumers before setting replacement digests');
      const hashOfScope = this.trust.scope(target).selected.targetSha256;
      const id = hash({ scope: hashOfScope, workflowId, ...input });
      const prior = this.db.prepare('SELECT document FROM trust_rollouts WHERE id=?').get(id);
      if (prior) return this.read(id, principal);
      const waves = input.waves.map(id => {
        const history = this.store.read(id);
        assert.ok(history && principal.targets.includes(history.state.target), 'Release not available to this operator');
        assert.equal(history.state.status, 'approved', 'Waves must reference independently approved releases');
        this.#checkArtifactWave(history.state, target, workflowId, input.version);
        return { id, target: history.state.target, proposalSha256: history.state.proposalSha256,
          candidateGit: history.state.proposal.candidateGit };
      });
      assert.equal(new Set(waves.map(wave => wave.target)).size, waves.length, 'Use one release per enrolled target');
      const plan = { id, scope: hashOfScope, target, workflowId, version: input.version,
        policy: input.policy, since: input.since, retiredIdentity: input.retiredIdentity, waves,
        ...(targets && { consumerTargets: targets }),
        createdAt: new Date(now).toISOString(), actor: principal.id };
      this.db.prepare('INSERT INTO trust_rollouts VALUES (?,?,?)').run(id, hashOfScope, JSON.stringify(plan));
      const bind = this.db.prepare('INSERT OR IGNORE INTO trust_rollout_members VALUES (?,?,?)');
      waves.forEach((wave, index) => assert.equal(bind.run(wave.id, id, index).changes, 1, 'Release already belongs to a rollout'));
      return this.read(id, principal);
    });
  }

  read(id, principal) {
    assert.match(id, sha256);
    const record = this.db.prepare('SELECT document FROM trust_rollouts WHERE id=?').get(id);
    assert.ok(record, 'Unknown trust rollout');
    const plan = JSON.parse(record.document);
    if (principal) assert.ok([plan.target, ...plan.waves.map(wave => wave.target)]
      .every(target => principal.targets.includes(target)), 'Role lacks access to this trust rollout');
    return plan;
  }

  list(principal) {
    return this.db.prepare('SELECT document FROM trust_rollouts ORDER BY rowid DESC').all()
      .map(row => JSON.parse(row.document))
      .filter(plan => [plan.target, ...plan.waves.map(wave => wave.target)].every(target => principal.targets.includes(target)))
      .map(plan => this.view(plan, false));
  }

  replaceWave(id, principal, input, now = Date.now()) {
    requireShape(input, ['previous', 'replacement']);
    assert.match(input.previous, releaseId);
    assert.match(input.replacement, releaseId);
    assert.notEqual(input.previous, input.replacement);
    return this.trust.transaction(() => {
      const plan = this.read(id, principal);
      if (plan.recoveries?.some(item => item.id === input.previous && item.replacement === input.replacement)) {
        return this.view(plan, false, now);
      }
      const position = plan.waves.findIndex(wave => wave.id === input.previous);
      assert.ok(position >= 0, 'Release is not an active wave of this rollout');
      assert.ok(plan.waves.slice(0, position).every(wave => this.store.read(wave.id).state.status === 'verified'),
        'Resolve the earlier rollout wave first');
      const previous = this.store.read(input.previous);
      assert.ok(['rolled-back', 'expired'].includes(previous.state.status), 'Verify rollback or expire the unopened wave first');
      const replacement = this.store.read(input.replacement);
      assert.ok(replacement && replacement.state.target === previous.state.target && replacement.state.status === 'approved',
        'Use a new independently approved release for the same target');
      this.#checkArtifactWave(replacement.state, plan.target, plan.workflowId, plan.version);
      assert.ok(this.db.prepare('INSERT OR IGNORE INTO trust_rollout_members VALUES (?,?,?)')
        .run(input.replacement, id, position).changes, 'Replacement already belongs to a rollout');
      const wave = plan.waves[position];
      plan.recoveries ??= [];
      plan.recoveries.push({ ...wave, position, replacement: input.replacement, status: previous.state.status,
        recoveredAt: previous.timeline.at(-1).at, replacedAt: new Date(now).toISOString(), actor: principal.id });
      plan.waves[position] = { id: input.replacement, target: replacement.state.target,
        proposalSha256: replacement.state.proposalSha256, candidateGit: replacement.state.proposal.candidateGit };
      this.db.prepare('UPDATE trust_rollouts SET document=? WHERE id=?').run(JSON.stringify(plan), id);
      return this.view(plan, false, now);
    });
  }

  workflow(plan) {
    assert.equal(this.trust.scope(plan.target).selected.targetSha256, plan.scope, 'Workflow enrollment changed since rollout was planned');
    const workflow = this.trust.workflow(plan.target, plan.workflowId);
    assert.equal(workflow.version, plan.version, 'Workflow changed since rollout was planned');
    assert.equal(this.trust.newPaths(plan.target, workflow).length, 0, 'Review newly discovered paths before advancing the rollout');
    assert.ok(!this.trust.topology?.hasHiddenRequiredPath(plan.target, workflow), 'Review the hidden required path before advancing the rollout');
    return workflow;
  }

  assertPromotion(release, now, record = false) {
    const membership = this.db.prepare('SELECT rollout_id,position FROM trust_rollout_members WHERE release_id=?').get(release.releaseId);
    if (!membership) return;
    const plan = this.read(membership.rollout_id);
    const workflow = this.workflow(plan);
    const wave = plan.waves[membership.position];
    assert.equal(release.releaseId, wave.id, 'Release was superseded in the rollout');
    assert.equal(release.proposalSha256, wave.proposalSha256, 'Rollout proposal revision changed');
    let since = plan.since;
    for (const previous of plan.waves.slice(0, membership.position)) {
      const history = this.store.read(previous.id);
      assert.equal(history.state.status, 'verified', 'A previous rollout wave requires verification or recovery');
      since = history.timeline.at(-1).at;
    }
    for (const recovered of plan.recoveries ?? []) {
      if (recovered.position === membership.position && recovered.recoveredAt > since) since = recovered.recoveredAt;
    }
    const lane = membership.position === 0 ? 'rehearsal' : 'live';
    const evidence = this.trust.evaluate(plan.target, workflow, plan.policy, now, since, lane);
    assert.equal(evidence.state, 'healthy', 'Rollout held: fresh passing workflow evidence is required for each path');
    if (workflow.policy && workflow.policy !== plan.policy) {
      const health = this.trust.evaluate(plan.target, workflow, workflow.policy, now, workflow.monitoringSince);
      assert.equal(health.state, 'healthy', 'Rollout held: the live workflow is unhealthy or unverified');
    }
    const proof = plan.consumerTargets ? this.trust.consumers.assess(workflow, this.trust.scope(plan.target),
      plan.policy, lane, now, since, plan.consumerTargets, record) : null;
    const blockedConsumer = proof?.find(row => row.status !== 'ready');
    assert.ok(!blockedConsumer, blockedConsumer && 'Rollout held: ' + blockedConsumer.rule.id + ' · ' + blockedConsumer.status.replaceAll('-', ' '));
    if (record) {
      const decision = seal({ schemaVersion: 1, kind: 'trust-wave-decision', rollout: plan.id, release: wave.id,
        workflow: plan.workflowId, version: plan.version, policy: plan.policy, targetSha256: plan.scope, lane, since,
        maxAgeSeconds: workflow.maxAgeSeconds, proposalSha256: wave.proposalSha256, position: membership.position,
        at: new Date(now).toISOString(), paths: evidence.paths,
        ...(evidence.requiredLocations && { requiredLocations: evidence.requiredLocations }),
        ...(evidence.requiredOutcomes && { requiredOutcomes: evidence.requiredOutcomes }),
        ...(evidence.requiredDecisions && { requiredDecisions: evidence.requiredDecisions }),
        ...(proof && { consumerProof: proof }) }, this.trust.scope(plan.target).privateKey);
      this.db.prepare('INSERT INTO trust_wave_decisions (release_id,document) VALUES (?,?)').run(wave.id, JSON.stringify(decision));
    }
  }

  view(plan, includeEvidence = false, now = Date.now()) {
    const histories = plan.waves.map(wave => this.store.read(wave.id));
    const waves = plan.waves.map((wave, index) => ({ ...wave, status: histories[index].state.status }));
    const next = histories.findIndex(history => history.state.status !== 'verified');
    const completed = this.db.prepare('SELECT at,retired FROM trust_rollout_completions WHERE id=?').get(plan.id);
    if (completed && !includeEvidence) return { ...plan, waves, status: 'complete', completedAt: completed.at,
      blockedReason: null, retired: Boolean(completed.retired) };
    let blockedReason = null;
    if (next !== -1 && waves[next].status === 'approved') {
      try {
        this.assertPromotion(histories[next].state, now);
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
        blockedReason = error.message.split('\n')[0];
      }
    }
    const last = histories.at(-1).timeline.at(-1);
    let evidence = null;
    let maxAgeSeconds = null;
    let consumerReadiness = null;
    let retired = false;
    let status = blockedReason ? 'held' : next === -1 ? 'awaiting-final-evidence' : waves[next].status;
    if (next === -1) {
      try {
        const workflow = this.workflow(plan);
        maxAgeSeconds = workflow.maxAgeSeconds;
        evidence = this.trust.evaluate(plan.target, workflow, plan.policy, now, last.at);
        consumerReadiness = plan.consumerTargets ? this.trust.consumers.assess(workflow, this.trust.scope(plan.target),
          plan.policy, 'live', now, last.at, plan.consumerTargets, includeEvidence) : null;
        const ready = !consumerReadiness || consumerReadiness.every(row => row.status === 'ready');
        retired = plan.retiredIdentity !== null && ready && verifiedRetirement(evidence.paths, plan.retiredIdentity);
        if (!ready) blockedReason = 'Fresh replacement evidence is required from every enrolled consumer';
        if (ready && evidence.state === 'healthy' && (plan.retiredIdentity === null || retired)) status = 'verified';
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
        blockedReason = error.message.split('\n')[0];
        status = 'held';
      }
    }
    const result = { ...plan, waves, status, blockedReason, retired, ...(consumerReadiness && { consumerReadiness }) };
    const decision = id => {
      const row = this.db.prepare('SELECT document FROM trust_wave_decisions WHERE release_id=?').get(id);
      return row ? JSON.parse(row.document) : null;
    };
    return includeEvidence ? { ...result, evidence, maxAgeSeconds,
      promotionDecisions: plan.waves.map(wave => decision(wave.id)),
      recoveryDecisions: (plan.recoveries ?? []).map(wave => decision(wave.id)),
      releaseExports: plan.waves.map(wave => this.store.export(wave.id)),
      recoveryExports: (plan.recoveries ?? []).map(wave => this.store.export(wave.id)) } : result;
  }

  export(id, principal, now = Date.now()) {
    const plan = this.read(id, principal);
    const completed = this.db.prepare('SELECT document FROM trust_rollout_completions WHERE id=?').get(id);
    if (completed) return JSON.parse(completed.document);
    const scope = this.trust.scope(plan.target);
    return seal({ schemaVersion: 1, kind: 'trust-rollout', at: new Date(now).toISOString(),
      ...this.view(plan, true, now) }, scope.privateKey);
  }

  complete(id, principal, now = Date.now()) {
    return this.trust.transaction(() => {
      const plan = this.read(id, principal);
      const current = this.view(plan, true, now);
      if (this.db.prepare('SELECT 1 FROM trust_rollout_completions WHERE id=?').get(id)) return this.view(plan, false, now);
      assert.equal(current.status, 'verified', 'Fresh post-cutover and retirement evidence is required to complete the rollout');
      const at = new Date(now).toISOString();
      const scope = this.trust.scope(plan.target);
      const evidence = seal({ schemaVersion: 1, kind: 'trust-rollout', at, ...current, completedBy: principal.id }, scope.privateKey);
      this.db.prepare('INSERT INTO trust_rollout_completions VALUES (?,?,?,?)')
        .run(id, JSON.stringify(evidence), at, Number(current.retired));
      return this.view(plan, false, now);
    });
  }
}
