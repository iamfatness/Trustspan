import assert from 'node:assert/strict';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, releaseId, requireShape, sha256, validateApproval } from './release-state.mjs';
import { pathChecks, validateRetiredCaControls, verifiedRetirement } from './trust-vantages.mjs';
import { consumerOutcomeBlocker, consumerTargets } from './trust-consumers.mjs';
import { openTransitionApproval, rolloutTransitionBlocker, rolloutTransitionWindow } from './trust-transition-coverage.mjs';
import { transitionReport } from './trust-transitions.mjs';
import { caControlRequest, compliantRotationLive, exceptionRequest, orderRequest, RotationApprovals, rotationExposures,
  rolloutProbeReceiptHoldReason, verifyRotationAuthorization, waveEvidenceHoldReason } from './trust-emergency.mjs';
import { completionConsumerOutcomeHold, completionHoldForRollout, completionHoldId, completionReceiptHold } from './trust-wave-hold.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { measureWaveConsumers } from './trust-retirement-metrics.mjs';

const parsed = row => row ? JSON.parse(row.document) : null;

function assertWaveEvidence(criterion, proof, binding) {
  const reason = waveEvidenceHoldReason(criterion, proof, binding);
  if (reason) {
    const error = new assert.AssertionError({ message: reason });
    error.waveEvidenceHold = { criterion, proof };
    throw error;
  }
}

export class TrustRollouts {
  constructor(store, trust) {
    this.store = store;
    this.trust = trust;
    this.db = store.db;
    this.rotationApprovals = new RotationApprovals(this.db);
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS trust_rollouts (id TEXT PRIMARY KEY, scope TEXT NOT NULL, document TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_rollout_members (release_id TEXT PRIMARY KEY, rollout_id TEXT NOT NULL REFERENCES trust_rollouts(id), position INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_rollout_completions (id TEXT PRIMARY KEY REFERENCES trust_rollouts(id), document TEXT NOT NULL, at TEXT NOT NULL, retired INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_wave_decisions (release_id TEXT PRIMARY KEY, document TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_wave_dispatches (release_id TEXT PRIMARY KEY, document TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_wave_promotion_holds (release_id TEXT NOT NULL REFERENCES trust_rollout_members(release_id),' +
      ' id TEXT NOT NULL, at TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,id));' +
      'CREATE TABLE IF NOT EXISTS trust_wave_dispatch_holds (release_id TEXT NOT NULL, operation_id TEXT NOT NULL,' +
      ' criterion TEXT NOT NULL, proof_target TEXT NOT NULL, at TEXT NOT NULL, document TEXT NOT NULL,' +
      ' PRIMARY KEY(release_id, operation_id, criterion, proof_target),' +
      ' FOREIGN KEY(release_id) REFERENCES trust_rollout_members(release_id));' +
      'CREATE TABLE IF NOT EXISTS trust_rollout_completion_holds (rollout_id TEXT NOT NULL REFERENCES trust_rollouts(id),' +
      ' id TEXT NOT NULL, at TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(rollout_id,id));'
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
      ...['consumerTargets', 'waveConsumerTargets', 'waveRetiredCaControls', 'emergency', 'requireConsumerOutcomes', 'requireLatestTransition']
        .filter(field => Object.hasOwn(input, field))]);
    assert.match(input.policy, sha256);
    if (input.retiredIdentity !== null) assert.match(input.retiredIdentity, sha256);
    const start = Date.parse(input.since);
    assert.ok(Number.isFinite(start) && new Date(start).toISOString() === input.since && start <= now, 'Invalid rehearsal start time');
    assert.ok(Array.isArray(input.waves) && input.waves.length > 0 && input.waves.length <= 20 &&
      input.waves.every(id => releaseId.test(id)) && new Set(input.waves).size === input.waves.length, 'Provide distinct release IDs in wave order');
    const { requireConsumerOutcomes, waveRetiredCaControls } = input;
    assert.ok(requireConsumerOutcomes === undefined || requireConsumerOutcomes === true, 'Consumer outcomes must be explicitly required');
    assert.ok(waveRetiredCaControls === undefined || (waveRetiredCaControls && typeof waveRetiredCaControls === 'object' &&
      !Array.isArray(waveRetiredCaControls) && input.retiredIdentity !== null), 'CA retirement controls require per-wave approvals and a retired CA');
    const { requireLatestTransition } = input;
    assert.ok(requireLatestTransition === undefined || (requireLatestTransition === true && input.emergency === undefined),
      'Latest transition gates require a planned rollout');
    const scopedWaves = (input.waves.length > 1 || requireConsumerOutcomes || waveRetiredCaControls || requireLatestTransition) &&
      input.emergency === undefined;
    assert.ok(input.waveConsumerTargets === undefined || (input.waves.length > 1 && scopedWaves && input.consumerTargets === undefined),
      'Choose per-target replacement digests for a planned multi-target rollout');
    return this.trust.transaction(() => {
      const workflow = this.trust.workflow(target, workflowId);
      assert.equal(workflow.version, input.version, 'Workflow changed; review the required paths');
      let targets = null;
      if (input.emergency !== undefined) {
        assert.ok(Array.isArray(input.emergency) && input.emergency.length === input.waves.length && input.waves.length >= 2,
          'An emergency rotation requires ordered evidence for at least two release targets');
        assert.equal(input.consumerTargets, undefined, 'Set replacement digests separately on each emergency wave');
      } else if (input.waveConsumerTargets === undefined && workflow.consumers?.length &&
          (input.retiredIdentity !== null || input.consumerTargets !== undefined)) {
        targets = consumerTargets(input.consumerTargets, workflow.consumers);
        assert.ok(Object.values(targets).every(digest => digest !== input.retiredIdentity), 'A replacement cannot be the retired identity');
      } else assert.equal(input.consumerTargets, undefined, 'Enroll consumers before setting replacement digests');
      const hashOfScope = this.trust.scope(target).selected.targetSha256;
      const id = hash({ scope: hashOfScope, workflowId, ...input });
      const prior = this.db.prepare('SELECT document FROM trust_rollouts WHERE id=?').get(id);
      if (prior) return this.read(id, principal);
      const waves = input.waves.map((id, index) => {
        const history = this.store.read(id, principal.targets);
        assert.ok(history, 'Release not available to this operator');
        assert.equal(history.state.status, 'approved', 'Waves must reference independently approved releases');
        if (index === 0) assert.equal(history.state.target, target, 'Start the rollout in its coordinating workflow target');
        let rotation;
        let workflowBinding;
        if (input.emergency) {
          const config = input.emergency[index];
          const enrolled = this.trust.workflow(history.state.target, workflowId);
          requireShape(config, ['version', 'policy', 'retiredIdentity', 'consumerTargets']);
          assert.equal(config.version, enrolled.version, 'An emergency wave must pin the current workflow revision in its own target');
          assert.match(config.policy, sha256);
          assert.match(config.retiredIdentity, sha256, 'Specify the retired identity for each wave');
          consumerTargets(config.consumerTargets, enrolled.consumers ?? []);
          assert.ok(Object.values(config.consumerTargets).every(digest => digest !== config.retiredIdentity), 'A replacement cannot be the retired identity');
          const targetSha256 = this.trust.scope(history.state.target).selected.targetSha256;
          assert.equal(history.state.targetSha256, targetSha256, 'Wave release is for a superseded target scope');
          rotation = { ...config, targetSha256 };
          if (index === 0) {
            assert.equal(history.state.target, target, 'Start the emergency order in the coordinating workflow target');
            assert.equal(config.policy, input.policy);
            assert.equal(config.retiredIdentity, input.retiredIdentity);
          }
        }
        if (scopedWaves) {
          const enrolled = this.trust.workflow(history.state.target, workflowId);
          const targetSha256 = this.trust.scope(history.state.target).selected.targetSha256;
          assert.equal(history.state.targetSha256, targetSha256, 'Wave release is for a superseded target scope');
          const configured = input.waveConsumerTargets === undefined ? targets ?? undefined : input.waveConsumerTargets?.[history.state.target];
          const rules = enrolled.consumers ?? [];
          const needsReplacements = configured !== undefined || (input.retiredIdentity !== null && rules.length > 0);
          const replacements = needsReplacements ? consumerTargets(configured, rules) : {};
          assert.ok(Object.values(replacements).every(digest => digest !== input.retiredIdentity), 'A replacement cannot be the retired identity');
          workflowBinding = { targetSha256, version: enrolled.version, policy: input.policy,
            retiredIdentity: input.retiredIdentity, consumerTargets: replacements };
        }
        const binding = rotation ?? workflowBinding;
        if (waveRetiredCaControls) {
          const retiredCaControls = waveRetiredCaControls[history.state.target];
          const controls = validateRetiredCaControls(retiredCaControls, binding.retiredIdentity);
          const enrolled = this.trust.workflow(history.state.target, workflowId);
          const pairs = enrolled.paths.flatMap(path => (enrolled.vantages?.[path.id] ?? [null]).map(observer =>
            JSON.stringify([path.id, observer?.id ?? null])));
          assert.ok(controls.size === pairs.length && pairs.every(pair => controls.has(pair)),
            'Approve CA retirement controls for every required path and observer in ' + history.state.target);
          binding.retiredCaControls = retiredCaControls;
        }
        if (requireConsumerOutcomes) {
          const enrolled = this.trust.workflow(history.state.target, workflowId);
          assert.ok(Object.keys(binding.consumerTargets).length && enrolled.consumers.every(rule =>
            [rule.issuer, rule.distribution, rule.runtime].every(Boolean) && enrolled.outcomes?.[rule.path]?.provenance === 'application'),
          'Every target needs enrolled replacement consumers with signed application outcomes on their paths');
        }
        this.#checkArtifactWave(history.state, binding ? history.state.target : target, workflowId, binding?.version ?? input.version);
        return { id, target: history.state.target, proposalSha256: history.state.proposalSha256,
          candidateGit: history.state.proposal.candidateGit, ...(rotation && { rotation }), ...(workflowBinding && { workflowBinding }) };
      });
      assert.equal(new Set(waves.map(wave => wave.target)).size, waves.length, 'Use one release per enrolled target');
      if (input.waveConsumerTargets !== undefined) requireShape(input.waveConsumerTargets, waves.map(wave => wave.target));
      if (waveRetiredCaControls) requireShape(waveRetiredCaControls, waves.map(wave => wave.target));
      const plan = { id, scope: hashOfScope, target, workflowId, version: input.version,
        policy: input.policy, since: input.since, retiredIdentity: input.retiredIdentity, waves, probeReceiptTimingRequired: true,
        ...(targets && { consumerTargets: targets }),
        ...(input.emergency && { emergency: true }),
        ...(requireConsumerOutcomes && { requireConsumerOutcomes, consumerReceiptTimingRequired: true }),
        ...(requireLatestTransition && { requireLatestTransition, transitionApprovals: {} }),
        ...((scopedWaves || input.emergency) && { dispatchEvidence: true, dispatchApprovalRequired: true }),
        createdAt: new Date(now).toISOString(), actor: principal.id };
      this.db.prepare('INSERT INTO trust_rollouts VALUES (?,?,?)').run(id, hashOfScope, JSON.stringify(plan));
      const bind = this.db.prepare('INSERT OR IGNORE INTO trust_rollout_members VALUES (?,?,?)');
      waves.forEach((wave, index) => assert.equal(bind.run(wave.id, id, index).changes, 1, 'Release already belongs to a rollout'));
      return this.read(id, principal);
    });
  }

  read(id, principal) {
    assert.match(id, sha256);
    const plan = parsed(this.db.prepare('SELECT document FROM trust_rollouts WHERE id=?').get(id));
    assert.ok(plan && (!principal || [plan.target, ...plan.waves.map(wave => wave.target)]
      .every(target => principal.targets.includes(target))), 'Unknown trust rollout');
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
      const replacement = this.store.read(input.replacement, [previous.state.target]);
      assert.ok(replacement && replacement.state.target === previous.state.target && replacement.state.status === 'approved',
        'Use a new independently approved release for the same target');
      const rotation = plan.waves[position].rotation;
      const workflowBinding = plan.waves[position].workflowBinding;
      const binding = rotation ?? workflowBinding;
      if (binding) assert.equal(replacement.state.targetSha256, binding.targetSha256, 'Replacement belongs to a different target scope');
      this.#checkArtifactWave(replacement.state, binding ? replacement.state.target : plan.target, plan.workflowId, binding?.version ?? plan.version);
      assert.ok(this.db.prepare('INSERT OR IGNORE INTO trust_rollout_members VALUES (?,?,?)')
        .run(input.replacement, id, position).changes, 'Replacement already belongs to a rollout');
      const wave = plan.waves[position];
      plan.recoveries ??= [];
      plan.recoveries.push({ ...wave, position, replacement: input.replacement, status: previous.state.status,
        recoveredAt: previous.timeline.at(-1).at, replacedAt: new Date(now).toISOString(), actor: principal.id });
      plan.waves[position] = { id: input.replacement, target: replacement.state.target,
        proposalSha256: replacement.state.proposalSha256, candidateGit: replacement.state.proposal.candidateGit,
        ...(rotation && { rotation }), ...(workflowBinding && { workflowBinding }) };
      this.db.prepare('UPDATE trust_rollouts SET document=? WHERE id=?').run(JSON.stringify(plan), id);
      return this.view(plan, false, now);
    });
  }

  workflow(plan, now) {
    assert.equal(this.trust.scope(plan.target).selected.targetSha256, plan.scope, 'Workflow enrollment changed since rollout was planned');
    const workflow = this.trust.workflow(plan.target, plan.workflowId);
    assert.equal(workflow.version, plan.version, 'Workflow changed since rollout was planned');
    assert.equal(this.trust.newPaths(plan.target, workflow, now).length, 0, 'Review newly discovered paths before advancing the rollout');
    assert.ok(!this.trust.topology?.hasHiddenRequiredPath(plan.target, workflow), 'Review the hidden required path before advancing the rollout');
    return workflow;
  }

  authorizeTransition(id, principal, input, now = Date.now()) {
    requireShape(input, ['target', 'approval']);
    return this.trust.transaction(() => {
      const plan = this.read(id, principal);
      assert.ok(plan.requireLatestTransition && !this.db.prepare('SELECT 1 FROM trust_rollout_completions WHERE id=?').get(id),
        'Transition approval requires an active planned rollout with the latest transition gate');
      assert.ok(principal.role === 'approver' && principal.id !== plan.actor, 'Independent approver access is required');
      const wave = plan.waves.find(wave => wave.target === input.target);
      assert.ok(wave, 'Choose a wave in this rollout');
      const history = this.store.read(wave.id);
      assert.equal(history.state.status, 'verified', 'Verify the wave deployment before enrolling its transition approval');
      const scope = this.trust.scope(wave.target);
      const { signer } = openTransitionApproval(input.approval, scope);
      assert.equal(signer, principal.approvalKeyId, 'Transition evidence was signed by a different approver');
      const workflow = this.workflow({ ...plan, target: wave.target, scope: wave.workflowBinding.targetSha256,
        version: wave.workflowBinding.version }, now);
      assert.equal(workflow.policy, wave.workflowBinding.policy, 'Enable the approved candidate policy before enrolling its transition');
      const at = new Date(now).toISOString();
      const since = [history.timeline.at(-1).at, workflow.monitoringSince].sort().at(-1);
      const entry = { actor: principal.id, receivedAt: at, document: input.approval };
      assert.ok(rolloutTransitionWindow(entry, { workflow: workflow.id, version: workflow.version, policy: workflow.policy,
        monitoringSince: workflow.monitoringSince, since, at }, scope),
      'Approve a transition window in the current post-deployment monitoring session');
      plan.transitionApprovals[wave.target] = entry;
      this.db.prepare('UPDATE trust_rollouts SET document=? WHERE id=?').run(JSON.stringify(plan), id);
      return this.view(plan, false, now);
    });
  }

  #waveProof(plan, wave, lane, since, now, includeEvidence) {
    const { target } = wave;
    const binding = wave.rotation ?? wave.workflowBinding ?? { targetSha256: plan.scope, version: plan.version, policy: plan.policy,
      consumerTargets: plan.consumerTargets ?? {} };
    const scope = this.trust.scope(target);
    const workflow = this.workflow({ ...plan, target, scope: binding.targetSha256, version: binding.version }, now);
    if (lane === 'live') {
      assert.equal(workflow.policy, binding.policy, 'Rollout held: enable the candidate live policy in ' + target);
      if (workflow.monitoringSince > since) since = workflow.monitoringSince;
    }
    const evidence = { ...this.trust.evaluate(target, workflow, binding.policy, now, since, lane), probeReceiptTimingRequired: true,
      ...(plan.requireConsumerOutcomes && { consumerReceiptTimingRequired: true }) };
    const hasConsumers = Object.keys(binding.consumerTargets).length > 0;
    const includeFirstUse = Boolean(hasConsumers && includeEvidence && (wave.rotation || wave.workflowBinding));
    const consumerProof = hasConsumers ? this.trust.consumers.assess(workflow, scope,
      binding.policy, lane, now, since, binding.consumerTargets, includeEvidence, { includeFirstUse }) : null;
    const proof = { target, targetSha256: binding.targetSha256, workflow: plan.workflowId, version: binding.version,
      policy: binding.policy, maxAgeSeconds: workflow.maxAgeSeconds, at: new Date(now).toISOString(), lane, since, evidence, consumerProof,
      ...(includeFirstUse && { firstUseOrder: 'state-time' }),
      ...(lane === 'live' && { monitoringSince: workflow.monitoringSince }) };
    const approval = lane === 'live' && plan.requireLatestTransition && Object.hasOwn(plan.transitionApprovals, target) &&
      plan.transitionApprovals[target];
    if (approval) {
      proof.transition = { approval };
      const window = rolloutTransitionWindow(approval, proof, scope);
      if (window && window.to <= proof.at) {
        const { evidence: report } = transitionReport(this.trust, target, { workflow: proof.workflow, policy: proof.policy, lane,
          purpose: window.criteria.purpose, from: window.from, to: window.to, selections: window.selections, includeReceipts: true }, now);
        Object.assign(proof.transition, { report, health: this.trust.healthReport(target, proof.workflow, now) });
      }
    }
    return proof;
  }

  #transitionBlocker(plan, proof) {
    return plan.requireLatestTransition ? rolloutTransitionBlocker(proof, this.trust.scope(proof.target), plan.actor) : null;
  }

  #consumerOutcomeBlocker(plan, proof) {
    if (!plan.requireConsumerOutcomes) return null;
    const reason = consumerOutcomeBlocker(proof, this.trust.scope(proof.target));
    return reason && proof.target + ' · ' + reason;
  }

  #assertConsumerOutcomes(plan, proof) {
    const reason = this.#consumerOutcomeBlocker(plan, proof);
    if (reason) {
      const error = new assert.AssertionError({ message: 'Rollout held: ' + reason });
      error.consumerOutcomeProof = proof;
      throw error;
    }
  }

  #rotationGate(plan, position, now, capture) {
    const at = new Date(now).toISOString();
    const scope = this.trust.scope(plan.target);
    const order = orderRequest(plan);
    const approvedOrder = this.rotationApprovals.current(order, at);
    assert.ok(approvedOrder, 'Rollout held: an independent, current emergency order approval is required');
    verifyRotationAuthorization(approvedOrder, order, scope, at);
    return { approvedOrder, ...this.#destinationGate(plan, position, now, capture) };
  }

  #destinationGate(plan, position, now, capture) {
    const wave = plan.waves[position];
    const binding = wave.rotation ?? wave.workflowBinding;
    let approvedCaControl;
    if (binding.retiredCaControls) {
      const at = new Date(now).toISOString();
      const request = caControlRequest(plan, wave);
      approvedCaControl = this.rotationApprovals.current(request, at);
      assert.ok(approvedCaControl, 'Rollout held: an independent, current CA control approval is required for ' + wave.target);
      verifyRotationAuthorization(approvedCaControl, request, this.trust.scope(plan.target), at);
    }
    const preceding = plan.waves.slice(0, position).map(wave => {
      const history = this.store.read(wave.id);
      assert.equal(history.state.status, 'verified', 'Rollout held: complete or recover the preceding wave');
      const binding = wave.rotation ?? wave.workflowBinding;
      const proof = this.#waveProof(plan, wave, 'live', history.timeline.at(-1).at, now, capture);
      assertWaveEvidence('preceding-live', proof, binding);
      this.#assertConsumerOutcomes(plan, proof);
      const transitionReason = this.#transitionBlocker(plan, proof);
      if (transitionReason) {
        const error = new assert.AssertionError({ message: transitionReason });
        error.transitionProof = proof;
        throw error;
      }
      return proof;
    });
    const since = (plan.recoveries ?? []).filter(item => item.position === position)
      .reduce((latest, item) => item.recoveredAt > latest ? item.recoveredAt : latest, plan.since);
    const shadow = this.#waveProof(plan, wave, 'rehearsal', since, now, capture);
    assertWaveEvidence('shadow-paths', shadow, binding);
    this.#assertConsumerOutcomes(plan, shadow);
    assertWaveEvidence('shadow-retirement', shadow, binding);
    const workflow = this.trust.workflow(wave.target, plan.workflowId);
    let baseline = null;
    if (workflow.policy && workflow.policy !== shadow.policy) {
      const evidence = { ...this.trust.evaluate(wave.target, workflow, workflow.policy, now, workflow.monitoringSince),
        probeReceiptTimingRequired: true };
      baseline = { ...shadow, lane: 'live', policy: workflow.policy, since: workflow.monitoringSince,
        monitoringSince: workflow.monitoringSince, evidence, consumerProof: null };
      delete baseline.firstUseOrder;
      assertWaveEvidence('baseline-live', baseline, binding);
    }
    return { shadow, preceding, baseline, ...(approvedCaControl && { approvedCaControl }) };
  }

  rotationRequest(id, principal, type, now = Date.now()) {
    const plan = this.read(id, principal);
    const position = plan.waves.findIndex(wave => this.store.read(wave.id).state.status !== 'verified');
    assert.ok(position >= 0, 'All waves have been deployed');
    if (type === 'ca-control') {
      const wave = plan.waves[position];
      const release = this.store.read(wave.id).state;
      assert.ok(release.status === 'approved' || (release.status === 'deploying' && release.intent?.direction === 'promotion' &&
        !this.db.prepare('SELECT 1 FROM trust_wave_dispatches WHERE release_id=?').get(wave.id)),
      'Approve the CA control for the next wave before dispatch');
      return caControlRequest(plan, wave);
    }
    assert.ok(plan.emergency, 'This is a standard rollout');
    if (type === 'order') return orderRequest(plan);
    assert.equal(type, 'exception', 'Choose the emergency request type');
    assert.equal(this.store.read(plan.waves[position].id).state.status, 'approved', 'Only the next approved wave can have an exception');
    const { shadow } = this.#rotationGate(plan, position, now, false);
    return exceptionRequest(plan, plan.waves[position], shadow.consumerProof);
  }

  authorizeRotation(id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const plan = this.read(id, principal);
      assert.ok(principal.role === 'approver' && principal.id !== plan.actor, 'Independent approver access is required');
      const scope = this.trust.scope(plan.target);
      const { payload, signer } = openSignedEnvelope(document, 'trust-rotation-authorization', scope.trust.approvalKeys);
      assert.equal(signer, principal.approvalKeyId, 'Rotation authorization was signed by a different approver');
      const request = this.rotationRequest(id, principal, payload.request.type, now);
      const at = new Date(now).toISOString();
      const record = { actor: principal.id, receivedAt: at, document };
      const projected = verifyRotationAuthorization(record, request, scope, at);
      this.rotationApprovals.save(record, request, projected.expiresAt);
      return this.view(plan, false, now);
    });
  }

  withdraw(id, principal, input, idempotency, now = Date.now()) {
    requireShape(input, ['release', 'operationId']);
    const plan = this.read(id, principal);
    const wave = plan.waves.find(wave => wave.id === input.release) ??
      plan.recoveries?.find(wave => wave.id === input.release);
    assert.ok(wave, 'Choose a wave in this rollout');
    this.store.append({ id: wave.id, target: wave.target, actor: principal.id, action: 'withdraw',
      data: { operationId: input.operationId }, idempotency, now });
    return this.view(this.read(id, principal), false, now);
  }

  assertWithdrawal(release) {
    const membership = this.db.prepare('SELECT rollout_id,position FROM trust_rollout_members WHERE release_id=?').get(release.releaseId);
    assert.ok(membership, 'Queued withdrawal requires dispatch tracking');
    const plan = this.read(membership.rollout_id);
    assert.ok(plan.dispatchEvidence && plan.waves[membership.position]?.id === release.releaseId,
      'Queued withdrawal requires a current wave with dispatch tracking');
    assert.ok(!this.db.prepare('SELECT 1 FROM trust_wave_dispatches WHERE release_id=?').get(release.releaseId),
      'Dispatch has already been admitted. Reconcile the recorded deployment instead.');
  }

  recordDispatchHold(release, now, error) {
    if (release.intent?.direction !== 'promotion') return false;
    return this.#recordWaveHold(release, now, error);
  }

  recordPromotionHold(release, now, error, attempt) {
    return this.#recordWaveHold(release, now, error, attempt);
  }

  #recordWaveHold(release, now, error, attempt) {
    if (error.code !== 'ERR_ASSERTION') return false;
    const failure = error.waveEvidenceHold ??
      (error.consumerOutcomeProof && { criterion: 'consumer-outcome', proof: error.consumerOutcomeProof }) ??
      (error.transitionProof && { criterion: 'latest-transition', proof: error.transitionProof });
    if (!failure) return false;
    const membership = this.db.prepare('SELECT rollout_id,position FROM trust_rollout_members WHERE release_id=?').get(release.releaseId);
    if (!membership) return false;
    const plan = this.read(membership.rollout_id);
    const wave = plan.waves[membership.position];
    if (wave.id !== release.releaseId || !plan.dispatchEvidence) return false;

    const { criterion, proof } = failure;
    const at = new Date(now).toISOString();
    if (attempt && at < plan.createdAt) return false;
    const operationId = release.intent?.operationId;
    const entry = { schemaVersion: 1, kind: attempt ? 'trust-wave-promotion-hold' : 'trust-wave-dispatch-hold',
      at, rollout: plan.id, release: wave.id, proposalSha256: wave.proposalSha256, position: membership.position,
      ...(attempt ?? { operationId }), criterion, reason: error.message.split('\n')[0], proof };
    const document = seal(entry, this.trust.scope(plan.target).privateKey);
    if (attempt) {
      this.db.prepare('INSERT INTO trust_wave_promotion_holds VALUES (?,?,?,?) ON CONFLICT DO NOTHING')
        .run(wave.id, hash(entry), at, JSON.stringify(document));
      return true;
    }
    this.db.prepare('INSERT INTO trust_wave_dispatch_holds VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING')
      .run(wave.id, operationId, criterion, proof.target, at, JSON.stringify(document));
    return true;
  }

  assertPromotion(release, now, record = false, retainProof = false) {
    const membership = this.db.prepare('SELECT rollout_id,position FROM trust_rollout_members WHERE release_id=?').get(release.releaseId);
    if (!membership) return;
    const plan = this.read(membership.rollout_id);
    const wave = plan.waves[membership.position];
    assert.equal(release.releaseId, wave.id, 'Release was superseded in the rollout');
    assert.equal(release.proposalSha256, wave.proposalSha256, 'Rollout proposal revision changed');
    const promotion = record === true;
    const dispatch = record === 'dispatch' && plan.dispatchEvidence === true;
    const capture = promotion || dispatch || retainProof;
    if (dispatch) {
      const current = this.store.read(wave.id);
      assert.ok(current.state.status === 'deploying' && current.state.intent?.operationId === release.intent?.operationId,
        'The queued promotion changed before dispatch');
      validateApproval(current.state, current.state.approval, current.scope, now);
    }
    const save = gate => {
      if (!promotion && !dispatch) return;
      const decision = seal({ schemaVersion: 1, kind: dispatch ? 'trust-wave-dispatch' : 'trust-wave-decision',
        at: new Date(now).toISOString(), rollout: plan.id, release: wave.id, proposalSha256: wave.proposalSha256,
        position: membership.position, ...(dispatch && { operationId: release.intent.operationId }),
        ...(plan.requireConsumerOutcomes && { requireConsumerOutcomes: true }),
        ...(plan.consumerReceiptTimingRequired && { consumerReceiptTimingRequired: true }),
        ...(plan.requireLatestTransition && { requireLatestTransition: true }), ...gate },
      this.trust.scope(plan.target).privateKey);
      if (dispatch) {
        this.db.prepare('INSERT INTO trust_wave_dispatches VALUES (?,?) ON CONFLICT(release_id) DO UPDATE SET document=excluded.document')
          .run(wave.id, JSON.stringify(decision));
      } else {
        this.db.prepare('INSERT INTO trust_wave_decisions VALUES (?,?)').run(wave.id, JSON.stringify(decision));
      }
    };
    if (wave.workflowBinding) {
      assert.equal(release.targetSha256, wave.workflowBinding.targetSha256, 'Wave release belongs to another target scope');
      const gate = this.#destinationGate(plan, membership.position, now, capture);
      assertWaveEvidence('shadow-consumers', gate.shadow, wave.workflowBinding);
      save(gate);
      return;
    }
    if (plan.emergency) {
      assert.equal(release.targetSha256, wave.rotation.targetSha256, 'Wave release belongs to another target scope');
      const gate = this.#rotationGate(plan, membership.position, now, capture);
      const at = new Date(now).toISOString();
      const scope = this.trust.scope(plan.target);
      let exception = null;
      if (rotationExposures(gate.shadow.consumerProof).length) {
        const request = exceptionRequest(plan, wave, gate.shadow.consumerProof);
        exception = this.rotationApprovals.current(request, at);
        if (!promotion && release.intent) {
          const row = this.db.prepare('SELECT document FROM trust_wave_decisions WHERE release_id=?').get(wave.id);
          assert.ok(row, 'Original emergency wave approval is missing');
          exception = openSignedEnvelope(JSON.parse(row.document), 'trust-wave-decision', [scope.coordinator]).payload.exception;
        }
        assert.ok(exception, 'Rollout held: ' + request.exposures.map(item => item.consumer + ' · ' + item.status.replaceAll('-', ' ')).join(', '));
        verifyRotationAuthorization(exception, request, scope, at);
      }
      save({ ...gate, exception });
      return;
    }
    assert.equal(plan.waves.length, 1, 'Rollout held: plan independently approved releases with current enrollment for each target');
    const workflow = this.workflow(plan, now);
    const since = (plan.recoveries ?? []).reduce((latest, item) => item.recoveredAt > latest ? item.recoveredAt : latest, plan.since);
    const lane = 'rehearsal';
    const evidence = { ...this.trust.evaluate(plan.target, workflow, plan.policy, now, since, lane), probeReceiptTimingRequired: true };
    assert.equal(evidence.state, 'healthy', 'Rollout held: fresh passing workflow evidence is required for each path');
    const receiptHold = rolloutProbeReceiptHoldReason(plan.target, evidence);
    assert.ok(!receiptHold, receiptHold);
    assert.ok(plan.retiredIdentity === null || !evidence.paths.some(item => pathChecks(item).some(check =>
      check.retirement?.identitySha256 === plan.retiredIdentity && check.retirement.anchorControl)),
    'Rollout held: typed CA retirement requires approved controls in a scoped wave');
    if (workflow.policy && workflow.policy !== plan.policy) {
      const health = { ...this.trust.evaluate(plan.target, workflow, workflow.policy, now, workflow.monitoringSince),
        probeReceiptTimingRequired: true };
      assert.equal(health.state, 'healthy', 'Rollout held: the live workflow is unhealthy or unverified');
      const baselineReceiptHold = rolloutProbeReceiptHoldReason(plan.target, health);
      assert.ok(!baselineReceiptHold, baselineReceiptHold);
    }
    const proof = plan.consumerTargets ? this.trust.consumers.assess(workflow, this.trust.scope(plan.target),
      plan.policy, lane, now, since, plan.consumerTargets, promotion) : null;
    const blockedConsumer = proof?.find(row => row.status !== 'ready');
    assert.ok(!blockedConsumer, blockedConsumer && 'Rollout held: ' + blockedConsumer.rule.id + ' · ' + blockedConsumer.status.replaceAll('-', ' '));
    if (promotion) {
      const decision = seal({ schemaVersion: 1, kind: 'trust-wave-decision', rollout: plan.id, release: wave.id,
        workflow: plan.workflowId, version: plan.version, policy: plan.policy, targetSha256: plan.scope, lane, since,
        maxAgeSeconds: workflow.maxAgeSeconds, proposalSha256: wave.proposalSha256, position: membership.position,
        at: new Date(now).toISOString(), paths: evidence.paths, probeReceiptTimingRequired: true, probeReceiptCutoff: true,
        ...(evidence.requiredLocations && { requiredLocations: evidence.requiredLocations }),
        ...(evidence.requiredOutcomes && { requiredOutcomes: evidence.requiredOutcomes }),
        ...(evidence.requiredDecisions && { requiredDecisions: evidence.requiredDecisions }),
        ...(proof && { consumerProof: proof }) }, this.trust.scope(plan.target).privateKey);
      this.db.prepare('INSERT INTO trust_wave_decisions (release_id,document) VALUES (?,?)').run(wave.id, JSON.stringify(decision));
    }
  }

  view(plan, includeEvidence = false, now = Date.now()) {
    const histories = plan.waves.map(wave => this.store.read(wave.id));
    const dispatch = id => parsed(this.db.prepare('SELECT document FROM trust_wave_dispatches WHERE release_id=?').get(id));
    const dispatches = plan.dispatchEvidence ? plan.waves.map(wave => dispatch(wave.id)) : null;
    const waves = plan.waves.map((wave, index) => ({ ...wave, status: histories[index].state.status }));
    const next = histories.findIndex(history => history.state.status !== 'verified');
    const completed = this.db.prepare('SELECT at,retired FROM trust_rollout_completions WHERE id=?').get(plan.id);
    if (completed && !includeEvidence) return { ...plan, waves, status: 'complete', completedAt: completed.at,
      blockedReason: null, retired: Boolean(completed.retired), ...(plan.emergency && { usedExceptions: this.#usedExceptions(plan) }) };
    let blockedReason = null;
    const pendingDispatch = next !== -1 && dispatches && !dispatches[next] &&
      waves[next].status === 'deploying' && histories[next].state.intent?.direction === 'promotion';
    let consumerOutcomeHold;
    let waveEvidenceHold;
    let transitionHold;
    if (next !== -1 && (waves[next].status === 'approved' || pendingDispatch)) {
      try {
        const { state, scope } = histories[next];
        if (pendingDispatch) validateApproval(state, state.approval, scope, now);
        this.assertPromotion(state, now, false, includeEvidence);
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
        blockedReason = error.message.split('\n')[0];
        if (includeEvidence && error.consumerOutcomeProof) consumerOutcomeHold = {
          release: waves[next].id, proof: error.consumerOutcomeProof,
        };
        if (includeEvidence && error.waveEvidenceHold) waveEvidenceHold = { release: waves[next].id, ...error.waveEvidenceHold };
        if (includeEvidence && error.transitionProof) transitionHold = { release: waves[next].id, proof: error.transitionProof };
      }
    }
    const last = histories.at(-1).timeline.at(-1);
    let evidence = null;
    let maxAgeSeconds = null;
    let monitoringSince;
    let consumerReadiness = null;
    let rotationLive = null;
    let waveLive = null;
    let retired = false;
    let status = blockedReason ? 'held' : next === -1 ? 'awaiting-final-evidence' : waves[next].status;
    if (next === -1) {
      try {
        assert.ok(!dispatches || dispatches.every(Boolean), 'Signed dispatch evidence is missing for a verified wave');
        if (plan.emergency) {
          rotationLive = plan.waves.map((wave, index) => this.#waveProof(plan, wave, 'live', histories[index].timeline.at(-1).at, now, includeEvidence));
          const blockedOutcome = plan.requireConsumerOutcomes && completionConsumerOutcomeHold(rotationLive, target => this.trust.scope(target));
          retired = !blockedOutcome && rotationLive.every((proof, index) => compliantRotationLive(proof, plan.waves[index].rotation));
          if (retired) status = 'verified';
          else {
            blockedReason = blockedOutcome?.reason ?? 'Fresh replacement and retired-identity rejection are required in every wave target';
            if (blockedOutcome) status = 'held';
          }
        } else if (plan.waves[0].workflowBinding) {
          waveLive = plan.waves.map((wave, index) => this.#waveProof(plan, wave, 'live', histories[index].timeline.at(-1).at, now, includeEvidence));
          const blocked = waveLive.find((proof, index) => !compliantRotationLive(proof, plan.waves[index].workflowBinding));
          const blockedOutcome = plan.requireConsumerOutcomes && completionConsumerOutcomeHold(waveLive, target => this.trust.scope(target));
          const blockedTransition = waveLive.map(proof => this.#transitionBlocker(plan, proof)).find(Boolean);
          if (blocked || blockedOutcome || blockedTransition) {
            blockedReason = blockedOutcome?.reason ?? (blocked ? 'Fresh post-cutover evidence is required in ' + blocked.target : blockedTransition);
            if (blockedOutcome || !blocked) status = 'held';
          } else {
            retired = plan.retiredIdentity !== null;
            status = 'verified';
          }
        } else {
          assert.equal(plan.waves.length, 1, 'Rollout held: completion requires evidence from each wave target');
          ({ evidence, maxAgeSeconds, monitoringSince, consumerProof: consumerReadiness } =
            this.#waveProof(plan, plan.waves[0], 'live', last.at, now, includeEvidence));
          const ready = !consumerReadiness || consumerReadiness.every(row => row.status === 'ready');
          retired = plan.retiredIdentity !== null && ready && verifiedRetirement(evidence.paths, plan.retiredIdentity);
          if (!ready) blockedReason = 'Fresh replacement evidence is required from every enrolled consumer';
          if (ready && evidence.state === 'healthy' && (plan.retiredIdentity === null || retired)) status = 'verified';
        }
        const liveProofs = rotationLive ?? waveLive ?? (evidence ? [{ target: plan.target, evidence }] : []);
        const receiptHold = completionReceiptHold(liveProofs, target => this.trust.scope(target));
        if (receiptHold) {
          status = 'held';
          blockedReason = receiptHold.reason;
          retired = false;
        }
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
        blockedReason = error.message.split('\n')[0];
        status = 'held';
      }
    }
    if (next > 0 && (plan.emergency || (includeEvidence && plan.waves[0].workflowBinding && plan.retiredIdentity !== null))) {
      try {
        const precedingLive = plan.waves.slice(0, next).map((wave, index) =>
          this.#waveProof(plan, wave, 'live', histories[index].timeline.at(-1).at, now, includeEvidence));
        if (plan.emergency) rotationLive = precedingLive;
        else waveLive = precedingLive;
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
      }
    }
    const result = { ...plan, waves, status, blockedReason, retired, ...(monitoringSince && { monitoringSince }),
      ...(plan.requireConsumerOutcomes && { completionReceiptScan: 'all-consumers' }),
      ...(pendingDispatch && { queuedWithdrawal: { release: waves[next].id, operationId: histories[next].state.intent.operationId } }), ...(consumerReadiness && { consumerReadiness }),
      ...(rotationLive && { rotationLive }), ...(waveLive && includeEvidence && { waveLive }) };
    if (plan.emergency) {
      const at = new Date(now).toISOString();
      const approved = this.rotationApprovals.current(orderRequest(plan), at);
      result.orderApproved = Boolean(approved);
      if (includeEvidence) result.orderAuthorization = approved;
      result.usedExceptions = this.#usedExceptions(plan);
      if (next !== -1 && waves[next].status === 'approved' && approved) {
        try {
          const { shadow } = this.#rotationGate(plan, next, now, includeEvidence);
          result.shadow = shadow;
          const exposures = rotationExposures(shadow.consumerProof);
          if (exposures.length) result.exposures = exposures;
        } catch (error) {
          if (error.code !== 'ERR_ASSERTION') throw error;
        }
      }
    }
    const decision = id => {
      const row = this.db.prepare('SELECT document FROM trust_wave_decisions WHERE release_id=?').get(id);
      return row ? JSON.parse(row.document) : null;
    };
    const promotionHolds = includeEvidence && plan.dispatchEvidence ? this.db.prepare(
      'SELECT hold.document FROM trust_wave_promotion_holds hold JOIN trust_rollout_members member ON member.release_id=hold.release_id' +
      ' WHERE member.rollout_id=? AND hold.at<=? ORDER BY hold.at,hold.release_id,hold.id'
    ).all(plan.id, new Date(now).toISOString()).map(parsed) : [];
    const dispatchHolds = includeEvidence && plan.dispatchEvidence ? this.db.prepare(
      'SELECT hold.document FROM trust_wave_dispatch_holds hold JOIN trust_rollout_members member ON member.release_id=hold.release_id' +
      ' WHERE member.rollout_id=? AND hold.at<=? ORDER BY hold.at,hold.release_id,hold.criterion,hold.proof_target'
    ).all(plan.id, new Date(now).toISOString()).map(parsed) : [];
    const completionHolds = includeEvidence ? this.db.prepare(
      'SELECT document FROM trust_rollout_completion_holds WHERE rollout_id=? AND at<=? ORDER BY at,id'
    ).all(plan.id, new Date(now).toISOString()).map(parsed) : [];
    return includeEvidence ? { ...result, evidence, maxAgeSeconds, ...(consumerOutcomeHold && { consumerOutcomeHold }),
      ...(promotionHolds.length && { promotionHolds }), ...(dispatchHolds.length && { dispatchHolds }),
      ...(completionHolds.length && { completionHolds }),
      ...(waveEvidenceHold && { waveEvidenceHold }), ...(transitionHold && { transitionHold }),
      ...(dispatches && { waveDispatches: dispatches, recoveryDispatches: (plan.recoveries ?? []).map(wave => dispatch(wave.id)) }),
      promotionDecisions: plan.waves.map(wave => decision(wave.id)),
      recoveryDecisions: (plan.recoveries ?? []).map(wave => decision(wave.id)),
      releaseExports: plan.waves.map(wave => this.store.export(wave.id)),
      recoveryExports: (plan.recoveries ?? []).map(wave => this.store.export(wave.id)) } : result;
  }

  #usedExceptions(plan) {
    const scope = this.trust.scope(plan.target);
    const statement = this.db.prepare('SELECT document FROM trust_wave_decisions WHERE release_id=?');
    return [...(plan.recoveries ?? []), ...plan.waves].flatMap(wave => {
      const row = statement.get(wave.id);
      if (!row) return [];
      const { payload: decision } = openSignedEnvelope(JSON.parse(row.document), 'trust-wave-decision', [scope.coordinator]);
      if (!decision.exception) return [];
      const { actor, document } = decision.exception;
      const { payload } = openSignedEnvelope(document, 'trust-rotation-authorization', scope.trust.approvalKeys);
      return [{ release: wave.id, target: wave.target, actor, reason: payload.reason, expiresAt: payload.expiresAt, exposures: payload.request.exposures }];
    });
  }

  #exportPlan(plan, now) {
    const completed = this.db.prepare('SELECT document FROM trust_rollout_completions WHERE id=?').get(plan.id);
    if (completed) return JSON.parse(completed.document);
    const scope = this.trust.scope(plan.target);
    return seal({ schemaVersion: 1, kind: 'trust-rollout', at: new Date(now).toISOString(),
      ...this.view(plan, true, now) }, scope.privateKey);
  }

  export(id, principal, now = Date.now()) {
    return this.#exportPlan(this.read(id, principal), now);
  }

  reviewEvidence(id, principal, now = Date.now()) {
    const plan = this.read(id, principal);
    const scope = this.trust.scope(plan.target);
    const waveScopes = new Map(plan.waves.map(wave => [wave.target, this.trust.scope(wave.target)]));
    waveScopes.set(plan.target, scope);
    const evidence = this.#exportPlan(plan, now);
    const review = verifyTrustExport(evidence, 'trust-rollout', scope, waveScopes, now);
    const { payload } = openSignedEnvelope(evidence, 'trust-rollout', [scope.coordinator]);
    const live = payload.rotationLive ?? payload.waveLive ?? [];
    const consumerTiming = live.filter(proof => proof.consumerProof?.length).map(proof => ({
      target: proof.target, consumers: measureWaveConsumers(proof, payload.requireConsumerOutcomes, waveScopes.get(proof.target)),
    }));
    return { evidence, review, ...(consumerTiming.length && { consumerTiming }) };
  }

  #recordCompletionHold(plan, current, actor) {
    const hold = completionHoldForRollout(current, target => this.trust.scope(target));
    if (!hold) return;
    const wave = plan.waves.find(wave => wave.target === hold.proof.target);
    const { proof, criterion, reason } = hold;
    const waves = plan.waves.map(wave => ({ release: wave.id, sequence: this.store.read(wave.id).timeline.at(-1).sequence }));
    const entry = { schemaVersion: 1, kind: 'trust-rollout-completion-hold', rollout: plan.id, at: proof.at,
      actor, waves, release: wave.id, proposalSha256: wave.proposalSha256, criterion, reason, proof,
      ...(current.completionReceiptScan && { completionReceiptScan: current.completionReceiptScan }) };
    const document = seal(entry, this.trust.scope(plan.target).privateKey);
    this.db.prepare('INSERT OR IGNORE INTO trust_rollout_completion_holds VALUES (?,?,?,?)')
      .run(plan.id, completionHoldId(entry), entry.at, JSON.stringify(document));
  }

  complete(id, principal, now = Date.now()) {
    const result = this.trust.transaction(() => {
      const plan = this.read(id, principal);
      if (this.db.prepare('SELECT 1 FROM trust_rollout_completions WHERE id=?').get(id)) return this.view(plan, false, now);
      const current = this.view(plan, true, now);
      if (current.status !== 'verified') {
        this.#recordCompletionHold(plan, current, principal.id);
        return null;
      }
      const at = new Date(now).toISOString();
      const scope = this.trust.scope(plan.target);
      const evidence = seal({ schemaVersion: 1, kind: 'trust-rollout', at, ...current, completedBy: principal.id }, scope.privateKey);
      this.db.prepare('INSERT INTO trust_rollout_completions VALUES (?,?,?,?)')
        .run(id, JSON.stringify(evidence), at, Number(current.retired));
      return this.view(plan, false, now);
    });
    assert.ok(result, 'Fresh post-cutover and retirement evidence is required to complete the rollout');
    return result;
  }
}
