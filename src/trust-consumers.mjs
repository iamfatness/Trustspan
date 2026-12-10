import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { checkStream, hasHttpsEndpointPin, pathChecks } from './trust-vantages.mjs';
import { bundleStores, validateBundleMembers } from './trust-bundles.mjs';

const stages = ['issued', 'distributed', 'loaded', 'exercised'];
const roles = { issued: 'issuer', distributed: 'distribution', loaded: 'runtime', exercised: 'runtime' };
const stores = ['certificate-pin', 'public-key-pin', 'static-bundle', 'dynamic-source', 'unknown'];
const refreshModes = ['automatic', 'manual', 'unknown'];
const iso = time => new Date(time).toISOString();
const validTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && iso(Date.parse(value)) === value;

export function validateConsumerRules(value, paths, keys, vantages = {}, otherSigners = []) {
  assert.ok(Array.isArray(value) && value.length <= 50, 'Enroll up to fifty consumers per workflow');
  const enrolled = new Set(keys.map(evidenceKeyId));
  const pathsById = new Set(paths.map(path => path.id));
  const occupied = new Set([...otherSigners, ...Object.values(vantages).flatMap(locations => locations.map(item => item.signer))]);
  const consumers = new Set();
  const keyRoles = new Map();
  for (const rule of value) {
    requireShape(rule, ['id', 'path', 'vantage', 'store', 'refresh', 'issuer', 'distribution', 'runtime',
      ...(Object.hasOwn(rule, 'declaredDigest') ? ['declaredDigest'] : []),
      ...(Object.hasOwn(rule, 'declaredBundle') ? ['declaredBundle'] : [])]);
    assert.match(rule.id, identifier, 'Use a lowercase consumer identifier');
    assert.ok(!consumers.has(rule.id), 'Consumer identifiers must be distinct across the workflow');
    assert.ok(pathsById.has(rule.path), 'Consumer is outside required paths');
    const locations = vantages[rule.path];
    assert.ok(locations ? locations.some(location => location.id === rule.vantage) : rule.vantage === null,
      'Choose an enrolled observer location for this consumer');
    assert.ok(stores.includes(rule.store) && refreshModes.includes(rule.refresh), 'Choose the store type and refresh mode');
    if (Object.hasOwn(rule, 'declaredDigest')) assert.match(rule.declaredDigest, sha256, 'Use a SHA-256 digest for the declared consumer dependency');
    if (Object.hasOwn(rule, 'declaredBundle')) {
      assert.ok(bundleStores.includes(rule.store), 'Select a trust bundle store for CA membership');
      requireShape(rule.declaredBundle, ['digest', 'members']);
      assert.match(rule.declaredBundle.digest, sha256);
      validateBundleMembers(rule.declaredBundle.members);
      assert.ok(!rule.declaredDigest || rule.declaredDigest === rule.declaredBundle.digest,
        'The declared digest must match the uploaded bundle exactly');
    }
    consumers.add(rule.id);
    for (const role of ['issuer', 'distribution', 'runtime']) {
      const signer = rule[role];
      if (signer === null) continue;
      assert.match(signer, sha256, 'Pin the consumer evidence signing key digest');
      assert.ok(enrolled.has(signer) && !occupied.has(signer), 'Consumer evidence needs a distinct enrolled signing key');
      assert.ok(!keyRoles.has(signer) || keyRoles.get(signer) === role, 'Use different keys for issuing, distributing, and runtime evidence');
      keyRoles.set(signer, role);
    }
  }
  return [...value].sort((a, b) => a.id.localeCompare(b.id));
}

export function currentConsumerStage(row, stage, context) {
  const event = row.stages[stage].event;
  if (!event || !['loaded', 'exercised'].includes(stage)) return false;
  const at = Date.parse(context.at);
  const age = context.maxAgeSeconds * 1000;
  if (event.observedAt < context.since || Date.parse(event.observedAt) + age <= at) return false;
  return stage === 'loaded' || (event.stateAt >= context.since && Date.parse(event.stateAt) + age > at);
}

export function consumerOutcome(row, health, context, scope, { requireReceiptTiming = health.consumerReceiptTimingRequired === true } = {}) {
  const { loaded, exercised } = row.stages;
  const { path, vantage, issuer, distribution, runtime } = row.rule;
  const unverified = reason => ({ status: 'unverified', reason });
  if (!['loaded', 'exercised'].every(stage => currentConsumerStage(row, stage, context))) {
    return unverified('The replacement load and use evidence is stale at workflow verification');
  }
  const { operationSha256 } = exercised.event;
  if (!operationSha256) return unverified('The replacement use receipt requires a signed operation reference');
  const required = health.paths.find(item => item.path.id === path);
  const check = required && pathChecks(required).find(item => (item.vantage ?? null) === vantage);
  const { outcome } = check ?? {};
  if (check?.operationSha256 !== operationSha256) return unverified('The signed workflow check refers to a different operation');
  if (check.observedAt < loaded.event.stateAt) return unverified('The signed workflow check predates the replacement load');
  if (row.rule.store === 'certificate-pin' && hasHttpsEndpointPin(check.endpoint) && check.identitySha256 !== exercised.event.digest) {
    return unverified('The signed HTTPS check served a different certificate from the exercised pin');
  }
  if (row.rule.store === 'public-key-pin' && hasHttpsEndpointPin(check.endpoint)) {
    const peerKey = check.transport?.publicKeySha256;
    if (!peerKey) return unverified('The signed HTTPS check did not record the peer public key');
    if (peerKey !== exercised.event.digest) return unverified('The signed HTTPS check served a different public key from the exercised pin');
  }
  if (!check.evidence || check.trust !== 'accepted' || !(check.expiresAt > context.at) || outcome?.provenance !== 'application' ||
      !outcome.evidence || !(outcome.expiresAt > context.at) || outcome.observedAt < loaded.event.stateAt ||
      !['passed', 'failed'].includes(outcome.status) || (outcome.status === 'passed' && check.status !== 'healthy')) {
    return unverified('The same operation requires a fresh passing signed application outcome under the replacement');
  }
  const probeReceivedAt = check.probeReceivedAt ?? null;
  const applicationReceivedAt = outcome.receivedAt ?? null;
  if (requireReceiptTiming) {
    const hold = (code, reason) => ({ ...unverified(reason),
      receiptHold: { code, operationSha256, probeReceivedAt, applicationReceivedAt } });
    const cutoff = health.at ?? context.at;
    const inWindow = time => validTime(time) && time >= loaded.event.stateAt && time >= context.since && time <= cutoff;
    if (!probeReceivedAt) return hold('probe-receipt-time-unknown', 'The signed workflow probe receipt time is unknown');
    if (!inWindow(probeReceivedAt)) return hold('probe-receipt-outside-window', 'The workflow probe receipt falls outside the replacement verification window');
    if (!inWindow(applicationReceivedAt)) return hold('application-receipt-outside-window',
      'The application outcome receipt falls outside the replacement verification window');
    if (check.decisions?.some(decision => decision.evidence && !inWindow(decision.receivedAt))) {
      return hold('verifier-receipt-outside-window', 'A verifier decision receipt falls outside the replacement verification window');
    }
  }
  const { signer: probeSigner } = openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys);
  const { signer: outcomeSigner } = openSignedEnvelope(outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
  const consumerSigners = [issuer, distribution, runtime];
  if (consumerSigners.includes(probeSigner) || consumerSigners.includes(outcomeSigner)) {
    return unverified('Application and probe evidence require signers separate from the enrolled consumer evidence keys');
  }
  const proof = { operationSha256, assertion: outcome.assertion, observedAt: outcome.observedAt,
    ...(requireReceiptTiming && { probeReceivedAt, applicationReceivedAt }),
    probeSha256: hash(check.evidence), outcomeSha256: hash(outcome.evidence), ...(exercised.evidence && { useSha256: hash(exercised.evidence) }) };
  return { status: outcome.status, proof,
    ...(outcome.status === 'failed' && { reason: 'The signed application outcome failed under the replacement' }) };
}

export function consumerStageIntervals({ issuedAt, distributedAt, loadedAt, exercisedAt }) {
  const elapsed = (start, end) => start && end && start <= end ? Date.parse(end) - Date.parse(start) : null;
  return {
    distributionMs: elapsed(issuedAt, distributedAt),
    reloadMs: elapsed(distributedAt, loadedAt),
    firstUseMs: elapsed(loadedAt, exercisedAt),
  };
}

function firstUseInLoad(row, event, since) {
  const { loaded, exercised } = row.stages;
  return loaded.status === 'observed' && exercised.status === 'observed' && event?.digest === loaded.event.digest &&
    event.stateAt >= loaded.event.stateAt && event.stateAt >= since && event.observedAt <= exercised.event.observedAt;
}

export function reviewCurrentConsumer(row, health, context, scope) {
  const observedAt = stage => row.stages[stage].status === 'observed' ? row.stages[stage].event.stateAt : null;
  const timing = consumerStageIntervals({
    issuedAt: observedAt('issued'), distributedAt: observedAt('distributed'),
    loadedAt: observedAt('loaded'),
    exercisedAt: Object.hasOwn(row, 'firstUse') ? row.firstUse?.event.stateAt : observedAt('exercised'),
  });
  if (!health.requiredOutcomes?.[row.rule.path]) return { timing };
  const applicationOutcome = row.status === 'ready' ?
    consumerOutcome(row, health, context, scope, { requireReceiptTiming: true }) :
    { status: 'unverified', reason: 'Awaiting current issuance, distribution, load, and use evidence' };
  return { timing, applicationOutcome };
}

export function consumerOutcomeBlocker(proof, scope, { receiptOnly = false, scanAllConsumers = true } = {}) {
  for (const row of proof.consumerProof ?? []) {
    if (row.status !== 'ready') continue;
    const outcome = consumerOutcome(row, proof.evidence, proof, scope);
    if (outcome.status === 'passed') continue;
    if (receiptOnly && !outcome.receiptHold) {
      if (!scanAllConsumers) return null;
      continue;
    }
    return row.rule.id + ' · ' + outcome.reason;
  }
  return null;
}

export function consumerAssociation(row, digest, context, kind = 'consumer-digest') {
  const { rule } = row;
  const direct = kind === (rule.store === 'certificate-pin' ? 'certificate' : 'consumer-digest');
  const declaredMember = kind === 'certificate' && rule.declaredBundle?.members.includes(digest);
  const declared = direct && (rule.declaredDigest === digest || rule.declaredBundle?.digest === digest) || Boolean(declaredMember);
  const bundles = new Set(declaredMember ? [rule.declaredBundle.digest] : []);
  const matching = stages.flatMap(stage => {
    const { event, status } = row.stages[stage];
    const member = kind === 'certificate' && event?.bundleMembers?.includes(digest);
    if (member) bundles.add(event.digest);
    return direct && event?.digest === digest || member || (declaredMember && event?.digest === rule.declaredBundle.digest) ?
      [{ stage, status, at: event.observedAt }] : [];
  });
  if (!declared && !matching.length) return null;
  const observed = matching.some(({ stage }) => currentConsumerStage(row, stage, context));
  return { id: rule.id, store: rule.store, refresh: rule.refresh, declared, matching, observed,
    load: row.stages.loaded.status, use: row.stages.exercised.status,
    ...(bundles.size && { bundles: [...bundles].sort() }) };
}

export function hasComparableConsumerRuntime(row, context, kind) {
  if (kind === 'consumer-digest' && row.rule.store === 'certificate-pin') return true;
  const direct = kind === 'consumer-digest' || row.rule.store === 'certificate-pin';
  return ['loaded', 'exercised'].every(stage => {
    const { event } = row.stages[stage];
    return currentConsumerStage(row, stage, context) && event.digest &&
      (direct || event.bundleMembers || event.digest === row.rule.declaredBundle?.digest);
  });
}

export function unknownConsumerImpact(row, context, subject) {
  if (consumerAssociation(row, subject.id, context, subject.kind) || hasComparableConsumerRuntime(row, context, subject.kind)) return null;
  const { id, path, vantage } = row.rule;
  return { id, path, observer: vantage, load: row.stages.loaded.status, use: row.stages.exercised.status };
}

export function consumerBundles(row, context) {
  const declared = row.rule.declaredBundle;
  const bundles = new Map();
  function add(bundle, source, current) {
    const key = hash(bundle);
    const prior = bundles.get(key) ?? { ...bundle, consumer: row.rule.id, sources: [], current: false };
    prior.sources.push(source);
    prior.current ||= current;
    bundles.set(key, prior);
  }
  if (declared) add(declared, 'declared', false);
  for (const stage of stages) {
    const event = row.stages[stage].event;
    if (!event?.digest) continue;
    const members = event.bundleMembers ?? (event.digest === declared?.digest ? declared.members : null);
    if (members) add({ digest: event.digest, members }, stage, currentConsumerStage(row, stage, context));
  }
  return [...bundles.values()];
}

export function validateConsumerEvidence(event) {
  requireShape(event, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage',
    'consumer', 'stage', 'digest', 'stateAt', 'observedAt', 'validUntil',
    ...(Object.hasOwn(event, 'bundleMembers') ? ['bundleMembers'] : []),
    ...(Object.hasOwn(event, 'operationSha256') ? ['operationSha256'] : [])]);
  for (const key of ['targetSha256', 'version', 'path', 'policy']) assert.match(event[key], sha256);
  for (const key of ['workflow', 'consumer']) assert.match(event[key], identifier);
  if (event.vantage !== null) assert.match(event.vantage, identifier);
  if (event.digest !== null) assert.match(event.digest, sha256);
  if (Object.hasOwn(event, 'bundleMembers')) {
    assert.ok(event.digest, 'Bundle members require an observed digest');
    validateBundleMembers(event.bundleMembers);
  }
  if (Object.hasOwn(event, 'operationSha256')) {
    assert.ok(event.stage === 'exercised' && event.digest, 'An operation reference requires observed use of the trust material');
    assert.match(event.operationSha256, sha256);
  }
  assert.ok(stages.includes(event.stage) && ['live', 'rehearsal'].includes(event.lane), 'Invalid consumer stage or lane');
  assert.ok(validTime(event.observedAt), 'Invalid consumer observation time');
  if (event.digest === null) assert.equal(event.stateAt, null, 'An unknown digest has no attested change time');
  else assert.ok(validTime(event.stateAt) && event.stateAt <= event.observedAt, 'Invalid consumer stage time');
  if (event.validUntil !== null) assert.ok(event.stage === 'issued' && event.digest && validTime(event.validUntil) &&
    event.validUntil > event.stateAt, 'Only an issued digest can have a validity deadline');
  return event;
}

export function signConsumerEvidence(event, key) {
  return seal(validateConsumerEvidence({ ...event, schemaVersion: 1, kind: 'workflow-consumer' }), key);
}

export function matchConsumer(event, signer, rule) {
  assert.ok(rule && event.consumer === rule.id && event.path === rule.path && event.vantage === rule.vantage &&
    signer === rule[roles[event.stage]], 'Consumer observation is outside its enrolled path, location, stage, or signer');
  if (event.bundleMembers) {
    assert.ok(bundleStores.includes(rule.store), 'Consumer is not enrolled for bundle observations');
    if (event.digest === rule.declaredBundle?.digest) {
      assert.deepEqual(event.bundleMembers, rule.declaredBundle.members, 'Observed membership conflicts with the enrolled bundle');
    }
  }
}

function summarize(rule, records, expected, at, since, maxAgeSeconds) {
  const now = Date.parse(at);
  const latest = expected ?? records.distributed?.event.digest ?? records.issued?.event.digest ?? null;
  const age = maxAgeSeconds * 1000;
  const observed = Object.fromEntries(stages.map(stage => {
    const record = records[stage];
    if (!record) return [stage, { status: rule[roles[stage]] ? 'missing' : 'source-unenrolled' }];
    const { event } = record;
    const runtime = roles[stage] === 'runtime';
    let status = 'observed';
    if (Date.parse(event.observedAt) + age <= now || (runtime && event.observedAt < since)) status = 'stale';
    else if (event.digest === null) status = 'unknown';
    else if (event.validUntil && event.validUntil <= at) status = 'expired';
    else if (latest && latest !== event.digest) status = 'different-digest';
    else if (stage === 'exercised' && (event.stateAt < since || Date.parse(event.stateAt) + age <= now)) status = 'stale';
    return [stage, { ...record, status }];
  }));
  const problem = stages.find(stage => observed[stage].status !== 'observed');
  const ordered = !problem && stages.slice(1).every((stage, index) =>
    observed[stage].event.stateAt >= observed[stages[index]].event.stateAt);
  const status = problem ? problem + '-' + observed[problem].status : ordered ? 'ready' : 'sequence-unverified';
  return { rule, expected, stages: observed, status };
}

export function consumerTargets(value, rules) {
  requireShape(value, rules.map(rule => rule.id));
  for (const digest of Object.values(value)) assert.match(digest, sha256, 'Pin a replacement digest for every enrolled consumer');
  return value;
}

export class TrustConsumers {
  constructor(db) {
    this.db = db;
    db.exec('CREATE TABLE IF NOT EXISTS trust_consumer_observations (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,' +
      ' consumer TEXT NOT NULL,stream TEXT NOT NULL,stage TEXT NOT NULL,observed_at TEXT NOT NULL,received_at TEXT NOT NULL,' +
      ' document TEXT NOT NULL,state_at TEXT,PRIMARY KEY(scope,workflow,version,consumer,stream,stage,observed_at))');
    const hasStateTime = () => db.prepare('PRAGMA table_info(trust_consumer_observations)').all().some(column => column.name === 'state_at');
    if (!hasStateTime()) {
      db.exec('BEGIN IMMEDIATE');
      try {
        if (!hasStateTime()) {
          // Index a field from the stored envelope. Assessment still checks the signature against enrollment.
          db.function('consumer_use_time', { deterministic: true }, document => {
            const payload = JSON.parse(Buffer.from(JSON.parse(document).payload, 'base64url'));
            return payload.stateAt;
          });
          db.exec('ALTER TABLE trust_consumer_observations ADD COLUMN state_at TEXT;' +
            "UPDATE trust_consumer_observations SET state_at=consumer_use_time(document) WHERE stage='exercised';");
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    }
    db.exec('CREATE INDEX IF NOT EXISTS trust_consumer_first_use ON trust_consumer_observations' +
      "(scope,workflow,version,consumer,stream,state_at,observed_at) WHERE stage='exercised'");
  }

  record(event, document, now) {
    const fields = [event.targetSha256, event.workflow, event.version, event.consumer, checkStream(event.policy, event.lane),
      event.stage, event.observedAt];
    const inserted = this.db.prepare('INSERT OR IGNORE INTO trust_consumer_observations' +
      ' (scope,workflow,version,consumer,stream,stage,observed_at,received_at,document,state_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(...fields, iso(now), JSON.stringify(document), event.stage === 'exercised' ? event.stateAt : null);
    if (inserted.changes) return;
    const prior = this.db.prepare('SELECT document FROM trust_consumer_observations WHERE scope=? AND workflow=? AND version=?' +
      ' AND consumer=? AND stream=? AND stage=? AND observed_at=?').get(...fields);
    assert.equal(hash(JSON.parse(prior.document)), hash(document), 'Conflicting consumer observation at the same time');
  }

  assess(workflow, scope, policy, lane, now, since, targets = {}, includeEvidence = false, { includeFirstUse = false } = {}) {
    const at = iso(now);
    const rows = this.db.prepare('SELECT document,received_at FROM trust_consumer_observations WHERE scope=? AND workflow=? AND version=?' +
      ' AND consumer=? AND stream=? AND stage=? AND observed_at<=? AND received_at<=? ORDER BY observed_at DESC LIMIT 1');
    const priorUses = includeFirstUse && this.db.prepare('SELECT document,received_at,state_at FROM trust_consumer_observations' +
      " WHERE scope=? AND workflow=? AND version=? AND consumer=? AND stream=? AND stage='exercised'" +
      ' AND state_at>=? AND observed_at<=? AND received_at<=? ORDER BY state_at,observed_at');
    return (workflow.consumers ?? []).map(rule => {
      const binding = [scope.selected.targetSha256, workflow.id, workflow.version, rule.id, checkStream(policy, lane)];
      const decode = row => {
        const evidence = JSON.parse(row.document);
        const { payload: event, signer } = openSignedEnvelope(evidence, 'workflow-consumer', scope.trust.evidenceKeys);
        matchConsumer(event, signer, rule);
        return { event, ...(includeEvidence && { evidence, receivedAt: row.received_at }) };
      };
      const records = {};
      for (const stage of stages) {
        const row = policy && rows.get(...binding, stage, at, at);
        if (row) records[stage] = decode(row);
      }
      const summary = summarize(rule, records, Object.hasOwn(targets, rule.id) ? targets[rule.id] : null, at, since, workflow.maxAgeSeconds);
      if (!priorUses) return summary;
      summary.firstUse = null;
      const { loaded, exercised } = summary.stages;
      if (loaded.status === 'observed' && exercised.status === 'observed') {
        const from = loaded.event.stateAt > since ? loaded.event.stateAt : since;
        for (const row of priorUses.iterate(...binding, from, exercised.event.observedAt, at)) {
          const receipt = decode(row);
          assert.equal(row.state_at, receipt.event.stateAt, 'Indexed use time disagrees with the signed receipt');
          if (!firstUseInLoad(summary, receipt.event, since)) continue;
          summary.firstUse = receipt;
          break;
        }
      }
      return summary;
    });
  }
}

export function verifyConsumerProof(proof, targets, paths, scope, context, { useLatest = false } = {}) {
  assert.ok(Array.isArray(proof), 'Required consumer evidence is missing');
  const rules = validateConsumerRules(proof.map(row => row.rule), paths.map(row => row.path), scope.trust.evidenceKeys,
    context.requiredLocations, [...Object.values(context.requiredOutcomes ?? {}), ...Object.values(context.requiredDecisions ?? {})].map(rule => rule.signer));
  if (!useLatest) consumerTargets(targets, rules);
  for (const row of proof) {
    const verifiedRecord = (entry, stage) => {
      const { payload: event, signer } = openSignedEnvelope(entry.evidence, 'workflow-consumer', scope.trust.evidenceKeys);
      validateConsumerEvidence(event);
      matchConsumer(event, signer, row.rule);
      for (const [key, expected] of Object.entries({ targetSha256: scope.selected.targetSha256, workflow: context.workflow,
        version: context.version, policy: context.policy, lane: context.lane, stage })) assert.equal(event[key], expected);
      assert.ok(event.observedAt <= context.at, 'Consumer evidence postdates the decision');
      const hasReceiptTime = Object.hasOwn(entry, 'receivedAt');
      if (hasReceiptTime) {
        assert.ok(validTime(entry.receivedAt) && event.observedAt <= entry.receivedAt && entry.receivedAt <= context.at,
          'Consumer receipt is outside the signed evidence window');
      }
      return { event, evidence: entry.evidence, ...(hasReceiptTime && { receivedAt: entry.receivedAt }) };
    };
    const records = Object.fromEntries(stages.filter(stage => row.stages[stage].evidence)
      .map(stage => [stage, verifiedRecord(row.stages[stage], stage)]));
    const expected = useLatest ? null : targets[row.rule.id];
    const summary = summarize(row.rule, records, expected, context.at, context.since, context.maxAgeSeconds);
    if (context.firstUseOrder === 'state-time') {
      assert.ok(Object.hasOwn(row, 'firstUse'), 'Supply the first-use projection for every consumer');
    }
    if ((useLatest || context.firstUseOrder === 'state-time') && Object.hasOwn(row, 'firstUse')) {
      const firstUse = row.firstUse === null ? null : verifiedRecord(row.firstUse, 'exercised');
      if (firstUse) {
        assert.ok(firstUse.receivedAt && firstUseInLoad(summary, firstUse.event, context.since),
          'First-use receipt must cover the material exercised after the current load');
        if (context.firstUseOrder === 'state-time') {
          assert.ok(firstUse.event.stateAt <= records.exercised.event.stateAt, 'First use cannot follow the current exercised state');
        }
      } else {
        assert.ok(!firstUseInLoad(summary, records.exercised?.event, context.since), 'Supply the first-use receipt for the current load');
      }
      summary.firstUse = firstUse;
    }
    assert.deepEqual(row, summary, 'Consumer status disagrees with signed stage evidence');
  }
}

export function verifyConsumerReport(report, scope) {
  assert.equal(report.targetSha256, scope.selected.targetSha256);
  assert.match(report.workflow, identifier);
  assert.match(report.version, sha256);
  assert.match(report.policy, sha256);
  assert.ok(validTime(report.at) && validTime(report.since) && report.since <= report.at);
  assert.ok(Number.isSafeInteger(report.maxAgeSeconds) && report.maxAgeSeconds >= 60 && report.maxAgeSeconds <= 86400);
  assert.equal(report.lane, 'live');
  if (Object.hasOwn(report, 'firstUseOrder')) assert.equal(report.firstUseOrder, 'state-time', 'Unsupported first-use ordering');
  assert.ok(Array.isArray(report.paths));
  for (const path of report.paths) assert.match(path, sha256);
  verifyConsumerProof(report.consumers, null, report.paths.map(id => ({ path: { id } })), scope, report, { useLatest: true });
  const coordinatorBuild = Object.hasOwn(report, 'coordinatorBuild') ? validateCoordinatorBuild(report.coordinatorBuild) : undefined;
  return { kind: report.kind, workflow: report.workflow, consumers: report.consumers.length,
    ready: report.consumers.filter(consumer => consumer.status === 'ready').length, at: report.at,
    ...(coordinatorBuild && { coordinatorBuild }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [filename, ...extra] = process.argv.slice(2);
    assert.ok(filename && !extra.length, 'Usage: node src/trust-consumers.mjs consumer-observation.json');
    const { signingKeyFile, event } = JSON.parse(readFileSync(filename, 'utf8'));
    process.stdout.write(JSON.stringify(signConsumerEvidence(event, readFileSync(signingKeyFile))) + '\n');
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
