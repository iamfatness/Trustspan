import assert from 'node:assert/strict';
import { isIP } from 'node:net';
import { matchesDnsPolicy, validateEffectiveCaa, validateZoneAudit } from './trust-dns.mjs';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { checkStream, hasHttpsEndpointPin, pathChecks, summaryState, validateHttpsEndpointPin, validateVantages,
  verifyHttpsEndpointPin, verifyLdapsAnchorEnrollment, workflowProbeState } from './trust-vantages.mjs';
import { matchOutcomeRule, TrustOutcomes, validateOutcome, validateOutcomeRequirements } from './trust-outcomes.mjs';
import { delegatedIdentityMismatch, matchDecisionRule, summarizeDecisions, TrustDecisions, validateDecision, validateDecisionRequirements } from './trust-decisions.mjs';
import { matchConsumer, reviewCurrentConsumer, TrustConsumers, validateConsumerEvidence, validateConsumerRules } from './trust-consumers.mjs';
import { prepareConsumerBundles, validateTlsAnchorObservation } from './trust-bundles.mjs';
import { importCbomDeclarations, reviewCbomImports } from './trust-cbom-import.mjs';
import { runtimeCorrelationByteLimit } from './trust-runtime-correlation.mjs';
import { runtimeDispatchKind, runtimeNoticeKinds, runtimeRouteKey, runtimeRoutingByteLimit, runtimeRoutingLimit } from './trust-runtime-routing.mjs';
import { runtimeAlerts, runtimeBatchTimingAllowed, TrustTelemetry, validateTelemetry, validateTelemetryRules } from './trust-telemetry.mjs';
import { sshOperation, validateSshObservation } from './trust-ssh.mjs';
import { incidentSignals, TrustIncidentRelationships } from './trust-incident-relationships.mjs';
import { incidentArtifactDeployments, incidentDeploymentBytes, incidentDeploymentContext, incidentDeploymentLimit,
  incidentDeploymentWindow } from './trust-incident-deployments.mjs';
import { incidentBackupRouteId, incidentDestinationFingerprint, isIncidentNotice, isIncidentReceiptNotice, notificationIncidentLink,
  parseReceiverReceipt, receiverReceiptContext, TrustNotificationStatus, verifyReceiverReceipt } from './trust-notification-status.mjs';
import { assignedTeamAcceptance, assignmentNotice, incidentResponseRequest, incidentSupportGroup } from './trust-incident-assignment.mjs';
import { incidentStateNotice } from './trust-incident-notices.mjs';
import { incidentCheckpointDigest, incidentWindowKind, incidentWindowLimit, validateIncidentWindow } from './trust-incident-window.mjs';
import { incidentCoverageDeadline, incidentFindingCutoff, incidentPairKey } from './trust-incident-scope.mjs';
import { riskDeliveryHold } from './trust-risk.mjs';
import { reviewedWorkflowPaths } from './trust-topology.mjs';
import { renewalNotificationKinds } from './trust-certificate-renewals.mjs';
import { measureWorkflowCoverage } from './trust-workflow-coverage.mjs';
import { cacheReceiptTimingAllowed, federatedCacheReportKind, matchFederatedCache, openFederatedCache,
  TrustFederatedCaches, verifyFederatedCacheReport } from './trust-federated-cache.mjs';

const independentNotices = ['trust-risk-recommendation', 'trust-runtime-compromise-reported', ...renewalNotificationKinds]
  .map(kind => "'" + kind + "'").join(',');

const date = time => new Date(time).toISOString();
const parsed = row => row ? JSON.parse(row.document) : null;
const passesAfter = (check, since) => check.status === 'healthy' && check.observedAt > since &&
  (!check.outcome || check.outcome.observedAt > since) &&
  (check.decisions ?? []).every(item => item.observedAt > since);
function pathSupportGroup(workflow, discovery, path, currentPath, ownershipIssue) {
  const edgeOwner = ownershipIssue === 'ambiguous-ci' ? null : (currentPath ?? path).to.ci?.support;
  return { owner: edgeOwner ?? discovery?.entry.ci?.support ?? workflow.entry.ci.support,
    ownerSource: edgeOwner ? 'path' : 'workflow-fallback' };
}

function runtimeSupportGroup(workflow, snapshot, path) {
  const discovery = snapshot?.workflows.find(item => item.id === workflow.id);
  const currentPath = discovery?.edges.find(item => item.id === path.id);
  const ownershipIssue = snapshot?.unmatched?.find(item => item.id === path.to.id)?.reason;
  return pathSupportGroup(workflow, discovery, path, currentPath, ownershipIssue);
}

const runtimeNoticeScope = (workflow, source) =>
  ({ source, version: workflow.version, policy: workflow.policy, since: workflow.monitoringSince });

const incidentScope = event => event.affected ?? event.findings.map(item =>
  ({ path: item.path, ...(item.vantage && { vantage: item.vantage }), since: event.at }));

export function readIncidentHistory(db, scope, workflow, id) {
  assert.match(id, sha256, 'Choose an incident');
  const events = db.prepare('SELECT document FROM trust_incident_events WHERE scope=? AND workflow=?' +
    " AND json_extract(document,'$.id')=? ORDER BY rowid").all(scope, workflow, id).map(parsed);
  assert.ok(events.length, 'Incident is outside this workflow or target');
  const actions = db.prepare('SELECT document FROM trust_incident_actions WHERE scope=? AND incident=? ORDER BY rowid')
    .all(scope, id).map(parsed);
  return { events, actions };
}

export function readIncidentCheckpoints(db, scope, events) {
  const evidence = db.prepare('SELECT document FROM trust_incident_checks WHERE scope=? AND event=?');
  return events.map(event => parsed(evidence.get(scope, hash(event))));
}

export class TrustOperations {
  #dueNotifications;
  #notificationBacklog;

  constructor(db, targets, coordinatorBuild, releaseStore) {
    this.db = db;
    this.targets = targets;
    this.coordinatorBuild = coordinatorBuild;
    this.releaseStore = releaseStore;
    this.outcomes = new TrustOutcomes(db);
    this.decisions = new TrustDecisions(db);
    this.federatedCaches = new TrustFederatedCaches(db);
    this.consumers = new TrustConsumers(db);
    this.telemetry = new TrustTelemetry(db);
    this.relationships = new TrustIncidentRelationships(db);
    this.notificationStatus = new TrustNotificationStatus(db);
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS trust_discovery (scope TEXT PRIMARY KEY, document TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_discovery_attempts (scope TEXT PRIMARY KEY, document TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_ci_bindings (scope TEXT NOT NULL, entity TEXT NOT NULL, ci TEXT NOT NULL, actor TEXT NOT NULL, at TEXT NOT NULL,' +
      ' PRIMARY KEY (scope,entity));' +
      'CREATE TABLE IF NOT EXISTS trust_workflows (scope TEXT NOT NULL, id TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_checks (scope TEXT NOT NULL, workflow TEXT NOT NULL, version TEXT NOT NULL, path TEXT NOT NULL,' +
      ' policy TEXT NOT NULL, observed_at TEXT NOT NULL, document TEXT NOT NULL, received_at TEXT,' +
      ' PRIMARY KEY(scope,workflow,version,path,policy,observed_at));' +
      'CREATE TABLE IF NOT EXISTS trust_incidents (scope TEXT NOT NULL, workflow TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(scope,workflow));' +
      "CREATE INDEX IF NOT EXISTS trust_incidents_queue ON trust_incidents(scope,json_extract(document,'$.open'),json_extract(document,'$.at') DESC);" +
      'CREATE TABLE IF NOT EXISTS trust_incident_events (scope TEXT NOT NULL,workflow TEXT NOT NULL,document TEXT NOT NULL);' +
      "CREATE INDEX IF NOT EXISTS trust_incident_history ON trust_incident_events(scope,workflow,json_extract(document,'$.id'));" +
      "CREATE INDEX IF NOT EXISTS trust_incident_opened_at ON trust_incident_events(scope,workflow,json_extract(document,'$.at'));" +
      'CREATE TABLE IF NOT EXISTS trust_incident_checks (scope TEXT NOT NULL,event TEXT NOT NULL,document TEXT NOT NULL, PRIMARY KEY(scope,event));' +
      'CREATE TABLE IF NOT EXISTS trust_incident_actions (scope TEXT NOT NULL,incident TEXT NOT NULL,action TEXT NOT NULL,document TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,incident,action));' +
      'CREATE TABLE IF NOT EXISTS trust_notifications (id TEXT PRIMARY KEY,scope TEXT NOT NULL,next_attempt INTEGER NOT NULL,' +
      ' attempts INTEGER NOT NULL DEFAULT 0, sent_at TEXT,confirmed_at TEXT,document TEXT NOT NULL);' +
      'CREATE INDEX IF NOT EXISTS trust_notifications_due ON trust_notifications(scope,next_attempt) WHERE sent_at IS NULL;' +
      "CREATE INDEX IF NOT EXISTS trust_notifications_workflow ON trust_notifications(scope,json_extract(document,'$.workflow')) WHERE sent_at IS NULL;" +
      'CREATE TABLE IF NOT EXISTS trust_notification_deliveries (id TEXT PRIMARY KEY,sent_at TEXT NOT NULL,binding TEXT);' +
      'CREATE TABLE IF NOT EXISTS trust_notification_failures (id TEXT PRIMARY KEY, reason TEXT NOT NULL);'
    );
    if (!db.prepare('PRAGMA table_info(trust_notifications)').all().some(column => column.name === 'confirmed_at')) {
      db.exec('ALTER TABLE trust_notifications ADD COLUMN confirmed_at TEXT');
    }
    const hasProbeReceiptTime = () => db.prepare('PRAGMA table_info(trust_checks)').all().some(column => column.name === 'received_at');
    if (!hasProbeReceiptTime()) this.transaction(() => {
      if (!hasProbeReceiptTime()) db.exec('ALTER TABLE trust_checks ADD COLUMN received_at TEXT');
    });
    if (!db.prepare('PRAGMA table_info(trust_notification_deliveries)').all().some(column => column.name === 'binding')) {
      db.exec('ALTER TABLE trust_notification_deliveries ADD COLUMN binding TEXT');
    }
    this.#dueNotifications = db.prepare('SELECT event.id,event.scope,event.attempts,event.document FROM trust_notifications event' +
      ' WHERE event.scope=? AND event.sent_at IS NULL AND event.next_attempt<=?' +
      " AND json_extract(event.document,'$.supersededBy') IS NULL" +
      ` AND (json_extract(event.document,'$.kind') IN (${independentNotices}) OR NOT EXISTS (` +
      'SELECT 1 FROM trust_notifications prior WHERE prior.scope=event.scope AND prior.sent_at IS NULL' +
      ` AND prior.next_attempt<${Number.MAX_SAFE_INTEGER}` +
      " AND json_extract(prior.document,'$.supersededBy') IS NULL" +
      ` AND coalesce(json_extract(prior.document,'$.kind'),'') NOT IN (${independentNotices})` +
      " AND prior.rowid<event.rowid AND json_extract(prior.document,'$.workflow')=json_extract(event.document,'$.workflow')))" +
      ' ORDER BY event.rowid LIMIT ?');
    this.#notificationBacklog = db.prepare(`
      WITH pending AS (
        SELECT json_extract(event.document,'$.at') AS queued_at,
          CASE
            WHEN json_extract(event.document,'$.deliveryHold') IS NOT NULL OR event.next_attempt>=${Number.MAX_SAFE_INTEGER} THEN 'held'
            WHEN failure.reason='unrouted' THEN 'unrouted'
            WHEN failure.id IS NOT NULL THEN 'retrying'
            ELSE 'queued'
          END AS state
        FROM trust_notifications event LEFT JOIN trust_notification_failures failure ON failure.id=event.id
        WHERE event.scope=? AND event.sent_at IS NULL AND json_extract(event.document,'$.supersededBy') IS NULL
      )
      SELECT count(*) AS pending, count(CASE WHEN state='queued' THEN 1 END) AS queued,
        count(CASE WHEN state='retrying' THEN 1 END) AS retrying, count(CASE WHEN state='unrouted' THEN 1 END) AS unrouted,
        count(CASE WHEN state='held' THEN 1 END) AS held,
        CASE WHEN count(CASE WHEN strftime('%Y-%m-%dT%H:%M:%fZ',queued_at)=queued_at AND queued_at<=? THEN 1 END)=count(*)
          THEN min(queued_at) ELSE NULL END AS oldestPendingAt
      FROM pending
    `);
  }

  scope(target) {
    const scope = this.targets.get(target);
    assert.ok(scope, 'Unknown workflow target');
    return scope;
  }

  transaction(fn, { deferred = false } = {}) {
    this.db.exec(deferred ? 'BEGIN DEFERRED' : 'BEGIN IMMEDIATE');
    try {
      const response = fn();
      this.db.exec('COMMIT');
      return response;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  discover(target, graph, now = Date.now()) {
    const revision = this.scope(target).selected.targetSha256;
    const document = { ...graph, refreshedAt: date(now) };
    this.db.prepare('INSERT INTO trust_discovery VALUES (?,?) ON CONFLICT(scope) DO UPDATE SET document=excluded.document')
      .run(revision, JSON.stringify(document));
    return document;
  }

  rawDiscovery(target) {
    return parsed(this.db.prepare('SELECT document FROM trust_discovery WHERE scope=?')
      .get(this.scope(target).selected.targetSha256));
  }

  discoveryRecord(target) {
    const scope = this.scope(target).selected.targetSha256;
    const snapshotAt = this.db.prepare("SELECT json_extract(document,'$.refreshedAt') AS at FROM trust_discovery WHERE scope=?").get(scope)?.at ?? null;
    const attempts = parsed(this.db.prepare('SELECT document FROM trust_discovery_attempts WHERE scope=?').get(scope));
    return { snapshotAt, attempts };
  }

  recordDiscoveryAttempt(target, configuration, graph, now = Date.now(), issues) {
    return this.transaction(() => {
      const { attempts } = this.discoveryRecord(target);
      const snapshot = graph ? this.discover(target, graph, now) : null;
      const attempt = { configuration, at: date(now) };
      const current = snapshot ? { ...attempts, success: { ...attempt, snapshotSha256: hash(snapshot),
        traceGap: snapshot.traceCoverage?.reason ?? null }, latest: 'succeeded' } :
        { ...attempts, failure: { ...attempt, ...(issues && { issues }) }, latest: 'failed' };
      this.db.prepare('INSERT INTO trust_discovery_attempts VALUES (?,?) ON CONFLICT(scope) DO UPDATE SET document=excluded.document')
        .run(this.scope(target).selected.targetSha256, JSON.stringify(current));
      return snapshot;
    });
  }

  snapshot(target) {
    const raw = this.rawDiscovery(target);
    return this.topology ? this.topology.snapshot(target, raw) : raw;
  }

  bindings(target) {
    return Object.fromEntries(this.db.prepare('SELECT entity,ci FROM trust_ci_bindings WHERE scope=?')
      .all(this.scope(target).selected.targetSha256).map(row => [row.entity, row.ci]));
  }

  bind(target, actor, input, now = Date.now()) {
    requireShape(input, ['snapshot', 'entity', 'ci']);
    assert.match(input.snapshot, sha256);
    return this.transaction(() => {
      const discovery = this.snapshot(target);
      assert.equal(hash(discovery), input.snapshot, 'Discovery changed; reload before resolving ownership');
      assert.ok(discovery?.unmatched.some(item => item.id === input.entity), 'Entity is outside the ownership review queue');
      assert.ok(discovery.ciOptions.some(item => item.id === input.ci), 'CI is outside the enrolled business service');
      this.db.prepare('INSERT INTO trust_ci_bindings VALUES (?,?,?,?,?) ON CONFLICT(scope,entity) DO UPDATE SET' +
        ' ci=excluded.ci,actor=excluded.actor,at=excluded.at')
        .run(this.scope(target).selected.targetSha256, input.entity, input.ci, actor, date(now));
      return { entity: input.entity, ci: input.ci };
    });
  }

  workflow(target, id) {
    const record = parsed(this.db.prepare('SELECT document FROM trust_workflows WHERE scope=? AND id=?')
      .get(this.scope(target).selected.targetSha256, id));
    assert.ok(record, 'Unknown confirmed workflow');
    return record;
  }

  assertArtifactWorkflow(target, binding) {
    const workflow = this.workflow(target, binding.id);
    assert.equal(workflow.version, binding.version, 'Artifact proposal belongs to another workflow revision');
    assert.ok(workflow.paths.some(path => path.id === binding.path), 'Artifact is outside the required workflow paths');
  }

  confirm(target, id, actor, input, now = Date.now()) {
    requireShape(input, ['snapshot', 'requiredPaths', 'successCriterion', 'maxAgeSeconds',
      ...(Object.hasOwn(input, 'vantages') ? ['vantages'] : []), ...(Object.hasOwn(input, 'outcomes') ? ['outcomes'] : []),
      ...(Object.hasOwn(input, 'decisions') ? ['decisions'] : []), ...(Object.hasOwn(input, 'consumers') ? ['consumers'] : []),
      ...(Object.hasOwn(input, 'telemetry') ? ['telemetry'] : []),
      ...(Object.hasOwn(input, 'cbomImports') ? ['cbomImports'] : []),
      ...(Object.hasOwn(input, 'cbomImportReview') ? ['cbomImportReview'] : []),
      ...(Object.hasOwn(input, 'graphPathReview') ? ['graphPathReview'] : [])]);
    assert.ok(!Object.hasOwn(input, 'cbomImports') || !Object.hasOwn(input, 'cbomImportReview'),
      'Choose either a complete CycloneDX import list or a review of existing imports');
    assert.match(id, identifier);
    assert.match(input.snapshot, sha256);
    assert.ok(typeof input.successCriterion === 'string' && input.successCriterion.trim() && input.successCriterion.length <= 240,
      'Describe when the business workflow has succeeded');
    assert.ok(Number.isSafeInteger(input.maxAgeSeconds) && input.maxAgeSeconds >= 60 && input.maxAgeSeconds <= 86400,
      'Choose a freshness window of 60–86400 seconds');
    assert.ok(Array.isArray(input.requiredPaths) && input.requiredPaths.length && input.requiredPaths.length <= 100 &&
      new Set(input.requiredPaths).size === input.requiredPaths.length, 'Select distinct required paths');
    return this.transaction(() => {
      const snapshot = this.snapshot(target);
      assert.equal(hash(snapshot), input.snapshot, 'Discovery changed; reload before confirming');
      const draft = snapshot?.workflows.find(item => item.id === id);
      assert.ok(draft?.entry.ci?.owner && draft.entry.ci.support, 'Resolve the entry owner and support group before confirmation');
      const paths = input.requiredPaths.map(path => {
        const edge = draft.edges.find(item => item.id === path);
        assert.ok(edge, 'Required path is outside this workflow');
        return edge;
      });
      assert.ok(paths.some(path => path.from.id === 'entry:' + id), 'Include the workflow entry path');
      const prior = parsed(this.db.prepare('SELECT document FROM trust_workflows WHERE scope=? AND id=?')
        .get(this.scope(target).selected.targetSha256, id));
      const graphReview = prior && this.graph?.pathReview(target, prior, draft, now);
      const reviewedGraphPaths = new Set(prior?.reviewedGraphPaths ?? []);
      const graphPathDetails = new Map(Object.entries(prior?.reviewedGraphPathDetails ?? {}));
      const graphCandidates = new Map(graphReview?.paths.map(path => [path.id, path]));
      if (Object.hasOwn(input, 'graphPathReview')) {
        const requested = input.graphPathReview;
        const hasRemoval = Object.hasOwn(requested ?? {}, 'remove');
        requireShape(requested, ['revision', 'paths', ...(hasRemoval ? ['remove'] : [])]);
        assert.match(requested.revision, sha256);
        const remove = hasRemoval ? requested.remove : [];
        assert.ok([requested.paths, remove].every(ids => Array.isArray(ids) && new Set(ids).size === ids.length) &&
          (requested.paths.length || remove.length), 'Select distinct graph paths to review or remove');
        assert.equal(graphReview?.revision, requested.revision, 'Graph paths changed; reload before confirming');
        for (const path of requested.paths) {
          const candidate = graphCandidates.get(path);
          assert.ok(candidate?.reviewable, 'Review only graph paths that have current evidence or a declaration');
          reviewedGraphPaths.add(path);
          graphPathDetails.set(path, candidate.details);
        }
        for (const path of remove) {
          assert.ok(graphCandidates.get(path)?.removable, 'Remove only reviewed optional graph paths with current evidence of absence');
          reviewedGraphPaths.delete(path);
          graphPathDetails.delete(path);
        }
      }
      const record = { id, name: draft.name, entry: draft.entry, ...(draft.synthetic && { synthetic: draft.synthetic }),
        paths, reviewedPaths: [...new Set([...draft.edges.map(edge => edge.id), ...reviewedGraphPaths])].sort(),
        ...(reviewedGraphPaths.size && { reviewedGraphPaths: [...reviewedGraphPaths].sort() }),
        ...(graphPathDetails.size && { reviewedGraphPathDetails: Object.fromEntries(graphPathDetails) }),
        maxAgeSeconds: input.maxAgeSeconds,
        successCriterion: input.successCriterion.trim(), confirmedBy: actor, confirmedAt: date(now) };
      const vantages = Object.hasOwn(input, 'vantages') ? validateVantages(input.vantages, paths, this.scope(target).trust.evidenceKeys) :
        Object.fromEntries(paths.filter(path => prior?.vantages?.[path.id]).map(path => [path.id, prior.vantages[path.id]]));
      if (Object.keys(vantages).length) record.vantages = vantages;
      const outcomes = validateOutcomeRequirements(Object.hasOwn(input, 'outcomes') ? input.outcomes :
        Object.fromEntries(paths.filter(path => prior?.outcomes?.[path.id]).map(path => [path.id, prior.outcomes[path.id]])),
      paths, this.scope(target).trust.evidenceKeys, vantages);
      if (Object.keys(outcomes).length) record.outcomes = outcomes;
      const decisions = validateDecisionRequirements(Object.hasOwn(input, 'decisions') ? input.decisions :
        Object.fromEntries(paths.filter(path => prior?.decisions?.[path.id]).map(path => [path.id, prior.decisions[path.id]])),
      paths, this.scope(target).trust.evidenceKeys, vantages, outcomes);
      if (Object.keys(decisions).length) record.decisions = decisions;
      for (const [path, locations] of Object.entries(vantages)) {
        const endpoint = locations[0].endpoint;
        assert.ok(!endpoint || hasHttpsEndpointPin(endpoint) || (!outcomes[path] && !decisions[path]),
          'Use a separate workflow path for correlated application or verifier checks');
      }
      const consumers = validateConsumerRules(Object.hasOwn(input, 'consumers') ? prepareConsumerBundles(input.consumers, prior?.consumers ?? []) :
        (prior?.consumers ?? []).filter(rule => paths.some(path => path.id === rule.path)),
        paths, this.scope(target).trust.evidenceKeys, vantages, [...Object.values(outcomes), ...Object.values(decisions)].map(rule => rule.signer));
      if (consumers.length) record.consumers = consumers;
      const required = new Set(input.requiredPaths);
      let cbomDeclarations = (prior?.cbomDeclarations ?? []).filter(entry => required.has(entry.path));
      if (Object.hasOwn(input, 'cbomImports')) cbomDeclarations = importCbomDeclarations(input.cbomImports, required);
      if (Object.hasOwn(input, 'cbomImportReview')) cbomDeclarations = reviewCbomImports(input.cbomImportReview, prior, required);
      if (cbomDeclarations.length) record.cbomDeclarations = cbomDeclarations;
      const reserved = new Set([...Object.values(vantages).flat().map(item => item.signer),
        ...Object.values(outcomes).map(item => item.signer), ...Object.values(decisions).map(item => item.signer),
        ...consumers.flatMap(item => [item.issuer, item.distribution, item.runtime])]);
      const telemetry = validateTelemetryRules(Object.hasOwn(input, 'telemetry') ? input.telemetry :
        (prior?.telemetry ?? []).filter(rule => paths.some(path => path.id === rule.path)), paths, this.scope(target).trust.evidenceKeys, vantages, reserved);
      if (telemetry.length) record.telemetry = telemetry;
      const versionOf = value => hash({ id, paths: value.paths.map(path => path.id).sort(), reviewedPaths: reviewedWorkflowPaths(value),
        ...(value.reviewedGraphPathDetails && { reviewedGraphPathDetails: value.reviewedGraphPathDetails }),
        successCriterion: value.successCriterion, maxAgeSeconds: value.maxAgeSeconds, ci: value.entry.ci.id,
        ...(value.synthetic && { synthetic: value.synthetic }),
        ...(value.vantages && { vantages: value.vantages }), ...(value.outcomes && { outcomes: value.outcomes }),
        ...(value.decisions && { decisions: value.decisions }), ...(value.consumers && { consumers: value.consumers }),
        ...(value.cbomDeclarations && { cbomDeclarations: value.cbomDeclarations }),
        ...(value.telemetry && { telemetry: value.telemetry }) });
      if (prior && versionOf(prior) === versionOf(record)) record.version = prior.version;
      if (prior?.policy) {
        record.policy = prior.policy;
        record.monitoringSince = record.version ? prior.monitoringSince : date(now);
        record.monitoringEnabledBy = prior.monitoringEnabledBy;
      }
      if (!record.version) {
        assert.ok(!this.#unreviewedPaths(record, null, graphReview).length,
          'Review remaining graph paths before changing the workflow revision');
        record.version = hash({ definition: versionOf(record), confirmedAt: record.confirmedAt, prior: prior?.version ?? null });
      }
      this.db.prepare('INSERT INTO trust_workflows VALUES (?,?,?) ON CONFLICT(scope,id) DO UPDATE SET document=excluded.document')
        .run(this.scope(target).selected.targetSha256, id, JSON.stringify(record));
      this.updateIncident(target, record, now);
      return record;
    });
  }

  #signedCheck(target, document, now) {
    const scope = this.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'workflow-check', scope.trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'observedAt',
      'identitySha256', 'trust', 'operation', 'detail', ...(Object.hasOwn(payload, 'retirement') ? ['retirement'] : []),
      ...(Object.hasOwn(payload, 'dns') ? ['dns'] : []), ...(Object.hasOwn(payload, 'transport') ? ['transport'] : []),
      ...(Object.hasOwn(payload, 'vantage') ? ['vantage'] : []), ...(Object.hasOwn(payload, 'operationSha256') ? ['operationSha256'] : []),
      ...(Object.hasOwn(payload, 'endpoint') ? ['endpoint'] : []), ...(Object.hasOwn(payload, 'ssh') ? ['ssh'] : [])]);
    const ssh = payload.endpoint?.operation === sshOperation;
    if (hasHttpsEndpointPin(payload.endpoint)) validateHttpsEndpointPin(payload.endpoint);
    else if (Object.hasOwn(payload, 'endpoint')) {
      const { endpoint } = payload;
      requireShape(endpoint, ['hostname', 'port', ...(Object.hasOwn(endpoint, 'operation') ? ['operation'] : []),
        ...(ssh ? [Object.hasOwn(endpoint, 'hostCaSha256') ? 'hostCaSha256' : 'hostKeySha256', 'userCaSha256'] : [])]);
      if (Object.hasOwn(endpoint, 'operation')) assert.ok(['wsman-identify', 'ldaps-root-dse', sshOperation].includes(endpoint.operation), 'Unknown signed probe operation');
      assert.ok(typeof endpoint.hostname === 'string' && endpoint.hostname.length <= 253 &&
        (isIP(endpoint.hostname) || /^[a-z0-9][a-z0-9.-]*$/i.test(endpoint.hostname)) &&
        Number.isInteger(endpoint.port) && endpoint.port >= 1 && endpoint.port <= 65535, 'Invalid signed probe endpoint');
    }
    if (ssh) {
      assert.ok(!payload.transport && !payload.dns && !payload.retirement && !payload.operationSha256, 'Unexpected evidence in an SSH check');
      validateSshObservation(payload);
    } else assert.ok(!Object.hasOwn(payload, 'ssh'), 'SSH evidence requires an SSH endpoint');
    if (Object.hasOwn(payload, 'vantage')) assert.match(payload.vantage, identifier);
    if (Object.hasOwn(payload, 'operationSha256')) assert.match(payload.operationSha256, sha256);
    if (Object.hasOwn(payload, 'transport')) {
      const transport = payload.transport;
      requireShape(transport, ['protocol', 'cipher', 'keyExchange', 'publicKeyAlgorithm', 'rsaBits', 'curve', 'signatureOid',
        ...(Object.hasOwn(transport, 'trustAnchorSha256') ? ['trustAnchorSha256'] : []),
        ...(Object.hasOwn(transport, 'publicKeySha256') ? ['publicKeySha256'] : [])]);
      assert.ok(['TLSv1.2', 'TLSv1.3'].includes(transport.protocol) && ['accepted', 'disallowed'].includes(payload.trust),
        'Transport metadata requires a completed TLS handshake');
      for (const field of ['cipher', 'keyExchange', 'publicKeyAlgorithm', 'curve']) {
        assert.ok(transport[field] === null || (typeof transport[field] === 'string' && /^[a-zA-Z0-9+_.-]{1,100}$/.test(transport[field])),
          'Invalid TLS ' + field);
      }
      assert.ok(transport.rsaBits === null || (['rsa', 'rsa-pss'].includes(transport.publicKeyAlgorithm) &&
        Number.isInteger(transport.rsaBits) && transport.rsaBits > 0 && transport.rsaBits <= 65536), 'Invalid RSA modulus size');
      assert.ok(transport.signatureOid === null || (typeof transport.signatureOid === 'string' && /^\d+(?:\.\d+){1,30}$/.test(transport.signatureOid) &&
        transport.signatureOid.length <= 100), 'Invalid certificate signature OID');
    }
    if (Object.hasOwn(payload, 'dns')) {
      const dns = payload.dns;
      requireShape(dns, ['zone', 'name', 'type', 'resolver', 'resolverSha256', 'policySha256', 'status', 'authenticated', 'addresses', 'detail',
        ...(Object.hasOwn(dns, 'zoneAudit') ? ['zoneAudit'] : []), ...(Object.hasOwn(dns, 'effectiveCaa') ? ['effectiveCaa'] : [])]);
      const dnsName = /^(?=.{1,253}$)[a-z0-9]+(?:[a-z0-9.-]*[a-z0-9])?$/;
      assert.ok(dnsName.test(dns.zone) && dnsName.test(dns.name) && (dns.name === dns.zone || dns.name.endsWith('.' + dns.zone)),
        'DNS evidence is outside the enrolled zone');
      assert.ok(['A', 'AAAA'].includes(dns.type) && ['system', 'doh'].includes(dns.resolver) &&
        ['resolved', 'missing', 'mismatch', 'unverified'].includes(dns.status) && typeof dns.authenticated === 'boolean', 'Invalid DNS check');
      assert.ok(!dns.authenticated || dns.resolver === 'doh', 'System resolution does not assert DNSSEC validation');
      assert.ok(dns.resolver === 'doh' ? sha256.test(dns.resolverSha256) : dns.resolverSha256 === null, 'DNS resolver reference is invalid');
      assert.match(dns.policySha256, sha256, 'DNS policy reference is invalid');
      assert.ok(Array.isArray(dns.addresses) && dns.addresses.length <= 40 && dns.addresses.every(address =>
        typeof address === 'string' && isIP(address) === (dns.type === 'A' ? 4 : 6)), 'Invalid DNS address evidence');
      assert.ok(dns.status !== 'resolved' || dns.addresses.length > 0, 'Resolving requires a usable address');
      assert.ok(typeof dns.detail === 'string' && dns.detail.length <= 200, 'Invalid DNS check detail');
      if (Object.hasOwn(dns, 'zoneAudit')) {
        assert.equal(dns.resolver, 'doh', 'DNS zone evidence requires DoH');
        validateZoneAudit(dns.zoneAudit, dns.zone, payload.observedAt, dns);
      }
      if (Object.hasOwn(dns, 'effectiveCaa')) {
        assert.equal(dns.resolver, 'doh', 'Effective CAA evidence requires DoH');
        validateEffectiveCaa(dns.effectiveCaa, dns.name);
      }
      if (dns.status !== 'resolved') assert.ok(payload.trust === 'unknown' && payload.operation === 'unverified' && !payload.retirement,
        'A failed DNS prerequisite cannot assert a TLS or application outcome');
    }
    if (payload.retirement) {
      requireShape(payload.retirement, ['identitySha256', 'outcome', ...(Object.hasOwn(payload.retirement, 'reason') ? ['reason'] : []),
        ...(Object.hasOwn(payload.retirement, 'anchorControl') ? ['anchorControl'] : [])]);
      assert.match(payload.retirement.identitySha256, sha256);
      assert.ok(['accepted', 'rejected', 'unverified'].includes(payload.retirement.outcome), 'Invalid retirement check');
      if (Object.hasOwn(payload.retirement, 'reason')) assert.ok(payload.retirement.outcome === 'rejected' &&
        payload.retirement.reason === 'certificate-revoked', 'Invalid retirement rejection reason');
    } else assert.ok(!Object.hasOwn(payload, 'retirement'), 'Invalid retirement check');
    validateTlsAnchorObservation(payload);
    assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Observation is for a different target');
    assert.match(payload.workflow, identifier, 'Choose an enrolled workflow');
    assert.match(payload.policy, sha256, 'Pin the applied trust policy');
    assert.ok(['live', 'rehearsal'].includes(payload.lane), 'Identify whether the check is live or a rehearsal');
    assert.ok(['accepted', 'rejected', 'disallowed', 'unknown'].includes(payload.trust), 'Invalid trust result');
    assert.ok(['passed', 'failed', 'unverified'].includes(payload.operation), 'Invalid workflow result');
    if (['accepted', 'disallowed'].includes(payload.trust)) assert.match(payload.identitySha256, sha256);
    else assert.ok(payload.identitySha256 === null || sha256.test(payload.identitySha256), 'Invalid observed identity');
    assert.ok(typeof payload.detail === 'string' && payload.detail.length <= 300, 'Invalid diagnostic');
    const observed = Date.parse(payload.observedAt);
    assert.ok(Number.isFinite(observed) && payload.observedAt === date(observed) &&
      observed <= now + 5000 && observed >= now - 86400000, 'Invalid observation time');
    return { payload, signer };
  }

  #checkEnrollment(target, id, payload, signer) {
    const ssh = payload.endpoint?.operation === sshOperation;
    const workflow = this.workflow(target, id);
    assert.equal(payload.version, workflow.version, 'Workflow changed since this check was issued');
    assert.ok(workflow.paths.some(path => path.id === payload.path), 'Observation is outside required paths');
    const required = workflow.vantages?.[payload.path];
    if (ssh) assert.ok(required?.[0]?.endpoint?.operation === sshOperation, 'Enroll the SSH endpoint and fingerprints before submitting SSH checks');
    const observer = required?.find(item => item.id === payload.vantage && item.signer === signer);
    verifyHttpsEndpointPin(payload, signer, observer ?? required?.[0]);
    verifyLdapsAnchorEnrollment(payload, signer, observer);
    if (required) {
      assert.ok(observer, 'The check must be signed by the enrolled observer for this path and location');
      if (observer.endpoint && !hasHttpsEndpointPin(observer.endpoint)) assert.deepEqual(payload.endpoint, observer.endpoint, ssh ? 'The check must use the enrolled SSH endpoint' :
        observer.endpoint.operation === sshOperation ? 'The check must use the enrolled SSH endpoint' : 'The check must use the enrolled LDAPS endpoint');
    } else assert.ok(!Object.hasOwn(payload, 'vantage'), 'This path has no enrolled observer locations');
    const sources = Object.values(workflow.outcomes ?? {});
    assert.ok(!sources.some(rule => rule.signer === signer), 'An application outcome key cannot sign workflow probes');
    assert.ok(!Object.values(workflow.decisions ?? {}).some(rule => rule.signer === signer), 'A verifier key cannot sign workflow probes');
    assert.ok(!(workflow.consumers ?? []).some(rule => [rule.issuer, rule.distribution, rule.runtime].includes(signer)),
      'A consumer evidence key cannot sign workflow probes');
    assert.ok(!(workflow.telemetry ?? []).some(rule => rule.signer === signer), 'A passive runtime source cannot sign workflow probes');
    assert.ok(!this.graph?.settings(target, id).sources.some(rule => rule.signer === signer), 'A graph source cannot sign workflow probes');
    if (workflow.outcomes?.[payload.path] || workflow.decisions?.[payload.path]) {
      assert.match(payload.operationSha256, sha256, 'This path requires an operation reference');
    }
    const enrollment = this.topology?.dnsEnrollment(target, id, payload.path);
    assert.ok(!enrollment || matchesDnsPolicy(enrollment, payload), 'The check must use the current DNS policy for this path');
    return workflow;
  }

  restoreCanary(target, document, now) {
    const { payload, signer } = this.#signedCheck(target, document, now);
    const workflow = this.#checkEnrollment(target, payload.workflow, payload, signer);
    assert.ok(workflow.policy === payload.policy && payload.lane === 'live', 'Use the current live policy for the restoration canary');
    assert.ok(!workflow.outcomes?.[payload.path] && !workflow.decisions?.[payload.path] && !payload.operationSha256,
      'Choose a canary that can be verified by a standalone client check');
    assert.ok(payload.trust === 'accepted' && payload.operation === 'passed' && payload.retirement?.outcome !== 'accepted',
      'The restoration canary must pass');
    return { payload, workflowSha256: hash(workflow), maxAgeSeconds: workflow.maxAgeSeconds };
  }

  observe(target, id, document, now = Date.now()) {
    const { payload, signer } = this.#signedCheck(target, document, now);
    assert.equal(payload.workflow, id);
    return this.transaction(() => {
      const workflow = this.#checkEnrollment(target, id, payload, signer);
      if (payload.operationSha256) this.outcomes.bindCheck(payload);
      const params = [payload.targetSha256, id, payload.version, payload.path, checkStream(payload.policy, payload.lane, payload.vantage), payload.observedAt];
      const result = this.db.prepare('INSERT OR IGNORE INTO trust_checks' +
        ' (scope,workflow,version,path,policy,observed_at,document,received_at) VALUES (?,?,?,?,?,?,?,?)')
        .run(...params, JSON.stringify(document), date(now));
      if (!result.changes) {
        const prior = this.db.prepare('SELECT document FROM trust_checks WHERE scope=? AND workflow=? AND version=? AND path=?' +
          ' AND policy=? AND observed_at=?').get(...params);
        assert.equal(hash(parsed(prior)), hash(document), 'Conflicting observation at the same time');
      }
      if (workflow.policy === payload.policy && payload.lane === 'live') this.updateIncident(target, workflow, now);
      return payload;
    });
  }

  observeOutcome(target, id, document, now = Date.now()) {
    const scope = this.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'workflow-outcome', scope.trust.evidenceKeys);
    validateOutcome(payload);
    assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Application outcome is for a different target');
    assert.equal(payload.workflow, id);
    const observed = Date.parse(payload.observedAt);
    assert.ok(observed <= now + 5000 && observed >= now - 86400000, 'Application outcome is outside the receipt window');
    return this.transaction(() => {
      const workflow = this.workflow(target, id);
      assert.equal(payload.version, workflow.version, 'Workflow changed since this outcome was issued');
      matchOutcomeRule(payload, signer, workflow.outcomes?.[payload.path]);
      const required = workflow.vantages?.[payload.path];
      if (required) assert.ok(required.some(item => item.id === payload.vantage), 'Application outcome is outside required locations');
      else assert.ok(!payload.vantage, 'This path has no enrolled observer locations');
      this.outcomes.record(payload, document, now);
      if (workflow.policy === payload.policy && payload.lane === 'live') this.updateIncident(target, workflow, now);
      return payload;
    });
  }

  observeDecision(target, id, document, now = Date.now()) {
    const scope = this.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'workflow-verifier', scope.trust.evidenceKeys);
    validateDecision(payload);
    assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Verifier decision is for a different target');
    assert.equal(payload.workflow, id);
    const observed = Date.parse(payload.observedAt);
    assert.ok(observed <= now + 5000 && observed >= now - 86400000, 'Verifier decision is outside the receipt window');
    return this.transaction(() => {
      const workflow = this.workflow(target, id);
      assert.equal(payload.version, workflow.version, 'Workflow changed since this verifier decision was issued');
      matchDecisionRule(payload, signer, workflow.decisions?.[payload.path]);
      const required = workflow.vantages?.[payload.path];
      if (required) assert.ok(required.some(item => item.id === payload.vantage), 'Verifier decision is outside required locations');
      else assert.ok(!payload.vantage, 'This path has no enrolled observer locations');
      this.decisions.record(payload, document, now);
      if (workflow.policy === payload.policy && payload.lane === 'live') this.updateIncident(target, workflow, now);
      return payload;
    });
  }

  observeFederatedCache(target, id, document, now = Date.now()) {
    const scope = this.scope(target);
    const { payload, signer } = openFederatedCache(document, scope);
    const receivedAt = date(now);
    assert.ok(cacheReceiptTimingAllowed(payload.observedAt, receivedAt), 'Cache observation is outside the receipt window');
    return this.transaction(() => {
      const workflow = this.workflow(target, id);
      assert.ok(workflow.policy && workflow.monitoringSince && payload.observedAt >= workflow.monitoringSince &&
        receivedAt >= workflow.monitoringSince, 'Cache observation predates the current monitoring session');
      const path = workflow.paths.find(item => item.id === payload.path);
      const locations = path ? workflow.vantages?.[path.id]?.map(location => location.id) ?? [null] : [];
      matchFederatedCache(payload, signer, { targetSha256: scope.selected.targetSha256, workflow: id, version: workflow.version,
        policy: workflow.policy }, workflow.decisions?.[payload.path], locations);
      return this.federatedCaches.record(payload, document, receivedAt);
    });
  }

  federatedCacheReport(target, id, now = Date.now()) {
    const scope = this.scope(target);
    const health = this.healthReport(target, id, now);
    const { payload: snapshot } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
    const report = { schemaVersion: 1, kind: federatedCacheReportKind, targetSha256: scope.selected.targetSha256,
      workflow: id, at: snapshot.at, health, sources: this.federatedCaches.sources(snapshot) };
    return { ...verifyFederatedCacheReport(report, scope, now), evidence: seal(report, scope.privateKey) };
  }

  observeConsumer(target, id, document, now = Date.now()) {
    return this.recordConsumers(target, id, [document], now, false)[0];
  }

  observeConsumerRuntime(target, id, documents, now = Date.now()) {
    assert.ok(Array.isArray(documents) && documents.length === 2, 'Submit one signed load and one signed use observation');
    return this.recordConsumers(target, id, documents, now, true);
  }

  recordConsumers(target, id, documents, now, runtimeOnly) {
    const scope = this.scope(target);
    const observations = documents.map(document => {
      const { payload, signer } = openSignedEnvelope(document, 'workflow-consumer', scope.trust.evidenceKeys);
      validateConsumerEvidence(payload);
      assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Consumer observation is for a different target');
      assert.equal(payload.workflow, id, 'Consumer observation is for a different workflow');
      const observed = Date.parse(payload.observedAt);
      assert.ok(observed <= now && observed >= now - 86400000, 'Consumer observation is outside the receipt window');
      return { payload, signer, document };
    });
    if (runtimeOnly) {
      const [load, use] = observations;
      assert.ok(load.payload.stage === 'loaded' && use.payload.stage === 'exercised',
        'A process collector can submit only load and use observations');
      assert.equal(load.signer, use.signer, 'Use the same runtime signer for both observations');
      for (const field of ['consumer', 'version', 'path', 'vantage', 'policy', 'lane', 'observedAt']) {
        assert.equal(load.payload[field], use.payload[field], 'Process observations must share one enrollment and receipt time');
      }
    }
    return this.transaction(() => {
      const workflow = this.workflow(target, id);
      return observations.map(({ payload, signer, document }) => {
        assert.equal(payload.version, workflow.version, 'Workflow changed since this consumer observation was issued');
        matchConsumer(payload, signer, workflow.consumers?.find(rule => rule.id === payload.consumer));
        this.consumers.record(payload, document, now);
        return payload;
      });
    });
  }

  observeTelemetry(target, id, document, now = Date.now()) {
    const scope = this.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'workflow-telemetry', scope.trust.evidenceKeys);
    validateTelemetry(payload);
    assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Runtime telemetry is for another target');
    assert.equal(payload.workflow, id, 'Runtime telemetry is for another workflow');
    const observed = Date.parse(payload.observedAt);
    assert.ok(runtimeBatchTimingAllowed(observed, now), 'Runtime heartbeat is outside the receipt window');
    return this.transaction(() => {
      const workflow = this.workflow(target, id);
      assert.equal(payload.version, workflow.version, 'Workflow changed since this runtime batch was issued');
      const rule = workflow.telemetry?.find(item => item.source === payload.source);
      assert.ok(rule && rule.signer === signer && rule.path === payload.path && rule.vantage === payload.vantage && rule.profile === payload.profile,
        'Telemetry is outside its enrolled source, path, location, profile, or signer');
      const reports = payload.events.filter(item => item.outcome === 'compromise-reported');
      assert.ok(!reports.length || rule.allowCompromiseReports, 'This runtime source is not enrolled to report compromise');
      assert.ok(!reports.length || observed <= now, 'A signed compromise report batch cannot be dated after receipt');
      const { accepted, compromises } = this.telemetry.record(payload, document, rule, now);
      if (payload.lane === 'live' && payload.policy === workflow.policy) {
        this.updateRuntime(target, workflow, now, rule.source, accepted > 0 && observed <= now ? payload.batchSha256 : null);
        if (compromises.length) this.queueSourceCompromises(target, workflow, rule, compromises, now);
      }
      return { source: payload.source, accepted, coverage: payload.coverage, observedAt: payload.observedAt };
    });
  }

  consumerReport(target, id, now = Date.now(), { includeFirstUse = true } = {}) {
    const scope = this.scope(target);
    const workflow = this.workflow(target, id);
    const { policy, monitoringSince: since } = workflow;
    assert.ok(policy && since, 'Enable live monitoring before exporting consumer state');
    const report = { schemaVersion: 1, kind: 'trust-consumer-report', targetSha256: scope.selected.targetSha256, workflow: id,
      version: workflow.version, policy, since, at: date(now), lane: 'live', maxAgeSeconds: workflow.maxAgeSeconds,
      ...(includeFirstUse && { firstUseOrder: 'state-time' }),
      ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }),
      paths: workflow.paths.map(path => path.id), requiredLocations: workflow.vantages ?? {},
      requiredOutcomes: workflow.outcomes ?? {}, requiredDecisions: workflow.decisions ?? {},
      consumers: this.consumers.assess(workflow, scope, policy, 'live', now, since, {}, true, { includeFirstUse }) };
    return { ...report, evidence: seal(report, scope.privateKey) };
  }

  currentConsumerEvidence(target, id, now = Date.now()) {
    return {
      consumers: this.consumerReport(target, id, now).evidence,
      workflowHealth: this.healthReport(target, id, now),
    };
  }

  runtimeReport(target, id, now = Date.now(), { includeWindowReceipts = false } = {}) {
    const scope = this.scope(target);
    const workflow = this.workflow(target, id);
    const { policy, monitoringSince: since } = workflow;
    const exported = includeWindowReceipts ? { remaining: runtimeCorrelationByteLimit - 2, receipts: {}, truncated: false } : null;
    const sources = this.telemetry.summary(workflow, scope, policy, 'live', now, since, { detail: true, includeWindowReceipts }).map(row => ({ ...row,
      recent: row.recent.map(item => ({ ...item, correlated: this.telemetry.correlate(row.rule, item.event, workflow, scope,
        policy, 'live', this.decisions, this.outcomes, now, since, row.windowReceipts?.status === 'replayable' ? exported : null) })),
    }));
    const correlationEvidence = exported && {
      schemaVersion: 3, paths: workflow.paths.map(path => path.id), locations: workflow.vantages ?? {},
      decisions: workflow.decisions ?? {}, outcomes: workflow.outcomes ?? {}, maxAgeSeconds: workflow.maxAgeSeconds,
      reservedProbeKeys: [...new Set([...(workflow.consumers ?? []).flatMap(rule => [rule.issuer, rule.distribution, rule.runtime]),
        ...(this.graph?.settings(target, id).sources ?? []).map(rule => rule.signer)])].sort(),
      receipts: exported.receipts, truncated: exported.truncated,
    };
    const report = { schemaVersion: 1, kind: 'trust-runtime-report', targetSha256: scope.selected.targetSha256, workflow: id, version: workflow.version,
      policy: policy ?? null, since: since ?? null, at: date(now), sourceEvidenceVersion: 2, signalEvidenceVersion: 1,
      ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }),
      ...(includeWindowReceipts && { windowEvidenceVersion: 2, heartbeatEvidenceVersion: 1, correlationEvidence,
        notificationRouting: this.#runtimeRoutingEvidence(scope.selected.targetSha256, workflow, date(now)) }), sources };
    return { ...report, evidence: seal(report, scope.privateKey) };
  }

  #runtimeRoutingEvidence(scope, workflow, at) {
    const rows = this.db.prepare(`SELECT id,document FROM trust_notifications WHERE scope=?
      AND json_extract(document,'$.workflow')=? AND json_extract(document,'$.at') BETWEEN ? AND ?
      AND json_extract(document,'$.runtime.version')=? AND json_extract(document,'$.runtime.policy')=?
      AND json_extract(document,'$.runtime.since')=? ORDER BY rowid DESC LIMIT ?`)
      .all(scope, workflow.id, workflow.monitoringSince ?? at, at, workflow.version, workflow.policy, workflow.monitoringSince, runtimeRoutingLimit + 1);
    const notices = [];
    let remaining = runtimeRoutingByteLimit - 2;
    let truncated = rows.length > runtimeRoutingLimit;
    for (const row of rows.slice(0, runtimeRoutingLimit)) {
      const event = parsed(row);
      const { path, vantage } = event.findings[0];
      const deliveries = this.notificationStatus.acceptedForEvent(row.id).filter(item => item.dispatchProof && item.acceptedAt <= at);
      const notice = { id: row.id, kind: event.kind, source: event.runtime.source, path, observer: vantage,
        queuedAt: event.at, queuedSupportGroup: event.recipients[0], deliveries };
      const bytes = Buffer.byteLength(JSON.stringify(notice)) + 1;
      if (bytes > remaining) { truncated = true; break; }
      notices.push(notice);
      remaining -= bytes;
    }
    return { schemaVersion: 1, notices, truncated };
  }

  queueSourceCompromises(target, workflow, rule, reports, now) {
    const scope = this.scope(target).selected.targetSha256;
    const path = workflow.paths.find(item => item.id === rule.path);
    const { owner: supportGroup } = runtimeSupportGroup(workflow, this.snapshot(target), path);
    const since = date(Math.max(Date.parse(workflow.monitoringSince), now - rule.windowSeconds * 1000));
    const insert = this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
    for (const report of reports) {
      if (report.at < since) continue;
      const { subjectKind, subjectSha256, assessment } = report.compromise;
      const id = hash({ scope, workflow: workflow.id, version: workflow.version, policy: workflow.policy, source: rule.source, event: report.id });
      const message = { id, kind: 'trust-runtime-compromise-reported', target, workflow: workflow.id, name: workflow.name,
        at: date(now), recipients: [supportGroup.id], runtime: runtimeNoticeScope(workflow, rule.source),
        findings: [{ path: path.id, from: path.from.name, to: path.to.name, vantage: rule.vantage, supportGroup, status: 'compromise-reported',
          detail: rule.source + ' reports ' + assessment + ' compromise of ' + subjectKind + ' ' + subjectSha256.slice(0, 12) }] };
      insert.run(id, scope, now, JSON.stringify(message));
    }
  }

  updateRuntime(target, workflow, now, source, batch = null) {
    if (!workflow.policy || !workflow.telemetry?.length) return;
    const scope = this.scope(target);
    const snapshot = this.snapshot(target);
    const rows = this.telemetry.summary(workflow, scope, workflow.policy, 'live', now, workflow.monitoringSince, { source });
    for (const row of rows) {
      const previous = this.telemetry.remember(scope.selected.targetSha256, workflow, workflow.policy, row);
      if (previous === row.status || (!runtimeAlerts.includes(row.status) &&
        !(row.status === 'within-threshold' && runtimeAlerts.includes(previous)))) continue;
      const path = row.path;
      const { owner: supportGroup } = runtimeSupportGroup(workflow, snapshot, path);
      const message = { id: hash({ scope: scope.selected.targetSha256, workflow: workflow.id, version: workflow.version, source: row.rule.source }),
        kind: row.status === 'within-threshold' ? 'trust-runtime-within-threshold' : row.status === 'degraded' ? 'trust-runtime-anomaly' : 'trust-runtime-coverage-gap',
        at: date(now), target, workflow: workflow.id, name: workflow.name, recipients: [supportGroup.id],
        runtime: runtimeNoticeScope(workflow, row.rule.source),
        findings: [{ path: path.id, from: path.from.name, to: path.to.name, vantage: row.rule.vantage, supportGroup, status: row.status,
          detail: row.rule.source + ' · ' + row.counts.failed + ' failed · ' + row.counts.passed + ' passed · ' + row.counts.unknown + ' unknown' }] };
      const id = hash(message);
      const queued = this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
        .run(id, scope.selected.targetSha256, now, JSON.stringify(message));
      if (queued.changes && row.status === 'degraded') {
        this.telemetry.rememberAnomaly(scope.selected.targetSha256, workflow, row, message.at, id, supportGroup.id, batch);
      }
    }
  }

  monitor(target, id, actor, input, now = Date.now()) {
    requireShape(input, ['version', 'policy']);
    assert.match(input.policy, sha256, 'Pin the live trust policy');
    return this.transaction(() => {
      const workflow = this.workflow(target, id);
      assert.equal(workflow.version, input.version, 'Workflow changed; reload before enabling monitoring');
      if (workflow.policy === input.policy) return workflow;
      workflow.policy = input.policy;
      workflow.monitoringSince = date(now);
      workflow.monitoringEnabledBy = actor;
      this.db.prepare('UPDATE trust_workflows SET document=? WHERE scope=? AND id=?')
        .run(JSON.stringify(workflow), this.scope(target).selected.targetSha256, id);
      this.updateIncident(target, workflow, now);
      return workflow;
    });
  }

  evaluate(target, workflow, policy, now = Date.now(), since = '', lane = 'live',
    { retainTransportConfirmation = false, retainCoverageBasis = false } = {}) {
    const scope = this.scope(target);
    const at = date(now);
    const snapshot = this.snapshot(target);
    const discovery = snapshot?.workflows.find(draft => draft.id === workflow.id);
    const ownershipIssues = new Map((snapshot?.unmatched ?? []).map(item => [item.id, item.reason]));
    const check = this.db.prepare('SELECT document,received_at FROM trust_checks WHERE scope=? AND workflow=? AND version=? AND path=?' +
      ' AND policy=? AND observed_at>=? AND observed_at<=? AND (received_at IS NULL OR received_at<=?) ORDER BY observed_at DESC LIMIT 2');
    const paths = workflow.paths.map(path => {
      const enrollment = this.topology?.dnsEnrollment(target, workflow.id, path.id);
      const outcomeRule = workflow.outcomes?.[path.id];
      const decisionRule = workflow.decisions?.[path.id];
      const state = item => workflowProbeState(item, now, workflow.maxAgeSeconds, enrollment);
      const assess = location => {
        const observations = policy ? check.all(scope.selected.targetSha256, workflow.id, workflow.version, path.id,
          checkStream(policy, lane, location?.id), since, at, at).map(row => {
          const document = parsed(row);
          return { document, ...openSignedEnvelope(document, 'workflow-check', scope.trust.evidenceKeys).payload, receivedAt: row.received_at };
        }) : [];
        const [latest, previous] = observations;
        const basisOptions = { includeCoverageBasis: retainCoverageBasis };
        const outcome = outcomeRule ? this.outcomes.assess(latest, outcomeRule, scope.trust.evidenceKeys, now, since, workflow.maxAgeSeconds,
          basisOptions) : null;
        const decisions = decisionRule ? this.decisions.assess(latest, decisionRule, scope.trust.evidenceKeys, now, since, workflow.maxAgeSeconds,
          basisOptions) : null;
        const transportStatus = state(latest);
        const outcomeStatus = outcome?.status === 'failed' ? 'broken' : outcome?.status === 'passed' ? 'healthy' : 'unverified';
        const verifierStatus = decisions ? summarizeDecisions(decisions) : 'healthy';
        const status = summaryState([{ status: transportStatus }, ...(outcome ? [{ status: outcomeStatus }] : []), { status: verifierStatus }]);
        const failedDecision = decisions?.find(item => item.status === 'policy-violation' || item.status === 'denied');
        const transportConfirmed = transportStatus === 'broken' && state(previous) === 'broken';
        const immediateFailure = status === 'policy-violation' || Boolean(failedDecision) || outcome?.status === 'failed';
        const policyViolation = failedDecision?.status === 'policy-violation';
        const verifierDetail = failedDecision ? 'Verifier ' + (policyViolation ? 'policy violation' : 'denied') +
          ' · ' + failedDecision.decision.source + ' · ' + failedDecision.decision.action + ' · ' +
          ((policyViolation && delegatedIdentityMismatch(decisionRule, failedDecision.decision)) || failedDecision.decision.reason) : null;
        const outcomeDetail = outcome && outcome.status !== 'passed' && ['healthy', 'unverified'].includes(transportStatus) ?
          (outcome.status === 'failed' ? 'Application assertion failed: ' : 'Application outcome unverified: ') + outcome.assertion : null;
        const deadline = Date.parse(latest?.observedAt ?? since) + workflow.maxAgeSeconds * 1000;
        return { ...(location && { vantage: location.id }), status,
          confirmedFailure: immediateFailure || transportConfirmed,
          ...(retainTransportConfirmation && transportConfirmed && !immediateFailure && {
            priorTransportFailure: { evidence: previous.document, receivedAt: previous.receivedAt,
              ...(enrollment && { dnsEnrollment: enrollment }) },
          }),
          expiresAt: Number.isFinite(deadline) ? date(deadline) : null,
          observedAt: latest?.observedAt ?? null, probeReceivedAt: latest?.receivedAt ?? null,
          identitySha256: latest?.identitySha256 ?? null, trust: latest?.trust ?? null,
          detail: verifierDetail ?? outcomeDetail ?? latest?.detail ?? null, dns: latest?.dns ?? null, retirement: latest?.retirement ?? null,
          ...(latest?.operationSha256 && { operationSha256: latest.operationSha256 }),
          ...(latest?.endpoint && { endpoint: latest.endpoint }), ...(latest?.ssh && { ssh: latest.ssh }),
          ...(outcome && { outcome, detailSource: outcomeDetail ? 'application' : 'probe' }),
          ...(decisions && { decisions, ...(verifierDetail && { detailSource: 'verifier' }) }),
          transport: latest?.transport ?? null, evidence: latest?.document ?? null };
      };
      const locations = workflow.vantages?.[path.id]?.map(assess);
      const summary = locations ? locations.find(check => check.status === summaryState(locations)) : assess();
      const currentPath = discovery?.edges.find(edge => edge.id === path.id);
      const ownershipIssue = ownershipIssues.get(path.to.id);
      const currentCi = ownershipIssue === 'ambiguous-ci' ? null : currentPath?.to.ci;
      const currentOwnership = currentCi?.id ? { ciId: currentCi.id, ownerId: currentCi.owner?.id ?? null,
        supportGroupId: currentCi.support?.id ?? null } : null;
      const support = pathSupportGroup(workflow, discovery, path, currentPath, ownershipIssue);
      return { ...summary, path, ...support, currentOwnership,
        ...(ownershipIssue && { ownershipIssue }), ...(locations && { locations }) };
    });
    return { state: summaryState(paths), paths, probeReceiptCutoff: true, ...(workflow.vantages && { requiredLocations: workflow.vantages }),
      ...(workflow.outcomes && { requiredOutcomes: workflow.outcomes, ...(retainCoverageBasis && { applicationCoverageBasis: true }) }),
      ...(workflow.decisions && { requiredDecisions: workflow.decisions, ...(retainCoverageBasis && { verifierCoverageBasis: true }) }) };
  }

  #nextIncidentNotice(scope, workflow, id) {
    const row = this.db.prepare(`SELECT count(*) AS notices FROM trust_notifications
      WHERE scope=? AND json_extract(document,'$.workflow')=? AND json_extract(document,'$.id')=?
        AND json_extract(document,'$.kind') IN ('trust-incident-opened','trust-incident-updated','trust-incident-reassigned','trust-incident-recovered')`)
      .get(scope, workflow, id);
    return row.notices + 1;
  }

  updateIncident(target, workflow, now) {
    if (!workflow.policy) return;
    const scope = this.scope(target).selected.targetSha256;
    const health = this.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince);
    const prior = parsed(this.db.prepare('SELECT document FROM trust_incidents WHERE scope=? AND workflow=?').get(scope, workflow.id));
    const pairs = health.paths.flatMap(path => pathChecks(path).map(check => ({ ...check, path: path.path, owner: path.owner })));
    const findings = pairs.filter(check => check.confirmedFailure ||
      (check.status === 'unverified' && Date.parse(incidentCoverageDeadline(check)) <= now));
    if (!findings.length && prior?.open) this.relationships.replace(scope, prior, []);
    if (!findings.length && health.state !== 'healthy') return;
    if (!findings.length && !prior?.open) return;
    const previousScope = prior?.open ? incidentScope(prior) : [];
    const affected = new Map(previousScope.map(item => [incidentPairKey(item), item]));
    for (const item of findings) {
      const since = incidentFindingCutoff(item) ?? date(now);
      const entry = { path: item.path.id, ...(item.vantage && { vantage: item.vantage }), since };
      const key = incidentPairKey(entry);
      if (!affected.has(key) || affected.get(key).since < since) affected.set(key, entry);
    }
    if (!findings.length && [...affected.values()].some(entry => !pairs.some(check => check.path.id === entry.path &&
      check.vantage === entry.vantage && passesAfter(check, entry.since)))) return;
    const assignee = prior?.open ? prior.assignee : null;
    const incident = { id: prior?.open ? prior.id : hash({ scope, workflow: workflow.id, openedAt: date(now) }),
      workflow: workflow.id, name: workflow.name, open: Boolean(findings.length), at: date(now),
      findings: findings.map(item => ({ path: item.path.id, from: item.path.from.name, to: item.path.to.name,
        supportGroup: item.owner, status: item.status, detail: item.detail, ...(item.vantage && { vantage: item.vantage }) })),
      affected: [...affected.values()],
      recipients: findings.length ? assignee ? [assignee.id] : [...new Set(findings.map(item => item.owner.id))].sort() : prior.recipients };
    const findingSummary = item => [item.path, item.vantage ?? null, item.status, item.supportGroup.id];
    const sameFindings = prior?.open === incident.open && hash(prior.findings.map(findingSummary)) === hash(incident.findings.map(findingSummary));
    if (incident.open) this.relationships.replace(scope, incident, incidentSignals(findings));
    if (sameFindings && hash(previousScope) === hash(incident.affected)) return;
    if (prior?.open && incident.open) incident.recipients = [...new Set([...prior.recipients, ...incident.recipients])].sort();
    if (!sameFindings) {
      incident.noticeSequence = this.#nextIncidentNotice(scope, workflow.id, incident.id);
      if (incident.open && assignee) incident.noticeRecipients = [assignee.id];
    }
    const checkpoint = this.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince, 'live',
      { retainTransportConfirmation: incident.open, retainCoverageBasis: true });
    this.db.prepare('INSERT INTO trust_incidents VALUES (?,?,?) ON CONFLICT(scope,workflow) DO UPDATE SET document=excluded.document')
      .run(scope, workflow.id, JSON.stringify(assignee ? { ...incident, assignee } : incident));
    this.db.prepare('INSERT INTO trust_incident_events VALUES (?,?,?)').run(scope, workflow.id, JSON.stringify(incident));
    this.db.prepare('INSERT OR IGNORE INTO trust_incident_checks VALUES (?,?,?)').run(scope, hash(incident), JSON.stringify({
      version: workflow.version, policy: workflow.policy, since: workflow.monitoringSince, maxAgeSeconds: workflow.maxAgeSeconds,
      ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }),
      successCriterion: workflow.successCriterion, ...checkpoint, incidentCoverageBasis: true,
      ...(incident.open && { transportFailureConfirmation: true }),
    }));
    if (sameFindings) return;
    const kind = incident.open ? prior?.open ? 'trust-incident-updated' : 'trust-incident-opened' : 'trust-incident-recovered';
    const message = incidentStateNotice(target, kind, incident);
    this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
      .run(hash(message), scope, now, JSON.stringify(message));
  }

  incident(target, workflow, id) {
    const scope = this.scope(target).selected.targetSha256;
    const { events, actions } = readIncidentHistory(this.db, scope, workflow, id);
    const deliveries = this.db.prepare("SELECT id,attempts,sent_at,confirmed_at,json_extract(document,'$.kind') AS kind," +
      " json_extract(document,'$.noticeSequence') AS noticeSequence, json_extract(document,'$.deliveryBackup') AS backup," +
      " json_extract(document,'$.supersededBy') AS supersededBy FROM trust_notifications" +
      " WHERE scope=? AND json_extract(document,'$.workflow')=? AND json_extract(document,'$.id')=? ORDER BY rowid").all(scope, workflow, id)
      .map(({ id, attempts, sent_at, confirmed_at, kind, noticeSequence, backup, supersededBy }) => ({
        id, attempts, deliveredAt: sent_at, kind, ...(noticeSequence !== null && { noticeSequence }),
        ...(confirmed_at && { confirmedAt: confirmed_at }),
        ...(backup && { backup: JSON.parse(backup) }),
        ...(supersededBy && { supersededBy }),
      }));
    return { id, events, actions, deliveries };
  }

  latestIncidentEvent(target, workflow, id) {
    assert.match(id, sha256, 'Choose an incident');
    const scope = this.scope(target).selected.targetSha256;
    const row = this.db.prepare("SELECT document FROM trust_incident_events WHERE scope=? AND workflow=? " +
      "AND json_extract(document,'$.id')=? ORDER BY rowid DESC LIMIT 1").get(scope, workflow, id);
    assert.ok(row, 'Incident is outside this workflow or target');
    return parsed(row);
  }

  incidentWindow(target, id, from, to, now = Date.now(), { includeCarryIn = false, includeCheckpoints = false } = {}) {
    const scope = this.scope(target);
    const { version, policy, monitoringSince } = this.workflow(target, id);
    assert.match(policy, sha256, 'Enable workflow monitoring before exporting an incident window');
    const at = date(now);
    validateIncidentWindow({ monitoringSince, from, to, at });
    const targetSha256 = scope.selected.targetSha256;
    const earliest = includeCarryIn ? '' : from;
    const boundaries = this.db.prepare(`
      WITH checkpoints AS MATERIALIZED (
        SELECT opening.document AS opening, json_extract(opening.document,'$.id') AS id,
          json_extract(opening.document,'$.at') AS openedAt,
          (SELECT closing.document FROM trust_incident_events closing
            WHERE closing.scope=opening.scope AND closing.workflow=opening.workflow
              AND json_extract(closing.document,'$.id')=json_extract(opening.document,'$.id')
              AND json_extract(closing.document,'$.open')=0 AND json_extract(closing.document,'$.at')<=?
            ORDER BY json_extract(closing.document,'$.at'), closing.rowid LIMIT 1) AS closing
        FROM trust_incident_events opening
        WHERE opening.scope=? AND opening.workflow=? AND json_extract(opening.document,'$.at')>=? AND json_extract(opening.document,'$.at')<?
          AND json_extract(opening.document,'$.open')=1
          AND opening.rowid=(SELECT MIN(history.rowid) FROM trust_incident_events history
            WHERE history.scope=opening.scope AND history.workflow=opening.workflow
              AND json_extract(history.document,'$.id')=json_extract(opening.document,'$.id'))
      )
      SELECT id, openedAt, json_extract(closing,'$.at') AS closedAt, opening, closing FROM checkpoints
      WHERE openedAt>=? OR closedAt IS NULL OR closedAt>?
      ORDER BY openedAt,id LIMIT ?
    `).all(to, targetSha256, id, earliest, to, from, from, incidentWindowLimit + 1);
    assert.ok(boundaries.length <= incidentWindowLimit, 'Choose a shorter reporting window to include every recorded incident');
    const checks = includeCheckpoints && this.db.prepare('SELECT document FROM trust_incident_checks WHERE scope=? AND event=?');
    const digest = document => {
      if (document === null) return null;
      const event = JSON.parse(document);
      return incidentCheckpointDigest(event, parsed(checks.get(targetSha256, hash(event))));
    };
    const incidents = boundaries.map(({ id, openedAt, closedAt, opening, closing }) => ({ id, openedAt, closedAt,
      ...(includeCheckpoints && { openingCheckpointSha256: digest(opening), closingCheckpointSha256: digest(closing) }) }));
    return seal({ schemaVersion: 1, kind: incidentWindowKind, targetSha256, workflow: id, version, policy,
      ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }),
      monitoringSince, from, to, at, incidents, ...(includeCarryIn && { includesCarryIn: true, includesEarlierSessions: true }),
      ...(includeCheckpoints && { includesCheckpoints: true }) }, scope.privateKey);
  }

  incidentResponse(target, id, incidentId, now = Date.now()) {
    const report = this.incident(target, id, incidentId);
    const latest = report.events.at(-1);
    const lastOpen = report.events.findLast(event => event.open);
    const scope = this.scope(target).selected.targetSha256;
    const workflow = this.workflow(target, id);
    const stored = parsed(this.db.prepare('SELECT document FROM trust_incident_checks WHERE scope=? AND event=?')
      .get(scope, hash(latest)));
    const health = latest.open
      ? this.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince)
      : stored;
    const paths = new Map(health?.paths.map(group => [group.path.id, group]));
    const affected = incidentScope(lastOpen ?? latest);
    const locationKey = (path, vantage) => JSON.stringify([path, vantage ?? null]);
    const affectedLocations = new Set(affected.map(({ path, vantage }) => locationKey(path, vantage)));
    const requirement = (path, group, check, vantage, since, previous) => {
      return { path, vantage: vantage ?? null, since,
        from: group?.path.from.name ?? previous?.from ?? path, to: group?.path.to.name ?? previous?.to ?? '',
        status: !check ? 'missing' : check.status !== 'healthy' ? check.status :
          since === null ? 'healthy' : passesAfter(check, since) ? 'verified' : 'needs-new-observation',
        detail: check?.detail ?? previous?.detail ?? null,
        outcomeStatus: check?.outcome?.status ?? null,
        denialReason: check?.decisions?.find(item => item.purpose === 'operation' && item.status === 'denied')?.decision.reason ?? null,
        supportGroup: group?.owner?.name ?? previous?.supportGroup?.name ?? null,
        outcome: health?.requiredOutcomes?.[path]?.assertion ?? null,
        verifyDecision: Boolean(health?.requiredDecisions?.[path]),
        rejectRetired: Boolean(health?.requiredDecisions?.[path]?.retiredCredentialSha256) };
    };
    const requirements = affected.map(({ path, vantage, since }) => {
      const group = paths.get(path);
      const check = group && pathChecks(group).find(item => item.vantage === vantage);
      const previous = lastOpen?.findings.find(item => item.path === path && item.vantage === vantage);
      return requirement(path, group, check, vantage, since, previous);
    });
    const otherRequirements = [...paths.values()].flatMap(group => pathChecks(group)
      .filter(check => !affectedLocations.has(locationKey(group.path.id, check.vantage)))
      .map(check => requirement(group.path.id, group, check, check.vantage, null)));
    const sent = report.deliveries.at(-1);
    const opening = report.deliveries.find(item => item.kind === 'trust-incident-opened');
    const routeEvents = report.deliveries.filter(item => item === opening || item === sent || item.kind === 'trust-incident-reassigned').map(item => ({
      kind: item.kind, routes: this.notificationStatus.forEvent(item.id),
      ...(item.backup && { backup: item.backup }),
      ...(item.supersededBy && { supersededBy: item.supersededBy }),
    })).filter(item => item.routes.length || item.supersededBy);
    const waitingForEarlierAlert = sent && !sent.deliveredAt && !sent.attempts &&
      report.deliveries.slice(0, -1).some(item => !item.deliveredAt && !item.supersededBy);
    const failure = sent && !sent.deliveredAt && this.db.prepare('SELECT reason FROM trust_notification_failures WHERE id=?').get(sent.id);
    const assignment = report.actions.findLast(action => action.type === 'reassigned') ?? null;
    const assignmentEvent = assignment && report.events.find(event => hash(event) === assignment.incidentStateSha256);
    const accepted = assignmentEvent ? this.notificationStatus.acceptedForEvent(hash(assignmentNotice(target, assignmentEvent, assignment))) : [];
    const deployment = this.#incidentDeployments(target, id, report, now);
    return { ...report, ...(deployment && { deploymentContext: deployment.context }), response: {
      successCriterion: stored?.successCriterion ?? workflow.successCriterion,
      currentWorkflowState: health?.state ?? 'unverified', requirements, otherRequirements,
      relationships: latest.open ? this.relationships.related(scope, incidentId) : { matches: [], more: false },
      assignment,
      ...(assignment && { assignmentDelivery: { acceptedAt: assignedTeamAcceptance(accepted, assignment.group.id),
        sharedOrBackupAccepted: accepted.some(receipt => receipt.backup || receipt.group === null) } }),
      ...(latest.open && { assignmentOptions: this.#assignmentOptions(target, workflow) }),
      notification: { status: !sent ? 'not-recorded' : sent.deliveredAt ? 'delivered' :
        failure?.reason ?? (sent.attempts ? 'retrying' : 'queued'),
      attempts: sent?.attempts ?? 0, deliveredAt: sent?.deliveredAt ?? null,
      ...(waitingForEarlierAlert && { waitingForEarlierAlert: true }), ...(routeEvents.length && { events: routeEvents }) },
    } };
  }

  incidentInbox(targets, { target, state, owner, search, offset }) {
    assert.ok(['open', 'recovered'].includes(state), 'Choose open or recovered incidents');
    assert.ok(!target || targets.includes(target), 'Choose an accessible target');
    assert.ok(owner.length <= 120 && search.length <= 160 && Number.isSafeInteger(offset) && offset >= 0,
      'Invalid incident inbox filters');
    const pageSize = 25;
    const scopes = JSON.stringify(Object.fromEntries((target ? [target] : targets).map(id => [id, this.scope(id).selected.targetSha256])));
    const rows = this.db.prepare(`
      WITH queued AS (
        SELECT allowed.key AS target, i.scope, i.workflow, i.document, w.document AS definition,
          json_extract(i.document,'$.at') AS updatedAt,
          EXISTS(SELECT 1 FROM json_each(i.document,'$.findings') AS f
            WHERE json_extract(f.value,'$.status') <> 'unverified') AS failed
        FROM json_each(?) AS allowed
        JOIN trust_incidents AS i ON i.scope=allowed.value AND json_extract(i.document,'$.open')=?
        JOIN trust_workflows AS w ON w.scope=i.scope AND w.id=i.workflow
        WHERE (?='' OR EXISTS(SELECT 1 FROM json_each(i.document,'$.findings') AS f
          WHERE instr(lower(json_extract(f.value,'$.supportGroup.name')),lower(?))>0
             OR lower(json_extract(f.value,'$.supportGroup.id'))=lower(?))
          OR EXISTS(SELECT 1 FROM json_each(i.document,'$.recipients') AS r WHERE lower(r.value)=lower(?))
          OR instr(lower(json_extract(i.document,'$.assignee.name')),lower(?))>0)
          AND (?='' OR instr(lower(i.workflow),lower(?))>0 OR instr(lower(json_extract(i.document,'$.name')),lower(?))>0)
        ORDER BY failed DESC, updatedAt DESC, target, i.workflow
        LIMIT ? OFFSET ?
      )
      SELECT queued.*,
        EXISTS(SELECT 1 FROM trust_incident_actions a
          WHERE a.scope=queued.scope
          AND a.incident=json_extract(queued.document,'$.id') AND json_extract(a.document,'$.type')='acknowledged') AS acknowledged
      FROM queued ORDER BY failed DESC, updatedAt DESC, target, workflow
    `).all(scopes, state === 'open' ? 1 : 0, owner, owner, owner, owner, owner, search, search, search, pageSize + 1, offset);
    return { offset, next: rows.length > pageSize ? offset + pageSize : null,
      incidents: rows.slice(0, pageSize).map(row => {
        const { id, workflow: workflowId, name, open, at, findings, recipients, assignee } = parsed(row);
        const workflow = JSON.parse(row.definition);
        const relationships = open ? this.relationships.related(row.scope, id) : { matches: [], more: false };
        const causes = [...new Map(relationships.matches.filter(match => match.confidence === 'confirmed')
          .map(match => [match.cause, { cause: match.cause, reason: match.reason }])).values()];
        return { id, workflow: workflowId, name, open, at, target: row.target, successCriterion: workflow.successCriterion,
          ...(causes.length === 1 && { sharedCause: causes[0] }),
          findingCount: findings.length, findings: findings.slice(0, 3), recipients: recipients.slice(0, 3),
          ...(assignee && { assignee }),
          priority: row.failed ? 'failure' : open ? 'coverage' : 'recovered',
          acknowledged: Boolean(row.acknowledged) };
      }) };
  }

  respond(target, workflow, actor, input, now = Date.now()) {
    const reassign = input?.type === 'reassigned';
    requireShape(input, ['incident', 'request', 'type', 'note', ...(reassign ? ['group', 'previousAssignment'] : [])]);
    assert.match(input.incident, sha256);
    assert.match(input.request, incidentResponseRequest, 'Invalid response request identifier');
    assert.ok(['acknowledged', 'mitigation', 'reassigned'].includes(input.type) && typeof input.note === 'string' && input.note.length <= 1600,
      'Enter a response of at most 1600 characters');
    const note = input.note.trim();
    assert.ok(input.type === 'acknowledged' ? !note : note, 'Enter a reason for the incident response');
    const scope = this.scope(target).selected.targetSha256;
    return this.transaction(() => {
      const incident = this.incident(target, workflow, input.incident);
      const prior = incident.actions.find(item => item.request === input.request);
      if (prior) {
        assert.ok(prior.actor === actor && prior.type === input.type && prior.note === note &&
          (!reassign || prior.group.id === input.group && prior.previousAssignment === input.previousAssignment),
        'Conflicting incident response request');
        return prior;
      }
      if (input.type === 'acknowledged') {
        const previous = incident.actions.find(item => item.type === 'acknowledged');
        if (previous) return previous;
        assert.ok(incident.events.at(-1).open, 'This incident already recovered');
      }
      const record = { request: input.request, actor, type: input.type, note, at: date(now) };
      if (reassign) this.#assignIncident(target, scope, incident, input, record, now);
      this.db.prepare('INSERT INTO trust_incident_actions VALUES (?,?,?,?)').run(scope, incident.id, input.request, JSON.stringify(record));
      return record;
    });
  }

  #assignmentOptions(target, workflow) {
    const services = this.snapshot(target)?.services ?? [];
    const nodes = [workflow.entry, ...workflow.paths.map(path => path.to), ...services];
    const groups = new Map();
    for (const { ci } of nodes) {
      const group = ci?.support;
      if (typeof group?.id === 'string' && incidentSupportGroup.test(group.id)) {
        groups.set(group.id, { id: group.id, name: String(group.name ?? '').trim().slice(0, 160) || group.id });
      }
    }
    return [...groups.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  }

  #assignIncident(target, scope, incident, input, record, now) {
    const event = incident.events.at(-1);
    assert.ok(event.open, 'This incident already recovered');
    const prior = incident.actions.findLast(action => action.type === 'reassigned');
    assert.equal(input.previousAssignment, prior?.request ?? null, 'Incident assignment changed. Reload the incident before reassigning.');
    const group = this.#assignmentOptions(target, this.workflow(target, event.workflow)).find(option => option.id === input.group);
    assert.ok(group, 'Choose a support group from the enrolled target');
    const fromGroups = prior ? [prior.group.id] : event.recipients;
    assert.ok(fromGroups.length !== 1 || fromGroups[0] !== group.id, 'This incident is already assigned to that team');
    const current = parsed(this.db.prepare('SELECT document FROM trust_incidents WHERE scope=? AND workflow=?').get(scope, event.workflow));
    assert.ok(current?.id === event.id && current.open, 'This incident already recovered');
    Object.assign(record, { group, previousAssignment: input.previousAssignment, fromGroups, incidentStateSha256: hash(event),
      noticeSequence: this.#nextIncidentNotice(scope, event.workflow, incident.id) });
    const message = assignmentNotice(target, event, record);
    const notification = hash(message);
    this.db.prepare(`UPDATE trust_notifications SET document=json_set(document,'$.supersededBy',?)
      WHERE scope=? AND sent_at IS NULL AND json_extract(document,'$.id')=?
        AND json_extract(document,'$.supersededBy') IS NULL`).run(notification, scope, event.id);
    this.db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
      .run(notification, scope, now, JSON.stringify(message));
    const recipients = [...new Set([...current.recipients, group.id])].sort();
    this.db.prepare('UPDATE trust_incidents SET document=? WHERE scope=? AND workflow=?')
      .run(JSON.stringify({ ...current, recipients, assignee: group }), scope, event.workflow);
  }

  #incidentDeployments(target, workflow, incident, now, checks) {
    const history = this.releaseStore?.incidentArtifactHistory(target, workflow);
    if (!history) return null;
    const scope = this.scope(target);
    const details = { ...incident, workflow,
      checks: checks ?? readIncidentCheckpoints(this.db, scope.selected.targetSha256, incident.events) };
    const window = incidentDeploymentWindow(details);
    if (!window) return null;
    const records = [];
    const releases = [];
    let bytes = 2;
    let { truncated } = history;
    for (const { state, artifactDeployments, documents, checkpoint } of history.releases) {
      const changes = incidentArtifactDeployments(state, artifactDeployments, details, window, scope.trust.maxObservationAgeSeconds);
      if (!changes.length) continue;
      const { payload } = openSignedEnvelope(checkpoint, 'release-checkpoint', [scope.coordinator]);
      const document = { schemaVersion: 1, events: documents, checkpoint };
      const size = Buffer.byteLength(JSON.stringify(document)) + Number(releases.length > 0);
      if (payload.exportedAt > date(now) || releases.length === incidentDeploymentLimit || bytes + size > incidentDeploymentBytes) {
        truncated = true;
        continue;
      }
      releases.push(document);
      records.push(...changes);
      bytes += size;
    }
    if (!records.length && !truncated) return null;
    return { context: incidentDeploymentContext(window, records, truncated), evidence: { releases, truncated } };
  }

  exportIncident(target, workflow, id, now = Date.now()) {
    const scope = this.scope(target);
    const incident = this.incident(target, workflow, id);
    const deliveries = incident.deliveries.map(delivery => {
      const acceptedDestinations = this.notificationStatus.acceptedForEvent(delivery.id);
      const routeStates = isIncidentReceiptNotice(delivery.kind) ? this.notificationStatus.forEvent(delivery.id, { includeDeliveryId: true }) : [];
      return { ...delivery, ...(acceptedDestinations.length && { acceptedDestinations }), ...(routeStates.length && { routeStates }) };
    });
    const checks = readIncidentCheckpoints(this.db, scope.selected.targetSha256, incident.events);
    const deployment = this.#incidentDeployments(target, workflow, incident, now, checks);
    return seal({ schemaVersion: 1, kind: 'trust-incident', targetSha256: scope.selected.targetSha256, workflow,
      at: date(now), ...incident, deliveries, ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }),
      ...(deployment && { deploymentEvidence: deployment.evidence }), checks }, scope.privateKey);
  }

  tick(target, now = Date.now()) {
    this.transaction(() => {
      for (const workflow of this.list(target)) {
        this.updateIncident(target, workflow, now);
        this.updateRuntime(target, workflow, now);
      }
      const scope = this.scope(target).selected.targetSha256;
      this.telemetry.prune(scope, now);
      this.federatedCaches.prune(scope, now);
    });
  }

  list(target) {
    return this.db.prepare('SELECT document FROM trust_workflows WHERE scope=? ORDER BY id')
      .all(this.scope(target).selected.targetSha256).map(parsed);
  }

  newPaths(target, workflow, now = Date.now()) {
    const draft = this.snapshot(target)?.workflows.find(item => item.id === workflow.id);
    return this.#unreviewedPaths(workflow, draft, this.graph?.pathReview(target, workflow, draft, now));
  }

  #unreviewedPaths(workflow, draft, graphReview) {
    const reviewed = new Set(reviewedWorkflowPaths(workflow));
    const discoveredGraphPaths = graphReview?.paths.filter(path => path.sources.length) ?? [];
    return [...(draft?.edges ?? []), ...discoveredGraphPaths].filter(edge => !reviewed.has(edge.id));
  }

  view(target, now = Date.now(), workflowId = null) {
    const scope = this.scope(target);
    const snapshot = this.snapshot(target);
    const enrolled = workflowId === null ? this.list(target) : [this.workflow(target, workflowId)];
    const workflows = enrolled.map(workflow => {
      const draft = snapshot?.workflows.find(item => item.id === workflow.id);
      const graphPathReview = this.graph?.pathReview(target, workflow, draft, now);
      const since = workflow.monitoringSince ?? '';
      const health = this.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince);
      const context = { at: date(now), since, maxAgeSeconds: workflow.maxAgeSeconds };
      const coverage = workflow.policy && measureWorkflowCoverage({ ...health, version: workflow.version, maxAgeSeconds: context.maxAgeSeconds }, context.at);
      const consumerState = workflow.consumers &&
        this.consumers.assess(workflow, scope, workflow.policy, 'live', now, since, {}, Boolean(workflow.policy),
          { includeFirstUse: Boolean(workflow.policy) }).map(({ firstUse, ...row }) => {
          if (!workflow.policy) return row;
          const review = reviewCurrentConsumer({ ...row, firstUse }, health, context, scope);
          // The live view carries receipt digests. The dedicated export carries the signed envelopes.
          const stages = Object.fromEntries(Object.entries(row.stages).map(([stage, { evidence, ...record }]) => [stage, record]));
          return { ...row, stages, ...review };
        });
      return { ...workflow, unreviewedPaths: this.#unreviewedPaths(workflow, draft, graphPathReview).length,
        ...(graphPathReview && { graphPathReview }),
        health,
        ...(coverage && { coverage }),
        ...(workflow.telemetry && { runtimeStatus: this.telemetry.summary(workflow, scope, workflow.policy, 'live', now, workflow.monitoringSince) }),
        ...(consumerState && { consumerState }),
        incident: parsed(this.db.prepare('SELECT document FROM trust_incidents WHERE scope=? AND workflow=?')
          .get(scope.selected.targetSha256, workflow.id)),
      };
    });
    return { snapshot, snapshotHash: snapshot ? hash(snapshot) : null, workflows };
  }

  history(target, id, policy, path, now = Date.now()) {
    const workflow = this.workflow(target, id);
    assert.ok(workflow.paths.some(edge => edge.id === path), 'Check history is outside required paths');
    const scope = this.scope(target).selected.targetSha256;
    const incidents = this.db.prepare('SELECT document FROM trust_incident_events WHERE scope=? AND workflow=? ORDER BY rowid DESC LIMIT 25')
      .all(scope, id).map(parsed);
    const streams = (workflow.vantages?.[path] ?? [null]).map(location => checkStream(policy, 'live', location?.id));
    const checks = policy ? this.db.prepare('SELECT document FROM trust_checks WHERE scope=? AND workflow=? AND version=? AND path=?' +
      ` AND policy IN (${streams.map(() => '?').join(',')}) AND observed_at<=? ORDER BY observed_at DESC,policy LIMIT 25`)
      .all(scope, id, workflow.version, path, ...streams, date(now)).map(parsed) : [];
    return { incidents, checks: checks.map(document => ({
      ...openSignedEnvelope(document, 'workflow-check', this.scope(target).trust.evidenceKeys).payload, evidence: document,
    })) };
  }

  healthReport(target, id, now = Date.now(), { advisoryReceiptTiming = false } = {}) {
    const workflow = this.workflow(target, id);
    assert.ok(workflow.policy && workflow.monitoringSince, 'Enable live monitoring before exporting workflow health');
    const scope = this.scope(target);
    const at = date(now);
    const incident = parsed(this.db.prepare("SELECT document FROM trust_incident_events WHERE scope=? AND workflow=? AND json_extract(document,'$.at')<=?" +
      " ORDER BY json_extract(document,'$.at') DESC,rowid DESC LIMIT 1").get(scope.selected.targetSha256, id, at));
    return seal({ schemaVersion: 1, kind: 'workflow-health', targetSha256: scope.selected.targetSha256,
      workflow: id, version: workflow.version, policy: workflow.policy, since: workflow.monitoringSince, at,
      maxAgeSeconds: workflow.maxAgeSeconds, successCriterion: workflow.successCriterion,
      ...(advisoryReceiptTiming && { advisoryReceiptTiming: true }),
      reviewedPathsSha256: hash(reviewedWorkflowPaths(workflow)),
      ...(workflow.reviewedGraphPathDetails && { reviewedGraphPathDetailsSha256: hash(workflow.reviewedGraphPathDetails) }),
      ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }),
      ...(workflow.telemetry?.length && { requiredTelemetry: workflow.telemetry }),
      ...(workflow.consumers?.length && { consumerRulesSha256: hash(workflow.consumers) }),
      ...(workflow.cbomDeclarations && { cbomDeclarations: workflow.cbomDeclarations }),
      incident: incident ? { id: incident.id, open: incident.open } : null,
      ...this.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince, 'live', { retainCoverageBasis: true }) }, scope.privateKey);
  }

  rehearse(target, id, policy, since, now = Date.now()) {
    assert.match(policy, sha256);
    assert.ok(Number.isFinite(Date.parse(since)) && since === date(Date.parse(since)) &&
      Date.parse(since) <= now, 'Set a valid rehearsal start time');
    const workflow = this.workflow(target, id);
    const scope = this.scope(target);
    const verdict = this.evaluate(target, workflow, policy, now, since, 'rehearsal');
    return seal({ schemaVersion: 1, kind: 'workflow-rehearsal', targetSha256: scope.selected.targetSha256,
      workflow: id, version: workflow.version, policy, since, at: date(now),
      maxAgeSeconds: workflow.maxAgeSeconds, successCriterion: workflow.successCriterion,
      reviewedPathsSha256: hash(reviewedWorkflowPaths(workflow)),
      ...(this.coordinatorBuild && { coordinatorBuild: this.coordinatorBuild }), ...verdict }, scope.privateKey);
  }

  notificationBacklog(target, now = Date.now()) {
    return { ...this.#notificationBacklog.get(this.scope(target).selected.targetSha256, date(now)) };
  }

  hasDueNotifications(target, now = Date.now()) {
    return Boolean(this.#dueNotifications.get(this.scope(target).selected.targetSha256, now, 1));
  }

  async deliver(target, config, fetcher = fetch, now) {
    const scope = this.scope(target).selected.targetSha256;
    const clock = now === undefined ? Date.now : () => now;
    const attemptedAt = clock();
    const ready = this.#dueNotifications.all(scope, attemptedAt, 10);
    let next = 0;
    const drain = async () => {
      while (next < ready.length) await this.#deliverNotification(target, config, fetcher, attemptedAt, ready[next++], clock);
    };
    // Preserve incident order per workflow while allowing other alerts to retry independently.
    const results = await Promise.allSettled([drain(), drain()]);
    const failed = results.find(result => result.status === 'rejected');
    if (failed) throw failed.reason;
  }

  #runtimeDispatch(target, event, notificationSha256, at) {
    const scope = this.scope(target);
    const workflow = parsed(this.db.prepare('SELECT document FROM trust_workflows WHERE scope=? AND id=?')
      .get(scope.selected.targetSha256, event.workflow));
    if (!workflow?.policy || !workflow.monitoringSince || event.at < workflow.monitoringSince) return null;
    const finding = event.findings[0];
    const source = event.runtime?.source ?? finding?.detail?.split(' ', 1)[0];
    const rule = workflow.telemetry?.find(item => item.source === source && item.path === finding?.path && item.vantage === finding?.vantage);
    if (!rule || event.kind === 'trust-runtime-compromise-reported' && !rule.allowCompromiseReports) return null;
    const runtime = runtimeNoticeScope(workflow, source);
    if (event.runtime && hash(event.runtime) !== hash(runtime)) return null;
    const path = workflow.paths.find(item => item.id === rule.path);
    if (!path) return null;
    const { owner, ownerSource } = runtimeSupportGroup(workflow, this.snapshot(target), path);
    const proof = seal({ schemaVersion: 1, kind: runtimeDispatchKind, notificationSha256,
      targetSha256: scope.selected.targetSha256, workflow: workflow.id, ...runtime, at: date(at),
      path: path.id, observer: rule.vantage, owner, ownerSource }, scope.privateKey);
    return { proof, runtime, owner };
  }

  async #deliverNotification(target, config, fetcher, now, item, clock) {
    const db = this.db;
    const { deliveryHold, ...queuedEvent } = parsed(item);
    let event = queuedEvent;
    let dispatchProof;
    let dispatchSha256;
    let attemptedAt = now;
    let runtimeDispatch;
    if (runtimeNoticeKinds.includes(event.kind)) {
      attemptedAt = clock();
      runtimeDispatch = this.#runtimeDispatch(target, event, item.id, attemptedAt);
      if (!runtimeDispatch) {
        db.prepare(`UPDATE trust_notifications SET next_attempt=?,document=json_set(document,'$.deliveryHold',json(?))
          WHERE id=? AND next_attempt<=? AND sent_at IS NULL AND json_extract(document,'$.supersededBy') IS NULL`)
          .run(Number.MAX_SAFE_INTEGER, JSON.stringify({ at: date(attemptedAt), reason: 'runtime-workflow-scope-changed' }), item.id, now);
        return;
      }
      const { owner } = runtimeDispatch;
      event = { ...event, runtime: runtimeDispatch.runtime, recipients: [owner.id],
        findings: event.findings.map(finding => ({ ...finding, supportGroup: owner })) };
    }
    if (renewalNotificationKinds.includes(event.kind)) {
      const checkedAt = clock();
      const reason = this.certificateRenewals ? this.certificateRenewals.deliveryHold(target, event, checkedAt) : 'schedule-unavailable';
      if (reason) {
        db.prepare(`UPDATE trust_notifications SET next_attempt=?,document=json_set(document,'$.deliveryHold',json(?))
          WHERE id=? AND next_attempt<=? AND sent_at IS NULL AND json_extract(document,'$.supersededBy') IS NULL`)
          .run(checkedAt + 30_000, JSON.stringify({ at: date(checkedAt), reason }), item.id, now);
        return;
      }
    }
    if (event.kind === 'trust-risk-recommendation') {
      const checkedAt = clock();
      const hold = riskDeliveryHold(this, target, event, checkedAt);
      if (hold) {
        db.prepare(`UPDATE trust_notifications SET next_attempt=?,document=json_set(document,'$.deliveryHold',json(?))
          WHERE id=? AND next_attempt<=? AND sent_at IS NULL AND json_extract(document,'$.supersededBy') IS NULL`)
          .run(hold.reason === 'workflow-changed' ? Number.MAX_SAFE_INTEGER : checkedAt + 60_000,
            JSON.stringify({ at: date(checkedAt), ...hold }), item.id, now);
        return;
      }
      attemptedAt = checkedAt;
      dispatchProof = this.healthReport(target, event.workflow, checkedAt, { advisoryReceiptTiming: true });
      dispatchSha256 = hash(dispatchProof);
    }
    const link = item.attempts === 0 ? notificationIncidentLink(config.incidentOrigin, target, event) : '';
    if (link) event.incidentUrl = link;
    const storedEvent = runtimeDispatch ? { ...queuedEvent, runtime: runtimeDispatch.runtime } : event;
    const updateEvent = link || deliveryHold || runtimeDispatch && !queuedEvent.runtime;
    const leased = db.prepare('UPDATE trust_notifications SET next_attempt=?,attempts=attempts+1,document=coalesce(?,document)' +
      " WHERE id=? AND next_attempt<=? AND sent_at IS NULL AND json_extract(document,'$.supersededBy') IS NULL")
      .run(now + 120000, updateEvent ? JSON.stringify(storedEvent) : null, item.id, now);
    if (!leased.changes) return;
    const destinations = [];
    const webhook = config.webhook ?? (config.url ? config : null);
    if (webhook) destinations.push({ ...webhook, id: 'webhook', kind: 'webhook', name: null, payload: event });
    const slackGroups = event.recipients.map(group => config.slackByGroup?.[group] ?? config.slackDefaultEnv).filter(Boolean);
    const escapeSlack = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
    const lines = event.findings.map(item => [item.from + ' → ' + item.to, item.vantage, item.status, item.detail].filter(Boolean).join(' · '));
    const title = event.name + ' · ' + event.kind;
    const slackText = [title, ...lines];
    const slack = { text: [...slackText, ...(event.incidentUrl ? ['Open incident: ' + event.incidentUrl] : [])].map(escapeSlack).join('\n'),
      mrkdwn: false, unfurl_links: false, unfurl_media: false,
      ...(event.incidentUrl && { blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [
        { type: 'text', text: slackText.join('\n') + '\n' }, { type: 'link', url: event.incidentUrl, text: 'Open incident' },
      ] }] }] }),
    };
    for (const variable of new Set(slackGroups)) {
      const group = runtimeDispatch && config.slackByGroup?.[runtimeDispatch.owner.id] === variable ? runtimeDispatch.owner.id : null;
      destinations.push({ id: 'slack:' + variable, kind: 'slack', name: null, group, url: process.env[variable], payload: slack });
    }
    let backup;
    for (const route of config.routes ?? []) {
      if (route.backup && !isIncidentNotice(event.kind)) continue;
      if (route.group && !event.recipients.includes(route.group)) continue;
      let payload = event;
      if (route.type === 'slack') payload = slack;
      if (route.type === 'teams') payload = { type: 'message', attachments: [{
        contentType: 'application/vnd.microsoft.card.adaptive', contentUrl: null,
        content: { type: 'AdaptiveCard', version: '1.2', body: [{ type: 'TextBlock', text: title, weight: 'Bolder', wrap: true },
          ...lines.map(text => ({ type: 'TextBlock', text, wrap: true }))],
        ...(event.incidentUrl && { actions: [{ type: 'Action.OpenUrl', title: 'Open incident', url: event.incidentUrl }] }) },
      }] };
      const destination = { id: route.type + ':' + route.id, kind: route.type, name: route.id, group: route.group || null, url: route.url,
        payload, receiptSigner: route.receiptSigner };
      if (route.backup) backup = { ...destination, id: incidentBackupRouteId(route.type, route.id), backup: true };
      else destinations.push(destination);
    }
    try {
      assert.ok(destinations.length || backup, 'No route configured for this incident');
      const legacyReceipt = runtimeDispatch ? db.prepare('SELECT 1 FROM trust_notification_deliveries WHERE id=? AND binding IS NULL') : null;
      const routeOptions = runtimeDispatch ? destinations.map(destination => {
        const group = destination.group ?? null;
        if ((group === null || queuedEvent.recipients[0] === group) &&
          legacyReceipt.get(hash({ event: item.id, destination: destination.id }))) return destination;
        const routeSha256 = hash(destination.id);
        const url = URL.parse(destination.url);
        const endpoint = url?.protocol === 'https:' && !url.username && !url.password && !url.hash ? incidentDestinationFingerprint(url) : null;
        return { ...destination, routeSha256, bindingKey: runtimeRouteKey(routeSha256, group, endpoint) };
      }) : backup ? [...destinations, backup] : destinations;
      const routes = this.notificationStatus.deliveries(item.id, routeOptions);
      const backupRoute = backup ? routes.pop() : null;
      const useBackupForFollowUp = backupRoute && db.prepare(`
        SELECT 1 FROM trust_notifications WHERE scope=? AND sent_at IS NOT NULL
          AND json_extract(document,'$.id')=? AND json_extract(document,'$.deliveryBackup.route')=?
          AND json_extract(document,'$.deliveryBackup.type')=? LIMIT 1
      `).get(item.scope, event.id, backupRoute.name, backupRoute.kind);
      const send = async destination => {
        const { deliveryId } = destination;
        if (!this.notificationStatus.begin(item.id, destination, date(attemptedAt))) return;
        let state = 'route-unavailable';
        try {
          const url = new URL(destination.url);
          assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Expected an HTTPS notification destination');
          const headers = { 'content-type': 'application/json', 'idempotency-key': deliveryId };
          if (isIncidentNotice(event.kind) && event.noticeSequence !== undefined) {
            headers['x-trustspan-incident'] = event.id;
            headers['x-trustspan-incident-sequence'] = String(event.noticeSequence);
          }
          if (destination.tokenEnv) {
            const token = process.env[destination.tokenEnv];
            assert.ok(token && !/[\r\n]/.test(token), 'Notification credential is unavailable');
            headers.authorization = 'Bearer ' + token;
          }
          const body = JSON.stringify(destination.payload);
          const receiptScope = destination.receiptSigner && isIncidentReceiptNotice(event.kind) ? this.targets.get(target) : null;
          const receiptContext = receiptScope && receiverReceiptContext(receiptScope, item.id, deliveryId, incidentDestinationFingerprint(url));
          if (receiptContext) headers['x-trustspan-receipt-context'] = Buffer.from(JSON.stringify(receiptContext)).toString('base64url');
          state = 'confirmation-missing';
          const response = await fetcher(url, { method: 'POST', redirect: 'error', headers, body, signal: AbortSignal.timeout(10000) });
          state = 'destination-rejected';
          assert.ok(response.ok, 'Notification webhook rejected delivery');
          state = 'confirmation-missing';
          const acceptedAt = date(clock());
          const receiverReceipt = receiptContext && parseReceiverReceipt(response.headers.get('x-trustspan-receipt'));
          if (receiptContext) verifyReceiverReceipt(receiverReceipt, destination.receiptSigner, receiptContext, event.at, acceptedAt, receiptScope);
          if (dispatchProof) {
            this.transaction(() => {
              const recorded = this.notificationStatus.accepted(destination, date(attemptedAt), acceptedAt, url, event.kind, { dispatchSha256 });
              if (recorded) db.prepare("UPDATE trust_risk_decisions SET document=json_set(document,'$.dispatchProofs'," +
                "json_patch(coalesce(json_extract(document,'$.dispatchProofs'),'{}'),json(?))) WHERE scope=? AND id=?")
                .run(JSON.stringify({ [dispatchSha256]: dispatchProof }), item.scope, item.id);
            });
          } else {
            this.notificationStatus.accepted(destination, date(attemptedAt), acceptedAt, url, event.kind, {
              receiverReceipt, ...(runtimeDispatch && { runtimeDispatchProof: runtimeDispatch.proof }),
            });
          }
        } catch (error) {
          this.notificationStatus.failed(item.id, deliveryId, state);
          throw error;
        }
      };
      const backupAlreadyReceived = backupRoute && db.prepare('SELECT 1 FROM trust_notification_deliveries WHERE id=?').get(backupRoute.deliveryId);
      const results = backupAlreadyReceived ? [] : await Promise.allSettled(routes.map(send));
      const primaryUnavailable = !results.length || results.some(result => result.status === 'rejected');
      let deliveryBackup;
      if (backupRoute && (primaryUnavailable || useBackupForFollowUp)) {
        if (!backupAlreadyReceived) await send(backupRoute);
        deliveryBackup = { route: backupRoute.name, type: backupRoute.kind, deliveryId: backupRoute.deliveryId,
          reason: useBackupForFollowUp ? 'incident-follow-up' : 'primary-unavailable' };
      } else {
        assert.ok(!primaryUnavailable, 'A notification route was unavailable');
      }
      this.transaction(() => {
        const backupRecord = deliveryBackup ? JSON.stringify(deliveryBackup) : null;
        db.prepare("UPDATE trust_notifications SET sent_at=?,confirmed_at=?,document=CASE WHEN ? IS NULL THEN document" +
          " ELSE json_set(document,'$.deliveryBackup',json(?)) END WHERE id=?")
          .run(date(attemptedAt), date(clock()), backupRecord, backupRecord, item.id);
        db.prepare('DELETE FROM trust_notification_failures WHERE id=?').run(item.id);
      });
    } catch {
      const wait = Math.min(3600000, 30000 * 2 ** Math.min(item.attempts, 8));
      this.transaction(() => {
        db.prepare('UPDATE trust_notifications SET next_attempt=? WHERE id=?').run(now + wait, item.id);
        db.prepare('INSERT INTO trust_notification_failures VALUES (?,?) ON CONFLICT(id) DO UPDATE SET reason=excluded.reason')
          .run(item.id, destinations.length || backup ? 'retrying' : 'unrouted');
      });
    }
  }
}
