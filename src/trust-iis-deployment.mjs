import assert from 'node:assert/strict';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { certificate, fingerprint, leafNames } from './trust-issuer-actions.mjs';
import { verifyAdcsAction } from './trust-adcs-actions.mjs';
import { validateWindowsStores } from './trust-windows-store.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { ldapsOperation } from './trust-ldaps.mjs';

const date = now => new Date(now).toISOString();
const cancellable = ['pending', 'approved', 'queued'];
const claimed = ['dispatching', 'uncertain'];
const localStore = 'my';
const directoryStore = 'NTDS-My';
export const iisBindingId = ({ site, ip, port, hostname, listener }) => hash({ site, ip, port, hostname, ...(listener && { listener }) });
export function windowsBindings(inventory, includeDisabled = false) {
  const bindings = [...(inventory.iis?.bindings ?? []), ...(inventory.winrm?.bindings ?? []).map(row => ({ ...row, listener: 'winrm' }))];
  const supported = bindings.filter(row => row.hostname && row.store?.toLowerCase() === localStore &&
    (row.listener === 'winrm' ? row.mode === 'ip' && row.site === 'WinRM HTTPS' && row.port === 5986 && (includeDisabled || row.enabled) : row.mode === 'sni'));
  const ntds = inventory.stores?.find(store => store.name === directoryStore);
  const directory = inventory.ldaps?.bindings.find(row => row.port === 636);
  if (directory && ntds) {
    supported.push({ ...directory, site: 'AD DS NTDS', listener: 'ldaps', store: directoryStore,
      configured: ntds.state === 'current' && ntds.certificates.length === 1 ? ntds.certificates[0] : null });
  }
  return supported;
}
const owns = (record, principal) => principal.role === 'operator' && principal.id === record.proposal.operator;

export function iisDeploymentApproval(proposal, at) {
  const { id, ...body } = proposal;
  assert.equal(hash(body), id, 'The IIS deployment proposal digest changed');
  assert.match(body.targetSha256, sha256);
  assert.ok(['deploy', 'rollback'].includes(body.action));
  return { schemaVersion: 1, kind: 'iis-deployment-approval', actionId: id, targetSha256: body.targetSha256, at };
}

function independentApproval(record, scope, now) {
  const { payload, signer } = openSignedEnvelope(record.approval.document, 'iis-deployment-approval', scope.trust.approvalKeys);
  freshness(payload.at, now, scope.trust.maxApprovalAgeSeconds);
  assert.ok(payload.at >= record.proposal.at && record.approval.actor !== record.proposal.operator, 'Use an independent deployment approver');
  assert.deepEqual(payload, iisDeploymentApproval(record.proposal, payload.at));
  return signer;
}

function issuance(document, scope) {
  const { payload } = openSignedEnvelope(document, 'adcs-action-report', [scope.coordinator]);
  verifyAdcsAction(payload, scope);
  assert.ok(payload.status === 'provider-issued' && payload.proposal.action === 'renew', 'Select an issued AD CS renewal with a known predecessor');
  return payload;
}

function hostState(document, host, bindingId, scope, now, includeDisabled = false) {
  const { payload, signer } = openSignedEnvelope(document, 'windows-stores', scope.trust.evidenceKeys);
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'enrollment', 'revision', 'observedAt', 'inventory']);
  assert.ok(payload.targetSha256 === scope.selected.targetSha256 && payload.enrollment === host.id &&
    payload.revision === host.revision && signer === host.signer && payload.inventory.host === host.hostname,
  'Windows evidence is outside the approved host enrollment');
  freshness(payload.observedAt, now, Math.min(host.maxAgeSeconds, 900));
  const inventory = validateWindowsStores(payload.inventory);
  const bindings = windowsBindings(inventory, includeDisabled).filter(row => iisBindingId(row) === bindingId);
  assert.equal(bindings.length, 1, 'Use a named IIS SNI listener, an enabled named WinRM HTTPS listener on port 5986, or the enrolled AD DS NTDS store');
  return { at: payload.observedAt, binding: bindings[0], store: inventory.stores.find(store => store.name === 'My'),
    directoryRows: inventory.ldaps?.bindings ?? [] };
}

function bindingShape(binding) {
  const { site, ip, port, hostname, mode, store, listener } = binding;
  return { site, ip, port, hostname, mode, store, ...(listener && { listener }) };
}

function exactLeaf(state, fingerprint) {
  return state.binding.configured?.sha256 === fingerprint && state.store.certificates.some(leaf => leaf.sha256 === fingerprint);
}

function directoryPorts(impact) {
  return [...new Set(impact.map(row => row.endpoint.port))].sort((a, b) => a - b);
}

export function directoryLocalMatches(rows, impact, fingerprint) {
  const ports = directoryPorts(impact);
  return ports.includes(636) && ports.every(port => rows.some(row => row.port === port && row.local?.sha256 === fingerprint)) &&
    rows.every(row => !row.local || ports.includes(row.port));
}

function observedDirectoryPorts(state) {
  return [636, ...state.directoryRows.filter(row => row.port !== 636 && row.local).map(row => row.port)];
}

function checkDirectoryPreflight(state, proposal) {
  if (proposal.binding.listener !== 'ldaps') return;
  assert.ok(proposal.impact.every(row => row.endpoint?.hostname === proposal.host.hostname &&
    [636, 3269].includes(row.endpoint.port) && row.endpoint.operation === ldapsOperation && row.vantage),
  'Bind every affected AD DS client check to this controller and a supported port');
  const ports = directoryPorts(proposal.impact);
  assert.ok(observedDirectoryPorts(state).every(port => ports.includes(port)), 'Enroll every observed AD DS TLS port before changing the NTDS store');
  if (proposal.action === 'deploy') {
    assert.ok(directoryLocalMatches(state.directoryRows, proposal.impact, proposal.before), 'Verify the predecessor on every enrolled AD DS TLS port');
  } else {
    assert.ok(state.directoryRows.every(row => !row.local || [proposal.before, proposal.after].includes(row.local.sha256)),
      'An AD DS TLS endpoint serves a certificate outside the approved rollback');
  }
}

function hostReadback(state, proposal, at) {
  const directory = proposal.binding.listener === 'ldaps';
  const served = state.binding.local?.sha256 ?? null;
  return { at, observedAt: state.at,
    installed: state.store.certificates.some(leaf => leaf.sha256 === proposal.after),
    configured: state.binding.enabled !== false && state.binding.configured?.sha256 === proposal.after,
    boundFingerprint: state.binding.configured?.sha256 ?? null, servedFingerprint: served,
    local: (directory ? directoryLocalMatches(state.directoryRows, proposal.impact, proposal.after) : served === proposal.after) ? 'verified' : 'unverified' };
}

function validateLeaf(proposal, proof, now) {
  const leaf = certificate(proof.result.certificate);
  const predecessor = certificate(proof.proposal.predecessor);
  const rollback = proposal.action === 'rollback';
  const selected = rollback ? predecessor : leaf;
  assert.equal(proof.proposal.id, proposal.issuanceId, 'The issued certificate is for another request');
  assert.equal(proposal.before, fingerprint(rollback ? leaf : predecessor), 'The pinned predecessor changed');
  assert.equal(proposal.after, fingerprint(selected), 'The resulting Windows listener fingerprint differs from the approved certificate');
  assert.ok(leafNames(selected).dns.includes(proposal.binding.hostname), 'The issued leaf does not cover the Windows listener hostname');
  assert.ok(selected.validFromDate <= now && selected.validToDate > now, 'The selected installation certificate is outside its validity period');
  if (['winrm', 'ldaps'].includes(proposal.binding.listener)) assert.ok(selected.keyUsage?.includes('1.3.6.1.5.5.7.3.1'),
    'The Windows certificate must allow TLS server authentication');
  return selected;
}

export function iisDeploymentClient(record, observations) {
  if (record.status !== 'configured' || !record.result || !record.proposal.impact.length) return 'unverified';
  const directory = record.proposal.binding.listener === 'ldaps';
  if (directory && record.result.local !== 'verified') return 'unverified';
  return record.proposal.impact.every(row => {
    const proof = observations.find(item => item.workflow === row.workflow && item.version === row.version && item.policy === row.policy);
    const path = proof?.paths.find(item => item.path.id === row.path);
    const check = path && pathChecks(path).find(item => (item.vantage ?? null) === row.vantage);
    const observer = proof?.requiredLocations?.[row.path]?.find(location => location.id === row.vantage);
    if (directory && (!observer || observer.signer === record.proposal.host.signer)) return false;
    return Boolean(check?.evidence && check.status === 'healthy' && check.observedAt > record.result.at &&
      check.identitySha256 === record.proposal.after && (!directory || hash(check.endpoint ?? null) === hash(row.endpoint)) &&
      (record.proposal.binding.listener !== 'winrm' ||
      check.endpoint?.hostname === record.proposal.binding.hostname && check.endpoint.port === record.proposal.binding.port &&
      check.endpoint.operation === 'wsman-identify') && (!check.outcome || check.outcome.observedAt > record.result.at) &&
      !check.decisions?.some(item => item.observedAt <= record.result.at));
  }) ? 'verified' : 'unverified';
}

export class IisDeployments {
  constructor(trust, topology, fleet, adcs, writable) {
    this.trust = trust;
    this.topology = topology;
    this.fleet = fleet;
    this.adcs = adcs;
    this.writable = writable;
    this.db = trust.db;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_iis_deployments (scope TEXT NOT NULL,id TEXT NOT NULL,authority TEXT NOT NULL,' +
      'status TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(scope,id));' +
      "CREATE UNIQUE INDEX IF NOT EXISTS trust_iis_active ON trust_iis_deployments(authority) WHERE status IN ('pending','approved','queued','dispatching','uncertain');" +
      'CREATE INDEX IF NOT EXISTS trust_iis_deployment_authority ON trust_iis_deployments(scope,authority);' +
      'CREATE TABLE IF NOT EXISTS trust_iis_incident_requests (scope TEXT NOT NULL,incident TEXT NOT NULL,request TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,incident,request));');
  }

  #generation() {
    return this.db.prepare('SELECT hold_id FROM restore_guard WHERE singleton=1').get()?.hold_id ?? null;
  }

  #host(target, id) {
    const { enrollment, evidence } = this.fleet.hostReceipt(target, id);
    return { host: { id, revision: enrollment.revision, hostname: enrollment.host, service: enrollment.service,
      signer: enrollment.signer, maxAgeSeconds: enrollment.maxAgeSeconds }, evidence };
  }

  #impact(target, host, binding, now) {
    const { hostname, listener } = binding;
    const directory = listener === 'ldaps';
    const dns = new Map(this.topology.corrections(target).filter(row => row.kind === 'dns').map(row => [row.id, row.value]));
    const impact = this.trust.view(target, now).workflows.flatMap(workflow => workflow.health.paths.flatMap(path => {
      const id = hash({ workflow: workflow.id, path: path.path.id });
      const policy = dns.get(id);
      const endpoint = workflow.vantages?.[path.path.id]?.[0]?.endpoint;
      if (directory ? endpoint?.hostname !== hostname || ![636, 3269].includes(endpoint.port) :
        path.path.to.id !== host.service || policy?.config.name !== hostname) return [];
      if (directory) assert.ok(workflow.vantages[path.path.id].every(location => location.signer !== host.signer),
        'Use client signing keys distinct from the AD DS host runner');
      assert.ok(workflow.policy && path.owner?.id, 'Confirm monitoring and ownership for every affected IIS workflow path');
      return pathChecks(path).map(check => ({ workflow: workflow.id, path: path.path.id, version: workflow.version,
        policy: workflow.policy, ...(directory ? { endpoint } : { dns: hash(policy) }), owner: path.owner.id, vantage: check.vantage ?? null }));
    }));
    assert.ok(impact.length && impact.length <= 64, 'Link the Windows endpoint to one to 64 monitored workflow locations');
    if (directory) assert.ok(directoryPorts(impact).includes(636), 'Enroll signed LDAPS client checks on port 636 before changing the NTDS store');
    return impact.sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  propose(target, principal, input, now = Date.now(), incidentId = null) {
    requireShape(input, ['host', 'binding', 'issuance', 'rollbackOf', 'reason']);
    assert.equal(principal.role, 'operator');
    assert.match(input.binding, sha256);
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1200, 'Record the reason for the IIS change');
    return this.trust.transaction(() => {
      const scope = this.trust.scope(target);
      const forward = input.rollbackOf === null ? null : this.#read(target, input.rollbackOf);
      if (forward) assert.ok(forward.status === 'configured' && forward.proposal.action === 'deploy' &&
        forward.proposal.host.id === input.host && forward.proposal.bindingId === input.binding &&
        forward.proposal.issuanceId === input.issuance, 'Choose a configured deployment of the same IIS listener and AD CS renewal');
      const issued = this.adcs.issuedEvidence(target, input.issuance, now);
      const proof = issuance(issued, scope);
      const { host, evidence } = this.#host(target, input.host);
      const state = hostState(evidence, host, input.binding, scope, now);
      const before = forward ? proof.result.fingerprint : proof.proposal.original;
      const after = forward ? proof.proposal.original : proof.result.fingerprint;
      assert.ok(exactLeaf(state, before), 'The signed IIS binding or machine store differs from the intended predecessor');
      if (!forward) assert.equal(state.binding.local?.sha256, before, 'Verify the current leaf on the local Windows listener before deployment');
      if (forward) assert.ok(state.store.certificates.some(leaf => leaf.sha256 === after), 'The rollback certificate must still be installed');
      const body = { targetSha256: scope.selected.targetSha256, generation: this.#generation(), action: forward ? 'rollback' : 'deploy',
        rollbackOf: input.rollbackOf, issuanceId: input.issuance, issuanceSha256: hash(issued), host, binding: bindingShape(state.binding),
        bindingId: input.binding, before, after, operator: principal.id, reason: input.reason.trim(), at: date(now),
        impact: this.#impact(target, host, state.binding, now) };
      checkDirectoryPreflight(state, body);
      validateLeaf(body, proof, now);
      const proposal = { ...body, id: hash(body) };
      const authority = hash({ host: host.hostname, port: state.binding.port, hostname: state.binding.hostname });
      assert.ok(!this.db.prepare("SELECT 1 FROM trust_iis_deployments WHERE authority=? AND status IN ('pending','approved','queued','dispatching','uncertain')")
        .get(authority), 'An active IIS request already covers this listener');
      const record = { proposal, status: 'pending', issued, prepared: evidence, ...(forward && { forward: { ...forward, at: date(now) } }) };
      this.db.prepare('INSERT INTO trust_iis_deployments VALUES (?,?,?,?,?)').run(body.targetSha256, proposal.id, authority, record.status, JSON.stringify(record));
      if (incidentId) this.db.prepare('INSERT INTO trust_iis_incident_requests VALUES (?,?,?)')
        .run(body.targetSha256, incidentId, proposal.id);
      return this.#summary(record);
    });
  }

  incidentRollbackCandidates(target, workflowId, incident, deployment = null) {
    const latest = incident.events.at(-1);
    if (!latest.open) return [];
    const affected = latest.affected ?? latest.findings;
    if (!affected.length) return [];
    const workflow = this.trust.workflow(target, workflowId);
    const rows = this.db.prepare(`
      SELECT d.document FROM trust_iis_deployments d
      WHERE d.scope=? AND d.status='configured' AND json_extract(d.document,'$.proposal.action')='deploy'
        AND (? IS NULL OR d.id=?)
        AND NOT EXISTS (SELECT 1 FROM trust_iis_deployments newer WHERE newer.scope=d.scope AND newer.authority=d.authority
          AND newer.rowid>d.rowid AND newer.status NOT IN ('held','cancelled'))
        AND EXISTS (SELECT 1 FROM json_each(d.document,'$.proposal.impact') AS witness
          JOIN json_each(?) AS affected ON json_extract(affected.value,'$.path')=json_extract(witness.value,'$.path')
            AND json_extract(affected.value,'$.vantage') IS json_extract(witness.value,'$.vantage')
          WHERE json_extract(witness.value,'$.workflow')=? AND json_extract(witness.value,'$.version')=?
            AND json_extract(witness.value,'$.policy')=?)
      ORDER BY d.rowid DESC LIMIT 10
    `).all(this.topology.scope(target), deployment, deployment, JSON.stringify(affected), workflow.id, workflow.version, workflow.policy);
    return rows.map(({ document }) => {
      const { proposal, result } = JSON.parse(document);
      return { id: proposal.id, host: proposal.host.id, binding: proposal.bindingId, issuance: proposal.issuanceId,
        hostname: proposal.binding.hostname, port: proposal.binding.port, listener: proposal.binding.listener,
        replacing: proposal.after, restoring: proposal.before, configuredAt: result.at };
    });
  }

  proposeIncidentRollback(target, workflow, principal, input, now = Date.now()) {
    requireShape(input, ['incident', 'deployment', 'reason']);
    assert.equal(principal.role, 'operator');
    assert.match(input.deployment, sha256);
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1100,
      'Record why this incident needs a rollback');
    const report = this.trust.incident(target, workflow, input.incident);
    const [candidate] = this.incidentRollbackCandidates(target, workflow, report, input.deployment);
    assert.ok(candidate, 'Choose a current Windows deployment for an affected path of this open incident');
    return this.propose(target, principal, { host: candidate.host, binding: candidate.binding, issuance: candidate.issuance,
      rollbackOf: candidate.id, reason: 'Incident ' + input.incident + ' - ' + input.reason.trim() }, now, input.incident);
  }

  incidentRollbackRequests(target, incidentId, queueOperator = null) {
    const generation = this.#generation();
    return this.db.prepare(`
      SELECT d.document FROM trust_iis_incident_requests i
      JOIN trust_iis_deployments d ON d.scope=i.scope AND d.id=i.request
      WHERE i.scope=? AND i.incident=? ORDER BY d.rowid DESC LIMIT 10
    `).all(this.topology.scope(target), incidentId).map(row => {
      const record = JSON.parse(row.document);
      return { ...this.#summary(record), canQueue: queueOperator !== null && owns(record, queueOperator) &&
        record.status === 'approved' && record.proposal.generation === generation };
    });
  }

  queueIncidentRollback(target, workflow, principal, input, now = Date.now()) {
    requireShape(input, ['incident', 'request']);
    return this.trust.transaction(() => {
      const report = this.trust.incident(target, workflow, input.incident);
      assert.ok(report.events.at(-1).open, 'This incident has already recovered');
      const record = this.#read(target, input.request);
      assert.ok(this.db.prepare('SELECT 1 FROM trust_iis_incident_requests WHERE scope=? AND incident=? AND request=?')
        .get(record.proposal.targetSha256, report.id, record.proposal.id), 'This rollback belongs to a different incident');
      return this.#queue(target, record, principal, now);
    });
  }

  #read(target, id) {
    assert.match(id, sha256);
    const row = this.db.prepare('SELECT document FROM trust_iis_deployments WHERE scope=? AND id=?').get(this.topology.scope(target), id);
    assert.ok(row, 'Unknown IIS deployment in this target');
    return JSON.parse(row.document);
  }

  #save(record, changes) {
    const next = { ...record, ...changes };
    this.db.prepare('UPDATE trust_iis_deployments SET status=?,document=? WHERE scope=? AND id=?')
      .run(next.status, JSON.stringify(next), record.proposal.targetSha256, record.proposal.id);
    return next;
  }

  #summary({ proposal, status, approval, result, readback }) {
    return { proposal, status, approval: approval ? { actor: approval.actor, at: approval.at } : null, result, readback };
  }

  approve(target, id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const record = this.#read(target, id);
      assert.ok(principal.role === 'approver' && ['pending', 'approved'].includes(record.status), 'This IIS request cannot be approved');
      const approval = { actor: principal.id, at: date(now), document };
      assert.equal(independentApproval({ ...record, approval }, this.trust.scope(target), now), principal.approvalKeyId,
        'Use the assigned deployment approver key');
      return this.#summary(this.#save(record, { status: 'approved', approval }));
    });
  }

  control(target, id, principal, operation, now = Date.now()) {
    return this.trust.transaction(() => {
      const record = this.#read(target, id);
      if (operation === 'cancel') {
        assert.ok(owns(record, principal), 'Use the requesting deployment operator');
        assert.ok(cancellable.includes(record.status), 'The Windows runner may already have started');
        return this.#summary(this.#save(record, { status: 'cancelled' }));
      }
      assert.equal(operation, 'queue');
      return this.#queue(target, record, principal, now);
    });
  }

  #queue(target, record, principal, now) {
    assert.ok(owns(record, principal), 'Use the requesting deployment operator');
    assert.equal(record.status, 'approved', 'Independently approve the listener change before queuing it');
    this.#prepare(target, record, now);
    return this.#summary(this.#save(record, { status: 'queued', queuedAt: date(now) }));
  }

  #prepare(target, record, now) {
    const { proposal } = record;
    const scope = this.trust.scope(target);
    assert.ok(this.writable() && proposal.generation === this.#generation(), 'Request a new approval after coordinator restoration');
    independentApproval(record, scope, now);
    const { host, evidence } = this.#host(target, proposal.host.id);
    assert.deepEqual(host, proposal.host, 'Windows host enrollment changed after review');
    const state = hostState(evidence, host, proposal.bindingId, scope, now);
    assert.deepEqual(bindingShape(state.binding), proposal.binding, 'Windows listener configuration changed after review');
    assert.ok(exactLeaf(state, proposal.before), 'IIS changed since the approved predecessor was observed');
    if (proposal.action === 'deploy') assert.equal(state.binding.local?.sha256, proposal.before, 'Recheck which leaf IIS serves before deployment');
    else assert.ok(state.store.certificates.some(leaf => leaf.sha256 === proposal.after), 'The rollback certificate is no longer installed');
    checkDirectoryPreflight(state, proposal);
    assert.deepEqual(this.#impact(target, host, state.binding, now), proposal.impact, 'Affected listener paths or owners changed after approval');
    const cert = validateLeaf(proposal, issuance(record.issued, scope), now);
    return { evidence, cert };
  }

  grant(target, operation, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'iis-deployment-request', scope.trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'actionId', 'operation', 'at', 'nonce']);
    assert.ok(payload.targetSha256 === scope.selected.targetSha256 && payload.operation === operation && ['apply', 'inspect'].includes(operation));
    assert.match(payload.nonce, sha256);
    freshness(payload.at, now, 60);
    return this.trust.transaction(() => {
      const record = this.#read(target, payload.actionId);
      assert.equal(signer, record.proposal.host.signer, 'Use the pinned host signing key');
      let leaf = null;
      if (operation === 'apply') {
        assert.equal(record.status, 'queued', 'The approved listener change can only be claimed once');
        assert.ok(!this.db.prepare("SELECT 1 FROM trust_iis_deployments WHERE status IN ('dispatching','uncertain') " +
          "AND json_extract(document,'$.proposal.host.hostname')=?").get(record.proposal.host.hostname),
        'Resolve the outstanding listener change on this Windows host before starting another');
        const { evidence, cert } = this.#prepare(target, record, now);
        leaf = cert.toString();
        this.#save(record, { status: 'dispatching', dispatchedAt: date(now), dispatchEvidence: evidence, claim: document });
      } else assert.ok([...claimed, 'configured'].includes(record.status), 'This IIS request has no dispatch to inspect');
      return seal({ schemaVersion: 1, kind: 'iis-deployment-grant', targetSha256: scope.selected.targetSha256, operation, nonce: payload.nonce,
        at: date(now), proposal: record.proposal, approval: operation === 'apply' ? record.approval : null, certificate: leaf }, scope.privateKey);
    });
  }

  observe(target, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'iis-deployment-receipt', scope.trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'actionId', 'operation', 'at', 'nonce', 'execution', 'evidence']);
    assert.equal(payload.targetSha256, scope.selected.targetSha256);
    freshness(payload.at, now, 120);
    assert.match(payload.nonce, sha256);
    return this.trust.transaction(() => {
      const record = this.#read(target, payload.actionId);
      const { proposal } = record;
      assert.equal(signer, proposal.host.signer, 'Use the pinned host receipt key');
      if (record.receipt && hash(record.receipt) === hash(document)) return this.#summary(record);
      assert.ok([...claimed, 'configured'].includes(record.status) && payload.at >= record.dispatchedAt);
      const claim = openSignedEnvelope(record.claim, 'iis-deployment-request', scope.trust.evidenceKeys).payload;
      if (payload.operation === 'apply') assert.ok(payload.nonce === claim.nonce && ['held', 'returned', 'uncertain'].includes(payload.execution));
      else assert.ok(payload.operation === 'inspect' && payload.execution === 'read-only');
      if (record.receipt) {
        const prior = openSignedEnvelope(record.receipt, 'iis-deployment-receipt', scope.trust.evidenceKeys).payload;
        assert.ok(payload.at > prior.at, 'The IIS receipt predates a saved receipt');
      }
      let result = record.result ?? null;
      let readback = null;
      let status = record.status === 'configured' ? 'configured' : 'uncertain';
      if (payload.evidence) {
        const state = hostState(payload.evidence, proposal.host, proposal.bindingId, scope, now, true);
        assert.ok(state.at >= record.dispatchedAt && state.at <= payload.at, 'The IIS receipt predates deployment');
        assert.deepEqual(bindingShape(state.binding), proposal.binding, 'The IIS binding changed outside this deployment');
        readback = hostReadback(state, proposal, date(now));
        if (readback.configured && readback.installed) {
          status = 'configured';
          result = { at: result?.at ?? date(now), readAt: state.at, installed: true, configured: true, local: readback.local };
        } else if (result) {
          status = 'drifted';
          result = null;
        } else if (payload.execution === 'held') status = 'held';
      } else if (result) return this.#summary(record);
      return this.#summary(this.#save(record, { status, receipt: document, readback, result }));
    });
  }

  list(target) {
    return this.db.prepare('SELECT document FROM trust_iis_deployments WHERE scope=? ORDER BY rowid DESC LIMIT 30')
      .all(this.topology.scope(target)).map(row => this.#summary(JSON.parse(row.document)));
  }

  view(target) {
    const hosts = this.topology.windowsStores(target, this.topology.corrections(target)).filter(row => row.signer && (row.iis || row.winrm || row.ldaps))
      .map(row => {
        const current = collection => ['current', 'partial'].includes(collection?.state) ? collection : null;
        const iis = current(row.iis);
        const winrm = current(row.winrm);
        const ldaps = current(row.ldaps);
        return { id: row.id, host: row.host, service: row.service, coverage: iis?.state ?? winrm?.state ?? ldaps?.state ?? row.iis?.state ?? row.winrm?.state ?? row.ldaps?.state,
          bindings: windowsBindings({ iis, winrm, ldaps, stores: row.stores }).map(binding => ({ id: iisBindingId(binding), ...bindingShape(binding),
            configured: binding.configured?.sha256 ?? null, local: binding.local?.sha256 ?? null })) };
      });
    const renewals = this.adcs.list(target).filter(row => row.status === 'provider-issued' && row.proposal.action === 'renew')
      .map(({ proposal, result }) => ({ id: proposal.id, name: proposal.replacement.commonName, dns: proposal.replacement.dns,
        before: proposal.original, after: result.fingerprint }));
    return { hosts, renewals, deployments: this.list(target) };
  }

  report(target, id, now = Date.now()) {
    const record = this.#read(target, id);
    const { proposal, result } = record;
    let observations = [];
    if (result) {
      let sameImpact = false;
      try {
        sameImpact = hash(this.#impact(target, proposal.host, proposal.binding, now)) === hash(proposal.impact);
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
      }
      if (sameImpact) {
        const workflows = new Map(this.trust.list(target).map(row => [row.id, row]));
        observations = [...new Set(proposal.impact.map(row => row.workflow))].map(id => {
          const workflow = workflows.get(id);
          const since = [workflow.monitoringSince, result.at].sort().at(-1);
          return { workflow: id, version: workflow.version, policy: workflow.policy, maxAgeSeconds: workflow.maxAgeSeconds,
            since, at: date(now), lane: 'live', ...this.trust.evaluate(target, workflow, workflow.policy, now, since) };
        });
      }
    }
    const client = iisDeploymentClient(record, observations);
    const report = { schemaVersion: 1, kind: 'iis-deployment-report', at: date(now), ...record, observations, client };
    return { ...this.#summary(record), client, evidence: seal(report, this.trust.scope(target).privateKey) };
  }
}

export function verifyIisDeployment(record, scope) {
  const { proposal } = record;
  iisDeploymentApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256);
  assert.equal(proposal.bindingId, iisBindingId(proposal.binding));
  assert.equal(hash(record.issued), proposal.issuanceSha256);
  validateLeaf(proposal, issuance(record.issued, scope), Date.parse(proposal.at));
  const prepared = hostState(record.prepared, proposal.host, proposal.bindingId, scope, Date.parse(proposal.at));
  assert.deepEqual(bindingShape(prepared.binding), proposal.binding);
  assert.ok(exactLeaf(prepared, proposal.before));
  checkDirectoryPreflight(prepared, proposal);
  if (proposal.action === 'deploy') {
    assert.equal(proposal.rollbackOf, null);
    assert.equal(record.forward, undefined);
    assert.equal(prepared.binding.local?.sha256, proposal.before);
  } else {
    const forward = record.forward;
    assert.ok(forward?.proposal.action === 'deploy' && forward.status === 'configured' && forward.proposal.id === proposal.rollbackOf &&
      forward.proposal.host.id === proposal.host.id && forward.proposal.issuanceId === proposal.issuanceId && forward.proposal.bindingId === proposal.bindingId);
    assert.ok(prepared.store.certificates.some(leaf => leaf.sha256 === proposal.after));
    verifyIisDeployment(forward, scope);
  }
  if (record.approval) independentApproval(record, scope, Date.parse(record.dispatchedAt ?? record.approval.at));
  else assert.ok(['pending', 'cancelled'].includes(record.status));
  if (!record.dispatchedAt) {
    assert.ok(!record.claim && !record.receipt && !record.result && [...cancellable, 'cancelled'].includes(record.status));
    return;
  }
  assert.ok(record.approval && record.queuedAt >= record.approval.at && record.dispatchedAt >= record.queuedAt && record.at >= record.dispatchedAt);
  const { payload: claim, signer } = openSignedEnvelope(record.claim, 'iis-deployment-request', scope.trust.evidenceKeys);
  assert.equal(signer, proposal.host.signer);
  assert.ok(claim.actionId === proposal.id && claim.targetSha256 === proposal.targetSha256 && claim.operation === 'apply');
  freshness(claim.at, Date.parse(record.dispatchedAt), 60);
  const dispatch = hostState(record.dispatchEvidence, proposal.host, proposal.bindingId, scope, Date.parse(record.dispatchedAt));
  assert.deepEqual(bindingShape(dispatch.binding), proposal.binding);
  assert.ok(exactLeaf(dispatch, proposal.before));
  checkDirectoryPreflight(dispatch, proposal);
  if (proposal.action === 'deploy') assert.equal(dispatch.binding.local?.sha256, proposal.before);
  if (!record.receipt) {
    assert.ok(record.status === 'dispatching' && !record.result);
    return;
  }
  const { payload: receipt, signer: reporter } = openSignedEnvelope(record.receipt, 'iis-deployment-receipt', scope.trust.evidenceKeys);
  assert.equal(reporter, proposal.host.signer);
  assert.ok(receipt.actionId === proposal.id && receipt.targetSha256 === proposal.targetSha256 && receipt.at >= record.dispatchedAt);
  if (receipt.operation === 'apply') assert.ok(receipt.nonce === claim.nonce && ['held', 'returned', 'uncertain'].includes(receipt.execution));
  else assert.ok(receipt.operation === 'inspect' && receipt.execution === 'read-only');
  let configured = false;
  if (receipt.evidence) {
    assert.ok(record.readback && record.readback.at <= record.at);
    freshness(receipt.at, Date.parse(record.readback.at), 120);
    const actual = hostState(receipt.evidence, proposal.host, proposal.bindingId, scope, Date.parse(record.readback.at), true);
    assert.ok(actual.at >= record.dispatchedAt && actual.at <= receipt.at);
    assert.deepEqual(bindingShape(actual.binding), proposal.binding);
    const expected = hostReadback(actual, proposal, record.readback.at);
    assert.deepEqual(record.readback, expected, 'IIS read-back differs from the signed host observation');
    configured = expected.installed && expected.configured;
    if (record.status === 'held') assert.equal(receipt.execution, 'held');
  } else assert.equal(record.readback, null);
  if (configured) {
    assert.equal(record.status, 'configured');
    assert.ok(record.result?.at >= record.dispatchedAt && record.result.at <= record.readback.at);
    assert.deepEqual(record.result, { at: record.result.at, readAt: record.readback.observedAt,
      installed: true, configured: true, local: record.readback.local });
  } else assert.ok(!record.result && ['uncertain', 'held', 'drifted'].includes(record.status));
}
