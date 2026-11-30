import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { assessImpact } from './trust-impact.mjs';
import { dnsPolicy } from './trust-dns.mjs';
import { certificate, expectedLeaf, fingerprint, keyHash, leafNames, requestedLeaf, usage } from './trust-issuer-actions.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { restoreSchema } from './restore-guard.mjs';

const date = now => new Date(now).toISOString();
const tokenId = /^[1-9][0-9]{0,9}$/;
const templateName = /^[a-zA-Z0-9_-]{1,100}$/;
const suffixName = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const active = ['pending', 'approved', 'queued', 'dispatching', 'provider-pending', 'uncertain'];
const receiptStatus = { issued: 'provider-issued', denied: 'provider-denied', blocked: 'provider-held', pending: 'provider-pending', uncertain: 'uncertain' };
const own = (record, principal) => assert.ok(principal.role === 'operator' && record.proposal.operator === principal.id,
  'Use the requesting AD CS operator');
const require = createRequire(import.meta.url);
let decodeTemplate;

function templateOid(issued) {
  if (!decodeTemplate) {
    require('reflect-metadata');
    const { AsnParser, AsnProp, AsnPropTypes } = require('@peculiar/asn1-schema');
    const { X509Certificate: CertificateDetails } = require('@peculiar/x509');
    class CertificateTemplate {
      oid = '';
      majorVersion;
      minorVersion;
    }
    AsnProp({ type: AsnPropTypes.ObjectIdentifier })(CertificateTemplate.prototype, 'oid');
    AsnProp({ type: AsnPropTypes.Integer, optional: true })(CertificateTemplate.prototype, 'majorVersion');
    AsnProp({ type: AsnPropTypes.Integer, optional: true })(CertificateTemplate.prototype, 'minorVersion');
    decodeTemplate = leaf => {
      const entries = new CertificateDetails(leaf.raw).getExtensions('1.3.6.1.4.1.311.21.7');
      return entries.length === 1 ? AsnParser.parse(entries[0].value, CertificateTemplate).oid : null;
    };
  }
  return decodeTemplate(issued);
}

export function adcsApproval(proposal, at) {
  const { id, ...body } = proposal;
  assert.equal(hash(body), id, 'AD CS proposal digest changed');
  assert.match(body.targetSha256, sha256);
  assert.ok(['issue', 'renew'].includes(body.action));
  return { schemaVersion: 1, kind: 'adcs-action-approval', actionId: id, targetSha256: body.targetSha256, at };
}

function approval(record, scope, now) {
  const { payload, signer } = openSignedEnvelope(record.approval.document, 'adcs-action-approval', scope.trust.approvalKeys);
  freshness(payload.at, now, scope.trust.maxApprovalAgeSeconds);
  assert.ok(record.approval.actor !== record.proposal.operator && payload.at >= record.proposal.at, 'An independent approval is required');
  assert.deepEqual(payload, adcsApproval(record.proposal, payload.at));
  return signer;
}

export function validateAdcsLeaf(text, proposal, now, claimedAt) {
  const issued = certificate(text);
  const ca = certificate(proposal.issuerCertificate);
  assert.ok(ca.ca && fingerprint(ca) === proposal.issuer);
  expectedLeaf(issued, ca);
  assert.equal(keyHash(issued), proposal.replacement.publicKeySha256, 'AD CS returned a certificate for a different key');
  const { commonName, dns, subject } = proposal.replacement;
  assert.deepEqual(leafNames(issued), { commonName, dns, subject }, 'AD CS returned a different subject or SAN set');
  assert.equal(templateOid(issued), proposal.templateOid, 'AD CS returned a certificate from a different template');
  const allowed = usage(issued);
  assert.deepEqual(allowed.extended, ['1.3.6.1.5.5.7.3.1'], 'The AD CS leaf must be dedicated to TLS server authentication');
  assert.ok(Number.isInteger(allowed.key) && (allowed.key & 1) && !(allowed.key & ~(1 | 4)),
    'The AD CS leaf includes unexpected key usages');
  if (proposal.predecessor) assert.deepEqual(allowed, usage(certificate(proposal.predecessor)));
  assert.ok(issued.validFromDate >= Date.parse(claimedAt) - 15 * 60_000 && issued.validFromDate <= now + 5000 &&
    issued.validToDate > now && issued.validToDate - issued.validFromDate <= proposal.maxDays * 86_400_000,
  'AD CS returned a leaf outside the approved validity window');
  return { fingerprint: fingerprint(issued), certificate: issued.toString() };
}

export function adcsClient(record, observations) {
  if (record.status !== 'provider-issued' || !record.proposal.impact.length) return 'unverified';
  return record.proposal.impact.every(row => {
    const proof = observations.find(item => item.workflow === row.workflow && item.version === row.version && item.policy === row.policy);
    const path = proof?.paths.find(item => item.path.id === row.path);
    const check = path && pathChecks(path).find(item => (item.vantage ?? null) === row.vantage);
    return Boolean(check?.evidence && check.status === 'healthy' && check.identitySha256 === record.result.fingerprint &&
      check.observedAt > record.result.at && (!check.outcome || check.outcome.observedAt > record.result.at) &&
      !check.decisions?.some(item => item.observedAt <= record.result.at));
  }) ? 'verified' : 'unverified';
}

export class AdcsActions {
  constructor(trust, setup, issuers, topology, writable) {
    this.trust = trust;
    this.setup = setup;
    this.issuers = issuers;
    this.topology = topology;
    this.writable = writable;
    this.db = trust.db;
    this.db.exec(restoreSchema);
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_adcs_access (scope TEXT NOT NULL,provider TEXT NOT NULL,document TEXT NOT NULL,' +
      'PRIMARY KEY(scope,provider));' +
      'CREATE TABLE IF NOT EXISTS trust_adcs_actions (scope TEXT NOT NULL,id TEXT NOT NULL,status TEXT NOT NULL,authority TEXT NOT NULL,' +
      'document TEXT NOT NULL,csr TEXT NOT NULL,PRIMARY KEY(scope,id));');
  }

  #generation() {
    return this.db.prepare('SELECT hold_id FROM restore_guard WHERE singleton=1').get()?.hold_id ?? null;
  }

  #provider(target, id) {
    assert.match(id, identifier);
    const provider = this.issuers.providers(target).find(item => item.id === id);
    assert.equal(provider?.config.kind, 'adcs', 'Choose an enrolled AD CS authority');
    return provider;
  }

  access(target, id) {
    const row = this.db.prepare('SELECT document FROM trust_adcs_access WHERE scope=? AND provider=?').get(this.setup.scope(target), id);
    return row ? JSON.parse(row.document) : null;
  }

  #inventory(target, provider, template, now) {
    const inventory = this.issuers.snapshots(target).find(row => row.id === provider.id)?.inventory;
    assert.ok(inventory?.directory === 'observed' && inventory.templates.includes(template) &&
      Date.parse(inventory.observedAt) + provider.config.intervalMinutes * 120_000 > now,
    'Refresh signed AD CS inventory and choose a published template');
    return inventory;
  }

  configure(target, actor, input, now = Date.now()) {
    requireShape(input, ['provider', 'revision', 'configuration']);
    return this.trust.transaction(() => {
      const provider = this.#provider(target, input.provider);
      const scope = this.setup.scope(target);
      const prior = this.access(target, provider.id);
      assert.equal(input.revision, prior?.revision ?? null, 'AD CS action access changed');
      if (!input.configuration) {
        this.db.prepare('DELETE FROM trust_adcs_access WHERE scope=? AND provider=?').run(scope, provider.id);
      } else {
        requireShape(input.configuration, ['template', 'templateOid', 'suffix', 'runner', 'issuerCertificate', 'maxDays']);
        const { template, templateOid, suffix, runner, issuerCertificate, maxDays } = input.configuration;
        assert.match(template, templateName, 'Enter the published AD CS template name');
        assert.match(templateOid, /^(?:[0-9]{1,14}\.){2,30}[0-9]{1,14}$/, 'Enter the version 2 or later certificate template OID');
        assert.match(suffix, suffixName, 'Enter a lowercase DNS suffix');
        assert.match(runner, sha256, 'Enter the Windows runner signing key digest');
        assert.ok(this.trust.scope(target).trust.evidenceKeys.some(key => evidenceKeyId(key) === runner), 'Enroll the runner public key for this target');
        assert.ok(Number.isInteger(maxDays) && maxDays >= 1 && maxDays <= 730, 'Choose a certificate lifetime of up to 730 days');
        const ca = certificate(issuerCertificate);
        assert.ok(ca.ca && ca.validToDate > now, 'Pin the current issuing CA certificate');
        this.#inventory(target, provider, template, now);
        const settings = { template, templateOid, suffix, runner, issuerCertificate: ca.toString(), issuer: fingerprint(ca),
          maxDays, providerRevision: provider.revision };
        const document = { ...settings, revision: hash({ settings, previous: prior?.revision ?? null, at: date(now) }) };
        this.db.prepare('INSERT INTO trust_adcs_access VALUES (?,?,?) ON CONFLICT(scope,provider) DO UPDATE SET document=excluded.document')
          .run(scope, provider.id, JSON.stringify(document));
      }
      this.setup.audit(target, actor, 'configure-adcs-actions', provider.id);
    });
  }

  #connection(target, id, proposal, now) {
    const provider = this.#provider(target, id);
    const access = this.access(target, id);
    assert.ok(access?.providerRevision === provider.revision, 'Enable delegated enrollment for the current AD CS source');
    if (proposal) assert.ok(proposal.accessRevision === access.revision && proposal.providerRevision === provider.revision &&
      proposal.generation === this.#generation(), 'AD CS enrollment or coordinator generation changed. Request a new approval.');
    return { provider, access, inventory: this.#inventory(target, provider, access.template, now) };
  }

  #impact(target, names, previous, now, pinned = []) {
    const workflows = this.trust.view(target, now).workflows;
    const bindings = new Map(this.topology.corrections(target).filter(item => item.kind === 'dns').map(item => [item.id, item.value]));
    const impacted = previous ? assessImpact(this.topology.map(target), workflows, { kind: 'certificate', id: previous }, now) : null;
    const paths = new Set(impacted?.workflows.flatMap(workflow => workflow.matches.map(match => {
      assert.notEqual(match.status, 'unmonitored', 'Enroll every known predecessor path before requesting renewal');
      return hash({ workflow: workflow.workflow, path: match.path.id });
    })) ?? []);
    for (const row of pinned) paths.add(hash({ workflow: row.workflow, path: row.path }));
    const monitoredNames = new Set();
    const impact = workflows.flatMap(workflow => workflow.health.paths.flatMap(path => {
      const id = hash({ workflow: workflow.id, path: path.path.id });
      const enrollment = bindings.get(id);
      if (!paths.has(id) && !names.includes(enrollment?.config.name)) return [];
      assert.ok(workflow.policy && path.owner?.id, 'Set a monitored workflow and confirmed owner for every affected path');
      if (enrollment) monitoredNames.add(enrollment.config.name);
      return pathChecks(path).map(check => ({ workflow: workflow.id, version: workflow.version, policy: workflow.policy,
        path: path.path.id, owner: path.owner.id, vantage: check.vantage ?? null,
        dnsPolicy: enrollment ? dnsPolicy(enrollment.config, enrollment.config.name).policySha256 : null }));
    }));
    assert.ok(previous || names.every(name => monitoredNames.has(name)), 'Link every requested DNS name to a monitored workflow path');
    assert.ok(impact.length > 0 && impact.length <= 64, 'Link the certificate to one to 64 monitored workflow locations');
    return impact.sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  #predecessor(inventory, access, original) {
    if (!original) return;
    const entry = inventory.certificates.find(row => row.fingerprint === fingerprint(original));
    assert.ok(entry?.providerStatus === 'issued' && entry.template &&
      (entry.template === access.template || entry.template === access.templateOid),
    'Refresh an issued predecessor from the same AD CS template');
  }

  async propose(target, principal, input, now = Date.now()) {
    requireShape(input, ['provider', 'action', 'reason', 'csr', 'predecessor']);
    assert.equal(principal.role, 'operator');
    assert.ok(['issue', 'renew'].includes(input.action) && (input.action === 'issue' ? input.predecessor === null : Boolean(input.predecessor)));
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1200, 'Record the enrollment reason');
    const { provider, access } = this.#connection(target, input.provider, null, now);
    const previous = input.predecessor ? certificate(input.predecessor) : null;
    if (previous) expectedLeaf(previous, certificate(access.issuerCertificate));
    const replacement = await requestedLeaf(input.csr, previous);
    assert.ok(replacement.dns.every(name => name === access.suffix || name.endsWith('.' + access.suffix)), 'CSR names are outside the enrolled AD CS DNS suffix');
    return this.trust.transaction(() => {
      const live = this.#connection(target, provider.id, null, now);
      assert.equal(live.access.revision, access.revision, 'AD CS access changed while checking the CSR');
      this.#predecessor(live.inventory, access, previous);
      const original = previous && fingerprint(previous);
      const body = { targetSha256: this.setup.scope(target), generation: this.#generation(), provider: provider.id,
        providerRevision: provider.revision, accessRevision: access.revision, ca: provider.config.scope, template: access.template,
        templateOid: access.templateOid,
        issuerCertificate: access.issuerCertificate, issuer: access.issuer, runner: access.runner, maxDays: access.maxDays,
        action: input.action, reason: input.reason.trim(), operator: principal.id, at: date(now), replacement,
        predecessor: previous?.toString() ?? null, original, impact: this.#impact(target, replacement.dns, original, now) };
      const proposal = { ...body, id: hash(body) };
      const authority = hash({ issuer: access.issuer, template: access.template, commonName: replacement.commonName.toLowerCase() });
      assert.ok(!this.db.prepare("SELECT 1 FROM trust_adcs_actions WHERE authority=? AND status='provider-issued' " +
        "AND json_extract(document,'$.proposal.replacement.publicKeySha256')=?").get(authority, replacement.publicKeySha256),
      'This authority already issued a certificate for the proposed key');
      assert.ok(!this.db.prepare('SELECT 1 FROM trust_adcs_actions WHERE authority=? AND status IN (' +
        active.map(() => '?').join(',') + ')').get(authority, ...active), 'An active request covers this issuer, template, and common name');
      const record = { proposal, status: 'pending' };
      this.db.prepare('INSERT INTO trust_adcs_actions VALUES (?,?,?,?,?,?)')
        .run(body.targetSha256, proposal.id, record.status, authority, JSON.stringify(record), input.csr);
      return record;
    });
  }

  #read(target, id) {
    assert.match(id, sha256);
    const row = this.db.prepare('SELECT document,csr FROM trust_adcs_actions WHERE scope=? AND id=?').get(this.setup.scope(target), id);
    assert.ok(row, 'Unknown AD CS request for this target');
    return { record: JSON.parse(row.document), csr: row.csr };
  }

  #save(record, change) {
    const next = { ...record, ...change };
    this.db.prepare('UPDATE trust_adcs_actions SET status=?,document=? WHERE scope=? AND id=?')
      .run(next.status, JSON.stringify(next), record.proposal.targetSha256, record.proposal.id);
    return next;
  }

  approve(target, id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const { record } = this.#read(target, id);
      assert.ok(principal.role === 'approver' && ['pending', 'approved'].includes(record.status), 'This AD CS request cannot be approved');
      const reviewed = { actor: principal.id, at: date(now), document };
      assert.equal(approval({ ...record, approval: reviewed }, this.trust.scope(target), now), principal.approvalKeyId,
        'Use the assigned approver key');
      return this.#save(record, { approval: reviewed, status: 'approved' });
    });
  }

  control(target, id, principal, action, now = Date.now()) {
    return this.trust.transaction(() => {
      const { record } = this.#read(target, id);
      own(record, principal);
      if (action === 'cancel') {
        assert.ok(['pending', 'approved', 'queued'].includes(record.status), 'The runner may already have submitted this request');
        return this.#save(record, { status: 'cancelled' });
      }
      assert.ok(action === 'queue' && record.status === 'approved', 'Independent approval is required');
      this.#checkIntent(target, record, now);
      return this.#save(record, { status: 'queued', queuedAt: date(now) });
    });
  }

  #checkIntent(target, record, now) {
    const { proposal } = record;
    const { access, inventory } = this.#connection(target, proposal.provider, proposal, now);
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    approval(record, this.trust.scope(target), now);
    this.#predecessor(inventory, access, proposal.predecessor && certificate(proposal.predecessor));
    assert.deepEqual(this.#impact(target, proposal.replacement.dns, proposal.original, now), proposal.impact,
      'Affected workflow locations, policies or owners changed after approval');
  }

  grant(target, action, document, now = Date.now()) {
    assert.ok(['submit', 'retrieve'].includes(action));
    const scope = this.trust.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'adcs-runner-request', scope.trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'action', 'id', 'targetSha256', 'at', 'nonce', 'requestId']);
    assert.equal(payload.targetSha256, this.setup.scope(target));
    assert.equal(payload.action, action);
    assert.match(payload.nonce, sha256);
    freshness(payload.at, now, 60);
    return this.trust.transaction(() => {
      const { record, csr } = this.#read(target, payload.id);
      const { proposal } = record;
      assert.equal(proposal.runner, signer, 'Use the enrolled Windows action runner');
      if (action === 'submit') {
        assert.equal(record.status, 'queued', 'This AD CS submission must be queued and may only be claimed once');
        assert.equal(payload.requestId, null);
        this.#checkIntent(target, record, now);
      } else {
        assert.ok(['dispatching', 'provider-pending', 'uncertain'].includes(record.status), 'There is no open AD CS dispatch');
        assert.match(payload.requestId, tokenId, 'Enter the existing CA request ID');
        if (record.requestId) assert.equal(payload.requestId, record.requestId, 'The AD CS request ID changed');
      }
      const grant = seal({ schemaVersion: 1, kind: 'adcs-runner-grant', action, targetSha256: proposal.targetSha256,
        at: date(now), nonce: payload.nonce, proposal, approval: action === 'submit' ? record.approval : null,
        csr: action === 'submit' ? csr : null, requestId: payload.requestId }, scope.privateKey);
      if (action === 'submit') this.#save(record, { status: 'dispatching', dispatchedAt: date(now), claim: document });
      return grant;
    });
  }

  observe(target, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'adcs-runner-result', scope.trust.evidenceKeys);
    requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'id', 'at', 'mode', 'nonce', 'status', 'requestId', 'certificate']);
    assert.equal(payload.targetSha256, this.setup.scope(target));
    freshness(payload.at, now, 120);
    return this.trust.transaction(() => {
      const { record } = this.#read(target, payload.id);
      assert.equal(record.proposal.runner, signer, 'Use the enrolled Windows action runner');
      if (record.receipt && hash(record.receipt) === hash(document)) return record;
      assert.ok(['dispatching', 'provider-pending', 'uncertain'].includes(record.status) && payload.at >= record.dispatchedAt,
        'The AD CS result is outside the open dispatch');
      assert.ok(['submit', 'retrieve'].includes(payload.mode));
      assert.match(payload.nonce, sha256);
      if (payload.mode === 'submit') {
        const claim = openSignedEnvelope(record.claim, 'adcs-runner-request', scope.trust.evidenceKeys).payload;
        assert.equal(payload.nonce, claim.nonce, 'The result is for another dispatch');
      }
      else if (!record.requestId) assert.ok(['issued', 'uncertain'].includes(payload.status),
        'An unbound CA request can only be reconciled with a matching issued certificate');
      if (record.receipt) {
        const prior = openSignedEnvelope(record.receipt, 'adcs-runner-result', scope.trust.evidenceKeys).payload;
        assert.ok(payload.at > prior.at, 'An older AD CS result cannot replace current state');
      }
      assert.ok(Object.hasOwn(receiptStatus, payload.status));
      if (payload.status === 'blocked') assert.ok(payload.mode === 'submit' && payload.requestId === null && !record.receipt,
        'An AD CS preflight hold must precede submission');
      const requestId = payload.requestId ?? record.requestId ?? null;
      if (requestId !== null) assert.match(requestId, tokenId);
      if (record.requestId && payload.requestId) assert.equal(payload.requestId, record.requestId, 'The AD CS request ID changed');
      if (['issued', 'pending'].includes(payload.status)) assert.ok(requestId, 'AD CS must report the request ID');
      if (payload.status !== 'issued') assert.equal(payload.certificate, null);
      const result = payload.status === 'issued' ? { at: date(now), ...validateAdcsLeaf(payload.certificate, record.proposal, now, record.dispatchedAt) } : null;
      const status = receiptStatus[payload.status];
      return this.#save(record, { status, requestId, receipt: document, result });
    });
  }

  list(target) {
    return this.db.prepare('SELECT document FROM trust_adcs_actions WHERE scope=? ORDER BY rowid DESC LIMIT 30')
      .all(this.setup.scope(target)).map(row => {
        const { claim, receipt, ...record } = JSON.parse(row.document);
        return record;
      });
  }

  issuedEvidence(target, id, now = Date.now()) {
    const { record } = this.#read(target, id);
    assert.equal(record.status, 'provider-issued', 'Choose an issued AD CS certificate');
    const report = { schemaVersion: 1, kind: 'adcs-action-report', at: date(now), ...record, client: 'unverified', observations: [] };
    return seal(report, this.trust.scope(target).privateKey);
  }

  report(target, id, now = Date.now()) {
    const { record } = this.#read(target, id);
    const { proposal, result } = record;
    let observations = [];
    if (result) {
      let sameImpact = false;
      try {
        sameImpact = hash(this.#impact(target, proposal.replacement.dns, proposal.original, now, proposal.impact)) === hash(proposal.impact);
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
    const client = adcsClient(record, observations);
    const report = { schemaVersion: 1, kind: 'adcs-action-report', at: date(now), ...record, client, observations };
    return { proposal, status: record.status, result, client, evidence: seal(report, this.trust.scope(target).privateKey) };
  }
}

export function verifyAdcsAction(record, scope) {
  const { proposal, claim, receipt, dispatchedAt, status } = record;
  adcsApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256);
  assert.ok([...active, 'cancelled', 'provider-issued', 'provider-denied', 'provider-held'].includes(status));
  if (record.approval) approval(record, scope, Date.parse(dispatchedAt ?? record.approval.at));
  else assert.ok(['pending', 'cancelled'].includes(status));
  if (!dispatchedAt) {
    assert.ok(!claim && !receipt && !record.result && ['pending', 'approved', 'queued', 'cancelled'].includes(status));
    return;
  }
  assert.ok(record.approval && record.queuedAt >= record.approval.at && dispatchedAt >= record.queuedAt && record.at >= dispatchedAt);
  const admitted = openSignedEnvelope(claim, 'adcs-runner-request', scope.trust.evidenceKeys);
  assert.equal(admitted.signer, proposal.runner);
  assert.equal(admitted.payload.action, 'submit');
  assert.equal(admitted.payload.targetSha256, proposal.targetSha256);
  assert.equal(admitted.payload.id, proposal.id);
  assert.equal(admitted.payload.requestId, null);
  freshness(admitted.payload.at, Date.parse(dispatchedAt), 60);
  if (!receipt) {
    assert.ok(status === 'dispatching' && !record.result);
    return;
  }
  const observed = openSignedEnvelope(receipt, 'adcs-runner-result', scope.trust.evidenceKeys);
  assert.equal(observed.signer, proposal.runner);
  const proof = observed.payload;
  assert.equal(proof.id, proposal.id);
  assert.equal(proof.targetSha256, proposal.targetSha256);
  assert.ok(proof.at >= dispatchedAt);
  if (proof.mode === 'submit') assert.equal(proof.nonce, admitted.payload.nonce);
  if (proof.requestId) assert.equal(proof.requestId, record.requestId);
  assert.equal(status, receiptStatus[proof.status]);
  if (status === 'provider-issued') {
    const at = Date.parse(record.result.at);
    freshness(proof.at, at, 120);
    assert.ok(record.result.at >= dispatchedAt && record.result.at <= record.at);
    assert.match(record.requestId, tokenId);
    assert.deepEqual(record.result, { at: record.result.at, ...validateAdcsLeaf(proof.certificate, proposal, at, dispatchedAt) });
  } else assert.ok(!record.result && proof.certificate === null);
}
