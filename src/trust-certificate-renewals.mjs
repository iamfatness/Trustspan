import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';

const hour = 3_600_000;
const terminalWithoutIssuance = ['cancelled', 'provider-rejected'];
const iso = time => new Date(time).toISOString();
export const renewalAdvanceReminder = 'certificate-renewal-advance-due';
export const renewalNotificationKinds = [renewalAdvanceReminder, 'certificate-renewal-urgent', 'certificate-renewal-expired'];

function renewalFindings(paths) {
  const workflows = new Map();
  for (const path of paths) {
    if (!path.owner?.id) continue;
    if (!workflows.has(path.workflow)) workflows.set(path.workflow, []);
    workflows.get(path.workflow).push({ ...path.connection, path: path.path, vantage: path.vantage ?? null, supportGroup: path.owner });
  }
  return workflows;
}

function routingDigest(findings, legacy) {
  return hash(findings.map(({ path, from, to, vantage, supportGroup }) =>
    JSON.stringify([legacy ? [from, to] : path, vantage ?? null, supportGroup.id])).sort());
}

export function renewalRoutingDigest(findings) {
  return routingDigest(findings, false);
}

function matchesRenewalRouting(event, findings) {
  const recipients = [...new Set(findings.map(finding => finding.supportGroup.id))].sort();
  if (!recipients.length || hash(event.recipients) !== hash(recipients)) return false;
  if (event.routingSha256) return event.routingSha256 === renewalRoutingDigest(findings);
  return routingDigest(event.findings, true) === routingDigest(findings, true);
}
const nextSteps = {
  'awaiting-csr': 'Attach the destination CSR and request approval.',
  'issuer-review-required': 'Refresh the issuer inventory and check the enrolled permissions.',
  pending: 'Get the issuer request independently approved.',
  approved: 'Dispatch the approved issuer request.',
  cancelled: 'Review the cancelled request and submit a new one if appropriate.',
  'provider-pending': 'Check the pending issuer request and reconcile its result.',
  uncertain: 'Reconcile provider state before attempting another request.',
  'provider-rejected': 'Review the issuer rejection before resubmitting.',
  'issued-awaiting-client': 'Check deployment of the issued leaf and run the required client and business checks.',
  'replacement-lifetime-exceeded': 'The issued leaf exceeds the enrolled lifetime limit. Review the issuer policy and replacement.',
  'client-verified': 'Advance the renewal schedule to the verified replacement.',
};

export function renewalEscalation(schedule, now, clientVerified) {
  if (now < Date.parse(schedule.escalationAt)) return null;
  if (clientVerified) return 'advance-due';
  return now >= Date.parse(schedule.expiresAt) ? 'expired' : 'urgent';
}

export function validateRenewalLifetimeLimit(hours) {
  assert.ok(hours === undefined || Number.isSafeInteger(hours) && hours > 0 && Number.isSafeInteger(hours * hour),
    'Use a positive whole-hour replacement lifetime limit');
}

export function certificateLifetimeSeconds(certificate) {
  return (certificate.validToDate - certificate.validFromDate) / 1000;
}

function replacementWithinLifetime(pem, maximumReplacementLifetimeHours) {
  return maximumReplacementLifetimeHours === undefined ||
    certificateLifetimeSeconds(new X509Certificate(pem)) <= maximumReplacementLifetimeHours * 3600;
}

export class CertificateRenewals {
  constructor(trust, issuers, actions, setup, writable) {
    this.trust = trust;
    this.db = trust.db;
    this.issuers = issuers;
    this.actions = actions;
    this.setup = setup;
    this.writable = writable;
    this.nextTick = 0;
    this.proposing = new Set();
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS trust_certificate_renewal_policies (' +
      'scope TEXT NOT NULL, lineage TEXT NOT NULL, provider TEXT NOT NULL, fingerprint TEXT NOT NULL, document TEXT NOT NULL,' +
      'PRIMARY KEY(scope,lineage), UNIQUE(scope,provider,fingerprint));' +
      'CREATE TABLE IF NOT EXISTS trust_certificate_renewal_jobs (' +
      'scope TEXT NOT NULL, id TEXT NOT NULL, lineage TEXT NOT NULL, due_at TEXT NOT NULL, expires_at TEXT NOT NULL, document TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,id), UNIQUE(scope,lineage,expires_at));' +
      'CREATE INDEX IF NOT EXISTS trust_certificate_renewal_jobs_due ON trust_certificate_renewal_jobs(scope,due_at);',
    );
  }

  #policy(scope, lineage) {
    const row = this.db.prepare('SELECT document FROM trust_certificate_renewal_policies WHERE scope=? AND lineage=?').get(scope, lineage);
    return row ? JSON.parse(row.document) : null;
  }

  #job(scope, id) {
    const row = this.db.prepare('SELECT document FROM trust_certificate_renewal_jobs WHERE scope=? AND id=?').get(scope, id);
    return row ? JSON.parse(row.document) : null;
  }

  #action(target, job) {
    const id = job.attempts.at(-1);
    return id ? this.actions.read(target, id) : null;
  }

  #enrolled(target, provider, fingerprint, now) {
    const source = this.issuers.snapshots(target).find(item => item.id === provider);
    const access = source && this.actions.access(target, provider);
    assert.ok(source && access?.providerRevision === source.revision &&
      (source.kind === 'vault-pki' && access.role || source.kind === 'digicert' && access.allowReissue),
    'Enroll a Vault PKI signing role or CertCentral reissue access');
    assert.ok(source.inventory && !source.error && Date.parse(source.inventory.observedAt) + source.intervalMinutes * 120_000 > now,
      'Refresh the enrolled issuer inventory');
    const matches = source.inventory.certificates.filter(item => item.fingerprint === fingerprint && item.providerStatus === 'issued');
    assert.equal(matches.length, 1, 'Select an exact currently issued leaf from the enrolled inventory');
    const [certificate] = matches;
    assert.ok(Number.isFinite(Date.parse(certificate.expiresAt)), 'The issuer did not report the certificate expiry');
    return { source, access, certificate };
  }

  configure(target, principal, input, now = Date.now()) {
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    assert.equal(principal.role, 'operator', 'Operator access is required');
    const hasLifetimeLimit = Object.hasOwn(input, 'maximumReplacementLifetimeHours');
    requireShape(input, ['lineage', 'provider', 'fingerprint', 'leadHours', 'escalationHours', 'revision',
      ...(hasLifetimeLimit ? ['maximumReplacementLifetimeHours'] : [])]);
    validateRenewalLifetimeLimit(input.maximumReplacementLifetimeHours ?? undefined);
    assert.match(input.lineage, identifier);
    assert.match(input.provider, identifier);
    assert.match(input.fingerprint, sha256);
    assert.ok(Number.isSafeInteger(input.leadHours) && input.leadHours >= 2 && input.leadHours <= 2160);
    assert.ok(Number.isSafeInteger(input.escalationHours) && input.escalationHours >= 1 && input.escalationHours < input.leadHours,
      'Set an escalation window shorter than the renewal lead time');
    const enrolled = this.#enrolled(target, input.provider, input.fingerprint, now);
    assert.ok(Date.parse(enrolled.certificate.expiresAt) > now, 'Use a certificate that has not expired');
    const scope = this.setup.scope(target);
    return this.trust.transaction(() => {
      const previous = this.#policy(scope, input.lineage);
      const maximumReplacementLifetimeHours = hasLifetimeLimit ? input.maximumReplacementLifetimeHours ?? undefined :
        previous?.maximumReplacementLifetimeHours;
      let completion;
      assert.equal(previous?.revision ?? null, input.revision, 'Renewal policy changed. Reload it before saving.');
      if (previous) {
        assert.equal(previous.owner, principal.id, 'Only the enrolled owner can revise the renewal schedule');
        assert.equal(previous.provider, input.provider, 'Keep the same issuer for this enrolled lineage');
        if (previous.fingerprint !== input.fingerprint) {
          const last = this.#job(scope, hash({ scope, lineage: previous.lineage, expiresAt: previous.expiresAt }));
          const action = last && this.#action(target, last);
          assert.ok(action?.status === 'provider-applied' && action.providerResult?.fingerprint === input.fingerprint,
            'Advance the lineage using the exact leaf issued by its last approved renewal');
          assert.equal(maximumReplacementLifetimeHours, previous.maximumReplacementLifetimeHours,
            'Save a lifetime limit change before advancing the renewal schedule');
          assert.ok(replacementWithinLifetime(action.providerResult.certificate, previous.maximumReplacementLifetimeHours),
            'The issued leaf exceeds the enrolled replacement lifetime limit');
          const issuerReport = this.actions.report(target, action.proposal.id, now);
          assert.equal(issuerReport.client, 'verified',
            'Verify the renewed leaf on the enrolled client paths before advancing its schedule');
          assert.ok(enrolled.certificate.expiresAt > previous.expiresAt, 'The new leaf must extend the lineage expiry');
          completion = { job: last, issuerEvidence: issuerReport.evidence };
        }
      }
      const expiresAt = enrolled.certificate.expiresAt;
      const value = { lineage: input.lineage, provider: input.provider, fingerprint: input.fingerprint, owner: principal.id,
        providerRevision: enrolled.source.revision, accessRevision: enrolled.access.revision, expiresAt,
        ...(maximumReplacementLifetimeHours !== undefined && { maximumReplacementLifetimeHours }),
        leadHours: input.leadHours, escalationHours: input.escalationHours,
        dueAt: iso(Date.parse(expiresAt) - input.leadHours * hour), escalationAt: iso(Date.parse(expiresAt) - input.escalationHours * hour) };
      const policy = { ...value, revision: hash({ value, prior: previous?.revision ?? null }) };
      if (completion) {
        const { job, issuerEvidence } = completion;
        const at = iso(now);
        const evidence = seal({ schemaVersion: 1, kind: 'certificate-renewal-completion', at, targetSha256: scope,
          jobId: job.id, priorSchedule: previous, nextSchedule: policy, issuerEvidence }, this.trust.scope(target).privateKey);
        this.db.prepare('UPDATE trust_certificate_renewal_jobs SET document=? WHERE scope=? AND id=?')
          .run(JSON.stringify({ ...job, completion: { at, evidence } }), scope, job.id);
        this.db.prepare("UPDATE trust_notifications SET document=json_set(document,'$.supersededBy',?) " +
          "WHERE scope=? AND sent_at IS NULL AND json_extract(document,'$.renewalJob')=? " +
          "AND json_extract(document,'$.kind') IN (?,?,?) AND json_extract(document,'$.supersededBy') IS NULL")
          .run(hash(evidence), scope, job.id, ...renewalNotificationKinds);
      }
      this.db.prepare('INSERT INTO trust_certificate_renewal_policies VALUES (?,?,?,?,?) ' +
        'ON CONFLICT(scope,lineage) DO UPDATE SET fingerprint=excluded.fingerprint,document=excluded.document')
        .run(scope, policy.lineage, policy.provider, policy.fingerprint, JSON.stringify(policy));
      this.setup.audit(target, principal.id, 'configure-renewal-schedule', policy.lineage);
      this.#queue(scope, policy, now);
      return policy;
    });
  }

  #queue(scope, policy, now) {
    if (Date.parse(policy.dueAt) > now) return;
    const id = hash({ scope, lineage: policy.lineage, expiresAt: policy.expiresAt });
    const job = { id, lineage: policy.lineage, provider: policy.provider, fingerprint: policy.fingerprint,
      expiresAt: policy.expiresAt, createdAt: iso(now), attempts: [] };
    this.db.prepare('INSERT OR IGNORE INTO trust_certificate_renewal_jobs VALUES (?,?,?,?,?,?)')
      .run(scope, id, policy.lineage, policy.dueAt, policy.expiresAt, JSON.stringify(job));
  }

  tick(targets, now = Date.now()) {
    if (!this.writable() || now < this.nextTick) return;
    this.nextTick = now + 30_000;
    const scopes = new Map([...targets].map(target => [this.setup.scope(target), target]));
    this.trust.transaction(() => {
      for (const [scope, target] of scopes) {
        const rows = this.db.prepare('SELECT document FROM trust_certificate_renewal_policies WHERE scope=?').all(scope);
        const readPaths = this.#escalationPaths(target, now);
        for (const row of rows) {
          const policy = JSON.parse(row.document);
          this.#queue(scope, policy, now);
          if (now < Date.parse(policy.escalationAt)) continue;
          const job = this.#job(scope, hash({ scope, lineage: policy.lineage, expiresAt: policy.expiresAt }));
          const progress = this.#progress(target, job, policy, now);
          if (!progress.escalation) continue;
          this.#queueEscalation(target, scope, job, progress, readPaths(job, progress.action), now);
        }
      }
    });
  }

  #progress(target, job, policy, now) {
    const action = this.#action(target, job);
    const current = policy?.expiresAt === job.expiresAt && policy.fingerprint === job.fingerprint;
    const lifetimeExceeded = current && action?.status === 'provider-applied' &&
      !replacementWithinLifetime(action.providerResult.certificate, policy.maximumReplacementLifetimeHours);
    const clientVerified = Boolean(job.completion) || (!lifetimeExceeded && action?.status === 'provider-applied' && (!current ||
      this.actions.report(target, action.proposal.id, now).client === 'verified'));
    const escalation = current && !job.completion ? renewalEscalation(policy, now, clientVerified) : null;
    let blocked = false;
    if (current && !action) {
      try {
        const { source, access } = this.#enrolled(target, job.provider, job.fingerprint, now);
        blocked = source.revision !== policy.providerRevision || access.revision !== policy.accessRevision;
      } catch { blocked = true; }
    }
    const status = lifetimeExceeded ? 'replacement-lifetime-exceeded' : clientVerified ? 'client-verified' :
      action?.status === 'provider-applied' ? 'issued-awaiting-client' :
      action?.status ?? (blocked ? 'issuer-review-required' : 'awaiting-csr');
    return { action, current, escalation, status };
  }

  #escalationPaths(target, now) {
    let workflows;
    let topology;
    return (job, action) => action?.proposal.impact.length ?
      this.#reviewedPaths(action, workflows ??= this.trust.view(target, now).workflows) :
      (topology ??= this.issuers.readTopology(target)).certificates.find(item => item.sha256 === job.fingerprint)?.paths ?? [];
  }

  #reviewedPaths(action, workflows) {
    // The reviewed paths still identify the workflow after its endpoint stops serving the predecessor.
    return action.proposal.impact.flatMap(match => {
      const workflow = workflows.find(item => item.id === match.workflow && item.version === match.version);
      const path = workflow?.health.paths.find(item => item.path.id === match.path);
      if (!path || !pathChecks(path).some(check => (check.vantage ?? null) === match.vantage)) return [];
      return [{ workflow: match.workflow, path: match.path, vantage: match.vantage, owner: path.owner,
        connection: { from: path.path.from.name, to: path.path.to.name } }];
    });
  }

  #queueEscalation(target, scope, job, { action, escalation, status }, paths, now) {
    const kind = 'certificate-renewal-' + escalation;
    const advance = kind === renewalAdvanceReminder;
    const detail = job.lineage + (advance ? ' · Predecessor expires ' : ' · Expires ') + job.expiresAt + ' · ' +
      (nextSteps[status] ?? 'Check issuer request status and reconcile the provider result.');
    const legacyNotification = this.db.prepare('SELECT document FROM trust_notifications WHERE scope=? AND id=?');
    const insert = this.db.prepare('INSERT OR IGNORE INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)');
    for (const [workflow, findings] of renewalFindings(paths)) {
      const recipients = [...new Set(findings.map(finding => finding.supportGroup.id))].sort();
      const identity = { scope, job: job.id, workflow, kind };
      const legacyId = hash({ ...identity, ...(advance && { recipients }) });
      const legacy = legacyNotification.get(scope, legacyId);
      if (legacy && matchesRenewalRouting(JSON.parse(legacy.document), findings)) continue;
      const routingSha256 = renewalRoutingDigest(findings);
      const id = hash({ ...identity, recipients, routingSha256 });
      const event = { id, kind, target, workflow, name: workflow, at: iso(now), recipients, routingSha256,
        findings: findings.map(finding => ({ ...finding, status, detail })), renewalJob: job.id, lineage: job.lineage,
        expiresAt: job.expiresAt, fingerprint: job.fingerprint, issuer: job.provider, actionId: action?.proposal.id ?? null,
        ...(advance && { replacementFingerprint: action.providerResult.fingerprint }) };
      insert.run(id, scope, now, JSON.stringify(event));
    }
  }

  deliveryHold(target, event, now) {
    const scope = this.setup.scope(target);
    const job = this.#job(scope, event.renewalJob);
    if (!job || job.completion) return 'schedule-inactive';
    const policy = this.#policy(scope, job.lineage);
    const progress = this.#progress(target, job, policy, now);
    if (!progress.escalation || event.kind !== 'certificate-renewal-' + progress.escalation) return 'escalation-changed';
    if (event.kind === renewalAdvanceReminder && progress.action.providerResult.fingerprint !== event.replacementFingerprint) {
      return 'replacement-changed';
    }
    const paths = this.#escalationPaths(target, now)(job, progress.action);
    const findings = renewalFindings(paths).get(event.workflow) ?? [];
    return matchesRenewalRouting(event, findings) ? null : 'ownership-changed';
  }

  canSendAdvanceReminder(target, event, now) {
    return event.kind === renewalAdvanceReminder && this.deliveryHold(target, event, now) === null;
  }

  view(target, now = Date.now()) {
    const scope = this.setup.scope(target);
    const policies = this.db.prepare('SELECT document FROM trust_certificate_renewal_policies WHERE scope=? ORDER BY lineage')
      .all(scope).map(row => JSON.parse(row.document));
    const byLineage = new Map(policies.map(policy => [policy.lineage, policy]));
    const jobs = this.db.prepare('SELECT document FROM trust_certificate_renewal_jobs WHERE scope=? ORDER BY expires_at DESC LIMIT 200')
      .all(scope).map(({ document }) => {
        const record = JSON.parse(document);
        const { completion, ...job } = record;
        const policy = byLineage.get(job.lineage);
        const { action, current, escalation, status } = this.#progress(target, record, policy, now);
        return { ...job, owner: policy?.owner ?? null, current, escalation, status,
          ...(completion && { completedAt: completion.at }),
          actionId: action?.proposal?.id ?? null, replacementFingerprint: action?.providerResult?.fingerprint ?? null };
      });
    return { policies, jobs };
  }

  evidence(target, id) {
    assert.match(id, sha256, 'Choose a renewal job');
    const job = this.#job(this.setup.scope(target), id);
    assert.ok(job, 'Unknown renewal job for this target');
    assert.ok(job.completion?.evidence, 'This job has no signed renewal completion record');
    return job.completion.evidence;
  }

  progress(target, id, now = Date.now()) {
    assert.match(id, sha256, 'Choose a renewal job');
    const targetSha256 = this.setup.scope(target);
    const job = this.#job(targetSha256, id);
    assert.ok(job, 'Unknown renewal job for this target');
    const schedule = this.#policy(targetSha256, job.lineage);
    assert.ok(schedule?.fingerprint === job.fingerprint && schedule.expiresAt === job.expiresAt && !job.completion,
      'Choose a current renewal awaiting schedule advancement');
    const action = this.#action(target, job);
    assert.equal(action?.status, 'provider-applied', 'Renewal progress requires a confirmed issuance');
    const { evidence: issuerEvidence } = this.actions.report(target, action.proposal.id, now);
    return seal({ schemaVersion: 1, kind: 'certificate-renewal-progress', targetSha256, at: iso(now), jobId: id,
      schedule, issuerEvidence }, this.trust.scope(target).privateKey);
  }

  advance(target, principal, id, input, now = Date.now()) {
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    assert.equal(principal.role, 'operator', 'Operator access is required');
    assert.match(id, sha256, 'Choose a renewal job');
    requireShape(input, ['revision']);
    const scope = this.setup.scope(target);
    const job = this.#job(scope, id);
    assert.ok(job && !job.completion, 'Choose the current renewal job to advance');
    const policy = this.#policy(scope, job.lineage);
    assert.ok(policy?.fingerprint === job.fingerprint && policy.expiresAt === job.expiresAt,
      'Choose the current renewal job to advance');
    assert.equal(policy.owner, principal.id, 'Only the enrolled owner can advance the renewal schedule');
    assert.equal(policy.revision, input.revision, 'Renewal policy changed. Reload it before saving.');
    const action = this.#action(target, job);
    assert.equal(action?.status, 'provider-applied', 'Confirm issuer replacement before advancing the renewal schedule');
    const { lineage, provider, leadHours, escalationHours, revision } = policy;
    return this.configure(target, principal, {
      lineage, provider, leadHours, escalationHours, revision, fingerprint: action.providerResult.fingerprint,
    }, now);
  }

  async propose(target, principal, id, input, now = Date.now()) {
    assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
    assert.equal(principal.role, 'operator', 'Operator access is required');
    assert.match(id, sha256);
    requireShape(input, ['csr']);
    const scope = this.setup.scope(target);
    const job = this.#job(scope, id);
    assert.ok(job, 'Unknown renewal job for this target');
    const policy = this.#policy(scope, job.lineage);
    assert.ok(policy && policy.expiresAt === job.expiresAt && policy.fingerprint === job.fingerprint, 'The renewal job was superseded');
    assert.equal(principal.id, policy.owner, 'Only the enrolled owner can request this renewal');
    const previous = this.#action(target, job);
    assert.ok(!previous || terminalWithoutIssuance.includes(previous.status), 'This renewal job already has an issuer request');
    assert.ok(job.attempts.length < 5, 'Review the issuer after repeated renewal failures');
    assert.ok(!this.proposing.has(id), 'The renewal proposal is already being prepared');
    const enrolled = this.#enrolled(target, job.provider, job.fingerprint, now);
    assert.equal(enrolled.source.revision, policy.providerRevision, 'Re-enroll the renewal schedule after changing the issuer connection');
    assert.equal(enrolled.access.revision, policy.accessRevision, 'Re-enroll the renewal schedule after changing issuer permissions');
    this.proposing.add(id);
    try {
      return await this.actions.propose(target, principal, { provider: job.provider, action: 'renew',
        fingerprint: job.fingerprint, reason: 'Scheduled certificate renewal for ' + job.lineage + ' (' + id + ')', csr: input.csr }, now, request => {
        const enrolledPolicy = this.#policy(scope, job.lineage);
        assert.equal(enrolledPolicy?.revision, policy.revision, 'Renewal policy changed while preparing the issuer request');
        assert.equal(request.proposal.providerRevision, policy.providerRevision, 'Issuer connection changed while preparing the renewal');
        assert.equal(request.proposal.accessRevision, policy.accessRevision, 'Issuer permissions changed while preparing the renewal');
        const current = this.#job(scope, id);
        assert.deepEqual(current.attempts, job.attempts, 'This renewal job already has an issuer request');
        current.attempts.push(request.proposal.id);
        this.db.prepare('UPDATE trust_certificate_renewal_jobs SET document=? WHERE scope=? AND id=?')
          .run(JSON.stringify(current), scope, id);
      });
    } finally { this.proposing.delete(id); }
  }
}
