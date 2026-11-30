import assert from 'node:assert/strict';
import { X509Certificate, createPublicKey } from 'node:crypto';
import { createRequire } from 'node:module';
import { isIP } from 'node:net';
import { digest, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { assessImpact } from './trust-impact.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { vaultRequest } from './trust-issuers.mjs';
import { pathChecks } from './trust-vantages.mjs';

const serialPattern = /^(?:[0-9a-f]{2}[:-]){1,31}[0-9a-f]{2}$/i;
const domain = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const rolePattern = /^[a-zA-Z0-9_-]{1,100}$/;
const revocationWindow = 60 * 60 * 1000;
const date = time => new Date(time).toISOString();
const fingerprint = cert => digest(cert.raw);
const keyHash = cert => digest(cert.publicKey.export({ type: 'spki', format: 'der' }));
const rawSerial = serial => serial.replaceAll(/[:-]/g, '').toLowerCase().replace(/^0+(?=[0-9a-f])/, '');
const pem = (text, label) => typeof text === 'string' && text.length <= 16384 &&
  new RegExp('^-----BEGIN ' + label + '-----\\r?\\n(?:[A-Za-z0-9+/=]+\\r?\\n)+-----END ' + label + '-----(?:\\r?\\n)?$').test(text);
const reads = ['pending', 'approved', 'dispatching', 'uncertain', 'provider-applied'];
const require = createRequire(import.meta.url);

function x509() {
  require('reflect-metadata');
  return require('@peculiar/x509');
}

function certificate(text) {
  assert.ok(pem(text, 'CERTIFICATE'), 'Supply one PEM certificate');
  return new X509Certificate(text);
}

function names(value) {
  const { DNS } = x509();
  const extension = value.getExtensions('2.5.29.17');
  assert.equal(extension.length, 1, 'A renewal requires a single DNS SAN extension');
  assert.ok(extension[0].names.items.every(item => item.type === DNS && domain.test(item.value) && !isIP(item.value)),
    'Renewal supports DNS-only certificate names');
  const dns = [...new Set(extension[0].names.items.map(item => item.value.toLowerCase()))].sort();
  const cn = value.subjectName.getField('CN');
  assert.ok(dns.length && dns.length <= 25 && cn.length === 1 && dns.includes(cn[0].toLowerCase()), 'Use a DNS common name within the approved SANs');
  return { commonName: cn[0], dns, subject: value.subject };
}

async function renewal(csrPem, previous) {
  const { Pkcs10CertificateRequest, X509Certificate: CertificateDetails } = x509();
  assert.ok(pem(csrPem, 'CERTIFICATE REQUEST'), 'Supply one PEM certificate signing request');
  let csr;
  try {
    csr = new Pkcs10CertificateRequest(csrPem);
    assert.ok(await csr.verify(), 'Invalid CSR signature');
  } catch {
    assert.fail('The CSR could not be parsed and verified');
  }
  assert.ok(csr.attributes.length === 1 && csr.attributes[0].type === '1.2.840.113549.1.9.14' && csr.attributes[0].values.length === 1 &&
    csr.extensions.length === 1 && csr.extensions[0].type === '2.5.29.17', 'The renewal CSR may only request DNS SANs');
  const details = names(csr);
  assert.deepEqual(details, names(new CertificateDetails(previous.raw)), 'Renewal cannot change the certificate subject or DNS names');
  const key = createPublicKey({ key: Buffer.from(csr.publicKey.rawData), type: 'spki', format: 'der' });
  assert.ok((key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048) ||
    (key.asymmetricKeyType === 'ec' && ['prime256v1', 'secp384r1', 'secp521r1'].includes(key.asymmetricKeyDetails.namedCurve)) ||
    key.asymmetricKeyType === 'ed25519', 'Use RSA 2048 or stronger, a supported NIST curve, or Ed25519');
  const publicKeySha256 = digest(Buffer.from(csr.publicKey.rawData));
  assert.notEqual(publicKeySha256, keyHash(previous), 'Renewal requires a new key held by the requester');
  return { ...details, publicKeySha256, csrSha256: digest(Buffer.from(csr.rawData)) };
}

function usage(cert) {
  const { X509Certificate: CertificateDetails } = x509();
  const extensions = new CertificateDetails(cert.raw);
  return {
    key: extensions.getExtension('2.5.29.15')?.usages ?? null,
    extended: [...(extensions.getExtension('2.5.29.37')?.usages ?? [])].sort(),
  };
}

function expectedLeaf(cert, issuer) {
  assert.ok(!cert.ca && cert.checkIssued(issuer) && cert.verify(issuer.publicKey), 'Certificate is outside the pinned Vault leaf issuer');
}

function checkReplacement(cert, previous, issuer, proposal, now) {
  const { X509Certificate: CertificateDetails } = x509();
  expectedLeaf(cert, issuer);
  assert.notEqual(fingerprint(cert), proposal.fingerprint, 'The issuer returned the original certificate');
  assert.equal(keyHash(cert), proposal.replacement.publicKeySha256, 'Replacement public key differs from the approved CSR');
  const { commonName, dns, subject } = proposal.replacement;
  assert.deepEqual(names(new CertificateDetails(cert.raw)), { commonName, dns, subject }, 'Replacement names differ from the approved CSR');
  assert.deepEqual(usage(cert), usage(previous), 'Replacement key usage differs from the enrolled leaf');
  assert.ok(Date.parse(cert.validFromDate) <= now + 5000 && Date.parse(cert.validToDate) > now &&
    Date.parse(cert.validToDate) <= now + proposal.ttlHours * 3600000 + 5000, 'Replacement validity is outside the approved window');
}

export function issuerApproval(proposal, at) {
  const { id, ...body } = proposal;
  assert.equal(hash(body), id, 'The issuer proposal digest does not match');
  assert.match(body.targetSha256, sha256);
  assert.ok(['renew', 'revoke'].includes(body.action));
  return { schemaVersion: 1, kind: 'issuer-action-approval', action: body.action, actionId: id, targetSha256: body.targetSha256,
    proposalSha256: hash(proposal), at };
}

function validatedApproval(document, proposal, scope, now) {
  const { payload, signer } = openSignedEnvelope(document, 'issuer-action-approval', scope.trust.approvalKeys);
  freshness(payload.at, now, scope.trust.maxApprovalAgeSeconds);
  assert.deepEqual(payload, issuerApproval(proposal, payload.at), 'Approval is for another issuer action');
  assert.ok(payload.at >= proposal.at, 'Approval predates the issuer proposal');
  return signer;
}

export class IssuerActions {
  constructor(trust, issuers, setup, topology, writable, fetcher = fetch) {
    this.trust = trust;
    this.issuers = issuers;
    this.setup = setup;
    this.topology = topology;
    this.writable = writable;
    this.fetcher = fetcher;
    this.db = trust.db;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_issuer_writes (scope TEXT NOT NULL,provider TEXT NOT NULL,document TEXT NOT NULL,' +
      ' secret TEXT NOT NULL,PRIMARY KEY(scope,provider));' +
      'CREATE TABLE IF NOT EXISTS trust_issuer_actions (scope TEXT NOT NULL,id TEXT PRIMARY KEY,provider TEXT NOT NULL,' +
      ' fingerprint TEXT NOT NULL,action TEXT NOT NULL,status TEXT NOT NULL,document TEXT NOT NULL,csr TEXT);' +
      'CREATE INDEX IF NOT EXISTS trust_issuer_actions_scope ON trust_issuer_actions(scope,provider,fingerprint,action,status);');
  }

  access(target, provider) {
    const row = this.db.prepare('SELECT document,secret FROM trust_issuer_writes WHERE scope=? AND provider=?')
      .get(this.setup.scope(target), provider);
    return row ? { ...JSON.parse(row.document), secret: row.secret } : null;
  }

  provider(target, id) {
    const item = this.issuers.providers(target).find(source => source.id === id);
    assert.ok(item?.config.kind === 'vault-pki', 'Managed issuer actions currently require a Vault PKI connection');
    return item;
  }

  #connection(target, id) {
    const provider = this.provider(target, id);
    const access = this.access(target, id);
    assert.ok(access && access.providerRevision === provider.revision, 'Enroll action access for this issuer revision');
    return { provider, access };
  }

  configure(target, actor, input) {
    requireShape(input, ['provider', 'providerRevision', 'revision', 'configuration', 'token']);
    assert.match(input.provider, identifier);
    return this.trust.transaction(() => {
      const provider = this.provider(target, input.provider);
      const existing = this.access(target, provider.id);
      assert.equal(input.providerRevision, provider.revision, 'The issuer connection changed');
      assert.equal(existing?.revision ?? null, input.revision, 'Issuer action settings changed');
      const scope = this.setup.scope(target);
      if (input.configuration === null) {
        this.db.prepare('DELETE FROM trust_issuer_writes WHERE scope=? AND provider=?').run(scope, provider.id);
      } else {
        requireShape(input.configuration, ['role', 'ttlHours', 'issuerCertificate', 'allowRevoke']);
        const { role, ttlHours, issuerCertificate, allowRevoke } = input.configuration;
        assert.ok(role === null || typeof role === 'string' && rolePattern.test(role), 'Choose a restricted Vault signing role');
        assert.ok(Number.isSafeInteger(ttlHours) && ttlHours >= 1 && ttlHours <= 2160, 'Choose a renewal lifetime of 1–2160 hours');
        assert.ok(typeof allowRevoke === 'boolean' && (allowRevoke || role), 'Enable at least one issuer action');
        const issuer = certificate(issuerCertificate);
        assert.ok(issuer.ca, 'Pin the issuing CA certificate');
        assert.ok(typeof input.token === 'string' && input.token.length <= 4096 && !/[\s\0]/.test(input.token), 'Enter the scoped action credential');
        assert.ok(input.token || existing?.providerRevision === provider.revision, 'Enter a separate issuer action credential');
        const currentToken = input.token || this.setup.open(target, existing.secret).token;
        assert.notEqual(currentToken, this.setup.open(target, provider.secret).token, 'Use separate inventory and action credentials');
        const secret = input.token ? this.setup.secretBox(target, { token: currentToken }) : existing.secret;
        const settings = { providerRevision: provider.revision, role, ttlHours, allowRevoke, issuerCertificate: issuer.toString(),
          issuerFingerprint: fingerprint(issuer) };
        const revision = hash({ settings, secret, prior: existing?.revision ?? null });
        this.db.prepare('INSERT INTO trust_issuer_writes VALUES (?,?,?,?) ON CONFLICT(scope,provider) DO UPDATE SET document=excluded.document,secret=excluded.secret')
          .run(scope, provider.id, JSON.stringify({ ...settings, revision }), secret);
      }
      this.setup.audit(target, actor, 'configure-issuer-actions', provider.id);
    });
  }

  async #read(target, provider, serial) {
    assert.match(serial, serialPattern, 'Use the Vault certificate serial');
    const token = this.setup.open(target, provider.secret).token;
    const { data } = await vaultRequest(provider.config, token, '/cert/' + encodeURIComponent(serial), this.fetcher);
    const leaf = certificate(data?.certificate);
    assert.equal(rawSerial(leaf.serialNumber), rawSerial(serial), 'Vault returned a different serial');
    assert.ok(Number.isSafeInteger(data.revocation_time) && data.revocation_time >= 0, 'Vault did not return a usable revocation state');
    const revokedAt = data.revocation_time > 0 ? date(Number(data.revocation_time) * 1000) : null;
    return { leaf, revokedAt };
  }

  #impact(target, fingerprint, now) {
    const confirmed = this.trust.view(target, now).workflows;
    const report = assessImpact(this.topology.map(target), confirmed, { kind: 'certificate', id: fingerprint }, now);
    return report.workflows.flatMap(item => item.matches.map(match => {
      const enrolled = confirmed.find(workflow => workflow.id === item.workflow);
      const path = enrolled?.health.paths.find(path => path.path.id === match.path.id);
      return { workflow: item.workflow, version: item.version, path: match.path.id, vantage: match.vantage ?? null,
        owner: match.owner?.id ?? null, monitored: Boolean(enrolled?.policy && path && pathChecks(path).some(check => check.vantage === match.vantage)) };
    })).sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  async propose(target, principal, input, now = Date.now()) {
    requireShape(input, ['provider', 'fingerprint', 'action', 'reason', 'csr']);
    assert.equal(principal.role, 'operator', 'Operator access is required');
    assert.match(input.provider, identifier);
    assert.match(input.fingerprint, sha256);
    assert.ok(typeof input.reason === 'string' && input.reason.trim().length >= 10 && input.reason.length <= 1200, 'Record the certificate change reason');
    const { provider, access } = this.#connection(target, input.provider);
    assert.ok(input.action === 'renew' && access.role || input.action === 'revoke' && access.allowRevoke, 'This issuer action is not enabled');
    const snapshot = this.issuers.snapshots(target).find(item => item.id === provider.id);
    assert.ok(snapshot?.inventory && !snapshot.error && Date.parse(snapshot.inventory.observedAt) + snapshot.intervalMinutes * 120000 > now,
      'Refresh the issuer inventory before requesting a change');
    const record = snapshot.inventory.certificates.find(item => item.fingerprint === input.fingerprint);
    assert.ok(record?.providerStatus === 'issued' || input.action === 'renew' && record?.providerStatus === 'revoked',
      'Choose a current issuer record');
    const old = await this.#read(target, provider, record.externalId);
    assert.equal(fingerprint(old.leaf), input.fingerprint, 'The inventory fingerprint no longer matches the provider serial');
    if (input.action === 'revoke') assert.equal(old.revokedAt, null, 'The selected certificate is already revoked');
    expectedLeaf(old.leaf, certificate(access.issuerCertificate));
    const replacement = input.action === 'renew' ? await renewal(input.csr, old.leaf) : null;
    if (input.action === 'revoke') assert.equal(input.csr, null, 'Revocation does not require a CSR');
    return this.trust.transaction(() => {
      assert.equal(this.#connection(target, provider.id).access.revision, access.revision, 'Issuer action settings changed');
      const targetSha256 = this.setup.scope(target);
      const body = { targetSha256, provider: provider.id, providerRevision: provider.revision, accessRevision: access.revision,
        issuerFingerprint: access.issuerFingerprint, action: input.action, fingerprint: input.fingerprint, serial: record.externalId,
        operator: principal.id, reason: input.reason.trim(), at: date(now), replacement, ttlHours: replacement ? access.ttlHours : null,
        signingRole: replacement ? access.role : null, impact: this.#impact(target, input.fingerprint, now) };
      const proposal = { ...body, id: hash(body) };
      const current = this.db.prepare('SELECT id FROM trust_issuer_actions WHERE scope=? AND provider=? AND fingerprint=? AND action=?' +
        ' AND status IN (?,?,?,?,?) ORDER BY rowid DESC LIMIT 1').get(targetSha256, provider.id, input.fingerprint, input.action, ...reads);
      if (current) {
        const row = this.read(target, current.id);
        assert.deepEqual(row.proposal, { ...proposal, at: row.proposal.at, id: row.proposal.id }, 'An issuer request already covers this certificate and action');
        return row;
      }
      const document = { proposal, status: 'pending' };
      this.db.prepare('INSERT INTO trust_issuer_actions VALUES (?,?,?,?,?,?,?,?)')
        .run(targetSha256, proposal.id, provider.id, input.fingerprint, proposal.action, document.status, JSON.stringify(document), input.csr);
      return document;
    });
  }

  read(target, id, full = false) {
    assert.match(id, sha256);
    const row = this.db.prepare('SELECT document,csr FROM trust_issuer_actions WHERE scope=? AND id=?').get(this.setup.scope(target), id);
    assert.ok(row, 'Unknown issuer action for this target');
    return { ...JSON.parse(row.document), ...(full && { csr: row.csr }) };
  }

  #save(record) {
    const { csr, ...document } = record;
    this.db.prepare('UPDATE trust_issuer_actions SET status=?,document=? WHERE scope=? AND id=?')
      .run(document.status, JSON.stringify(document), document.proposal.targetSha256, document.proposal.id);
    return document;
  }

  approve(target, id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const record = this.read(target, id);
      assert.ok(principal.role === 'approver' && principal.id !== record.proposal.operator, 'Use an independent issuer action approver');
      const signer = validatedApproval(document, record.proposal, this.trust.scope(target), now);
      assert.equal(signer, principal.approvalKeyId, 'Issuer action was signed by another approver');
      assert.ok(['pending', 'approved'].includes(record.status), 'Issuer action is no longer pending approval');
      return this.#save({ ...record, status: 'approved', approval: { actor: principal.id, at: date(now), document } });
    });
  }

  #checkedConnection(target, proposal) {
    const { access, provider } = this.#connection(target, proposal.provider);
    assert.equal(access.revision, proposal.accessRevision, 'Issuer action settings changed after approval');
    assert.equal(provider.revision, proposal.providerRevision, 'Issuer connection changed after approval');
    return { access, provider };
  }

  async execute(target, id, principal, now = Date.now()) {
    const record = this.read(target, id, true);
    const { proposal } = record;
    assert.ok(principal.role === 'operator' && principal.id === proposal.operator, 'Only the requesting operator can run this issuer action');
    if (['dispatching', 'uncertain', 'provider-applied'].includes(record.status)) return this.read(target, id);
    assert.equal(record.status, 'approved', 'Independent approval is required');
    const { access, provider } = this.#checkedConnection(target, proposal);
    const previous = await this.#read(target, provider, proposal.serial);
    assert.equal(fingerprint(previous.leaf), proposal.fingerprint, 'The target serial no longer matches the approved leaf');
    if (proposal.action === 'revoke') assert.equal(previous.revokedAt, null, 'The selected certificate is already revoked');
    expectedLeaf(previous.leaf, certificate(access.issuerCertificate));
    if (proposal.replacement) assert.deepEqual(await renewal(record.csr, previous.leaf), proposal.replacement, 'The stored CSR differs from the approved request');
    const claimed = this.trust.transaction(() => {
      const current = this.read(target, id);
      if (current.status !== 'approved') return false;
      const at = Math.max(now, Date.now());
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#checkedConnection(target, proposal);
      validatedApproval(current.approval.document, proposal, this.trust.scope(target), at);
      assert.deepEqual(this.#impact(target, proposal.fingerprint, at), proposal.impact, 'The impacted workflow scope changed; review a new request');
      this.#save({ ...current, status: 'dispatching', dispatchedAt: date(at) });
      return true;
    });
    if (!claimed) return this.read(target, id);
    const token = this.setup.open(target, access.secret).token;
    try {
      if (proposal.action === 'renew') {
        const { commonName, dns } = proposal.replacement;
        const { data } = await vaultRequest(provider.config, token, '/sign/' + access.role, this.fetcher, {
          csr: record.csr, common_name: commonName, alt_names: dns.join(','),
          ttl: proposal.ttlHours + 'h', format: 'pem',
        });
        const leaf = certificate(data?.certificate);
        checkReplacement(leaf, previous.leaf, certificate(access.issuerCertificate), proposal, Date.now());
        return await this.#reconcile(target, id, provider, data.serial_number, leaf);
      }
      await vaultRequest(provider.config, token, '/revoke', this.fetcher, { serial_number: proposal.serial });
      return await this.#reconcile(target, id, provider, proposal.serial);
    } catch {
      return this.trust.transaction(() => {
        const current = this.read(target, id);
        if (current.status === 'provider-applied') return current;
        return this.#save({ ...current, status: 'uncertain', diagnostic: 'Issuer outcome is not confirmed. Reconcile the provider record before continuing.' });
      });
    }
  }

  async reconcile(target, id, principal, serial) {
    const record = this.read(target, id);
    assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Only the requesting operator can reconcile this issuer action');
    if (record.status === 'provider-applied') return record;
    assert.ok(['dispatching', 'uncertain'].includes(record.status), 'No issuer call is awaiting reconciliation');
    const { provider } = this.#checkedConnection(target, record.proposal);
    return this.#reconcile(target, id, provider, record.proposal.action === 'revoke' ? record.proposal.serial : serial);
  }

  async #reconcile(target, id, provider, serial, responseLeaf) {
    const record = this.read(target, id);
    const { proposal } = record;
    const { access } = this.#checkedConnection(target, proposal);
    const result = await this.#read(target, provider, serial);
    const now = Date.now();
    const issuer = certificate(access.issuerCertificate);
    let original = result.leaf;
    if (proposal.action === 'revoke') {
      expectedLeaf(original, issuer);
      assert.equal(fingerprint(result.leaf), proposal.fingerprint);
      assert.ok(result.revokedAt && Date.parse(result.revokedAt) >= Date.parse(record.dispatchedAt) - 1000 &&
        Date.parse(result.revokedAt) <= now + 5000, 'Read-back does not confirm revocation after dispatch');
    } else {
      const previous = await this.#read(target, provider, proposal.serial);
      assert.equal(fingerprint(previous.leaf), proposal.fingerprint);
      original = previous.leaf;
      expectedLeaf(original, issuer);
      assert.equal(result.revokedAt, null, 'The replacement certificate was revoked');
      if (responseLeaf) assert.equal(fingerprint(result.leaf), fingerprint(responseLeaf), 'Provider read-back differs from its signing response');
      assert.ok(Date.parse(result.leaf.validFromDate) >= Date.parse(record.dispatchedAt) - revocationWindow, 'Replacement predates this operation');
      checkReplacement(result.leaf, original, issuer, proposal, now);
    }
    return this.trust.transaction(() => {
      const latest = this.read(target, id);
      if (latest.status === 'provider-applied') return latest;
      this.#checkedConnection(target, proposal);
      const providerResult = { at: date(now), serial, fingerprint: fingerprint(result.leaf), revokedAt: result.revokedAt,
        originalCertificate: original.toString(), issuerCertificate: issuer.toString(),
        ...(proposal.action === 'renew' && { certificate: result.leaf.toString() }) };
      return this.#save({ proposal, status: 'provider-applied', approval: latest.approval, dispatchedAt: latest.dispatchedAt, providerResult });
    });
  }

  cancel(target, id, principal) {
    return this.trust.transaction(() => {
      const record = this.read(target, id);
      assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Only the requester can withdraw this issuer action');
      assert.ok(['pending', 'approved'].includes(record.status), 'An issuer call has already been attempted');
      return this.#save({ ...record, status: 'cancelled' });
    });
  }

  list(target) {
    const scope = this.setup.scope(target);
    return this.db.prepare('SELECT document FROM trust_issuer_actions WHERE scope=? ORDER BY rowid DESC LIMIT 30').all(scope)
      .map(row => JSON.parse(row.document));
  }

  report(target, id, now = Date.now()) {
    const record = this.read(target, id);
    const scope = this.trust.scope(target);
    const observations = [];
    const unresolved = [];
    if (record.status === 'provider-applied') {
      const ids = [...new Set(record.proposal.impact.map(item => item.workflow))];
      const enrolled = new Map(this.trust.list(target).map(workflow => [workflow.id, workflow]));
      for (const id of ids) {
        const checks = record.proposal.impact.filter(item => item.workflow === id);
        const workflow = enrolled.get(id);
        if (!workflow?.policy || checks.some(item => !item.monitored || item.version !== workflow.version)) {
          unresolved.push(...checks);
          continue;
        }
        const since = [workflow.monitoringSince, record.providerResult.at].sort().at(-1);
        observations.push({ workflow: id, version: workflow.version, policy: workflow.policy, maxAgeSeconds: workflow.maxAgeSeconds,
          lane: 'live', since, at: date(now), ...this.trust.evaluate(target, workflow, workflow.policy, now, since) });
      }
    }
    const client = issuerClientState(record, observations, unresolved);
    const report = { schemaVersion: 1, kind: 'issuer-action-report', at: date(now), ...record, observations, unresolved, client };
    return { ...report, evidence: seal(report, scope.privateKey) };
  }
}

export function issuerClientState(record, observations, unresolved) {
  if (record.status !== 'provider-applied' || unresolved.length || !record.proposal.impact.length) return 'unverified';
  return record.proposal.impact.every(item => {
    const matching = observations.find(proof => proof.workflow === item.workflow && proof.version === item.version);
    const path = matching?.paths.find(row => row.path.id === item.path);
    const check = path && pathChecks(path).find(row => (row.vantage ?? null) === item.vantage);
    if (check?.status !== 'healthy' || check.observedAt <= record.providerResult.at || !check.identitySha256 ||
      check.identitySha256 === record.proposal.fingerprint || (check.outcome && check.outcome.observedAt <= record.providerResult.at) ||
      check.decisions?.some(decision => decision.observedAt <= record.providerResult.at)) return false;
    return record.proposal.action === 'renew' ? check.identitySha256 === record.providerResult.fingerprint :
      check.retirement?.identitySha256 === record.proposal.fingerprint && check.retirement.outcome === 'rejected';
  }) ? 'verified' : 'unverified';
}

export function verifyIssuerApproval(record, scope) {
  const { proposal, approval, dispatchedAt } = record;
  issuerApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256);
  if (dispatchedAt) {
    assert.ok(approval && approval.actor !== proposal.operator && approval.at <= dispatchedAt, 'Issuer dispatch lacks independent approval');
    validatedApproval(approval.document, proposal, scope, Date.parse(dispatchedAt));
  } else if (approval) {
    assert.notEqual(approval.actor, proposal.operator);
    validatedApproval(approval.document, proposal, scope, Date.parse(approval.at));
  }
  if (record.status === 'provider-applied') {
    assert.ok(dispatchedAt && record.providerResult.at >= dispatchedAt && record.providerResult.at <= record.at);
    const issuer = certificate(record.providerResult.issuerCertificate);
    const original = certificate(record.providerResult.originalCertificate);
    assert.ok(issuer.ca);
    expectedLeaf(original, issuer);
    assert.equal(fingerprint(issuer), proposal.issuerFingerprint);
    assert.equal(fingerprint(original), proposal.fingerprint);
    assert.equal(rawSerial(original.serialNumber), rawSerial(proposal.serial));
    if (proposal.action === 'renew') {
      const cert = certificate(record.providerResult.certificate);
      assert.equal(fingerprint(cert), record.providerResult.fingerprint);
      assert.equal(rawSerial(cert.serialNumber), rawSerial(record.providerResult.serial));
      checkReplacement(cert, original, issuer, proposal, Date.parse(record.providerResult.at));
      assert.equal(record.providerResult.revokedAt, null);
    } else {
      assert.equal(record.providerResult.fingerprint, proposal.fingerprint);
      assert.equal(rawSerial(record.providerResult.serial), rawSerial(proposal.serial));
      assert.ok(Date.parse(record.providerResult.revokedAt) >= Date.parse(dispatchedAt) - 1000);
    }
  }
}
