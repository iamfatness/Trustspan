import assert from 'node:assert/strict';
import { evidenceKeyId, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { changeCloudflareRecordSet, cloudflareId, normalizeCloudflareDnsValue, providerName, replaceCloudflareDnsValue } from './trust-cloudflare-dns.mjs';
import { dnsPolicy, matchesDnsPolicy } from './trust-dns.mjs';
import { dnsAnswerAlgorithms, dnskeySigners } from './trust-dnssec.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { dnsProviderKind } from './trust-dns-providers.mjs';
import { route53Value } from './trust-route53.mjs';
import { azureDnsChangeType, azureDnsEtag, azureDnsToken, azureZoneIdentity, changeAzureDnsRecordSet, readAzureDnsRecordSet } from './trust-azure-dns.mjs';
import { azureGuid } from './trust-azure-auth.mjs';
import { restoreSchema } from './restore-guard.mjs';
import { windowsDnsChangeScope, windowsDnsReadback } from './trust-windows-dns.mjs';

const date = now => new Date(now).toISOString();
const waiting = ['pending', 'approved'];
const sent = ['dispatching', 'uncertain'];
const types = ['A', 'AAAA', 'CAA'];
const tokenPattern = /^[!-~]{8,4096}$/;
const key = ({ zone, zoneName, name, type, windows }) => windows ?
  hash({ domain: windows.domain, zoneName, scope: windows.scope, name, type }) : hash({ zone, name, type });

const valueKey = (type, value) => type === 'DS' ? route53Value(type, value) : value;
const keys = (type, values) => values.map(value => valueKey(type, value)).sort();

function assertAuthoritative(snapshot, name) {
  assert.ok(!snapshot.records.some(row => row.type === 'NS' && row.name !== snapshot.name &&
    (row.name === name || name.endsWith('.' + row.name))), 'Choose the provider for the authoritative DNS zone');
}

function recordSet(snapshot, name, type, route53, includeEmpty = false) {
  assert.ok(snapshot.status === 'active' && snapshot.recordsComplete, 'The provider must report an active zone and complete record inventory');
  const owner = snapshot.records.filter(record => record.name === name);
  const rows = owner.filter(record => record.type === type);
  assert.ok((includeEmpty || rows.length) && rows.length <= 32 &&
    !rows.some(record => record.proxied || record.privateRouting || record.alias || record.managed || record.routing === 'policy') &&
    !owner.some(record => record.type === 'CNAME'),
    'Use a simple unproxied DNS record set without an alias or provider-managed records');
  if (route53) assert.ok(rows.every(row => typeof row.providerValue === 'string' && row.routing === 'simple' && row.ttl === rows[0].ttl) &&
    new Set(keys(type, rows.map(row => row.content))).size === rows.length, 'Use one simple Route 53 set with distinct values and a shared TTL');
  if (includeEmpty) assert.ok(new Set(keys(type, rows.map(row => row.content))).size === rows.length, 'Resolve duplicate values before editing the set');
  return rows;
}

function ttlFor(provider, ttl, populated) {
  assert.ok(populated ? Number.isSafeInteger(ttl) && (provider === 'cloudflare' ? ttl === 1 || ttl >= 60 && ttl <= 86400 :
    ttl >= 0 && ttl <= 0x7fffffff) : ttl === null, 'Enter a supported provider TTL or leave it empty when removing the full set');
  return ttl;
}

function desiredSet(provider, name, type, before, values, ttl) {
  const limit = provider === 'azure-dns' ? 20 : 32;
  assert.ok(Array.isArray(values) && values.length <= limit, 'Use up to ' + limit + ' values in a DNS record set');
  ttlFor(provider, ttl, values.length > 0);
  const proposed = values.map(content => type === 'DS' ? content : normalizeCloudflareDnsValue(type, content));
  const normalized = keys(type, proposed);
  assert.equal(new Set(normalized).size, values.length, 'DNS record values must be distinct');
  const prior = new Map(before.map(row => [valueKey(type, row.content), row]));
  const contentByValue = new Map(proposed.map(content => [valueKey(type, content), content]));
  return normalized.map(value => {
    const row = prior.get(value);
    if (row) return { ...row, ttl };
    const content = contentByValue.get(value);
    return { id: null, name, type, ttl, proxied: false, content,
      ...(provider === 'route53' && { routing: 'simple', providerValue: route53Value(type, content) }) };
  });
}

function afterValue(row, content, route53) {
  return { ...row, content, ...(route53 && { providerValue: route53Value(row.type, content) }) };
}

function sameResult(proposal, rows) {
  if (proposal.operation === 'record-set') {
    const projection = list => list.map(({ name, type, ttl, content, proxied, privateRouting, alias, routing, managed }) =>
      hash({ name, type, ttl, content, proxied, privateRouting, alias, routing, managed })).sort();
    return hash(projection(rows)) === hash(projection(proposal.after)) && (proposal.provider === 'route53' ||
      proposal.after.every(row => row.id === null || rows.some(actual => actual.id === row.id && valueKey(row.type, actual.content) === valueKey(row.type, row.content))));
  }
  if (proposal.provider !== 'route53') return hash(rows) === hash(proposal.after);
  const normalized = list => list.map(({ id, providerValue, ...fields }) => hash(fields)).sort();
  return hash(normalized(rows)) === hash(normalized(proposal.after));
}

export function dnsChangeApproval(proposal, at) {
  const { id, ...body } = proposal;
  assert.equal(hash(body), id, 'DNS proposal digest does not match');
  assert.match(body.targetSha256, sha256);
  return { schemaVersion: 1, kind: 'dns-change-approval', actionId: id, targetSha256: body.targetSha256,
    proposalSha256: hash(proposal), at };
}

function approval(document, proposal, scope, now) {
  const { payload, signer } = openSignedEnvelope(document, 'dns-change-approval', scope.trust.approvalKeys);
  freshness(payload.at, now, scope.trust.maxApprovalAgeSeconds);
  const availableAt = proposal.algorithmChange?.readyAt ?? proposal.at;
  if (proposal.algorithmChange) assert.ok(payload.at >= availableAt, 'The DNSSEC DNSKEY cache waiting period ends at ' + availableAt);
  assert.ok(payload.at >= availableAt && Date.parse(availableAt) + scope.trust.maxApprovalAgeSeconds * 1000 >= now,
    'The DNS change proposal has expired or the signature predates it');
  assert.deepEqual(payload, dnsChangeApproval(proposal, payload.at));
  return signer;
}

function windowsRunnerClaim(scope, document, proposal = null) {
  const { payload, signer } = openSignedEnvelope(document, 'windows-dns-runner-request', scope.trust.evidenceKeys);
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'actionId', 'operation', 'nonce', 'at']);
  assert.ok(payload.schemaVersion === 1 && payload.targetSha256 === scope.selected.targetSha256 && ['apply', 'inspect'].includes(payload.operation));
  assert.match(payload.actionId, sha256);
  assert.match(payload.nonce, sha256);
  if (proposal) assert.ok(payload.actionId === proposal.id && signer === proposal.windows?.signer, 'Use the enrolled Windows DNS action signer');
  return { payload, signer };
}

function windowsRunnerReceipt(scope, document, record) {
  const { proposal, dispatchedAt } = record;
  const { payload, signer } = openSignedEnvelope(document, 'windows-dns-runner-receipt', scope.trust.evidenceKeys);
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'actionId', 'request', 'execution', 'readback', 'at']);
  assert.ok(payload.schemaVersion === 1 && payload.targetSha256 === scope.selected.targetSha256 && payload.actionId === proposal.id &&
    signer === proposal.windows?.signer && Number.isFinite(Date.parse(payload.at)), 'Windows DNS receipt is outside the approved action');
  const { payload: request } = windowsRunnerClaim(scope, payload.request, proposal);
  assert.ok(payload.at >= dispatchedAt && payload.at >= request.at && Date.parse(payload.at) - Date.parse(request.at) <= 180_000,
    'Windows DNS receipt is outside the request window');
  if (request.operation === 'apply') {
    assert.equal(hash(payload.request), hash(record.runnerClaim), 'Windows DNS apply receipt does not match the one-time claim');
    assert.ok(['returned', 'held', 'uncertain'].includes(payload.execution));
  } else assert.ok(request.at >= dispatchedAt && payload.execution === 'read-only');
  const rows = windowsDnsReadback(proposal, payload.readback);
  return { payload, rows };
}

function workflowCheck(observations, row) {
  const proof = observations.find(item => item.workflow === row.workflow && item.version === row.version && item.policy === row.policy);
  const path = proof?.paths.find(item => item.path.id === row.path);
  return path && pathChecks(path).find(item => (item.vantage ?? null) === row.vantage);
}

function addsDnssecAlgorithm(proposal) {
  const existing = new Set(proposal.before.map(row => row.content.algorithm));
  return existing.size > 0 && proposal.after.some(row => !existing.has(row.content.algorithm));
}

function changesDnssecAlgorithm(proposal) {
  return new Set([...proposal.before, ...proposal.after].map(row => row.content.algorithm)).size > 1;
}

function dnssecChecks(proposal, observations, since, at, expectedRows, { prospective = false, answers = false } = {}) {
  const expected = keys('DS', expectedRows.map(row => row.content));
  const retained = keys('DS', proposal.after.map(row => row.content));
  const required = prospective ? proposal.after.map(row => row.content) : expectedRows.map(row => row.content);
  return proposal.impact.map(row => {
    const check = workflowCheck(observations, row);
    const audit = check?.dns?.zoneAudit;
    assert.ok(check?.evidence && check.status === 'healthy' && check.observedAt > since && check.observedAt <= at && check.expiresAt > at &&
      matchesDnsPolicy(row.enrollment, check) && audit?.queries.DS === 'authenticated' && audit.dnskey?.proof &&
      audit.dnskey.collectedAt > since && audit.dnskey.collectedAt <= check.observedAt &&
      audit.queries.NS === 'authenticated' && hash([...audit.nameservers].sort()) === hash(proposal.delegation.nameservers) &&
      hash(keys('DS', audit.delegation)) === hash(expected), 'Await signed, passing DNSSEC checks for the expected delegation at every location');
    const signers = keys('DS', dnskeySigners(audit.dnskey.proof, proposal.name, answers ? required : audit.delegation, at));
    assert.ok(retained.every(value => signers.includes(value)), 'Each retained DS record must authenticate the DNSKEY set at every location');
    if (answers) {
      const answerProof = audit.answerSignatures?.proof;
      const observed = check.dns;
      assert.ok(answerProof, 'Await signed direct address records at every location');
      const algorithms = dnsAnswerAlgorithms(answerProof, audit.dnskey.proof, observed.name, observed.type === 'A' ? 1 : 28,
        proposal.name, required, at);
      assert.ok(required.every(ds => algorithms.includes(ds.algorithm)), 'Every delegation algorithm must verify the address records at every location');
    }
    return audit;
  });
}

const algorithmChecks = (proposal, observations, since, at) =>
  dnssecChecks(proposal, observations, since, at, proposal.before, { prospective: true, answers: true });

const retirementChecks = (proposal, observations, since, at, rows) =>
  dnssecChecks(proposal, observations, since, at, rows, { answers: changesDnssecAlgorithm(proposal) });

function signatureTtl(proofs) {
  return Math.max(0, ...proofs.flatMap(proof => proof.signatures.map(signature => Buffer.from(signature, 'base64url').readUInt32BE(4))));
}

function dnskeyTtl(audits) {
  return signatureTtl(audits.map(audit => audit.dnskey.proof));
}

function dsTtl(proposal) {
  return Math.max(...proposal.before.map(row => proposal.provider === 'cloudflare' && row.ttl === 1 ? 300 : row.ttl));
}

function algorithmWindow(proposal, timing, audits) {
  requireShape(timing, ['signaturesAt', 'keysAt', 'priorRecordTtl', 'priorDnskeyTtl', 'propagationSeconds']);
  for (const field of ['priorRecordTtl', 'priorDnskeyTtl', 'propagationSeconds']) {
    assert.ok(Number.isSafeInteger(timing[field]) && timing[field] >= 0 && timing[field] <= 0x7fffffff, 'Enter DNS timing in whole seconds');
  }
  const signatures = Date.parse(timing.signaturesAt);
  const activated = Date.parse(timing.keysAt);
  assert.ok(Number.isFinite(signatures) && date(signatures) === timing.signaturesAt &&
    Number.isFinite(activated) && date(activated) === timing.keysAt && activated < Date.parse(proposal.at), 'Record when child signatures and DNSKEYs were published');
  const recordTtl = Math.max(timing.priorRecordTtl, signatureTtl(audits.map(audit => audit.answerSignatures.proof)));
  assert.ok(activated >= signatures + (recordTtl + timing.propagationSeconds) * 1000,
    'The child signature cache waiting period must end before the new DNSKEY is published');
  return date(Date.parse(proposal.at) + (Math.max(timing.priorDnskeyTtl, dnskeyTtl(audits)) + timing.propagationSeconds) * 1000);
}

function checkAlgorithmWindow(proposal, observations, at) {
  const { timing, readyAt } = proposal.algorithmChange;
  assert.ok(at >= readyAt, 'The DNSSEC DNSKEY cache waiting period ends at ' + readyAt);
  const audits = algorithmChecks(proposal, observations, readyAt, at);
  assert.ok(algorithmWindow(proposal, timing, audits) <= readyAt, 'The DNSKEY TTL increased. Request a new DNSSEC publication');
}

function retirementWindow(proposal, timing, proofs) {
  requireShape(timing, ['priorDnskeyTtl', 'propagationSeconds']);
  for (const value of Object.values(timing)) assert.ok(Number.isSafeInteger(value) && value >= 0 && value <= 0x7fffffff,
    'Enter the previous DNSKEY TTL and a propagation allowance in seconds');
  return (dsTtl(proposal) + Math.max(timing.priorDnskeyTtl, dnskeyTtl(proofs)) + timing.propagationSeconds) * 1000;
}

function checkCacheWindow(proposal, checkpoint, proofs) {
  const minTime = date(Date.parse(checkpoint.at) + retirementWindow(proposal, checkpoint.timing, proofs));
  assert.ok(minTime <= checkpoint.readyAt, 'The DNSKEY TTL increased. Start a new retirement waiting period');
}

function retirementContext(proposal) {
  const { before, after, impact, delegation, generation, accessRevision, provider, etag } = proposal;
  return hash({ before, after, impact, delegation, generation, accessRevision, ...(provider === 'azure-dns' && { etag }) });
}

function retirementSet(publication, before, predecessors, active) {
  const previous = keys('DS', publication.before.map(row => row.content));
  const live = keys('DS', before.map(row => row.content));
  const original = keys('DS', publication.after.map(row => row.content));
  const successors = original.filter(value => !previous.includes(value));
  assert.ok(Array.isArray(predecessors) && predecessors.length && predecessors.length <= 32 && new Set(predecessors).size === predecessors.length &&
    predecessors.every(value => previous.includes(value) && live.includes(value)), 'Choose published predecessor DS records to retire');
  assert.ok(successors.length && successors.every(value => live.includes(value)) && live.every(value => original.includes(value)) &&
    before.every(row => row.ttl === publication.after[0].ttl), 'The published overlap or its TTL changed');
  const remaining = before.filter(row => !predecessors.includes(valueKey('DS', row.content)));
  const algorithms = new Set(before.map(row => row.content.algorithm));
  const activeKeys = keys('DS', active);
  assert.ok(remaining.length && (algorithms.size === 1 || publication.algorithmChange) &&
    remaining.every(row => activeKeys.includes(valueKey('DS', row.content))),
    'Use controlled DNSSEC publication and keep at least one active child signing key');
  return desiredSet(publication.provider, publication.name, 'DS', before, remaining.map(row => row.content), remaining[0].ttl);
}

export function dnsChangeClient(record, observations, scope) {
  const { proposal, result } = record;
  if (record.status !== 'provider-observed' || !result || !proposal.impact.length) return 'unverified';
  if (proposal.retirement || proposal.algorithmChange) {
    try {
      const since = proposal.retirement && changesDnssecAlgorithm(proposal) ?
        date(Date.parse(result.at) + (dsTtl(proposal) + proposal.retirement.checkpoint.timing.propagationSeconds) * 1000) : result.at;
      retirementChecks(proposal, observations, since, record.at ?? observations[0]?.at, proposal.after);
      return 'verified';
    } catch (error) {
      if (error.code !== 'ERR_ASSERTION') throw error;
      return 'unverified';
    }
  }
  const values = [...new Set(keys(proposal.type, proposal.after.map(row => row.content)))].sort();
  return proposal.impact.every(row => {
    const check = workflowCheck(observations, row);
    if (!check?.evidence || check.status !== 'healthy' || check.observedAt <= result.at || check.dns?.status !== 'resolved' ||
        check.dns.policySha256 !== row.dnsPolicy || !matchesDnsPolicy(row.enrollment, check)) return false;
    if (proposal.windows) {
      const { signer } = openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys);
      if ([proposal.windows.signer, proposal.windows.inventorySigner].includes(signer)) return false;
    }
    if (proposal.type === 'DS') {
      const audit = check.dns.zoneAudit;
      return audit?.queries.DS === 'authenticated' && check.dns.authenticated &&
        hash(keys('DS', audit.delegation)) === hash(values);
    }
    if (proposal.type !== 'CAA') return hash(check.dns.addresses) === hash(values);
    const caa = check.dns.effectiveCaa?.steps.at(-1);
    return caa?.owner === (values.length ? proposal.name : null) && hash(caa.records) === hash(values);
  }) ? 'verified' : 'unverified';
}

export class DnsActions {
  constructor(trust, setup, providers, writable, fetcher = fetch) {
    this.trust = trust;
    this.setup = setup;
    this.providers = providers;
    this.writable = writable;
    this.fetcher = fetcher;
    this.db = trust.db;
    this.writing = new Set();
    this.db.exec(restoreSchema);
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_dns_write_access (scope TEXT NOT NULL,zone TEXT NOT NULL,document TEXT NOT NULL,' +
      'secret TEXT NOT NULL,PRIMARY KEY(scope,zone));' +
      'CREATE TABLE IF NOT EXISTS trust_dns_actions (scope TEXT NOT NULL,id TEXT NOT NULL,authority TEXT NOT NULL,status TEXT NOT NULL,' +
      'document TEXT NOT NULL,PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_dns_retirement_checkpoints (scope TEXT NOT NULL,publication TEXT NOT NULL,' +
      'document TEXT NOT NULL,PRIMARY KEY(scope,publication));' +
      "CREATE UNIQUE INDEX IF NOT EXISTS trust_dns_action_active ON trust_dns_actions(authority) WHERE status IN ('pending','approved','dispatching','uncertain');");
  }

  #access(target, zone) {
    const row = this.db.prepare('SELECT document,secret FROM trust_dns_write_access WHERE scope=? AND zone=?')
      .get(this.setup.scope(target), zone);
    return row && { ...JSON.parse(row.document), secret: row.secret };
  }

  access(target, sources, editable = false) {
    return Object.fromEntries(sources.flatMap(source => source.zones.map(zone => {
      const row = this.#access(target, zone.id);
      const isAws = dnsProviderKind(source) === 'route53';
      const isAzure = dnsProviderKind(source) === 'azure-dns';
      const isWindows = dnsProviderKind(source) === 'windows-dns';
      const roles = isAws ? this.providers.route53.actionRoles(target, source.readRole, zone.id) : [];
      return [zone.id, { revision: row?.revision ?? null, active: row?.source === source.id && row.sourceRevision === source.revision &&
        (!isAws || roles.includes(row.roleArn)), ...(isAws && editable && { roles, roleArn: row?.roleArn ?? null }),
        ...(isAzure && editable && { clientId: row?.clientId ?? null }),
        ...(isWindows && editable && { runnerSigner: row?.runnerSigner ?? null }) }];
    })));
  }

  configure(target, actor, input) {
    this.trust.transaction(() => {
      const { source, zone } = this.providers.connection(target, input.source, input.zone);
      const isAws = dnsProviderKind(source) === 'route53';
      const isAzure = dnsProviderKind(source) === 'azure-dns';
      const isWindows = dnsProviderKind(source) === 'windows-dns';
      const field = isAws ? 'roleArn' : isAzure ? 'application' : isWindows ? 'runnerSigner' : 'token';
      requireShape(input, ['source', 'zone', 'revision', field]);
      const previous = this.#access(target, zone.id);
      assert.equal(input.revision, previous?.revision ?? null, 'DNS write access changed');
      const scope = this.setup.scope(target);
      if (input[field] === null) {
        this.db.prepare('DELETE FROM trust_dns_write_access WHERE scope=? AND zone=?').run(scope, zone.id);
      } else {
        let secret = '';
        let clientId;
        if (isAws) {
          assert.ok(this.providers.route53.actionRoles(target, source.config.readRole, zone.id).includes(input.roleArn),
            'Choose a Route 53 action role approved for this hosted zone');
        } else if (isAzure) {
          requireShape(input.application, ['clientId', 'secret']);
          assert.match(input.application.clientId, azureGuid, 'Enter the Azure DNS action application ID');
          clientId = input.application.clientId.toLowerCase();
          assert.notEqual(clientId, source.config.azure.clientId, 'Use a separate Azure application to write DNS records');
          assert.ok(typeof input.application.secret === 'string' && tokenPattern.test(input.application.secret),
            'Enter the Azure DNS action application secret');
          assert.notEqual(input.application.secret, this.setup.open(target, source.secret).token,
            'Use a separate Azure DNS action application secret');
          secret = this.setup.secretBox(target, { token: input.application.secret });
        } else if (isWindows) {
          assert.ok(this.trust.scope(target).trust.evidenceKeys.some(key => evidenceKeyId(key) === input.runnerSigner),
            'Choose a Windows DNS runner key enrolled for this target');
          assert.notEqual(input.runnerSigner, source.config.windows.signer, 'Use a separate key for Windows DNS changes');
        } else {
          assert.ok(typeof input.token === 'string' && tokenPattern.test(input.token), 'Enter a DNS Write token restricted to the selected zone');
          const readToken = this.setup.open(target, source.secret).token;
          assert.notEqual(input.token, readToken, 'Use a separate Cloudflare token to write DNS records');
          secret = this.setup.secretBox(target, { token: input.token });
        }
        const options = { source: source.id, sourceRevision: source.revision, ...(isAws && { roleArn: input.roleArn }),
          ...(isWindows && { runnerSigner: input.runnerSigner }),
          ...(clientId && { clientId }) };
        const document = { ...options, revision: hash({ options, secret, prior: previous?.revision ?? null }) };
        this.db.prepare('INSERT INTO trust_dns_write_access VALUES (?,?,?,?) ON CONFLICT(scope,zone) DO UPDATE SET ' +
          'document=excluded.document,secret=excluded.secret').run(scope, zone.id, JSON.stringify(document), secret);
      }
      this.setup.audit(target, actor, input[field] === null ? 'remove-dns-write-access' : 'configure-dns-write-access', zone.id);
    });
  }

  #connection(target, sourceId, zoneId, proposal) {
    const { source, zone } = this.providers.connection(target, sourceId, zoneId);
    const access = this.#access(target, zone.id);
    assert.ok(access?.source === source.id && access.sourceRevision === source.revision, 'Configure write access for this enrolled zone revision');
    if (dnsProviderKind(source) === 'route53') assert.ok(this.providers.route53.actionRoles(target, source.config.readRole, zone.id).includes(access.roleArn),
      'The Route 53 action role is no longer approved for this hosted zone');
    if (proposal) {
      assert.equal(access.revision, proposal.accessRevision, 'DNS write access changed after review');
      assert.equal(source.revision, proposal.sourceRevision, 'DNS provider enrollment changed after review');
    }
    return { source, zone, access };
  }

  async #azureInventory(target, source, zone, name, type) {
    const credential = this.setup.open(target, source.secret).token;
    const token = await azureDnsToken(source.config.azure, credential, this.fetcher);
    return readAzureDnsRecordSet(zone, name, type, token, this.fetcher);
  }

  #generation() {
    return this.db.prepare('SELECT hold_id FROM restore_guard WHERE singleton=1').get()?.hold_id ?? null;
  }

  #actionAvailable(proposal) {
    assert.ok(!this.db.prepare("SELECT 1 FROM trust_dns_actions WHERE authority=? AND status IN ('pending','approved','dispatching','uncertain')").get(key(proposal)),
      'An active request already covers this DNS record set');
  }

  #insert(proposal) {
    this.#actionAvailable(proposal);
    proposal.id = hash(proposal);
    const record = { proposal, status: 'pending' };
    this.db.prepare('INSERT INTO trust_dns_actions VALUES (?,?,?,?,?)')
      .run(proposal.targetSha256, proposal.id, key(proposal), record.status, JSON.stringify(record));
    return record;
  }

  #observations(target, impact, minTime, now) {
    const workflows = new Map(this.trust.list(target).map(row => [row.id, row]));
    return [...new Set(impact.map(row => row.workflow))].map(id => {
      const workflow = workflows.get(id);
      const since = [workflow.monitoringSince, minTime].sort().at(-1);
      return { workflow: id, version: workflow.version, policy: workflow.policy, maxAgeSeconds: workflow.maxAgeSeconds,
        since, at: date(now), lane: 'live', ...this.trust.evaluate(target, workflow, workflow.policy, now, since) };
    });
  }

  #checkpoint(target, publication) {
    const row = this.db.prepare('SELECT document FROM trust_dns_retirement_checkpoints WHERE scope=? AND publication=?')
      .get(this.setup.scope(target), publication);
    return row ? JSON.parse(row.document) : null;
  }

  async #child(target, parent, name, input) {
    const { source, zone } = this.providers.connection(target, input.source, input.zone);
    assert.ok(name === zone.name && name.endsWith('.' + parent.name) && parent.visibility !== 'private' && zone.visibility !== 'private',
      'Choose an enrolled public child below the public parent DNS zone');
    const child = await this.providers.readZone(target, source, zone);
    const delegation = parent.records.filter(row => row.type === 'NS' && row.name === child.name);
    assert.ok(child.status === 'active' && child.dnssec?.status === 'active' && child.nameservers.length &&
      delegation.every(row => !row.alias && row.routing !== 'policy') &&
      hash(delegation.map(row => row.content).sort()) === hash([...child.nameservers].sort()) &&
      !parent.records.some(row => row.type === 'NS' && row.name !== parent.name && child.name.endsWith('.' + row.name)),
    'The parent nameservers must match the active DNSSEC child delegation');
    const signingKeys = child.dnssec.expectedDsRecords ?? [child.dnssec.expectedDs].filter(Boolean);
    assert.ok(signingKeys.length && signingKeys.length <= 32, 'The child provider did not return active DS material');
    const unique = new Map(signingKeys.map(key => [valueKey('DS', key), key]));
    return { source: source.id, zone: zone.id, revision: source.revision, nameservers: [...child.nameservers].sort(),
      keys: [...unique].sort(([a], [b]) => a.localeCompare(b)).map(([, key]) => key) };
  }

  #impact(target, source, zone, name, type, now, delegation) {
    const selected = delegation && this.providers.connection(target, delegation.source, delegation.zone);
    const links = this.providers.affectedPaths(target, selected?.source ?? source, selected?.zone ?? zone, name, type, now);
    assert.ok(links.length && links.length <= 64, 'Link the record set to one to 64 monitored workflow locations');
    return links.map(({ workflow, path, enrollment, check, association }) => {
      const rule = dnsPolicy(enrollment.config, enrollment.config.name);
      assert.ok(workflow.policy && path.owner?.id && (type !== 'CAA' || rule.effectiveCaa),
        'Assign workflow owners and enroll effective CAA checks for every affected CAA path');
      if (type === 'DS') assert.ok(enrollment.config.requireDnssec && rule.zoneChecks?.requireDs,
        'Require authenticated DNSSEC delegation checks on every affected child workflow path');
      return { workflow: workflow.id, version: workflow.version, policy: workflow.policy, path: path.path.id,
        vantage: check.vantage ?? null, owner: path.owner.id, dnsPolicy: rule.policySha256,
        enrollment: { config: enrollment.config, updatedAt: enrollment.updatedAt }, ...(association && { association }) };
    }).sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  async propose(target, principal, input) {
    assert.equal(principal.role, 'operator');
    const editSet = input.operation === 'record-set';
    requireShape(input, editSet ? ['operation', 'source', 'zone', 'name', 'type', 'values', 'ttl', 'child',
      ...(Object.hasOwn(input, 'algorithmTiming') ? ['algorithmTiming'] : [])] : ['source', 'zone', 'record', 'value']);
    assert.ok(!Object.hasOwn(input, 'algorithmTiming') || input.type === 'DS', 'Algorithm timing applies to DNSSEC publication');
    if (!editSet) assert.match(input.record, cloudflareId);
    const { source, zone, access } = this.#connection(target, input.source, input.zone);
    const kind = dnsProviderKind(source);
    const isAws = kind === 'route53';
    const isAzure = kind === 'azure-dns';
    const isWindows = kind === 'windows-dns';
    if (isAzure) assert.ok(editSet && azureDnsChangeType(zone.visibility, input.type),
      'Use the Azure DNS record-set editor with a type supported for this zone');
    if (isWindows) assert.ok(editSet && ['A', 'AAAA'].includes(input.type), 'Use the Windows DNS static address editor');
    const snapshot = isWindows ? this.providers.windowsActionSnapshot(target, source, zone, Date.now()) :
      await this.providers.readZone(target, source, zone);
    const row = editSet ? null : snapshot.records.find(item => item.id === input.record);
    const name = editSet ? providerName(input.name) : row?.name;
    const type = editSet ? input.type : row?.type;
    assert.ok(types.includes(type) || editSet && type === 'DS', 'Choose an existing A, AAAA or CAA record, or an enrolled child DS delegation');
    assert.ok(name === zone.name || name.endsWith('.' + zone.name), 'Choose a name inside the selected zone');
    assert.ok(!name.startsWith('*.') && !name.includes('_'), 'Choose a specific DNS hostname');
    const before = recordSet(snapshot, name, type, isAws, editSet);
    let azure;
    if (isAzure) {
      azure = await this.#azureInventory(target, source, zone, name, type);
      assert.deepEqual(azure.rows, before, 'Azure DNS record set changed while reading inventory');
    }
    let after;
    let delegation;
    if (!editSet) {
      const content = normalizeCloudflareDnsValue(type, input.value);
      assert.ok(!before.some(item => item.content === content), 'Enter a value not already present in the record set');
      after = before.map(item => item.id === row.id ? afterValue(item, content, isAws) : item);
    } else if (type === 'DS') {
      requireShape(input.child, ['source', 'zone']);
      assert.equal(input.values, null, 'DNSSEC additions come from the enrolled child signing keys');
      delegation = await this.#child(target, snapshot, name, input.child);
      const retained = new Set(keys('DS', before.map(item => item.content)));
      const additions = delegation.keys.filter(value => !retained.has(valueKey('DS', value)));
      assert.ok(additions.length && before.every(item => item.ttl === input.ttl), 'Publish new DS records while preserving existing records and their TTL');
      after = desiredSet(kind, name, type, before, [...before.map(item => item.content), ...additions], input.ttl);
    } else {
      assert.equal(input.child, null);
      assertAuthoritative(snapshot, name);
      after = desiredSet(kind, name, type, before, input.values, input.ttl);
      const current = before.map(item => [item.ttl, item.content]).sort();
      const requested = after.map(item => [item.ttl, item.content]).sort();
      assert.notEqual(hash(current), hash(requested), 'Choose a change to record values or TTL');
    }
    return this.trust.transaction(() => {
      this.#connection(target, source.id, zone.id, { sourceRevision: source.revision, accessRevision: access.revision });
      const now = Date.now();
      const impact = this.#impact(target, source, zone, name, type, now, delegation);
      const proposal = { targetSha256: this.setup.scope(target), operator: principal.id, at: date(now), source: source.id,
        sourceRevision: source.revision, accessRevision: access.revision, account: source.config.accountId,
        zone: zone.id, zoneName: zone.name, ...(editSet ? { operation: 'record-set', ...(delegation && { delegation }) } : { record: row.id }),
        name, type, before, after, impact, provider: kind,
        generation: this.#generation(), ...((isAws || isAzure || isWindows) && { visibility: zone.visibility }),
        ...(isWindows && { windows: { domain: source.config.windows.domain, server: source.config.windows.server, scope: zone.scope,
          signer: access.runnerSigner, inventorySigner: source.config.windows.signer } }),
        ...(isAzure && { etag: azure.etag }) };
      if (isWindows) windowsDnsChangeScope(proposal);
      if (type === 'DS' && addsDnssecAlgorithm(proposal)) {
        assert.ok(input.algorithmTiming, 'Enter the child signature and DNSKEY staging times for an algorithm change');
        assert.ok(impact.every(row => row.enrollment.config.zoneChecks?.proveDnskey), 'Require DNSKEY signing proof at every affected location');
        const timing = input.algorithmTiming;
        assert.ok(typeof timing.keysAt === 'string' && Number.isFinite(Date.parse(timing.keysAt)), 'Enter the child DNSKEY publication time');
        const initial = this.#observations(target, impact, timing.keysAt, now);
        const audits = algorithmChecks(proposal, initial, timing.keysAt, proposal.at);
        proposal.algorithmChange = { timing, readyAt: algorithmWindow(proposal, timing, audits), initial };
      } else assert.ok(!Object.hasOwn(input, 'algorithmTiming'), 'Use algorithm staging for an algorithm change');
      return this.#insert(proposal);
    });
  }

  async retire(target, publicationId, principal, input) {
    assert.equal(principal.role, 'operator');
    const prepare = Boolean(input);
    if (prepare) requireShape(input, ['predecessors', 'priorDnskeyTtl', 'propagationSeconds']);
    const publication = this.#read(target, publicationId);
    const original = publication.proposal;
    assert.ok(publication.status === 'provider-observed' && original.operation === 'record-set' && original.type === 'DS' &&
      original.delegation && !original.retirement && original.before.length, 'Start from an observed DNSSEC overlap publication');
    const previous = this.#checkpoint(target, publicationId);
    assert.ok(prepare || previous?.operator === principal.id, 'Start the DNSSEC retirement window before requesting approval');
    const predecessors = prepare ? input.predecessors : previous.predecessors;
    const { source, zone, access } = this.#connection(target, original.source, original.zone);
    assert.ok(source.revision === original.sourceRevision, 'The parent DNS enrollment changed after publication');
    const snapshot = await this.providers.readZone(target, source, zone);
    const before = recordSet(snapshot, original.name, 'DS', original.provider === 'route53', true);
    let azure;
    if (original.provider === 'azure-dns') {
      azure = await this.#azureInventory(target, source, zone, original.name, 'DS');
      assert.ok(azure.etag, 'The Azure DNSSEC record set is no longer present');
      assert.deepEqual(azure.rows, before, 'Azure DNSSEC record set changed while reading inventory');
    }
    const delegation = await this.#child(target, snapshot, original.name, original.delegation);
    assert.deepEqual(delegation.nameservers, original.delegation.nameservers, 'The child delegation changed after publication');
    const after = retirementSet(original, before, predecessors, delegation.keys);
    return this.trust.transaction(() => {
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      this.#connection(target, source.id, zone.id, { sourceRevision: source.revision, accessRevision: access.revision });
      assert.equal(this.providers.connection(target, delegation.source, delegation.zone).source.revision, delegation.revision,
        'Child zone enrollment changed during retirement review');
      const now = Date.now();
      const at = date(now);
      const impact = this.#impact(target, source, zone, original.name, 'DS', now, delegation);
      assert.ok(impact.every(row => row.enrollment.config.zoneChecks?.proveDnskey), 'Require DNSKEY signing proof at every affected location');
      const proposal = { targetSha256: original.targetSha256, operator: principal.id, at, source: source.id,
        sourceRevision: source.revision, accessRevision: access.revision, account: original.account, zone: zone.id,
        zoneName: zone.name, operation: 'record-set', delegation, name: original.name, type: 'DS', before, after, impact,
        provider: original.provider, generation: this.#generation(),
        ...((original.provider === 'route53' || azure) && { visibility: zone.visibility }),
        ...(azure && { etag: azure.etag }) };
      this.#actionAvailable(proposal);
      const context = retirementContext(proposal);
      if (prepare) {
        const initial = this.#observations(target, impact, publication.result.at, now);
        const proofs = retirementChecks(proposal, initial, publication.result.at, at, before);
        const timing = { priorDnskeyTtl: input.priorDnskeyTtl, propagationSeconds: input.propagationSeconds };
        const readyAt = date(now + retirementWindow(proposal, timing, proofs));
        const checkpoint = { operator: principal.id, context, predecessors, timing, at, readyAt, initial };
        this.db.prepare('INSERT INTO trust_dns_retirement_checkpoints VALUES (?,?,?) ON CONFLICT(scope,publication) DO UPDATE SET document=excluded.document')
          .run(proposal.targetSha256, publicationId, JSON.stringify(checkpoint));
        return { readyAt };
      }
      assert.deepEqual(this.#checkpoint(target, publicationId), previous, 'Retirement review changed');
      assert.equal(context, previous.context, 'DNS configuration or workflow scope changed. Start a new retirement window');
      assert.ok(at >= previous.readyAt, 'The DNSSEC cache waiting period ends at ' + previous.readyAt);
      const review = this.#observations(target, impact, previous.readyAt, now);
      const reviewProofs = retirementChecks(proposal, review, previous.readyAt, at, before);
      checkCacheWindow(proposal, previous, reviewProofs);
      proposal.retirement = { publication: { ...publication, at: publication.result.at }, checkpoint: previous, review };
      return this.#insert(proposal);
    });
  }

  #read(target, id) {
    assert.match(id, sha256);
    const row = this.db.prepare('SELECT document FROM trust_dns_actions WHERE scope=? AND id=?').get(this.setup.scope(target), id);
    assert.ok(row, 'Unknown DNS action for this target');
    return JSON.parse(row.document);
  }

  #save(record) {
    this.db.prepare('UPDATE trust_dns_actions SET status=?,document=? WHERE scope=? AND id=?')
      .run(record.status, JSON.stringify(record), record.proposal.targetSha256, record.proposal.id);
    return record;
  }

  approve(target, id, principal, document, now = Date.now()) {
    return this.trust.transaction(() => {
      const record = this.#read(target, id);
      assert.ok(principal.role === 'approver' && principal.id !== record.proposal.operator, 'Use an independent DNS approver');
      assert.ok(waiting.includes(record.status), 'DNS request is outside approval');
      assert.equal(approval(document, record.proposal, this.trust.scope(target), now), principal.approvalKeyId, 'Use the assigned approver key');
      const { proposal } = record;
      const at = date(now);
      let approvalProof;
      if (proposal.algorithmChange) {
        approvalProof = this.#observations(target, proposal.impact, proposal.algorithmChange.readyAt, now);
        checkAlgorithmWindow(proposal, approvalProof, at);
      } else if (proposal.retirement && changesDnssecAlgorithm(proposal)) {
        const checkpoint = proposal.retirement.checkpoint;
        approvalProof = this.#observations(target, proposal.impact, checkpoint.readyAt, now);
        checkCacheWindow(proposal, checkpoint, retirementChecks(proposal, approvalProof, checkpoint.readyAt, at, proposal.before));
      }
      return this.#save({ ...record, status: 'approved', approval: { actor: principal.id, document, at },
        ...(approvalProof && { approvalProof }) });
    });
  }

  #operator(record, principal) {
    assert.ok(principal.role === 'operator' && principal.id === record.proposal.operator, 'Use the requesting DNS operator');
  }

  cancel(target, id, principal) {
    return this.trust.transaction(() => {
      const record = this.#read(target, id);
      this.#operator(record, principal);
      assert.ok(waiting.includes(record.status), 'A provider write may already have occurred');
      return this.#save({ ...record, status: 'cancelled' });
    });
  }

  windowsGrant(target, operation, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload, signer } = windowsRunnerClaim(scope, document);
    assert.equal(operation, payload.operation);
    freshness(payload.at, now, 45);
    return this.trust.transaction(() => {
      const record = this.#read(target, payload.actionId);
      const { proposal } = record;
      assert.ok(proposal.provider === 'windows-dns' && signer === proposal.windows.signer, 'Use the enrolled Windows DNS action signer');
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      const { source, zone } = this.#connection(target, proposal.source, proposal.zone, proposal);
      if (operation === 'apply') {
        assert.equal(record.status, 'approved', 'An approved Windows DNS action can be claimed once');
        assert.equal(proposal.generation, this.#generation(), 'Request new approval after coordinator restoration');
        approval(record.approval.document, proposal, scope, now);
        const snapshot = this.providers.windowsActionSnapshot(target, source, zone, now);
        assertAuthoritative(snapshot, proposal.name);
        assert.deepEqual(recordSet(snapshot, proposal.name, proposal.type, false, true), proposal.before, 'Windows DNS records changed after review');
        assert.deepEqual(this.#impact(target, source, zone, proposal.name, proposal.type, now), proposal.impact,
          'Affected workflow paths, owners, or DNS policies changed after review');
        this.#save({ ...record, status: 'dispatching', dispatchedAt: date(now), runnerClaim: document });
      } else assert.ok(sent.includes(record.status), 'No Windows DNS write is awaiting read-back');
      return seal({ schemaVersion: 1, kind: 'windows-dns-runner-grant', targetSha256: scope.selected.targetSha256,
        at: date(now), operation, nonce: payload.nonce, proposal, approval: operation === 'apply' ? record.approval : null }, scope.privateKey);
    });
  }

  windowsResult(target, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload: receipt } = openSignedEnvelope(document, 'windows-dns-runner-receipt', scope.trust.evidenceKeys);
    freshness(receipt.at, now, 120);
    return this.trust.transaction(() => {
      const record = this.#read(target, receipt.actionId);
      const { proposal } = record;
      assert.ok(this.writable() && proposal.provider === 'windows-dns' && record.runnerClaim, 'No Windows DNS write was claimed');
      const { payload, rows } = windowsRunnerReceipt(scope, document, record);
      if (record.runnerReceipt && hash(record.runnerReceipt) === hash(document)) return record;
      assert.ok(sent.includes(record.status) && (!record.runnerReceipt || receipt.at >=
        openSignedEnvelope(record.runnerReceipt, 'windows-dns-runner-receipt', scope.trust.evidenceKeys).payload.at),
      'Windows DNS receipt predates an existing result');
      this.#connection(target, proposal.source, proposal.zone, proposal);
      const observed = payload.execution !== 'held' && rows?.length === 1 && rows[0].static && sameResult(proposal, rows);
      return this.#save({ ...record, status: observed ? 'provider-observed' : payload.execution === 'held' ? 'provider-rejected' : 'uncertain',
        runnerReceipt: document, ...(observed && { result: { at: date(now), rows } }) });
    });
  }

  async execute(target, id, principal) {
    const initial = this.#read(target, id);
    this.#operator(initial, principal);
    if (sent.includes(initial.status) || ['provider-observed', 'provider-rejected'].includes(initial.status)) return initial;
    assert.equal(initial.status, 'approved', 'Independent approval is required');
    const { proposal } = initial;
    assert.notEqual(proposal.provider, 'windows-dns', 'Apply this change on the enrolled Windows DNS server');
    const { source, zone, access } = this.#connection(target, proposal.source, proposal.zone, proposal);
    const isAws = proposal.provider === 'route53';
    const isAzure = proposal.provider === 'azure-dns';
    const token = isAws ? null : this.setup.open(target, access.secret).token;
    const snapshot = await this.providers.readZone(target, source, zone);
    const editSet = proposal.operation === 'record-set';
    assert.deepEqual(recordSet(snapshot, proposal.name, proposal.type, isAws, editSet), proposal.before,
      (isAws ? 'Route 53' : isAzure ? 'Azure DNS' : 'Cloudflare') + ' record set changed after review');
    let azure;
    let azureActionToken;
    if (isAzure) {
      azure = await this.#azureInventory(target, source, zone, proposal.name, proposal.type);
      assert.equal(azure.etag, proposal.etag, 'Azure DNS record set version changed after approval');
      assert.deepEqual(azure.rows, proposal.before, 'Azure DNS record set changed after approval');
      azureActionToken = await azureDnsToken({ ...source.config.azure, clientId: access.clientId }, token, this.fetcher);
    }
    if (proposal.delegation) assert.deepEqual(await this.#child(target, snapshot, proposal.name, proposal.delegation), proposal.delegation,
      'DNSSEC signing keys or child nameservers changed after review');
    else if (editSet) assertAuthoritative(snapshot, proposal.name);
    const claimed = this.trust.transaction(() => {
      const record = this.#read(target, id);
      if (record.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(proposal.generation ?? null, this.#generation(), 'Request new approval after coordinator restoration');
      this.#connection(target, proposal.source, proposal.zone, proposal);
      const now = Date.now();
      approval(record.approval.document, proposal, this.trust.scope(target), now);
      if (proposal.delegation) {
        const child = this.providers.connection(target, proposal.delegation.source, proposal.delegation.zone);
        assert.equal(child.source.revision, proposal.delegation.revision, 'Child zone enrollment changed after review');
      }
      assert.deepEqual(this.#impact(target, source, zone, proposal.name, proposal.type, now, proposal.delegation), proposal.impact,
        'Affected workflow paths, owners, or DNS policies changed after review');
      const dispatchedAt = date(now);
      let dispatchProof;
      if (proposal.retirement) {
        const since = proposal.retirement.checkpoint.readyAt;
        dispatchProof = this.#observations(target, proposal.impact, since, now);
        const currentProofs = retirementChecks(proposal, dispatchProof, since, dispatchedAt, proposal.before);
        checkCacheWindow(proposal, proposal.retirement.checkpoint, currentProofs);
      } else if (proposal.type === 'DS' && addsDnssecAlgorithm(proposal)) {
        assert.ok(proposal.algorithmChange, 'Request DNSSEC publication again with algorithm staging evidence');
        dispatchProof = this.#observations(target, proposal.impact, proposal.algorithmChange.readyAt, now);
        checkAlgorithmWindow(proposal, dispatchProof, dispatchedAt);
      }
      this.#save({ ...record, status: 'dispatching', dispatchedAt, ...(dispatchProof && { dispatchProof }) });
      return true;
    });
    if (!claimed) return this.#read(target, id);
    this.writing.add(id);
    let acknowledged = false;
    let rejected = false;
    let receipt;
    try {
      if (isAws) receipt = await this.providers.route53.replace(target, source.config.readRole, access.roleArn, proposal);
      else if (isAzure) await changeAzureDnsRecordSet(zone, proposal, azure, azureActionToken, this.fetcher);
      else if (editSet) await changeCloudflareRecordSet(proposal, token, this.fetcher);
      else {
        const { content } = proposal.after.find(row => row.id === proposal.record);
        await replaceCloudflareDnsValue(zone.id, proposal.record, proposal.type, content, token, this.fetcher);
      }
      acknowledged = true;
    } catch (error) {
      // A timeout or unexpected reply can follow a successful provider write.
      rejected = [401, 403].includes(error.status ?? error.$metadata?.httpStatusCode) ||
        isAzure && error.status === 412 ||
        isAws && error.name === 'InvalidChangeBatch' && error.$metadata?.httpStatusCode === 400;
    } finally {
      this.writing.delete(id);
    }
    const current = this.trust.transaction(() => {
      const record = this.#read(target, id);
      const writeReceipt = { acknowledged, ...(receipt && { providerReceipt: receipt }) };
      if (record.status === 'dispatching') return this.#save({ ...record, ...writeReceipt, status: rejected ? 'provider-rejected' : 'uncertain' });
      return this.#save({ ...record, ...writeReceipt });
    });
    return rejected ? current : this.reconcile(target, id, principal).catch(() => this.#read(target, id));
  }

  async reconcile(target, id, principal) {
    const record = this.#read(target, id);
    this.#operator(record, principal);
    if (!sent.includes(record.status) || this.writing.has(id)) return record;
    const { proposal } = record;
    assert.notEqual(proposal.provider, 'windows-dns', 'Inspect this change on the enrolled Windows DNS server');
    const { source, zone } = this.providers.connection(target, proposal.source, proposal.zone);
    assert.equal(dnsProviderKind(source), proposal.provider ?? 'cloudflare', 'DNS provider binding changed');
    assert.equal(source.config.accountId, proposal.account, 'DNS provider account binding changed');
    assert.equal(zone.name, proposal.zoneName, 'DNS provider zone binding changed');
    assert.equal(zone.visibility, proposal.visibility, 'DNS provider zone visibility changed');
    const snapshot = await this.providers.readZone(target, source, zone);
    const rows = recordSet(snapshot, proposal.name, proposal.type, proposal.provider === 'route53', proposal.operation === 'record-set');
    return this.trust.transaction(() => {
      const current = this.#read(target, id);
      if (!sent.includes(current.status) || !sameResult(proposal, rows)) return current;
      return this.#save({ ...current, status: 'provider-observed', result: { at: date(Date.now()), rows } });
    });
  }

  list(target) {
    return this.db.prepare('SELECT document FROM trust_dns_actions WHERE scope=? ORDER BY rowid DESC LIMIT 30')
      .all(this.setup.scope(target)).map(row => {
        const { proposal, status, acknowledged, result, providerReceipt } = JSON.parse(row.document);
        const checkpoint = proposal.type === 'DS' && !proposal.retirement && status === 'provider-observed' ?
          this.#checkpoint(target, proposal.id) : null;
        return { proposal, status, acknowledged, result, providerReceipt,
          ...(checkpoint && { retirementWindow: { operator: checkpoint.operator, readyAt: checkpoint.readyAt } }) };
      });
  }

  report(target, id, now = Date.now()) {
    const record = this.#read(target, id);
    const { proposal, result } = record;
    const scope = this.trust.scope(target);
    let observations = [];
    if (result) {
      let sameImpact = false;
      try {
        const { source, zone } = this.providers.connection(target, proposal.source, proposal.zone);
        sameImpact = hash(this.#impact(target, source, zone, proposal.name, proposal.type, now, proposal.delegation)) === hash(proposal.impact);
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
      }
      if (sameImpact) observations = this.#observations(target, proposal.impact, result.at, now);
    }
    const report = { schemaVersion: 1, kind: 'dns-change-report', at: date(now), ...record, observations };
    const client = report.client = dnsChangeClient(report, observations, scope);
    return { proposal, status: record.status, result, client, evidence: seal(report, scope.privateKey) };
  }
}

export function verifyDnsChangeRecord(record, scope) {
  const { proposal } = record;
  dnsChangeApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256, 'DNS request belongs to another target');
  if (proposal.operation === 'record-set') {
    assert.ok(['cloudflare', 'route53', 'azure-dns', 'windows-dns'].includes(proposal.provider));
    assert.ok(types.includes(proposal.type) || proposal.type === 'DS');
    if (proposal.provider === 'azure-dns') {
      const zone = azureZoneIdentity(proposal.zone, proposal.account);
      assert.equal(zone.name, proposal.zoneName);
      assert.equal(zone.visibility, proposal.visibility);
      assert.ok(azureDnsChangeType(zone.visibility, proposal.type));
      assert.ok(proposal.name === zone.name || proposal.name.endsWith('.' + zone.name));
      assert.ok(proposal.etag === null ? proposal.before.length === 0 : azureDnsEtag.test(proposal.etag));
    }
    if (proposal.provider === 'windows-dns') {
      windowsDnsChangeScope(proposal);
      if (record.dispatchedAt) {
        const { payload: claim } = windowsRunnerClaim(scope, record.runnerClaim, proposal);
        assert.equal(claim.operation, 'apply');
        freshness(claim.at, Date.parse(record.dispatchedAt), 45);
      }
      const readback = record.runnerReceipt ? windowsRunnerReceipt(scope, record.runnerReceipt, record) : null;
      if (record.status === 'provider-observed') {
        assert.ok(readback?.payload.execution !== 'held' && readback?.rows?.[0]?.static);
        freshness(readback.payload.at, Date.parse(record.result.at), 120);
        assert.deepEqual(record.result.rows, readback.rows, 'Windows DNS result differs from its signed runner receipt');
      }
    }
    const values = proposal.after.map(row => row.content);
    const ttl = proposal.after[0]?.ttl ?? null;
    assert.deepEqual(proposal.after, desiredSet(proposal.provider, proposal.name, proposal.type, proposal.before, values, ttl));
    if (proposal.type === 'DS') {
      const child = proposal.delegation;
      assert.ok(child && proposal.name.endsWith('.' + proposal.zoneName) && child.nameservers.length && child.keys.length);
      assert.match(child.revision, sha256);
      const active = new Set(keys('DS', child.keys));
      const previous = new Set(keys('DS', proposal.before.map(row => row.content)));
      const wanted = new Set(keys('DS', values));
      if (proposal.retirement) {
        const { publication, checkpoint, review } = proposal.retirement;
        assert.ok(!publication.proposal.retirement && publication.proposal.type === 'DS' && publication.status === 'provider-observed');
        verifyDnsChangeRecord(publication, scope);
        const prior = publication.proposal;
        for (const field of ['provider', 'account', 'source', 'sourceRevision', 'zone', 'zoneName', 'name']) {
          assert.equal(proposal[field], prior[field], 'Retirement differs from the published delegation');
        }
        for (const field of ['source', 'zone', 'nameservers']) assert.deepEqual(child[field], prior.delegation[field]);
        assert.deepEqual(proposal.after, retirementSet(prior, proposal.before, checkpoint.predecessors, child.keys));
        assert.equal(checkpoint.operator, proposal.operator);
        assert.equal(checkpoint.context, retirementContext(proposal));
        assert.ok(proposal.impact.length && proposal.impact.every(row => row.enrollment.config.zoneChecks?.proveDnskey));
        assert.ok(checkpoint.at > publication.result.at && proposal.at >= checkpoint.readyAt);
        const proofs = retirementChecks(proposal, checkpoint.initial, publication.result.at, checkpoint.at, proposal.before);
        assert.equal(checkpoint.readyAt, date(Date.parse(checkpoint.at) + retirementWindow(proposal, checkpoint.timing, proofs)));
        const reviewProofs = retirementChecks(proposal, review, checkpoint.readyAt, proposal.at, proposal.before);
        checkCacheWindow(proposal, checkpoint, reviewProofs);
        if (record.approval && changesDnssecAlgorithm(proposal)) {
          const approvalProofs = retirementChecks(proposal, record.approvalProof, checkpoint.readyAt, record.approval.at, proposal.before);
          checkCacheWindow(proposal, checkpoint, approvalProofs);
        }
        if (record.dispatchedAt) {
          const dispatchProofs = retirementChecks(proposal, record.dispatchProof, checkpoint.readyAt, record.dispatchedAt, proposal.before);
          checkCacheWindow(proposal, checkpoint, dispatchProofs);
        }
      } else {
        assert.ok([...previous].every(key => wanted.has(key)) && proposal.before.every(row => row.ttl === ttl) &&
          [...wanted].filter(key => !previous.has(key)).length > 0 &&
          [...wanted].every(key => previous.has(key) || active.has(key)), 'DNSSEC publication must preserve the predecessor DS material');
        if (proposal.algorithmChange) {
          const { timing, readyAt, initial } = proposal.algorithmChange;
          assert.ok(addsDnssecAlgorithm(proposal) && proposal.impact.length &&
            proposal.impact.every(row => row.enrollment.config.zoneChecks?.proveDnskey), 'Algorithm change requires DNSKEY proof at every location');
          const audits = algorithmChecks(proposal, initial, timing.keysAt, proposal.at);
          assert.equal(readyAt, algorithmWindow(proposal, timing, audits), 'Algorithm publication cache window differs from signed evidence');
          if (record.approval) checkAlgorithmWindow(proposal, record.approvalProof, record.approval.at);
          if (record.dispatchedAt) checkAlgorithmWindow(proposal, record.dispatchProof, record.dispatchedAt);
        }
      }
    }
  } else {
    const row = proposal.after.find(item => item.id === proposal.record);
    assert.ok(types.includes(proposal.type) && row?.type === proposal.type && row.name === proposal.name &&
      normalizeCloudflareDnsValue(row.type, row.content) === row.content);
    assert.ok(proposal.before.some(item => item.id === proposal.record) && !proposal.before.some(item => item.content === row.content));
    assert.deepEqual(proposal.after, proposal.before.map(item => item.id === row.id ? afterValue(item, row.content, proposal.provider === 'route53') : item),
      'Approved DNS request changes more than the selected value');
  }
  assert.ok([...waiting, ...sent, 'cancelled', 'provider-rejected', 'provider-observed'].includes(record.status));
  if (record.approval) {
    assert.notEqual(record.approval.actor, proposal.operator);
    approval(record.approval.document, proposal, scope, Date.parse(record.dispatchedAt ?? record.approval.at));
  } else assert.ok(['pending', 'cancelled'].includes(record.status));
  if (record.status === 'provider-observed') {
    assert.ok(record.dispatchedAt && record.result.at >= record.dispatchedAt && record.result.at <= record.at);
    assert.ok(sameResult(proposal, record.result.rows), 'Provider record read-back differs from the approved set');
  } else assert.equal(record.result, undefined);
  if (record.providerReceipt) assert.ok(proposal.provider === 'route53' && record.acknowledged &&
    /^\/change\/[A-Z0-9]{1,64}$/.test(record.providerReceipt.id) && ['PENDING', 'INSYNC'].includes(record.providerReceipt.status));
}
