import assert from 'node:assert/strict';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { cloudflareId, normalizeCloudflareDnsValue, replaceCloudflareDnsValue } from './trust-cloudflare-dns.mjs';
import { dnsPolicy, matchesDnsPolicy } from './trust-dns.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { dnsProviderKind } from './trust-dns-providers.mjs';
import { route53Value } from './trust-route53.mjs';
import { restoreSchema } from './restore-guard.mjs';

const date = now => new Date(now).toISOString();
const waiting = ['pending', 'approved'];
const sent = ['dispatching', 'uncertain'];
const types = ['A', 'AAAA', 'CAA'];
const tokenPattern = /^[!-~]{8,4096}$/;
const key = ({ zone, name, type }) => hash({ zone, name, type });

function recordSet(snapshot, name, type, route53) {
  assert.ok(snapshot.status === 'active' && snapshot.recordsComplete, 'The provider must report an active zone and complete record inventory');
  const owner = snapshot.records.filter(record => record.name === name);
  const rows = owner.filter(record => record.type === type);
  assert.ok(rows.length && rows.length <= 32 && !rows.some(record => record.proxied || record.alias || record.routing === 'policy') &&
    !owner.some(record => record.type === 'CNAME'),
    'Use an existing unproxied A, AAAA, or CAA record set without an alias');
  if (route53) assert.ok(rows.every(row => typeof row.providerValue === 'string' && row.routing === 'simple' && row.ttl === rows[0].ttl) &&
    new Set(rows.map(row => row.content)).size === rows.length, 'Use one simple Route 53 set with distinct values and a shared TTL');
  return rows;
}

function afterValue(row, content, route53) {
  return { ...row, content, ...(route53 && { providerValue: route53Value(row.type, content) }) };
}

function sameResult(proposal, rows) {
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
  assert.ok(payload.at >= proposal.at && Date.parse(proposal.at) + scope.trust.maxApprovalAgeSeconds * 1000 >= now,
    'The DNS change proposal has expired or the signature predates it');
  assert.deepEqual(payload, dnsChangeApproval(proposal, payload.at));
  return signer;
}

export function dnsChangeClient(record, observations) {
  const { proposal, result } = record;
  if (record.status !== 'provider-observed' || !result || !proposal.impact.length) return 'unverified';
  const values = [...new Set(proposal.after.map(row => row.content))].sort();
  return proposal.impact.every(row => {
    const proof = observations.find(item => item.workflow === row.workflow && item.version === row.version && item.policy === row.policy);
    const path = proof?.paths.find(item => item.path.id === row.path);
    const check = path && pathChecks(path).find(item => (item.vantage ?? null) === row.vantage);
    if (!check?.evidence || check.status !== 'healthy' || check.observedAt <= result.at || check.dns?.status !== 'resolved' ||
        check.dns.policySha256 !== row.dnsPolicy || !matchesDnsPolicy(row.enrollment, check)) return false;
    if (proposal.type !== 'CAA') return hash(check.dns.addresses) === hash(values);
    const caa = check.dns.effectiveCaa?.steps.at(-1);
    return caa?.owner === proposal.name && hash(caa.records) === hash(values);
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
      const roles = isAws ? this.providers.route53.actionRoles(target, source.readRole, zone.id) : [];
      return [zone.id, { revision: row?.revision ?? null, active: row?.source === source.id && row.sourceRevision === source.revision &&
        (!isAws || roles.includes(row.roleArn)), ...(isAws && editable && { roles, roleArn: row?.roleArn ?? null }) }];
    })));
  }

  configure(target, actor, input) {
    this.trust.transaction(() => {
      const { source, zone } = this.providers.connection(target, input.source, input.zone);
      const isAws = dnsProviderKind(source) === 'route53';
      const field = isAws ? 'roleArn' : 'token';
      requireShape(input, ['source', 'zone', 'revision', field]);
      const previous = this.#access(target, zone.id);
      assert.equal(input.revision, previous?.revision ?? null, 'DNS write access changed');
      const scope = this.setup.scope(target);
      if (input[field] === null) {
        this.db.prepare('DELETE FROM trust_dns_write_access WHERE scope=? AND zone=?').run(scope, zone.id);
      } else {
        let secret = '';
        if (isAws) {
          assert.ok(this.providers.route53.actionRoles(target, source.config.readRole, zone.id).includes(input.roleArn),
            'Choose a Route 53 action role approved for this hosted zone');
        } else {
          assert.ok(typeof input.token === 'string' && tokenPattern.test(input.token), 'Enter a DNS Write token restricted to the selected zone');
          const readToken = this.setup.open(target, source.secret).token;
          assert.notEqual(input.token, readToken, 'Use a separate Cloudflare token to write DNS records');
          secret = this.setup.secretBox(target, { token: input.token });
        }
        const options = { source: source.id, sourceRevision: source.revision, ...(isAws && { roleArn: input.roleArn }) };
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

  #generation() {
    return this.db.prepare('SELECT hold_id FROM restore_guard WHERE singleton=1').get()?.hold_id ?? null;
  }

  #impact(target, source, zone, name, type, now) {
    const links = this.providers.affectedPaths(target, source, zone, name, type, now);
    assert.ok(links.length && links.length <= 64, 'Link the record set to one to 64 monitored workflow locations');
    return links.map(({ workflow, path, enrollment, check, association }) => {
      const rule = dnsPolicy(enrollment.config, enrollment.config.name);
      assert.ok(workflow.policy && path.owner?.id && (type !== 'CAA' || rule.effectiveCaa),
        'Assign workflow owners and enroll effective CAA checks for every affected CAA path');
      return { workflow: workflow.id, version: workflow.version, policy: workflow.policy, path: path.path.id,
        vantage: check.vantage ?? null, owner: path.owner.id, dnsPolicy: rule.policySha256,
        enrollment: { config: enrollment.config, updatedAt: enrollment.updatedAt }, ...(association && { association }) };
    }).sort((a, b) => hash(a).localeCompare(hash(b)));
  }

  async propose(target, principal, input) {
    requireShape(input, ['source', 'zone', 'record', 'value']);
    assert.equal(principal.role, 'operator');
    assert.match(input.record, cloudflareId);
    const { source, zone, access } = this.#connection(target, input.source, input.zone);
    const kind = dnsProviderKind(source);
    const isAws = kind === 'route53';
    const snapshot = await this.providers.readZone(target, source, zone);
    const row = snapshot.records.find(item => item.id === input.record);
    assert.ok(row && types.includes(row.type), 'Choose an existing A, AAAA, or CAA record');
    const { name, type } = row;
    assert.ok(!name.startsWith('*.') && !name.includes('_'), 'Choose a specific DNS hostname');
    const before = recordSet(snapshot, name, type, isAws);
    const content = normalizeCloudflareDnsValue(type, input.value);
    assert.ok(!before.some(item => item.content === content), 'Enter a value not already present in the record set');
    const after = before.map(item => item.id === row.id ? afterValue(item, content, isAws) : item);
    return this.trust.transaction(() => {
      this.#connection(target, source.id, zone.id, { sourceRevision: source.revision, accessRevision: access.revision });
      const now = Date.now();
      const impact = this.#impact(target, source, zone, name, type, now);
      const proposal = { targetSha256: this.setup.scope(target), operator: principal.id, at: date(now), source: source.id,
        sourceRevision: source.revision, accessRevision: access.revision, account: source.config.accountId,
        zone: zone.id, zoneName: zone.name, record: row.id, name, type, before, after, impact, provider: kind,
        generation: this.#generation(), ...(isAws && { visibility: zone.visibility }) };
      proposal.id = hash(proposal);
      const authority = key(proposal);
      assert.ok(!this.db.prepare("SELECT 1 FROM trust_dns_actions WHERE authority=? AND status IN ('pending','approved','dispatching','uncertain')").get(authority),
        'An active request already covers this DNS record set');
      const record = { proposal, status: 'pending' };
      this.db.prepare('INSERT INTO trust_dns_actions VALUES (?,?,?,?,?)')
        .run(proposal.targetSha256, proposal.id, authority, record.status, JSON.stringify(record));
      return record;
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
      return this.#save({ ...record, status: 'approved', approval: { actor: principal.id, document, at: date(now) } });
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

  async execute(target, id, principal) {
    const initial = this.#read(target, id);
    this.#operator(initial, principal);
    if (sent.includes(initial.status) || ['provider-observed', 'provider-rejected'].includes(initial.status)) return initial;
    assert.equal(initial.status, 'approved', 'Independent approval is required');
    const { proposal } = initial;
    const { source, zone, access } = this.#connection(target, proposal.source, proposal.zone, proposal);
    const isAws = proposal.provider === 'route53';
    const token = isAws ? null : this.setup.open(target, access.secret).token;
    const snapshot = await this.providers.readZone(target, source, zone);
    assert.deepEqual(recordSet(snapshot, proposal.name, proposal.type, isAws), proposal.before,
      (isAws ? 'Route 53' : 'Cloudflare') + ' record set changed after review');
    const claimed = this.trust.transaction(() => {
      const record = this.#read(target, id);
      if (record.status !== 'approved') return false;
      assert.ok(this.writable(), 'Restored coordinator is in reconcile-only mode');
      assert.equal(proposal.generation ?? null, this.#generation(), 'Request new approval after coordinator restoration');
      this.#connection(target, proposal.source, proposal.zone, proposal);
      const now = Date.now();
      approval(record.approval.document, proposal, this.trust.scope(target), now);
      assert.deepEqual(this.#impact(target, source, zone, proposal.name, proposal.type, now), proposal.impact,
        'Affected workflow paths, owners, or DNS policies changed after review');
      this.#save({ ...record, status: 'dispatching', dispatchedAt: date(now) });
      return true;
    });
    if (!claimed) return this.#read(target, id);
    this.writing.add(id);
    let acknowledged = false;
    let rejected = false;
    let receipt;
    try {
      const { content } = proposal.after.find(row => row.id === proposal.record);
      if (isAws) receipt = await this.providers.route53.replace(target, source.config.readRole, access.roleArn, proposal);
      else await replaceCloudflareDnsValue(zone.id, proposal.record, proposal.type, content, token, this.fetcher);
      acknowledged = true;
    } catch (error) {
      // A timeout or unexpected reply can follow a successful provider write.
      rejected = [401, 403].includes(error.status ?? error.$metadata?.httpStatusCode) ||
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
    const { source, zone } = this.providers.connection(target, proposal.source, proposal.zone);
    assert.equal(dnsProviderKind(source), proposal.provider ?? 'cloudflare', 'DNS provider binding changed');
    assert.equal(source.config.accountId, proposal.account, 'DNS provider account binding changed');
    assert.equal(zone.name, proposal.zoneName, 'DNS provider zone binding changed');
    assert.equal(zone.visibility, proposal.visibility, 'DNS provider zone visibility changed');
    const snapshot = await this.providers.readZone(target, source, zone);
    const rows = recordSet(snapshot, proposal.name, proposal.type, proposal.provider === 'route53');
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
        return { proposal, status, acknowledged, result, providerReceipt };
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
        sameImpact = hash(this.#impact(target, source, zone, proposal.name, proposal.type, now)) === hash(proposal.impact);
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
    const client = dnsChangeClient(record, observations);
    const report = { schemaVersion: 1, kind: 'dns-change-report', at: date(now), ...record, observations, client };
    return { proposal, status: record.status, result, client, evidence: seal(report, scope.privateKey) };
  }
}

export function verifyDnsChangeRecord(record, scope) {
  const { proposal } = record;
  dnsChangeApproval(proposal, proposal.at);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256, 'DNS request belongs to another target');
  const row = proposal.after.find(item => item.id === proposal.record);
  assert.ok(types.includes(proposal.type) && row?.type === proposal.type && row.name === proposal.name &&
    normalizeCloudflareDnsValue(row.type, row.content) === row.content);
  assert.ok(proposal.before.some(item => item.id === proposal.record) && !proposal.before.some(item => item.content === row.content));
  assert.deepEqual(proposal.after, proposal.before.map(item => item.id === row.id ? afterValue(item, row.content, proposal.provider === 'route53') : item),
    'Approved DNS request changes more than the selected value');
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
