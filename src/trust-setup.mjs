import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { hash, identifier, requireShape } from './release-state.mjs';
import { seal } from './operator-evidence.mjs';
import { discoveryCredentialError } from './trust-discovery-health.mjs';
import { integrationChangeFields, integrationChangeKind, integrationHistoryKind, integrationHistoryLimit } from './trust-integration-history.mjs';
import { normalizeIncidentOrigin, validateIncidentBackup, validateReceiverSigner } from './trust-notification-status.mjs';

const permissions = ['integrations', 'topology'];
const ciId = /^[a-f0-9]{32}$/;
const providerHosts = {
  dynatrace: /(?:^|\.)apps\.dynatrace\.com$/,
  serviceNow: /\.service-now\.com$/,
  slack: /^hooks\.slack(?:-gov)?\.com$/,
  teams: /(?:^|\.)(?:logic\.azure\.com|api\.powerplatform\.com)$/,
  webhook: /^$/,
};

function endpoint(raw, provider, allowed, originOnly = false) {
  assert.ok(typeof raw === 'string' && raw.length <= 4000, 'Enter a valid HTTPS endpoint');
  let url;
  try {
    url = new URL(raw);
  } catch {
    assert.fail('Enter a valid HTTPS endpoint');
  }
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.hash, 'Enter a valid HTTPS endpoint');
  assert.ok((!url.port && providerHosts[provider].test(url.hostname)) || allowed.has(url.origin),
    'Endpoint is outside this provider or the configured endpoint allowlist');
  if (originOnly) assert.equal(url.href, url.origin + '/', 'Enter the tenant URL without a path or query');
  return originOnly ? url.origin : url.href;
}

function text(raw, limit, message) {
  assert.ok(typeof raw === 'string' && raw.trim() && raw.length <= limit && !/[\r\n\0]/.test(raw), message);
  return raw.trim();
}

function query(raw, fallback) {
  assert.ok(typeof raw === 'string' && raw.length <= 16000 && !raw.includes('\0'), 'Discovery query is too long');
  return raw.trim() || fallback;
}

export class TrustSetup {
  constructor(db, scopes, bootstrap, { storageKey, allowedOrigins = '' } = {}) {
    this.db = db;
    this.scopes = scopes;
    this.bootstrap = bootstrap;
    this.allowed = new Set(allowedOrigins.split(',').map(value => value.trim()).filter(Boolean));
    if (storageKey) {
      assert.match(storageKey, /^[a-f0-9]{64}$/i, 'Expected a 32-byte integration storage key in hex');
      this.key = Buffer.from(storageKey, 'hex');
    }
    db.exec(
      'CREATE TABLE IF NOT EXISTS trust_setup (scope TEXT PRIMARY KEY, revision TEXT NOT NULL, document TEXT NOT NULL, secrets TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_access (scope TEXT NOT NULL, principal TEXT NOT NULL, capability TEXT NOT NULL, enabled INTEGER NOT NULL,' +
      ' PRIMARY KEY(scope,principal,capability));' +
      'CREATE TABLE IF NOT EXISTS trust_setup_audit (scope TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,' +
      ' subject TEXT NOT NULL, at TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trust_integration_changes (scope TEXT NOT NULL,revision TEXT NOT NULL,prior_revision TEXT,document TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,revision));'
    );
  }

  scope(target) {
    const entry = this.scopes.get(target);
    assert.ok(entry, 'Unknown target');
    return entry.selected.targetSha256;
  }

  row(target) {
    return this.db.prepare('SELECT revision,document,secrets FROM trust_setup WHERE scope=?').get(this.scope(target));
  }

  secretBox(target, value) {
    assert.ok(this.key, 'Set TRUSTSPAN_INTEGRATIONS_STORAGE_KEY to manage credentials in the console');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(Buffer.from(this.scope(target)));
    return JSON.stringify([iv, cipher.update(JSON.stringify(value)), cipher.final(), cipher.getAuthTag()]
      .map(bytes => bytes.toString('base64')));
  }

  open(target, value) {
    assert.ok(this.key, 'The stored integration credentials require their deployment storage key');
    const [iv, payload, final, tag] = JSON.parse(value).map(encoded => Buffer.from(encoded, 'base64'));
    const cipher = createDecipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(Buffer.from(this.scope(target)));
    cipher.setAuthTag(tag);
    return JSON.parse(Buffer.concat([cipher.update(payload), cipher.update(final), cipher.final()]));
  }

  #discoveryCredentials(target, value) {
    try {
      return this.open(target, value);
    } catch {
      return null;
    }
  }

  audit(target, actor, action, subject) {
    this.db.prepare('INSERT INTO trust_setup_audit VALUES (?,?,?,?,?)')
      .run(this.scope(target), actor, action, subject, new Date().toISOString());
  }

  can(principal, target, capability) {
    if (!principal.targets.includes(target) || principal.role === 'collector') return false;
    if (principal.role === 'admin') return true;
    const grant = this.db.prepare('SELECT enabled FROM trust_access WHERE scope=? AND principal=? AND capability=?')
      .get(this.scope(target), principal.id, capability);
    return grant ? Boolean(grant.enabled) : principal.role === 'operator' && capability === 'topology';
  }

  access(target, principals) {
    return principals.filter(item => item.targets.includes(target)).map(item => ({
      id: item.id, role: item.role, integrations: this.can(item, target, 'integrations'), topology: this.can(item, target, 'topology'),
    }));
  }

  grant(target, actor, input, principals) {
    requireShape(input, ['principal', 'integrations', 'topology']);
    const controlled = principals.find(item => item.id === input.principal && item.targets.includes(target));
    assert.ok(controlled && !['admin', 'collector'].includes(controlled.role), 'Choose an enrolled principal with editable console permissions');
    assert.ok(permissions.every(value => typeof input[value] === 'boolean'), 'Use explicit access permissions');
    const put = this.db.prepare('INSERT INTO trust_access VALUES (?,?,?,?)' +
      ' ON CONFLICT(scope,principal,capability) DO UPDATE SET enabled=excluded.enabled');
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const value of permissions) {
        put.run(this.scope(target), controlled.id, value, Number(input[value]));
      }
      this.audit(target, actor, 'set-access', controlled.id);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return this.access(target, principals);
  }

  view(target) {
    const row = this.row(target);
    if (row) {
      const config = JSON.parse(row.document);
      const credentials = this.#discoveryCredentials(target, row.secrets);
      return { source: 'console', revision: row.revision, storageReady: Boolean(this.key), config,
        credentials: Object.keys(credentials ?? {}), ...(!credentials && { credentialsUnavailable: true }) };
    }
    return { source: this.bootstrap.has(target) ? 'deployment' : 'unconfigured', revision: null,
      storageReady: Boolean(this.key), config: null, credentials: [] };
  }

  save(target, actor, input) {
    requireShape(input, ['revision', 'config', 'credentials']);
    assert.ok(this.key, 'Set TRUSTSPAN_INTEGRATIONS_STORAGE_KEY to manage credentials in the console');
    const row = this.row(target);
    assert.equal(input.revision, row?.revision ?? null, 'Settings changed. Reload before saving.');
    const raw = input.config;
    const hasIncidentOrigin = Object.hasOwn(raw ?? {}, 'incidentOrigin');
    requireShape(raw, ['entry', 'dynatrace', 'serviceNow', 'notifications', 'refreshSeconds', ...(hasIncidentOrigin ? ['incidentOrigin'] : [])]);
    const { entry, dynatrace, serviceNow, notifications } = raw;
    requireShape(entry, ['id', 'name', 'entity', 'route']);
    requireShape(dynatrace, ['origin', 'authMode', 'resource', 'topologyQuery', 'traceQuery', 'syntheticQuery',
      ...(Object.hasOwn(dynatrace ?? {}, 'discoverSynthetic') ? ['discoverSynthetic'] : [])]);
    assert.ok(dynatrace.discoverSynthetic === undefined || typeof dynatrace.discoverSynthetic === 'boolean',
      'Choose whether to discover Dynatrace HTTP monitors');
    requireShape(serviceNow, ['origin', 'authMode', 'ciIds', 'relationshipDepth', 'relationshipTypeIds', 'fields']);
    assert.match(entry.id, identifier);
    assert.ok(typeof entry.entity === 'string' && (!entry.entity || /^SERVICE-[A-Za-z0-9-]{1,100}$/.test(entry.entity)),
      'Enter a Dynatrace service entity ID or use the ServiceNow correlation ID');
    assert.ok(typeof entry.route === 'string' && entry.route.length <= 180 &&
      (!entry.route || /^\/[^\r\n?#]*$/.test(entry.route)), 'Enter a normalized route template or leave it blank');
    const normalizedIds = (values, limit) => {
      assert.ok(Array.isArray(values) && values.length <= limit && values.every(value => ciId.test(value)), 'Enter valid ServiceNow sys IDs');
      return [...new Set(values)];
    };
    const depth = serviceNow.relationshipDepth;
    assert.ok(Number.isSafeInteger(depth) && depth >= 0 && depth <= 5, 'CMDB discovery depth must be 0–5');
    const ciIds = normalizedIds(serviceNow.ciIds, 200);
    const relationshipTypeIds = normalizedIds(serviceNow.relationshipTypeIds, 20);
    assert.ok(ciIds.length && (!depth || relationshipTypeIds.length), 'Set seed CIs and relationship types for CMDB discovery');
    assert.ok([dynatrace.authMode, serviceNow.authMode].every(mode => ['bearer', 'oauth'].includes(mode)), 'Choose a credential type');
    assert.ok(!dynatrace.resource || /^urn:dtaccount:[a-zA-Z0-9-]{1,80}$/.test(dynatrace.resource), 'Enter a Dynatrace account resource');
    requireShape(serviceNow.fields, ['owner', 'support', 'change', 'criticality']);
    assert.ok(Object.values(serviceNow.fields).every(field => /^[a-z][a-z0-9_]{0,63}$/.test(field)), 'Enter valid ServiceNow field names');
    assert.ok(Number.isSafeInteger(raw.refreshSeconds) && raw.refreshSeconds >= 60 && raw.refreshSeconds <= 86400,
      'Refresh interval must be 60–86,400 seconds');
    assert.ok(Array.isArray(notifications) && notifications.length <= 40, 'Configure up to 40 notification destinations');
    const routeIds = new Set();
    const routes = notifications.map(route => {
      const requiresReceipt = Object.hasOwn(route, 'receiptSigner');
      requireShape(route, ['id', 'type', 'group', ...(Object.hasOwn(route, 'backup') ? ['backup'] : []),
        ...(requiresReceipt ? ['receiptSigner'] : [])]);
      assert.match(route.id, /^[a-z0-9-]{1,50}$/);
      assert.ok(!routeIds.has(route.id) && ['slack', 'teams', 'webhook'].includes(route.type), 'Use distinct supported notification routes');
      routeIds.add(route.id);
      assert.ok(!route.group || ciId.test(route.group), 'Enter a valid ServiceNow support group sys ID');
      if (requiresReceipt) validateReceiverSigner(route.type, route.receiptSigner, this.scopes.get(target));
      return { id: route.id, type: route.type, group: route.group || '',
        ...(Object.hasOwn(route, 'backup') && { backup: route.backup }),
        ...(requiresReceipt && { receiptSigner: route.receiptSigner }) };
    });
    validateIncidentBackup(routes);
    const old = row ? JSON.parse(row.document) : null;
    const incidentOrigin = normalizeIncidentOrigin(hasIncidentOrigin ? raw.incidentOrigin : old?.incidentOrigin);
    assert.ok(!incidentOrigin || this.allowed.has(incidentOrigin), 'Incident console origin is outside the configured endpoint allowlist');
    const config = {
      entry: { id: entry.id, name: text(entry.name, 160, 'Enter a workflow name'), entity: entry.entity, route: entry.route },
      dynatrace: { origin: endpoint(dynatrace.origin, 'dynatrace', this.allowed, true),
        authMode: dynatrace.authMode, resource: dynatrace.resource || '',
        topologyQuery: query(dynatrace.topologyQuery, ''), traceQuery: query(dynatrace.traceQuery, ''),
        syntheticQuery: query(dynatrace.syntheticQuery, ''), discoverSynthetic: dynatrace.discoverSynthetic === true },
      serviceNow: { origin: endpoint(serviceNow.origin, 'serviceNow', this.allowed, true), authMode: serviceNow.authMode,
        ciIds, relationshipDepth: depth, relationshipTypeIds, fields: serviceNow.fields },
      notifications: routes, refreshSeconds: raw.refreshSeconds, ...(incidentOrigin && { incidentOrigin }),
    };
    const originalCredentials = row ? this.#discoveryCredentials(target, row.secrets) : {};
    assert.ok(originalCredentials, discoveryCredentialError);
    const secrets = { ...originalCredentials };
    assert.ok(input.credentials && typeof input.credentials === 'object' && !Array.isArray(input.credentials), 'Invalid credential fields');
    for (const provider of ['dynatrace', 'serviceNow']) {
      if (old && (old[provider].origin !== config[provider].origin || old[provider].authMode !== config[provider].authMode)) {
        for (const suffix of ['Token', 'ClientId', 'ClientSecret']) delete secrets[provider + suffix];
      }
      const suffixes = config[provider].authMode === 'oauth' ? ['ClientId', 'ClientSecret'] : ['Token'];
      for (const suffix of suffixes) {
        const field = provider + suffix;
        if (input.credentials[field]) secrets[field] = text(input.credentials[field], 4096, 'Enter a valid credential');
        assert.ok(secrets[field], 'Enter the ' + provider + ' credentials');
      }
    }
    for (const name of Object.keys(secrets).filter(name => name.startsWith('route:'))) {
      if (!routeIds.has(name.slice(6))) delete secrets[name];
    }
    for (const route of routes) {
      const field = 'route:' + route.id;
      if (input.credentials[field]) secrets[field] = endpoint(input.credentials[field], route.type, this.allowed);
      assert.ok(secrets[field], 'Enter a destination URL for ' + route.type);
      endpoint(secrets[field], route.type, this.allowed);
    }
    const changes = this.secretBox(target, secrets);
    const revision = hash({ config, changes });
    const priorRevision = row?.revision ?? null;
    const targetSha256 = this.scope(target);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      assert.equal(this.row(target)?.revision ?? null, priorRevision, 'Settings changed. Reload before saving.');
      const receipt = seal({ schemaVersion: 1, kind: integrationChangeKind, targetSha256, at: new Date().toISOString(),
        actor, priorRevision, revision, ...integrationChangeFields(old, config, originalCredentials, secrets) }, this.scopes.get(target).privateKey);
      this.db.prepare('INSERT INTO trust_setup VALUES (?,?,?,?) ON CONFLICT(scope) DO UPDATE SET' +
        ' revision=excluded.revision,document=excluded.document,secrets=excluded.secrets')
        .run(targetSha256, revision, JSON.stringify(config), changes);
      this.db.prepare('INSERT INTO trust_integration_changes VALUES (?,?,?,?)')
        .run(targetSha256, revision, priorRevision, JSON.stringify(receipt));
      this.audit(target, actor, 'save-integrations', target);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return this.view(target);
  }

  integrationHistory(target, now) {
    const targetSha256 = this.scope(target);
    const rows = this.db.prepare('SELECT settings.revision,changes.prior_revision,changes.document FROM trust_setup settings' +
      ' LEFT JOIN trust_integration_changes changes ON changes.scope=settings.scope WHERE settings.scope=?' +
      ' ORDER BY changes.rowid DESC LIMIT ?').all(targetSha256, integrationHistoryLimit).reverse();
    const currentRevision = rows.at(-1)?.revision ?? null;
    const olderHistoryUnknown = (rows[0]?.document ? rows[0].prior_revision : currentRevision) !== null;
    const changes = rows.flatMap(row => row.document ? [JSON.parse(row.document)] : []);
    return seal({ schemaVersion: 1, kind: integrationHistoryKind, targetSha256, at: new Date(now ?? Date.now()).toISOString(),
      currentRevision, olderHistoryUnknown, changes }, this.scopes.get(target).privateKey);
  }

  effective(target) {
    const row = this.row(target);
    if (!row) return this.bootstrap.get(target);
    const raw = JSON.parse(row.document);
    const credentials = this.#discoveryCredentials(target, row.secrets);
    const env = {};
    function authentication(provider, prefix) {
      if (raw[provider].authMode === 'oauth') {
        const clientIdEnv = prefix + '_CLIENT_ID';
        const clientSecretEnv = prefix + '_CLIENT_SECRET';
        if (credentials) {
          env[clientIdEnv] = credentials[provider + 'ClientId'];
          env[clientSecretEnv] = credentials[provider + 'ClientSecret'];
        }
        return { oauth: { clientIdEnv, clientSecretEnv, ...(raw[provider].resource && { resource: raw[provider].resource }) } };
      }
      const tokenEnv = prefix + '_TOKEN';
      if (credentials) env[tokenEnv] = credentials[provider + 'Token'];
      return { tokenEnv };
    }
    return { revision: row.revision, refreshSeconds: raw.refreshSeconds, consoleSetup: true,
      entries: [{ ...raw.entry, discoverRoutes: !raw.entry.route }],
      bindings: raw.entry.entity ? { [raw.entry.entity]: raw.serviceNow.ciIds[0] } : {},
      dynatrace: { ...raw.dynatrace, ...authentication('dynatrace', 'TRUSTSPAN_UI_DT') },
      serviceNow: { ...raw.serviceNow, table: 'cmdb_ci', ...authentication('serviceNow', 'TRUSTSPAN_UI_SN') },
      env, ...(credentials ? {
        notifications: { ...(raw.incidentOrigin && this.allowed.has(raw.incidentOrigin) && { incidentOrigin: raw.incidentOrigin }),
          routes: raw.notifications.map(route => ({ ...route, url: credentials['route:' + route.id] })) },
      } : { credentialsUnavailable: true }),
    };
  }
}
