import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { hash, identifier, requireShape } from './release-state.mjs';

const sysId = /^[a-f0-9]{32}$/i;
const smartscapeService = /^SERVICE-[a-f0-9]{16}$/i;
const envName = /^[A-Z][A-Z0-9_]{1,100}$/;
const fieldName = /^[a-z][a-z0-9_]{0,63}$/;
const services = '/api/now/table/';
const grail = '/platform/storage/query/v1/query:';

export function validateCurrentOwnership(value) {
  if (value === null) return;
  requireShape(value, ['ciId', 'ownerId', 'supportGroupId']);
  assert.ok(typeof value.ciId === 'string' && value.ciId.length > 0, 'Current discovery ownership requires a CI identifier');
  for (const id of [value.ownerId, value.supportGroupId]) {
    assert.ok(id === null || typeof id === 'string' && id.length > 0, 'Invalid current discovery owner or support group');
  }
}

const serviceCorrelation = value => typeof value === 'string' && smartscapeService.test(value) ? value.toUpperCase() : value;

class IncompleteGrailResult extends Error {
  constructor(reason) {
    super(reason === 'sampled' ? 'Grail returned sampled data' : 'Grail returned a partial result');
    this.reason = reason;
  }
}

class ConnectorTransportError extends Error {
  constructor(cause) {
    super('Connector request was unavailable', { cause });
  }
}

class ConnectorHttpError extends Error {
  constructor(status) {
    super('Connector returned HTTP ' + status);
    this.status = status;
  }
}

function discoveryReason(error) {
  if (error instanceof ConnectorHttpError) {
    if ([401, 403].includes(error.status)) return 'access-denied';
    if (error.status === 429) return 'rate-limited';
    return error.status === 408 || error.status >= 500 ? 'unavailable' : 'request-rejected';
  }
  if (error instanceof ConnectorTransportError) return 'unavailable';
  if (error instanceof IncompleteGrailResult) return 'incomplete-result';
  if (error?.code === 'ERR_ASSERTION' || error instanceof SyntaxError || error instanceof TypeError) return 'invalid-data';
  return 'unclassified';
}

class DiscoveryStepError extends Error {
  constructor(failures) {
    super(failures[0].error?.message ?? 'Discovery failed', { cause: failures[0].error });
    this.issues = failures.map(({ stage, error }) => ({ stage, reason: discoveryReason(error) }));
  }
}

export function discoveryFailureIssues(error) {
  return error instanceof DiscoveryStepError ? error.issues : [{ stage: 'workflow-refresh', reason: discoveryReason(error) }];
}

async function discoverySteps(steps) {
  const results = await Promise.allSettled(steps.map(([, run]) => Promise.resolve().then(run)));
  const failures = results.flatMap((result, index) => result.status === 'rejected'
    ? [{ stage: steps[index][0], error: result.reason }] : []);
  if (failures.length) throw new DiscoveryStepError(failures);
  return results.map(result => result.value);
}

export function grailCollectionIssue(error) {
  if (error instanceof IncompleteGrailResult) return error.reason === 'sampled' ? 'grail-sampled' : 'grail-partial';
  if (error instanceof ConnectorHttpError && [401, 403].includes(error.status)) return 'grail-access-denied';
  return 'grail-unavailable';
}

function traceQueryFailure(error) {
  if (error instanceof IncompleteGrailResult) return error.reason;
  if (error instanceof ConnectorHttpError && error.status === 403) return 'access-denied';
  if (error instanceof ConnectorTransportError || (error instanceof ConnectorHttpError &&
    (error.status === 408 || error.status === 429 || error.status >= 500))) return 'unavailable';
  throw error;
}

function origin(value) {
  const parsed = new URL(value);
  assert.equal(parsed.protocol, 'https:', 'Connector URLs must use HTTPS');
  assert.equal(parsed.href, parsed.origin + '/', 'Expected a connector origin');
  return parsed.origin;
}

function connectorOriginDigests(dynatrace, serviceNow) {
  if (!dynatrace || !serviceNow) return undefined;
  return {
    dynatrace: hash({ provider: 'dynatrace', origin: origin(dynatrace) }),
    serviceNow: hash({ provider: 'servicenow', origin: origin(serviceNow) }),
  };
}

function secret(name, env) {
  assert.match(name, envName, 'Expected a connector credential environment variable');
  const value = env[name];
  assert.ok(value && !/[\r\n]/.test(value), 'Connector credential is unavailable');
  return value;
}

async function request(fetcher, url, options = {}) {
  let response;
  try {
    response = await fetcher(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(15000) });
  } catch (error) {
    throw new ConnectorTransportError(error);
  }
  if (!response.ok) throw new ConnectorHttpError(response.status);
  let size = 0;
  const chunks = [];
  if (!response.body) assert.fail('Connector returned no response body');
  try {
    for await (const chunk of response.body) {
      size += chunk.length;
      assert.ok(size <= 8 * 1024 * 1024, 'Connector response exceeded its size limit');
      chunks.push(chunk);
    }
  } catch (error) {
    if (error?.code === 'ERR_ASSERTION') throw error;
    throw new ConnectorTransportError(error);
  }
  try {
    return { data: JSON.parse(Buffer.concat(chunks)), headers: response.headers };
  } catch {
    assert.fail('Connector returned invalid JSON');
  }
}

function bearer(token) {
  return { authorization: 'Bearer ' + token, accept: 'application/json' };
}

export async function queryGrail(config, query, token, fetcher) {
  const base = origin(config.origin);
  assert.ok(typeof query === 'string' && query.length > 0 && query.length <= 16000, 'Expected a deployment-configured DQL query');
  const headers = bearer(token);
  let { data } = await request(fetcher, base + grail + 'execute', { method: 'POST',
    headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify({ query, requestTimeoutMilliseconds: 5000 }) });
  let requestToken = data.requestToken;
  for (let attempt = 0; attempt < 12 && (['RUNNING', 'NOT_STARTED'].includes(data.state) ||
    (data.state === 'SUCCEEDED' && !data.result)); attempt++) {
    requestToken = data.requestToken ?? requestToken;
    assert.ok(typeof requestToken === 'string' && requestToken, 'Grail did not return a query token');
    await delay(500);
    const params = new URLSearchParams({ 'request-token': requestToken });
    ({ data } = await request(fetcher, base + grail + 'poll?' + params, { headers }));
  }
  assert.equal(data.state, 'SUCCEEDED', 'Grail query did not complete successfully');
  assert.ok(Array.isArray(data.result?.records), 'Grail returned no tabular result');
  const metadata = data.result.metadata?.grail;
  if (metadata?.sampled) throw new IncompleteGrailResult('sampled');
  const notifications = metadata?.notifications ?? [];
  if (notifications.some(item => item.severity === 'ERROR' || /truncat|limit|partial|sampl/i.test([item.notificationType, item.message].join(' ')))) {
    throw new IncompleteGrailResult('partial');
  }
  return data.result.records;
}

async function cmdbRows(config, table, query, fields, fetcher, token) {
  assert.match(table, fieldName, 'Invalid CMDB table');
  assert.ok(fields.every(field => fieldName.test(field)), 'Invalid CMDB field');
  const headers = bearer(token);
  const base = origin(config.origin);
  const rows = [];
  const pageSize = 200;
  for (let offset = 0; offset < 4000; offset += pageSize) {
    const params = new URLSearchParams({ sysparm_fields: fields.join(','), sysparm_query: query + '^ORDERBYsys_id',
      sysparm_limit: String(pageSize), sysparm_offset: String(offset),
      sysparm_display_value: 'all', sysparm_exclude_reference_link: 'true' });
    const { data, headers: responseHeaders } = await request(fetcher, base + services + table + '?' + params, { headers });
    assert.ok(Array.isArray(data.result), 'CMDB returned no rows');
    rows.push(...data.result);
    const link = responseHeaders.get('link');
    const total = responseHeaders.get('x-total-count');
    if (link ? !/rel="?next"?/i.test(link) : total !== null ? offset + pageSize >= Number(total) : data.result.length < pageSize) return rows;
  }
  assert.fail('CMDB row limit exceeded; narrow the integration scope');
}

const value = field => field && typeof field === 'object' ? field.value : field;
const label = field => field && typeof field === 'object' ? field.display_value : field;
const text = (field, max = 200) => typeof field === 'string' ? field.slice(0, max) : '';
const normalizedSysId = field => {
  const raw = value(field);
  return typeof raw === 'string' && sysId.test(raw) ? raw.toLowerCase() : null;
};
function reference(field) {
  return sysId.test(value(field) ?? '') ? { id: value(field), name: text(label(field)) } : null;
}

const discoveryScopes = config => 'storage:smartscape:read storage:spans:read storage:buckets:read' +
  (config.syntheticQuery ? ' storage:metrics:read storage:events:read' : '');

function validateDynatraceOAuth(oauth) {
  requireShape(oauth, ['clientIdEnv', 'clientSecretEnv', ...(Object.hasOwn(oauth, 'resource') ? ['resource'] : []),
    ...(Object.hasOwn(oauth, 'origin') ? ['origin'] : [])]);
}

async function connectorToken(config, fetcher, env, dynatraceScopes) {
  if (!config.oauth) return secret(config.tokenEnv, env);
  const oauth = config.oauth;
  const tokenURL = dynatraceScopes ? new URL('/sso/oauth2/token', origin(oauth.origin ?? 'https://sso.dynatrace.com')) :
    new URL('/oauth_token.do', origin(config.origin));
  const params = new URLSearchParams({ grant_type: 'client_credentials', client_id: secret(oauth.clientIdEnv, env),
    client_secret: secret(oauth.clientSecretEnv, env) });
  if (dynatraceScopes) {
    params.set('scope', dynatraceScopes);
    if (oauth.resource) params.set('resource', oauth.resource);
  } else if (oauth.scope) params.set('scope', oauth.scope);
  const { data } = await request(fetcher, tokenURL, { method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' }, body: params });
  assert.ok(typeof data.access_token === 'string' && data.access_token && !/[\r\n]/.test(data.access_token), 'OAuth token was unavailable');
  return data.access_token;
}

export function grailLogCredential(config, fetcher, env) {
  if (Object.hasOwn(config, 'oauth')) validateDynatraceOAuth(config.oauth);
  return connectorToken(config, fetcher, env, 'storage:logs:read storage:buckets:read');
}

export async function preflightDynatrace(config, { fetcher = fetch, env = process.env, now = Date.now } = {}) {
  const usesOAuth = Object.hasOwn(config, 'oauth');
  requireShape(config, ['schemaVersion', 'origin', 'entity', usesOAuth ? 'oauth' : 'tokenEnv']);
  assert.equal(config.schemaVersion, 1, 'Unsupported Dynatrace preflight configuration');
  assert.match(config.entity, smartscapeService, 'Set the Smartscape service ID of the pilot entry');
  const base = origin(config.origin);
  if (usesOAuth) validateDynatraceOAuth(config.oauth);
  const startedAt = new Date(now()).toISOString();
  const token = await connectorToken(config, fetcher, env, discoveryScopes(config));
  const entity = serviceCorrelation(config.entity);
  const selector = 'toSmartscapeId(' + JSON.stringify(entity) + ')';
  const services = await queryGrail(config, 'smartscapeNodes SERVICE | filter id == ' + selector + ' | fields service = toString(id) | limit 2',
    token, fetcher);
  assert.ok(services.length === 1 && services[0].service === entity,
    'The pilot service is not visible. Check the Smartscape ID and identity scope.');
  const windowMinutes = 30;
  const windowEndMs = now();
  const windowStart = new Date(windowEndMs - windowMinutes * 60_000).toISOString();
  const windowEnd = new Date(windowEndMs).toISOString();
  const result = { schemaVersion: 1, origin: base, entity, serviceVisible: true, windowMinutes, windowStart, windowEnd };
  const finish = data => ({ ...result, ...data, capture: { startedAt, completedAt: new Date(now()).toISOString() } });
  let spans;
  try {
    spans = await queryGrail(config, 'fetch spans, timeframe:' + JSON.stringify(windowStart + '/' + windowEnd) +
      ' | filter dt.smartscape.service == ' + selector +
      ' | summarize count = count()', token, fetcher);
  } catch (error) {
    return finish({ spanCount: null, traceCoverage: 'unknown', traceCoverageReason: traceQueryFailure(error) });
  }
  assert.ok(spans.length === 1 && Number.isSafeInteger(spans[0].count) && spans[0].count >= 0,
    'Dynatrace did not return a span count');
  const spanCount = spans[0].count;
  return finish(spanCount > 0 ? { spanCount, traceCoverage: 'observed' } :
    { spanCount, traceCoverage: 'unknown', traceCoverageReason: 'empty' });
}

async function fetchCmdb(serviceNow, fetcher, token) {
  const field = { owner: 'owned_by', support: 'support_group', change: 'change_control',
    criticality: 'business_criticality', ...serviceNow.fields };
  assert.ok(Array.isArray(serviceNow.ciIds) && serviceNow.ciIds.length && serviceNow.ciIds.length <= 200 &&
    serviceNow.ciIds.every(id => sysId.test(id)), 'Set scoped ServiceNow CI sys IDs');
  const ciIds = new Set(serviceNow.ciIds.map(id => id.toLowerCase()));
  const depth = serviceNow.relationshipDepth ?? 0;
  assert.ok(Number.isSafeInteger(depth) && depth >= 0 && depth <= 5, 'CMDB expansion depth must be 0–5');
  const relationFields = ['parent', 'child', 'type', 'sys_id'];
  const allowedTypes = new Set((serviceNow.relationshipTypeIds ?? []).map(normalizedSysId));
  assert.ok(!depth || (allowedTypes.size > 0 && allowedTypes.size <= 20 && !allowedTypes.has(null)),
    'Select ServiceNow dependency relationship types before expanding the CI scope');
  const relationships = [];
  let frontier = [...ciIds];
  for (let level = 0; frontier.length && level <= depth; level++) {
    const query = 'parentIN' + frontier.join(',') + (depth ? '^typeIN' + [...allowedTypes].join(',') :
      '^childIN' + [...ciIds].join(','));
    const parents = new Set(frontier);
    const rows = await cmdbRows(serviceNow, 'cmdb_rel_ci', query, relationFields, fetcher, token);
    frontier = [];
    for (const row of rows) {
      const from = normalizedSysId(row.parent);
      const to = normalizedSysId(row.child);
      const typeId = normalizedSysId(row.type);
      if (!parents.has(from) || !to || (depth && !allowedTypes.has(typeId))) continue;
      if (!ciIds.has(to)) {
        if (level >= depth) continue;
        ciIds.add(to);
        assert.ok(ciIds.size <= 200, 'CMDB dependency scope exceeds 200 configuration items');
        frontier.push(to);
      }
      relationships.push({ from, to, type: text(label(row.type)), typeId });
    }
  }
  const records = await cmdbRows(serviceNow, serviceNow.table ?? 'cmdb_ci_service', 'sys_idIN' + [...ciIds].join(','),
    [...new Set(['sys_id', 'name', 'correlation_id', 'fqdn', ...Object.values(field)])], fetcher, token);
  const cmdb = records.filter(row => ciIds.has(normalizedSysId(row.sys_id))).map(row => ({
    id: normalizedSysId(row.sys_id), name: text(label(row.name)), externalId: text(value(row.correlation_id)),
    owner: reference(row[field.owner]), support: reference(row[field.support]), change: reference(row[field.change]),
    criticality: text(label(row[field.criticality])),
    ...(typeof value(row.fqdn) === 'string' && value(row.fqdn).trim() && { fqdn: value(row.fqdn).trim().toLowerCase().replace(/\.$/, '') }),
  }));
  const recordIds = new Set(cmdb.map(ci => ci.id));
  return { cmdb, relationships: relationships.filter(row => recordIds.has(row.from) && recordIds.has(row.to)) };
}

export async function preflightServiceNow(config, { fetcher = fetch, env = process.env, now = Date.now } = {}) {
  const usesOAuth = Object.hasOwn(config, 'oauth');
  const optional = ['table', 'fields', 'entryEntity', 'expectedLinks'];
  requireShape(config, ['schemaVersion', 'origin', 'ciIds', usesOAuth ? 'oauth' : 'tokenEnv',
    ...optional.filter(field => Object.hasOwn(config, field))]);
  assert.equal(config.schemaVersion, 1, 'Unsupported ServiceNow preflight configuration');
  const base = origin(config.origin);
  assert.ok(Array.isArray(config.ciIds) && config.ciIds.length && config.ciIds.length <= 200 &&
    config.ciIds.every(id => typeof id === 'string' && sysId.test(id)), 'Set scoped ServiceNow CI sys IDs in ingress-first order');
  const ciIds = config.ciIds.map(id => id.toLowerCase());
  const scoped = new Set(ciIds);
  assert.equal(ciIds.length, scoped.size, 'List each pilot CI only once');
  if (Object.hasOwn(config, 'table')) assert.match(config.table, fieldName, 'Invalid ServiceNow CI table');
  if (Object.hasOwn(config, 'fields')) {
    requireShape(config.fields, ['owner', 'support'].filter(field => Object.hasOwn(config.fields ?? {}, field)));
    assert.ok(Object.values(config.fields).every(field => typeof field === 'string' && fieldName.test(field)), 'Invalid ServiceNow owner or support field');
  }
  if (Object.hasOwn(config, 'entryEntity')) assert.match(config.entryEntity, smartscapeService, 'Set the Smartscape service ID of the pilot entry');
  if (usesOAuth) requireShape(config.oauth, ['clientIdEnv', 'clientSecretEnv', ...(Object.hasOwn(config.oauth ?? {}, 'scope') ? ['scope'] : [])]);
  const { expectedLinks: inputLinks = [] } = config;
  assert.ok(Array.isArray(inputLinks) && inputLinks.length <= 200, 'Set up to 200 expected ServiceNow relationships');
  const expectedLinks = inputLinks.map(link => {
    requireShape(link, ['from', 'to', 'typeId']);
    assert.ok(Object.values(link).every(id => typeof id === 'string' && sysId.test(id)), 'Use CI and relationship type sys IDs');
    const [from, to, typeId] = [link.from, link.to, link.typeId].map(id => id.toLowerCase());
    assert.ok(from !== to && scoped.has(from) && scoped.has(to), 'Expected relationships must connect two scoped pilot CIs');
    return { from, to, typeId };
  });
  const startedAt = new Date(now()).toISOString();
  const token = await connectorToken(config, fetcher, env);
  const { cmdb, relationships } = await fetchCmdb({ ...config, ciIds, relationshipDepth: 0 }, fetcher, token);
  const byId = new Map(cmdb.map(ci => [ci.id, ci]));
  const entry = byId.get(ciIds[0]);
  const entryEntity = serviceCorrelation(config.entryEntity);
  let entryCorrelation;
  if (entryEntity) {
    if (!entry?.externalId) entryCorrelation = 'unknown';
    else if (serviceCorrelation(entry.externalId) !== entryEntity) entryCorrelation = 'mismatch';
    else entryCorrelation = cmdb.some(ci => ci.id !== entry.id && serviceCorrelation(ci.externalId) === entryEntity) ? 'ambiguous' : 'matched';
  }
  const observedLinks = new Set(relationships.map(link => hash([link.from, link.to, link.typeId])));
  return {
    schemaVersion: 1, origin: base, entryCiId: ciIds[0], capture: { startedAt, completedAt: new Date(now()).toISOString() },
    ...(entryCorrelation && { entryEntity, entryCorrelation }),
    ownershipReady: ciIds.every(id => byId.get(id)?.owner && byId.get(id)?.support),
    cis: ciIds.map(id => ({ id, visible: byId.has(id), ownerId: byId.get(id)?.owner?.id ?? null,
      supportGroupId: byId.get(id)?.support?.id ?? null })),
    links: expectedLinks.map(({ from, to, typeId }) => ({ from, to, typeId,
      status: !byId.has(from) || !byId.has(to) ? 'unknown' : observedLinks.has(hash([from, to, typeId])) ? 'observed' : 'missing' })),
  };
}

function isUtcTimestamp(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

function preflightCapture(report) {
  requireShape(report.capture, ['startedAt', 'completedAt']);
  const { startedAt, completedAt } = report.capture;
  assert.ok([startedAt, completedAt].every(isUtcTimestamp) &&
    startedAt <= completedAt, 'Supply a valid UTC interval for the connector preflight capture');
  return { startedAt, completedAt };
}

export function reviewPilotConnectors(dynatrace, serviceNow) {
  assert.ok(dynatrace?.schemaVersion === 1 && typeof dynatrace.entity === 'string' && smartscapeService.test(dynatrace.entity) &&
    dynatrace.serviceVisible === true && ['observed', 'unknown'].includes(dynatrace.traceCoverage),
  'Supply the Dynatrace ingress preflight result');
  assert.ok(serviceNow?.schemaVersion === 1 && typeof serviceNow.entryCiId === 'string' && sysId.test(serviceNow.entryCiId) &&
    typeof serviceNow.ownershipReady === 'boolean' && Array.isArray(serviceNow.links),
  'Supply the ServiceNow CI preflight result');
  const captures = Object.fromEntries(Object.entries({ dynatrace, serviceNow })
    .filter(([, report]) => Object.hasOwn(report, 'capture')).map(([provider, report]) => [provider, preflightCapture(report)]));
  if (captures.dynatrace) {
    const { startedAt, completedAt } = captures.dynatrace;
    assert.ok(isUtcTimestamp(dynatrace.windowEnd) && startedAt <= dynatrace.windowEnd && dynatrace.windowEnd <= completedAt,
      'Dynatrace trace query must end within the connector capture');
  }
  const entryEntity = serviceCorrelation(serviceNow.entryEntity);
  const ingressEntity = serviceCorrelation(dynatrace.entity);
  let ingressCorrelation = 'unknown';
  if (entryEntity !== undefined) {
    assert.ok(typeof entryEntity === 'string' && smartscapeService.test(entryEntity) &&
      ['matched', 'ambiguous', 'mismatch', 'unknown'].includes(serviceNow.entryCorrelation), 'Invalid ServiceNow ingress correlation');
    ingressCorrelation = entryEntity === ingressEntity ? serviceNow.entryCorrelation : 'mismatch';
  }
  let ciOwnership;
  if (Object.hasOwn(serviceNow, 'cis')) {
    assert.ok(Array.isArray(serviceNow.cis) && serviceNow.cis.length > 0 && serviceNow.cis.length <= 200,
      'Supply one ownership record per scoped ServiceNow CI');
    ciOwnership = serviceNow.cis.map(row => {
      requireShape(row, ['id', 'visible', 'ownerId', 'supportGroupId']);
      assert.match(row.id, sysId);
      assert.equal(typeof row.visible, 'boolean');
      for (const id of [row.ownerId, row.supportGroupId]) {
        if (id !== null) assert.ok(row.visible && typeof id === 'string' && sysId.test(id), 'Invalid ServiceNow CI owner or support reference');
      }
      return { id: row.id.toLowerCase(), visible: row.visible, ownerId: row.ownerId?.toLowerCase() ?? null,
        supportGroupId: row.supportGroupId?.toLowerCase() ?? null };
    });
    assert.equal(ciOwnership[0].id, serviceNow.entryCiId.toLowerCase(), 'List the entry CI first in the ServiceNow ownership records');
    assert.equal(new Set(ciOwnership.map(row => row.id)).size, ciOwnership.length, 'Duplicate ServiceNow CI ownership record');
    assert.equal(serviceNow.ownershipReady, ciOwnership.every(row => row.visible && row.ownerId && row.supportGroupId),
      'ServiceNow ownership status differs from the listed CIs');
  }
  const relationshipChecks = serviceNow.links.map(link => {
    requireShape(link, ['from', 'to', 'typeId', 'status']);
    assert.ok([link.from, link.to, link.typeId].every(id => typeof id === 'string' && sysId.test(id)) &&
      ['observed', 'missing', 'unknown'].includes(link.status), 'Invalid ServiceNow relationship check');
    return { from: link.from.toLowerCase(), to: link.to.toLowerCase(), typeId: link.typeId.toLowerCase(), status: link.status };
  });
  const linksNeedingReview = serviceNow.links.filter(link => link.status !== 'observed');
  const connectorOriginSha256 = connectorOriginDigests(dynatrace.origin, serviceNow.origin);
  return {
    ingressEntity, entryCiId: serviceNow.entryCiId, ingressCorrelation, ownershipReady: serviceNow.ownershipReady,
    ...(ciOwnership && { ciOwnership }),
    traceCoverage: dynatrace.traceCoverage,
    relationshipChecks,
    linksNeedingReview,
    preflightSha256: { dynatrace: hash(dynatrace), serviceNow: hash(serviceNow) },
    ...(connectorOriginSha256 && { connectorOriginSha256 }),
    ...(Object.keys(captures).length && { captures }),
  };
}

export function verifyPilotConnectorEntry(review, ingress, evidenceClass) {
  assert.equal(ingress.from.ci?.id?.toLowerCase(), review.entryCiId.toLowerCase(),
    'Connector preflights do not describe the enrolled entry CI');
  const service = serviceCorrelation(ingress.to.id);
  const smartscapeIngressVerified = smartscapeService.test(service) && service === review.ingressEntity;
  if (evidenceClass === 'live-customer' || smartscapeService.test(service)) {
    assert.ok(smartscapeIngressVerified, 'Connector preflights do not describe the enrolled Smartscape ingress');
  }
  return { entryCiVerified: true, smartscapeIngressVerified };
}

export async function fetchDiscovery(config, { fetcher = fetch, env = process.env } = {}) {
  const { dynatrace, serviceNow } = config;
  const [dynatraceCredential, serviceNowCredential] = await discoverySteps([
    ['dynatrace-authentication', () => connectorToken(dynatrace, fetcher, env, discoveryScopes(dynatrace))],
    ['servicenow-authentication', () => connectorToken(serviceNow, fetcher, env)],
  ]);
  const readCmdb = () => fetchCmdb(serviceNow, fetcher, serviceNowCredential);
  let scopedCmdb;
  let resolvedEntry;
  let { topologyQuery, traceQuery } = dynatrace;
  if (config.consoleSetup) {
    const [entry] = config.entries;
    let entity = entry.entity;
    if (!entity) {
      [scopedCmdb] = await discoverySteps([['servicenow-cmdb', readCmdb]]);
      entity = scopedCmdb.cmdb.find(ci => ci.id === serviceNow.ciIds[0])?.externalId;
    }
    if (!/^SERVICE-[A-Za-z0-9-]{1,100}$/.test(entity ?? '')) {
      const error = new assert.AssertionError({ message: 'Set the Dynatrace service ID because the first ServiceNow CI has no compatible correlation ID' });
      throw new DiscoveryStepError([{ stage: 'workflow-entry', error }]);
    }
    resolvedEntry = { ...entry, entity };
    topologyQuery ||= 'smartscapeEdges "*" | filter type == "calls" and source_type == "SERVICE" and target_type == "SERVICE"' +
      ' | fields from = toString(source_id), to = toString(target_id)';
    traceQuery ||= 'fetch spans, from: -30m | filter trace.id in [fetch spans, from: -30m' +
      ' | filter toString(dt.smartscape.service) == ' + JSON.stringify(entity) + ' | fields trace.id]' +
      ' | fields trace = toString(trace.id), span = toString(span.id), parent = toString(span.parent_id),' +
      ' entity = toString(dt.smartscape.service), name = dt.service.name, route = http.route, at = toString(start_time) | limit 10000';
  }
  const syntheticQuery = dynatrace.syntheticQuery || (resolvedEntry && dynatrace.discoverSynthetic
    ? 'smartscapeEdges monitors | filter source_type == "HTTP_MONITOR" and target_type == "SERVICE"' +
      ' and toString(target_id) == ' + JSON.stringify(resolvedEntry.entity) +
      ' | filter getNodeField(source_id, "enabled") == true and getNodeField(source_id, "deleted") == false' +
      ' | fields id = toString(source_id), entity = toString(target_id), name = getNodeName(source_id),' +
      ' enabled = getNodeField(source_id, "enabled") | dedup id | sort id asc | limit 251'
    : '');
  const [topology, traces, cmdb, syntheticRows] = await discoverySteps([
    ['dynatrace-topology', () => queryGrail(dynatrace, topologyQuery, dynatraceCredential, fetcher)],
    ['dynatrace-traces', () => queryGrail(dynatrace, traceQuery, dynatraceCredential, fetcher).then(spans => ({
      spans, ...(!spans.length && { traceCoverage: { status: 'unknown', reason: 'empty' } }),
    }), error => ({ spans: [], traceCoverage: { status: 'unknown', reason: traceQueryFailure(error) } }))],
    ['servicenow-cmdb', () => scopedCmdb ?? readCmdb()],
    ['dynatrace-synthetics', () => syntheticQuery ? queryGrail(dynatrace, syntheticQuery, dynatraceCredential, fetcher) : []],
  ]);
  const automatic = Boolean(syntheticQuery && !dynatrace.syntheticQuery);
  const synthetics = automatic ? syntheticRows.filter(row => row.enabled === true &&
    /^HTTP_MONITOR-[A-Fa-f0-9]{16}$/.test(row.id ?? '') && row.entity === resolvedEntry.entity)
    .map(({ id, name, entity }) => ({ id, name, entity, automatic: true })) : syntheticRows;
  return { topology, ...traces, ...cmdb, synthetics, ...(resolvedEntry && { resolvedEntry }) };
}

export function discoverWorkflows(config, { topology, spans, cmdb, relationships, synthetics = [], traceCoverage }, previous) {
  const connectorOriginSha256 = connectorOriginDigests(config.dynatrace?.origin, config.serviceNow?.origin);
  const traceScope = hash({ origin: config.dynatrace?.origin ?? null, query: config.dynatrace?.traceQuery ?? null,
    entries: config.entries.map(({ id, entity, route, discoverRoutes }) => ({ id, entity, route: route ?? null, discoverRoutes: Boolean(discoverRoutes) })) });
  const history = traceCoverage && previous?.traceScope === traceScope ? previous.workflows : [];
  const historyById = new Map(history.map(workflow => [workflow.id, workflow]));
  const cis = new Map(cmdb.map(ci => [ci.id, ci]));
  const byCorrelation = new Map();
  for (const ci of cmdb) {
    if (!ci.externalId) continue;
    const correlation = serviceCorrelation(ci.externalId);
    const matches = byCorrelation.get(correlation) ?? [];
    matches.push(ci);
    byCorrelation.set(correlation, matches);
  }
  const ciToEntity = new Map();
  const entityToCi = new Map();
  const unmatched = [];
  const servicesById = new Map();
  function service(id, name) {
    if (!servicesById.has(id)) {
      const bound = config.bindings?.[id];
      const mapped = Object.hasOwn(config.bindings ?? {}, id) ? [cis.get(bound)].filter(Boolean) :
        byCorrelation.get(serviceCorrelation(id)) ?? [];
      const ci = mapped.length === 1 ? mapped[0] : null;
      servicesById.set(id, { id, name: text(name) || ci?.name || id, ci });
      if (ci) {
        entityToCi.set(id, ci.id);
        if (!ciToEntity.has(ci.id)) ciToEntity.set(ci.id, new Set());
        ciToEntity.get(ci.id).add(id);
      }
      if (!ci?.support || !ci?.owner) unmatched.push({ id, name: text(name) || id,
        reason: mapped.length > 1 ? 'ambiguous-ci' : ci ? 'missing-owner-or-support' : 'unmatched-ci' });
    }
    return servicesById.get(id);
  }

  const valid = id => typeof id === 'string' && /^[A-Za-z0-9:_./-]{1,180}$/.test(id);
  const traces = new Map();
  for (const row of spans) {
    if (![row.trace, row.span].every(valid)) continue;
    if (!traces.has(row.trace)) traces.set(row.trace, new Map());
    traces.get(row.trace).set(row.span, row);
    if (valid(row.entity)) service(row.entity, row.name);
  }
  for (const row of topology) {
    if (valid(row.from)) service(row.from, row.fromName);
    if (valid(row.to)) service(row.to, row.toName);
  }

  const entries = config.entries.flatMap(entry => {
    if (!entry.discoverRoutes || entry.route) return [entry];
    const routes = new Set(spans.filter(row => row.entity === entry.entity && typeof row.route === 'string' &&
      row.route.startsWith('/') && row.route.length <= 180).map(row => row.route));
    for (const workflow of history) {
      if (workflow.discoveredRoute?.entry === entry.id) routes.add(workflow.discoveredRoute.route);
    }
    assert.ok(routes.size <= 100, 'Too many discovered entry routes; narrow the Dynatrace query scope');
    return routes.size ? [...routes].sort().map(route => ({ ...entry, route, id: entry.id.slice(0, 44) + '-' + hash(route).slice(0, 12),
      name: entry.name + ' ' + route, discoveredRoute: { entry: entry.id, route } })) : [entry];
  });
  const seedEntities = new Set(config.entries.map(entry => entry.entity));
  const monitors = new Set();
  for (const monitor of synthetics) {
    if (!valid(monitor.id) || !seedEntities.has(monitor.entity) || monitor.enabled === false || monitors.has(monitor.id)) continue;
    monitors.add(monitor.id);
    entries.push({ id: 'synthetic-' + hash(monitor.id).slice(0, 24), entity: monitor.entity,
      name: text(monitor.name) || monitor.id, route: text(monitor.route), synthetic: monitor.id,
      automaticSynthetic: monitor.automatic === true });
  }
  assert.ok(entries.length <= 250, 'Workflow discovery is too broad; narrow the scope');
  const workflows = [];
  const key = (from, to) => hash({ from, to });
  for (const entry of entries) {
    assert.match(entry.id, identifier);
    assert.ok(valid(entry.entity), 'Invalid Dynatrace entry entity');
    const root = service(entry.entity, entry.name);
    const edges = new Map();
    function edge(from, to, source, timestamp) {
      if (from === to) return;
      const id = key(from, to);
      const prior = edges.get(id) ?? { id, from, to, sources: [], lastSeen: null };
      if (!prior.sources.includes(source)) prior.sources.push(source);
      const observed = Date.parse(timestamp);
      if (Number.isFinite(observed)) {
        const time = new Date(observed).toISOString();
        if (!prior.lastSeen || time > prior.lastSeen) prior.lastSeen = time;
      }
      edges.set(id, prior);
      return prior;
    }

    // A Smartscape monitor-to-service association does not identify the monitor's request spans.
    for (const trace of entry.automaticSynthetic ? [] : traces.values()) {
      const byParent = new Map();
      for (const span of trace.values()) {
        if (!byParent.has(span.parent)) byParent.set(span.parent, []);
        byParent.get(span.parent).push(span);
      }
      const roots = [...trace.values()].filter(row => row.entity === entry.entity && (!entry.route || row.route === entry.route));
      const pending = roots.map(row => [row, entry.entity]);
      const seen = new Set();
      for (let i = 0; i < pending.length; i++) {
        const [row, upstream] = pending[i];
        if (seen.has(row.span)) continue;
        seen.add(row.span);
        const current = valid(row.entity) ? row.entity : upstream;
        edge(upstream, current, 'trace', row.at);
        for (const child of byParent.get(row.span) ?? []) pending.push([child, current]);
      }
    }
    const reachable = new Set([root.id, ...[...edges.values()].flatMap(item => [item.from, item.to])]);
    const topologyEdges = new Map();
    for (const row of topology) {
      if (!valid(row.from) || !valid(row.to)) continue;
      if (!topologyEdges.has(row.from)) topologyEdges.set(row.from, []);
      topologyEdges.get(row.from).push(row.to);
    }
    // Service topology can span workflows, so keep these links distinct from trace-backed links.
    const queue = [...reachable];
    for (let cursor = 0; cursor < queue.length; cursor++) {
      const from = queue[cursor];
      for (const to of topologyEdges.get(from) ?? []) {
        edge(from, to, 'topology');
        if (reachable.has(to)) continue;
        reachable.add(to);
        queue.push(to);
      }
      assert.ok(queue.length <= 500, 'Workflow topology exceeds the discovery limit; narrow the scope');
    }
    const declared = new Map();
    for (const relationship of relationships) {
      if (!declared.has(relationship.from)) declared.set(relationship.from, []);
      declared.get(relationship.from).push(relationship);
    }
    for (let cursor = 0; cursor < queue.length; cursor++) {
      const from = queue[cursor];
      const ci = entityToCi.get(from) ?? servicesById.get(from)?.ci?.id;
      for (const row of declared.get(ci) ?? []) {
        const actual = ciToEntity.get(row.to);
        const dest = actual?.size === 1 ? [...actual][0] : 'cmdb:' + row.to;
        if (dest.startsWith('cmdb:') && !servicesById.has(dest)) {
          servicesById.set(dest, { id: dest, name: cis.get(row.to).name, ci: cis.get(row.to) });
        }
        const dependency = edge(from, dest, 'cmdb');
        if (dependency && row.typeId) {
          const relationshipSha256 = hash({ from: row.from, to: row.to, typeId: row.typeId });
          const fingerprints = dependency.cmdbRelationshipSha256 ??= [];
          if (!fingerprints.includes(relationshipSha256)) fingerprints.push(relationshipSha256);
        }
        if (reachable.has(dest)) continue;
        reachable.add(dest);
        queue.push(dest);
      }
      assert.ok(queue.length <= 500, 'Workflow dependencies exceed the discovery limit; narrow the scope');
    }
    for (const prior of historyById.get(entry.id)?.edges ?? []) {
      if (!prior.sources.includes('trace') && !prior.sources.includes('trace-history')) continue;
      service(prior.from.id, prior.from.name);
      service(prior.to.id, prior.to.name);
      edge(prior.from.id, prior.to.id, 'trace-history', prior.lastSeen);
    }
    // Ingress is required even for a single-service workflow.
    const ingress = 'entry:' + entry.id;
    servicesById.set(ingress, { id: ingress, name: entry.name, ci: root.ci });
    edge(ingress, root.id, entry.synthetic ? 'synthetic' : 'configured-entry');
    assert.ok(edges.size <= 2000, 'Workflow contains too many links; narrow the discovery scope');
    workflows.push({ id: entry.id, name: entry.name, entry: root, ...(entry.synthetic && { synthetic: entry.synthetic }),
      ...(entry.discoveredRoute && { discoveredRoute: entry.discoveredRoute }), edges: [...edges.values()].map(item =>
      ({ ...item, from: servicesById.get(item.from), to: servicesById.get(item.to) })) });
  }
  const enrolledEntities = new Set(workflows.flatMap(workflow => [workflow.entry.id,
    ...workflow.edges.flatMap(edge => [edge.from.id, edge.to.id])]));
  return { workflows, traceScope, ...(traceCoverage && { traceCoverage }), ...(connectorOriginSha256 && { connectorOriginSha256 }),
    unmatched: unmatched.filter(item => enrolledEntities.has(item.id)),
    services: [...servicesById.values()].filter(item => enrolledEntities.has(item.id)), ciRecords: cmdb,
    ciOptions: cmdb.map(ci => ({ id: ci.id, name: ci.name })) };
}
