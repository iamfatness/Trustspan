import assert from 'node:assert/strict';
import { hash, sha256 } from './release-state.mjs';
import { checkApplication, readArgoApplication } from './release-argo.mjs';

const pageSize = 25;
const exportLimit = 25_000;
const selectionLimit = 1000;
const maximumWorkloads = 500;
const workloadMaxAge = 300_000;
const namespacedWorkloads = new Set(['apps/Deployment', 'apps/StatefulSet', 'apps/DaemonSet', 'batch/Job', 'batch/CronJob']);
const syncStates = new Set(['Synced', 'OutOfSync', 'Unknown']);
const healthStates = new Set(['Healthy', 'Progressing', 'Degraded', 'Suspended', 'Missing', 'Unknown']);
const dnsName = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export class EstateWorkloads {
  #due;
  #running = false;

  constructor(db, targets, read = readArgoApplication) {
    this.db = db;
    this.read = read;
    this.#due = new Map([...targets.values()].filter(target => target.argo).map(target => [target, 0]));
    db.exec('CREATE TABLE IF NOT EXISTS trust_estate_workloads (scope TEXT NOT NULL,binding TEXT NOT NULL,' +
      ' observed_at INTEGER NOT NULL,partial INTEGER NOT NULL,failed INTEGER NOT NULL,document TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,binding));');
  }

  async tick(now = Date.now()) {
    if (this.#running) return;
    const due = [];
    for (const [target, after] of this.#due) {
      if (after <= now) due.push(target);
      if (due.length === 4) break;
    }
    if (!due.length) return;
    this.#running = true;
    try {
      for (const target of due) {
        this.#due.delete(target);
        this.#due.set(target, now + 60_000);
      }
      const results = await Promise.allSettled(due.map(target => this.#refresh(target, now)));
      for (const result of results) if (result.status === 'rejected') throw result.reason;
    } finally {
      this.#running = false;
    }
  }

  async #refresh({ selected, deploymentBinding, argo }, now) {
    const key = [selected.targetSha256, deploymentBinding];
    const markFailed = () => this.db.prepare('UPDATE trust_estate_workloads SET failed=1 WHERE scope=? AND binding=?').run(...key);
    let app;
    try {
      app = await this.read(argo);
    } catch {
      return markFailed();
    }
    try {
      checkApplication(app, argo);
    } catch {
      return this.db.prepare('DELETE FROM trust_estate_workloads WHERE scope=? AND binding=?').run(...key);
    }
    const observed = Date.parse(app.status?.reconciledAt);
    if (!Array.isArray(app.status?.resources) || !Number.isFinite(observed) || observed > now + 15_000) return markFailed();
    const workloads = new Map();
    let partial = false;
    for (const resource of app.status.resources) {
      if (resource?.namespace !== argo.destinationNamespace || !namespacedWorkloads.has(resource.group + '/' + resource.kind)) continue;
      if (typeof resource.name !== 'string' || !dnsName.test(resource.name)) {
        partial = true;
        continue;
      }
      const reference = resource.kind + '/' + resource.namespace + '/' + resource.name;
      if (workloads.has(reference)) continue;
      if (workloads.size === maximumWorkloads) {
        partial = true;
        break;
      }
      workloads.set(reference, { reference, name: resource.name, kind: resource.kind,
        sync: syncStates.has(resource.status) ? resource.status : 'Unknown',
        health: healthStates.has(resource.health?.status) ? resource.health.status : 'Unknown' });
    }
    this.db.prepare('INSERT INTO trust_estate_workloads VALUES (?,?,?,?,0,?) ON CONFLICT(scope,binding) DO UPDATE SET' +
      ' observed_at=excluded.observed_at,partial=excluded.partial,failed=0,document=excluded.document')
      .run(...key, observed, Number(partial), JSON.stringify([...workloads.values()]));
  }
}

function estateRows(db, authorized, { target, kind, coverage, search }, now, limit, offset) {
  assert.ok(target === '' || authorized.some(row => row.target === target), 'Choose an accessible target');
  assert.ok(['', 'domain', 'certificate', 'windows', 'kubernetes'].includes(kind), 'Choose an inventory type');
  assert.ok(['', 'current', 'stale', 'partial', 'unverified', 'enrolled'].includes(coverage), 'Choose a coverage state');
  assert.ok(typeof search === 'string' && search.length <= 253 && Number.isSafeInteger(offset) && offset >= 0,
    'Invalid inventory filters or page');
  const scopes = JSON.stringify(authorized.filter(row => !target || row.target === target));
  const term = search.trim().toLowerCase();
  return db.prepare(`
    WITH allowed AS (
      SELECT json_extract(value,'$.target') AS target, json_extract(value,'$.scope') AS scope,
        json_extract(value,'$.kubernetes') AS kubernetes
      FROM json_each(?)
    ), dns_sources AS (
      SELECT a.target,s.scope,s.id,s.revision,s.config,json_extract(s.config,'$.zones') AS zones FROM allowed a
      JOIN trust_dns_sources s ON s.scope=a.scope
      UNION ALL
      SELECT a.target,s.scope,s.id,s.revision,s.config,w.zones FROM allowed a
      JOIN trust_dns_sources s ON s.scope=a.scope
      JOIN trust_windows_dns_receipts w ON w.scope=s.scope AND w.source=s.id AND w.revision=s.revision
    ), directory_scopes AS MATERIALIZED (
      SELECT a.target,s.scope,s.id,json_extract(s.document,'$.domain') AS domain,
        i.observed_at AS observed,
        CASE WHEN unixepoch(i.observed_at,'subsec') + json_extract(s.document,'$.maxAgeSeconds') < ? / 1000.0
          THEN 'stale' ELSE i.state END AS coverage
      FROM allowed a
      JOIN trust_windows_fleet s ON s.scope=a.scope
      JOIN trust_windows_directory_indexed i ON i.scope=s.scope AND i.id=s.id AND i.revision=json_extract(s.document,'$.revision')
      WHERE ? IN ('','windows')
    ), assets AS (
      SELECT ds.target AS target, 'domain' AS kind, ds.id AS source,
        coalesce(json_extract(ds.config,'$.kind'),'cloudflare') AS provider,
        json_extract(zone.value,'$.id') AS reference, json_extract(zone.value,'$.name') AS name,
        coalesce(json_extract(zone.value,'$.visibility'),'public') AS details,
        NULL AS fingerprint, json_extract(r.document,'$.observedAt') AS observed,
        CASE WHEN r.document IS NULL THEN 'unverified'
          WHEN r.error IS NOT NULL OR julianday(?) - julianday(json_extract(r.document,'$.observedAt'))
            >= json_extract(ds.config,'$.intervalMinutes')/720.0 THEN 'stale'
          WHEN json_extract(r.document,'$.partial') THEN 'partial' ELSE 'current' END AS coverage
      FROM dns_sources ds JOIN json_each(ds.zones) AS zone
      LEFT JOIN trust_dns_snapshots r ON r.scope=ds.scope AND r.source=ds.id AND
        r.zone=json_extract(zone.value,'$.id') AND r.revision=ds.revision
      UNION ALL
      SELECT a.target, 'certificate', s.id, json_extract(s.config,'$.kind'),
        json_extract(cert.value,'$.externalId'), json_extract(cert.value,'$.subject'), json_extract(cert.value,'$.names'),
        json_extract(cert.value,'$.fingerprint'), json_extract(r.document,'$.observedAt'),
        CASE WHEN r.document IS NULL THEN 'unverified'
          WHEN r.error IS NOT NULL OR julianday(?) - julianday(json_extract(r.document,'$.observedAt'))
            >= json_extract(s.config,'$.intervalMinutes')/720.0 THEN 'stale'
          WHEN json_extract(r.document,'$.complete') THEN 'current' ELSE 'partial' END
      FROM allowed a JOIN trust_issuers s ON s.scope=a.scope
      JOIN trust_issuer_snapshots r ON r.scope=s.scope AND r.id=s.id AND r.revision=s.revision
      JOIN json_each(r.document,'$.certificates') AS cert
      UNION ALL
      SELECT d.target,'windows',d.id,'Active Directory',h.host,h.host,d.domain,NULL,d.observed,d.coverage
      FROM directory_scopes d CROSS JOIN trust_windows_directory_hosts h ON h.scope=d.scope AND h.source=d.id
      WHERE instr(h.host,?)>0 OR instr(d.target,?)>0 OR instr(d.id,?)>0 OR instr(d.domain,?)>0
      UNION ALL
      SELECT a.target,'kubernetes',json_extract(a.kubernetes,'$.application'),'argo-cd',
        json_extract(workload.value,'$.reference'),json_extract(workload.value,'$.name'),
        json_extract(workload.value,'$.kind') || ' · ' || json_extract(a.kubernetes,'$.namespace') ||
          ' · ' || json_extract(workload.value,'$.sync') || ' · ' || json_extract(workload.value,'$.health'),
        NULL,strftime('%Y-%m-%dT%H:%M:%fZ', inventory.observed_at/1000.0,'unixepoch'),
        CASE WHEN inventory.failed OR inventory.observed_at < ? THEN 'stale'
          WHEN inventory.partial THEN 'partial' ELSE 'current' END
      FROM allowed a JOIN trust_estate_workloads inventory ON inventory.scope=a.scope
        AND inventory.binding=json_extract(a.kubernetes,'$.binding')
      JOIN json_each(inventory.document) AS workload
      WHERE ? IN ('','kubernetes')
      UNION ALL
      SELECT a.target,'kubernetes','coordinator','argo-cd',json_extract(a.kubernetes,'$.application'),
        json_extract(a.kubernetes,'$.application'),json_extract(a.kubernetes,'$.namespace'),
        NULL,NULL,'enrolled' FROM allowed a WHERE a.kubernetes IS NOT NULL
    )
    SELECT * FROM assets WHERE (?='' OR kind=?) AND (?='' OR coverage=?) AND
      (kind='windows' OR instr(lower(coalesce(name,'') || ' ' || coalesce(details,'') || ' ' || coalesce(fingerprint,'') ||
        ' ' || target || ' ' || source || ' ' || coalesce(reference,'')),?)>0)
    ${limit === -1 ? '' : 'ORDER BY kind, lower(name), target, source, reference, fingerprint'} LIMIT ? OFFSET ?
  `).iterate(scopes, now, kind, new Date(now).toISOString(), new Date(now).toISOString(), term, term, term, term,
    now - workloadMaxAge, kind, kind, kind, coverage, coverage, term, limit, offset);
}

function asset(row) {
  return { ...row, id: hash([row.target, row.kind, row.source, row.reference, row.fingerprint]) };
}

export function searchEstate(db, authorized, { offset, ...filters }, now = Date.now()) {
  const rows = [...estateRows(db, authorized, filters, now, pageSize + 1, offset)];
  return { offset, next: rows.length > pageSize ? offset + pageSize : null, results: rows.slice(0, pageSize).map(asset) };
}

export function exportEstate(db, authorized, filters, now = Date.now()) {
  const rows = [...estateRows(db, authorized, filters, now, exportLimit + 1, 0)];
  assert.ok(rows.length <= exportLimit, 'More than 25,000 assets match. Narrow the export by target or asset type.');
  return { exportedAt: new Date(now).toISOString(), filters, count: rows.length, assets: rows.map(asset) };
}

export function exportEstateSelection(db, authorized, ids, now = Date.now()) {
  assert.ok(Array.isArray(ids) && ids.length > 0 && ids.length <= selectionLimit &&
    ids.every(id => typeof id === 'string' && sha256.test(id)) && new Set(ids).size === ids.length,
  'Choose 1 to 1,000 distinct inventory assets');
  const selected = new Map(ids.map(id => [id, null]));
  const filters = { target: '', kind: '', coverage: '', search: '' };
  let missing = selected.size;
  for (const row of estateRows(db, authorized, filters, now, -1, 0)) {
    const item = asset(row);
    if (!selected.has(item.id) || selected.get(item.id)) continue;
    selected.set(item.id, item);
    if (--missing === 0) break;
  }
  assert.equal(missing, 0, 'A selected asset is no longer available. Clear the selection and search again.');
  return { exportedAt: new Date(now).toISOString(), count: selected.size, assets: [...selected.values()] };
}
