import assert from 'node:assert/strict';
import { hash } from './release-state.mjs';

const pageSize = 25;

export function searchEstate(db, authorized, { target, kind, coverage, search, offset }, now = Date.now()) {
  assert.ok(target === '' || authorized.some(row => row.target === target), 'Choose an accessible target');
  assert.ok(['', 'domain', 'certificate', 'windows', 'kubernetes'].includes(kind), 'Choose an inventory type');
  assert.ok(['', 'current', 'stale', 'partial', 'unverified', 'enrolled'].includes(coverage), 'Choose a coverage state');
  assert.ok(typeof search === 'string' && search.length <= 253 && Number.isSafeInteger(offset) && offset >= 0,
    'Invalid inventory filters or page');
  const scopes = JSON.stringify(authorized.filter(row => !target || row.target === target));
  const term = search.trim().toLowerCase();
  const rows = db.prepare(`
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
      SELECT a.target,'kubernetes','coordinator','argo-cd',json_extract(a.kubernetes,'$.application'),
        json_extract(a.kubernetes,'$.application'),json_extract(a.kubernetes,'$.namespace'),
        NULL,NULL,'enrolled' FROM allowed a WHERE a.kubernetes IS NOT NULL
    )
    SELECT * FROM assets WHERE (?='' OR kind=?) AND (?='' OR coverage=?) AND
      (kind='windows' OR instr(lower(coalesce(name,'') || ' ' || coalesce(details,'') || ' ' || coalesce(fingerprint,'') ||
        ' ' || target || ' ' || source || ' ' || coalesce(reference,'')),?)>0)
    ORDER BY kind, lower(name), target, source, reference, fingerprint LIMIT ? OFFSET ?
  `).all(scopes, now, kind, new Date(now).toISOString(), new Date(now).toISOString(), term, term, term, term,
    kind, kind, coverage, coverage, term, pageSize + 1, offset);
  return { offset, next: rows.length > pageSize ? offset + pageSize : null,
    results: rows.slice(0, pageSize).map(row => ({ ...row, id: hash([row.target, row.kind, row.source, row.reference, row.fingerprint]) })) };
}
