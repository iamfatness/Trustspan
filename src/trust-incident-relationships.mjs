import { hash, sha256 } from './release-state.mjs';

const decisive = new Set(['revoked', 'expired', 'retired-credential']);

export function incidentSignals(findings) {
  const signals = new Map();
  for (const finding of findings) {
    if (finding.status === 'unverified') continue;
    if (sha256.test(finding.identitySha256 ?? '')) {
      const identity = finding.identitySha256;
      signals.set('tls:' + identity, { asset: identity, kind: 'tls-peer', cause: null });
    }
    for (const { status, decision } of finding.decisions ?? []) {
      if (status !== 'denied' || decision?.purpose !== 'operation') continue;
      const { credentialSha256: asset, issuerSha256: issuer, profile, reason } = decision;
      const cause = issuer && decisive.has(reason) ? hash({ asset, issuer, profile, reason }) : null;
      const signal = { asset, kind: profile, cause, ...(cause && { reason }) };
      signals.set(cause ?? profile + ':' + asset, signal);
    }
  }
  return [...signals.values()];
}

export class TrustIncidentRelationships {
  constructor(db) {
    this.db = db;
    // Older releases accumulated signals for the lifetime of an incident. Rebuild the derived index from evaluated checks.
    db.exec('CREATE TABLE IF NOT EXISTS trust_incident_current_signals (scope TEXT NOT NULL, incident TEXT NOT NULL,' +
      ' workflow TEXT NOT NULL, asset TEXT NOT NULL, cause TEXT NOT NULL, kind TEXT NOT NULL, reason TEXT,' +
      ' PRIMARY KEY(scope,incident,kind,asset,cause));' +
      'CREATE INDEX IF NOT EXISTS trust_incident_current_signals_asset ON trust_incident_current_signals(scope, kind, asset);');
    this.removeObsolete = db.prepare(`
      DELETE FROM trust_incident_current_signals AS old WHERE scope=? AND incident=? AND NOT EXISTS (
        SELECT 1 FROM json_each(?) AS incoming
        WHERE json_extract(incoming.value,'$.kind')=old.kind AND json_extract(incoming.value,'$.asset')=old.asset
          AND coalesce(json_extract(incoming.value,'$.cause'),'')=old.cause
      )
    `);
    this.insert = db.prepare('INSERT OR IGNORE INTO trust_incident_current_signals VALUES (?,?,?,?,?,?,?)');
  }

  replace(scope, incident, signals) {
    this.removeObsolete.run(scope, incident.id, JSON.stringify(signals));
    for (const signal of signals) {
      this.insert.run(scope, incident.id, incident.workflow, signal.asset, signal.cause ?? '', signal.kind, signal.reason ?? null);
    }
  }

  related(scope, incident) {
    if (!this.db.prepare('SELECT 1 FROM trust_incident_current_signals WHERE scope=? AND incident=? LIMIT 1').get(scope, incident)) {
      return { matches: [], more: false };
    }
    const rows = this.db.prepare(`
      WITH links AS (
        SELECT s.incident, s.workflow, s.kind, s.reason, s.cause,
          MAX(origin.cause <> '' AND s.cause = origin.cause) AS confirmed
        FROM trust_incident_current_signals origin
        JOIN trust_incident_current_signals s ON s.scope=origin.scope AND s.kind=origin.kind AND s.asset=origin.asset
        WHERE origin.scope=? AND origin.incident=? AND s.incident<>origin.incident AND s.workflow<>origin.workflow
        GROUP BY s.incident, s.workflow, s.kind, s.reason, s.cause
      ), ranked AS (
        SELECT links.*, ROW_NUMBER() OVER (PARTITION BY incident ORDER BY confirmed DESC, cause, kind) AS rank
        FROM links
      )
      SELECT ranked.*, json_extract(i.document,'$.name') AS name, json_extract(i.document,'$.at') AS at
      FROM ranked JOIN trust_incidents i ON i.scope=? AND i.workflow=ranked.workflow AND json_extract(i.document,'$.id')=ranked.incident
      WHERE rank=1 AND json_extract(i.document,'$.open')=1 ORDER BY ranked.confirmed DESC, at DESC, ranked.workflow LIMIT 51
    `).all(scope, incident, scope);
    const matches = rows.slice(0, 50).map(row => ({ incident: row.incident, workflow: row.workflow, name: row.name,
      kind: row.kind, confidence: row.confirmed ? 'confirmed' : 'suspected',
      ...(row.confirmed && { cause: row.cause, reason: row.reason }) }));
    return { matches, more: rows.length > 50 };
  }
}
