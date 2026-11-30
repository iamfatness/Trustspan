import assert from 'node:assert/strict';

export const restoreSchema = `CREATE TABLE IF NOT EXISTS restore_guard (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  snapshot_sha TEXT NOT NULL,
  hold_id TEXT NOT NULL,
  restored_at TEXT NOT NULL,
  reconciled_at TEXT,
  evidence TEXT CHECK ((reconciled_at IS NULL) = (evidence IS NULL))
);`;

export function restoreGuard(db) {
  const guard = db.prepare('SELECT * FROM restore_guard WHERE singleton=1').get();
  return guard ?? null;
}

export function requireRestoreHold(db) {
  const guard = restoreGuard(db);
  assert.ok(guard && !guard.reconciled_at, 'No restoration is awaiting reconciliation');
  return guard;
}
