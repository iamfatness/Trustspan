import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { backup, DatabaseSync } from 'node:sqlite';
import { closeSync, copyFileSync, createReadStream, fsyncSync, linkSync, lstatSync, mkdtempSync, openSync, rmSync, rmdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope, readJson, seal } from './operator-evidence.mjs';
import { loadConfig } from './release-config.mjs';
import { verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { finished, hash, requireShape, sha256 } from './release-state.mjs';
import { restoreSchema } from './restore-guard.mjs';
import { recoverInterruptedNotificationAttempts } from './trust-notification-status.mjs';

export async function fileDigest(path) {
  const hash = createHash('sha256');
  for await (const bytes of createReadStream(path)) hash.update(bytes);
  return hash.digest('hex');
}

export async function verifySnapshot(path, expected, { immutable = false } = {}) {
  assert.match(expected, /^[a-f0-9]{64}$/, 'Expected the independently recorded backup SHA-256');
  assert.equal(await fileDigest(path), expected, 'Snapshot digest differs from the recorded backup');
  const source = immutable ? pathToFileURL(path) : path;
  if (immutable) source.searchParams.set('immutable', '1');
  const db = new DatabaseSync(source, { readOnly: true });
  try {
    assert.deepEqual(db.prepare('PRAGMA integrity_check').all().map(row => row.integrity_check), ['ok'], 'Invalid SQLite snapshot');
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [], 'Invalid snapshot references');
    const releases = db.prepare('SELECT id, status, active, verification, checkpoint FROM releases ORDER BY id');
    const events = db.prepare('SELECT document FROM events WHERE release_id=? ORDER BY sequence');
    let count = 0;
    let active = 0;
    for (const row of releases.iterate()) {
      const scope = verificationScope(JSON.parse(row.verification));
      const bundle = { schemaVersion: 1, checkpoint: JSON.parse(row.checkpoint),
        events: events.all(row.id).map(event => JSON.parse(event.document)) };
      const result = verifyReleaseExport(bundle, scope);
      assert.equal(result.releaseId, row.id, 'Snapshot release ID differs from the signed history');
      assert.equal(result.status, row.status, 'Snapshot release status differs from the signed history');
      assert.equal(row.active, finished.has(row.status) ? 0 : 1, 'Snapshot release has an invalid active flag');
      count++;
      active += row.active;
    }
    return { schemaVersion: 1, sha256: expected, bytes: statSync(path).size, releases: count, activeReleases: active };
  } finally {
    db.close();
  }
}

async function publishDatabase(output, prepare, verifyExisting) {
  const destination = resolve(output);
  const temporary = mkdtempSync(join(dirname(destination), '.trustspan-snapshot-'));
  try {
    const file = join(temporary, 'release.sqlite');
    const handle = openSync(file, 'wx', 0o600);
    closeSync(handle);
    const summary = await prepare(file);
    const verified = openSync(file, 'r+');
    try {
      fsyncSync(verified);
    } finally {
      closeSync(verified);
    }
    try {
      linkSync(file, destination);
    } catch (error) {
      if (error.code !== 'EEXIST' || !verifyExisting) throw error;
      return await verifyExisting(destination);
    }
    return summary;
  } finally {
    for (const file of ['release.sqlite', 'release.sqlite-wal', 'release.sqlite-shm', 'release.sqlite-journal']) {
      rmSync(join(temporary, file), { force: true });
    }
    rmdirSync(temporary);
  }
}

const backupCaptureKind = 'trust-backup-capture';

export function verifyBackupCapture(document, scope, now = Date.now()) {
  const { payload } = openSignedEnvelope(document, backupCaptureKind, [scope.coordinator]);
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'enrollmentSha256',
    'snapshotSha256', 'snapshotBytes', 'startedAt', 'completedAt']);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Backup capture belongs to another target');
  assert.equal(payload.enrollmentSha256, hash(scope.verification), 'Backup capture belongs to another enrollment');
  assert.match(payload.snapshotSha256, sha256);
  assert.ok(Number.isSafeInteger(payload.snapshotBytes) && payload.snapshotBytes > 0, 'Invalid captured snapshot size');
  const window = [payload.startedAt, payload.completedAt];
  assert.ok(window.every(value => Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value) &&
    payload.startedAt <= payload.completedAt && Date.parse(payload.completedAt) <= now + 5_000, 'Invalid backup capture window');
  return payload;
}

export async function snapshotDatabase(database, output, scope) {
  const source = new DatabaseSync(database, { readOnly: true });
  try {
    return await publishDatabase(output, async file => {
      const startedAt = new Date().toISOString();
      await backup(source, file);
      const summary = await verifySnapshot(file, await fileDigest(file));
      if (!scope) return summary;
      const capture = seal({ schemaVersion: 1, kind: backupCaptureKind, targetSha256: scope.selected.targetSha256,
        enrollmentSha256: hash(scope.verification), snapshotSha256: summary.sha256, snapshotBytes: summary.bytes,
        startedAt, completedAt: new Date().toISOString() }, scope.privateKey);
      verifyBackupCapture(capture, scope);
      return { ...summary, capture };
    });
  } finally {
    source.close();
  }
}

export async function archiveSnapshot(snapshot, expected, directory) {
  assert.match(expected, /^[a-f0-9]{64}$/, 'Expected the independently recorded backup SHA-256');
  const path = resolve(directory, 'snapshot-' + expected + '.sqlite');
  const verifyArchive = file => verifySnapshot(file, expected, { immutable: true });
  const verifyExisting = existing => {
    assert.ok(lstatSync(existing).isFile(), 'Expected a regular snapshot file in the archive');
    return verifyArchive(existing);
  };
  if (lstatSync(path, { throwIfNoEntry: false })) return { ...await verifyExisting(path), path };
  const summary = await publishDatabase(path, async temporary => {
    copyFileSync(snapshot, temporary);
    return verifyArchive(temporary);
  }, verifyExisting);
  return { ...summary, path };
}

export async function restoreDatabase(snapshot, expected, output) {
  return publishDatabase(output, async file => {
    copyFileSync(snapshot, file);
    const summary = await verifySnapshot(file, expected);
    const db = new DatabaseSync(file);
    const now = Date.now();
    const restoredAt = new Date(now).toISOString();
    const holdId = randomBytes(16).toString('hex');
    try {
      db.exec('BEGIN IMMEDIATE;\n' + restoreSchema);
      db.prepare(`INSERT INTO restore_guard (singleton, snapshot_sha, hold_id, restored_at) VALUES (1, ?, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET snapshot_sha=excluded.snapshot_sha, hold_id=excluded.hold_id,
          restored_at=excluded.restored_at, reconciled_at=NULL, evidence=NULL`).run(expected, holdId, restoredAt);
      recoverInterruptedNotificationAttempts(db, now);
      db.exec('COMMIT');
    } finally {
      db.close();
    }
    return { ...summary, restoredAt, holdId, status: 'reconcile-only' };
  });
}

export async function backupCLI(argv) {
  const [command, ...args] = argv;
  const { values } = parseArgs({ args, options: {
    database: { type: 'string' }, output: { type: 'string' }, snapshot: { type: 'string' }, sha256: { type: 'string' },
    directory: { type: 'string' }, config: { type: 'string' }, target: { type: 'string' },
    capture: { type: 'string' }, verification: { type: 'string' },
  } });
  if (command === 'snapshot' && values.database && values.output) {
    const { config, target } = values;
    assert.equal(config !== undefined, target !== undefined, 'Supply both --config and --target to sign the capture');
    const scope = config === undefined ? null : loadConfig(config).targets.get(target);
    assert.notEqual(scope, undefined, 'Unknown coordinator target');
    return snapshotDatabase(values.database, values.output, scope);
  }
  if (command === 'verify-capture') {
    assert.ok(values.snapshot && values.capture && values.verification,
      'Supply --snapshot, --capture and --verification to verify the signed capture');
    const capture = verifyBackupCapture(readJson(values.capture), verificationScope(readJson(values.verification)));
    const snapshot = await verifySnapshot(values.snapshot, capture.snapshotSha256, { immutable: true });
    assert.equal(snapshot.bytes, capture.snapshotBytes, 'Backup capture size differs from the verified snapshot');
    assert.equal(await fileDigest(values.snapshot), capture.snapshotSha256, 'Snapshot changed during capture verification');
    return { ...capture, snapshotVerified: true };
  }
  if (command === 'verify' && values.snapshot && values.sha256) return verifySnapshot(values.snapshot, values.sha256);
  if (command === 'archive' && values.snapshot && values.sha256 && values.directory) return archiveSnapshot(values.snapshot, values.sha256, values.directory);
  if (command === 'restore' && values.snapshot && values.sha256 && values.output) return restoreDatabase(values.snapshot, values.sha256, values.output);
  throw new Error('Choose snapshot --database FILE --output FILE, verify --snapshot FILE --sha256 DIGEST, verify-capture --snapshot FILE --capture FILE --verification FILE, archive --snapshot FILE --sha256 DIGEST --directory DIR, or restore --snapshot FILE --sha256 DIGEST --output FILE');
}
