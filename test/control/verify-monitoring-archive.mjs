import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { verifyMonitoringRestoreRecovery, verifyMonitoringRestoreRecoverySnapshot, verifyMonitoringRestoreSet } from '../../src/release-restore.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

function openFixture(fixture) {
  const scopes = new Map(fixture.verification.map(config => [config.manifest.targetId, verificationScope(config)]));
  assert.deepEqual([...scopes.keys()].sort(), ['external', 'internal']);
  assert.equal(fixture.verification.length, scopes.size);
  const external = scopes.get('external');
  const { payload } = openSignedEnvelope(fixture.evidence, 'monitoring-archive-fixture', [external.coordinator]);
  return { scopes, external, payload };
}

export function verifyMonitoringArchive(fixture, expectedSource) {
  const { scopes, external, payload } = openFixture(fixture);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.evidenceClass, 'fixture');
  assert.match(payload.sourceRevision, /^[a-f0-9]{40}$/);
  if (expectedSource !== undefined) assert.equal(payload.sourceRevision, expectedSource);
  assert.ok(Number.isSafeInteger(payload.snapshot.bytes) && payload.snapshot.bytes > 0);

  const restoration = verifyMonitoringRestoreSet(payload.reports, scopes);
  assert.equal(payload.snapshot.sha256, restoration.snapshotSha256);
  const { payload: incident } = openSignedEnvelope(payload.incident, 'trust-incident', [external.coordinator]);
  assert.equal(incident.workflow, restoration.targets.find(item => item.target === 'external').workflow);
  assert.equal(verifyTrustExport(payload.incident, 'trust-incident', external).recoveryVerified, true);
  assert.ok(incident.events[0].at < restoration.restoredAt);
  assert.ok(incident.events.at(-1).at > restoration.reconciledAt);
  assert.equal(incident.events.at(-1).open, false);
  const recovery = payload.incidentBeforeRestore && verifyMonitoringRestoreRecovery(
    payload.reports.find(item => item.target === 'external').report, payload.incidentBeforeRestore, payload.incident, external);
  return { evidenceClass: payload.evidenceClass, sourceRevision: payload.sourceRevision, snapshotSha256: payload.snapshot.sha256,
    targets: restoration.targets.map(item => item.target), reconciliationMs: restoration.reconciliationMs, recoveryVerified: true,
    ...(recovery && { incidentContinuityVerified: true, recoveryMs: recovery.recoveryMs,
      signedApplicationOutcomes: recovery.signedApplicationOutcomes }) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const { positionals: [report, source, ...extra], values } = parseArgs({ allowPositionals: true, options: {
    'require-incident-continuity': { type: 'boolean' }, snapshot: { type: 'string' },
  } });
  assert.ok(report && !extra.length,
    'Usage: node test/control/verify-monitoring-archive.mjs evidence.json [source-commit] [--require-incident-continuity] [--snapshot FILE]');
  const fixture = JSON.parse(readFileSync(report, 'utf8'));
  const result = verifyMonitoringArchive(fixture, source);
  if (values['require-incident-continuity'] || values.snapshot) {
    assert.ok(result.incidentContinuityVerified && result.signedApplicationOutcomes > 0,
      'Missing signed incident continuity and recovered application outcome');
  }
  if (values.snapshot) {
    const { external, payload } = openFixture(fixture);
    const report = payload.reports.find(item => item.target === 'external').report;
    const recovery = await verifyMonitoringRestoreRecoverySnapshot(report, payload.incidentBeforeRestore, payload.incident,
      external, values.snapshot, undefined, payload.snapshot.capture);
    const { snapshotVerified, snapshotBytes, archivedIncidentEvents, archivedIncidentActions, backupCapture } = recovery;
    Object.assign(result, { snapshotVerified, snapshotBytes, archivedIncidentEvents, archivedIncidentActions,
      ...(backupCapture && { backupCapture }) });
  }
  console.log(JSON.stringify(result));
}
