import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { requireShape } from './release-state.mjs';

export function validateCoordinatorBuild(build) {
  requireShape(build, ['version', 'sourceRevision']);
  assert.match(build.version, /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/, 'Invalid coordinator package version');
  assert.match(build.sourceRevision, /^[a-f0-9]{40}$/, 'Invalid coordinator source revision');
  return build;
}

export function assertCoordinatorBuildContinuity(evidence, baseline, label) {
  assert.ok(evidence, label + ' is missing from the signed evidence');
  assert.deepEqual(evidence.coordinatorBuild, baseline.coordinatorBuild, label + ' differs from the signed baseline coordinator build');
}

export function readCoordinatorBuild() {
  const source = new URL('../SOURCE_COMMIT', import.meta.url);
  if (!existsSync(source)) return undefined;
  const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  return validateCoordinatorBuild({ version, sourceRevision: readFileSync(source, 'utf8').trim() });
}
