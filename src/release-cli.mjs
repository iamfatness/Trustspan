import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { approvalFor, readJson, seal } from './operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { approvalRequest, releaseId, requireShape, sha256 } from './release-state.mjs';
import assert from 'node:assert/strict';

const [command, ...args] = process.argv.slice(2);
try {
  const { values: options } = parseArgs({ args,
    options: Object.fromEntries(['config', 'bundle', 'request', 'key', 'out'].map(key => [key, { type: 'string' }])) });
  const scope = verificationScope(readJson(options.config));
  let result;
  if (command === 'verify') {
    result = verifyReleaseExport(readJson(options.bundle), scope);
  } else if (command === 'sign-approval') {
    const request = readJson(options.request);
    requireShape(request, ['releaseId', 'targetSha256', 'proposalSha256', 'baseline']);
    assert.match(request.releaseId, releaseId);
    assert.match(request.proposalSha256, sha256);
    assert.equal(request.targetSha256, scope.selected.targetSha256, 'Approval request is for a different target');
    const now = Date.now();
    const key = readFileSync(options.key);
    result = {
      baselineApproval: seal(approvalFor(request.baseline, scope.selected, scope.trust, now), key),
      approval: seal(approvalRequest(request, new Date(now).toISOString()), key),
    };
  } else {
    throw new Error('Choose verify or sign-approval');
  }
  const formatted = JSON.stringify(result, null, 2) + '\n';
  if (options.out) writeFileSync(options.out, formatted);
  else process.stdout.write(formatted);
} catch (error) {
  console.error(error.message.split('\n')[0]);
  process.exitCode = 2;
}
