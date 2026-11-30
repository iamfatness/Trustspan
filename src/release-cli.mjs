import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { approvalFor, readJson, rsaRetirementProfile, seal, validateObservation } from './operator-evidence.mjs';
import { inventoryStatement } from './release-inventory.mjs';
import { holdStatement } from './release-policy-hold.mjs';
import { replay, verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { approvalRequest, gitCommit, proposalDigest, releaseId, requireShape, sha256, validateApproval } from './release-state.mjs';
import assert from 'node:assert/strict';

const [command, ...args] = process.argv.slice(2);
try {
  const { values: options } = parseArgs({ args,
    options: Object.fromEntries(['config', 'bundle', 'request', 'key', 'out', 'source-commit', 'report'].map(key => [key, { type: 'string' }])) });
  const scope = verificationScope(readJson(options.config));
  let result;
  if (command === 'sign-hold') {
    result = { hold: seal(holdStatement(readJson(options.request), scope), readFileSync(options.key)) };
  } else if (command === 'sign-inventory') {
    result = seal(inventoryStatement(readJson(options.report), scope.selected), readFileSync(options.key));
  } else if (command === 'verify') {
    result = verifyReleaseExport(readJson(options.bundle), scope);
  } else if (command === 'check') {
    const bundle = readJson(options.bundle);
    result = verifyReleaseExport(bundle, scope);
    const source = options['source-commit'];
    assert.match(source, gitCommit, 'Specify the proposed source commit');
    const { state } = replay(bundle.events, scope);
    assert.equal(state.proposal.sourceCommit, source, 'The report refers to a different source commit');
    validateObservation(state.proposal.candidate, scope.selected, scope.trust, Date.now());
    if (state.approval) validateApproval(state, state.approval, scope, Date.now());
    if (!['approved', 'report-verified'].includes(result.status)) process.exitCode = result.verdict === 'fail' ? 1 : 2;
  } else if (command === 'sign-approval') {
    const request = readJson(options.request);
    const strict = scope.selected.profile === rsaRetirementProfile;
    requireShape(request, ['releaseId', 'targetSha256', 'proposalSha256', strict ? 'proposal' : 'baseline']);
    assert.match(request.releaseId, releaseId);
    assert.match(request.proposalSha256, sha256);
    assert.equal(request.targetSha256, scope.selected.targetSha256, 'Approval request is for a different target');
    const now = Date.now();
    const key = readFileSync(options.key);
    if (strict) assert.equal(proposalDigest(request.proposal, scope), request.proposalSha256, 'Approval contents differ from the proposal');
    result = {
      ...(!strict && { baselineApproval: seal(approvalFor(request.baseline, scope.selected, scope.trust, now), key) }),
      approval: seal(approvalRequest(request, new Date(now).toISOString()), key),
    };
  } else {
    throw new Error('Choose verify, check, sign-approval, sign-inventory, or sign-hold');
  }
  const formatted = JSON.stringify(result, null, 2) + '\n';
  if (options.out) writeFileSync(options.out, formatted);
  else process.stdout.write(formatted);
} catch (error) {
  console.error(error.message.split('\n')[0]);
  process.exitCode = 2;
}
