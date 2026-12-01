import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import project from '../../package.json' with { type: 'json' };
import { scoreOperatorTrial, timeOperatorTrial } from '../../fixtures/enterprise-operator-trial.mjs';

const identified = { workflow: true, owner: true, nextAction: true };
assert.equal(scoreOperatorTrial(59_999, true, identified), true);
assert.equal(scoreOperatorTrial(60_000, true, identified), false);
assert.equal(scoreOperatorTrial(-1, true, identified), false);
assert.equal(scoreOperatorTrial(1, false, identified), false);
const cutoff = await timeOperatorTrial(signal => delay(5_000, undefined, { signal }), 10);
assert.equal(cutoff.endedBy, 'time-limit');
assert.ok(cutoff.elapsedMs >= 10);
await assert.rejects(timeOperatorTrial(() => Promise.reject(new Error('terminal closed'))), /terminal closed/);

const directory = mkdtempSync(join(tmpdir(), 'trustspan-trial-practice-'));
const output = join(directory, 'practice.ndjson');
const command = fileURLToPath(new URL('../../fixtures/enterprise-operator-trial.mjs', import.meta.url));
const checkDeadline = process.argv.includes('--deadline');
const child = spawn(process.execPath, [command, '--output', output, '--practice'], { windowsHide: true });
const closed = once(child, 'close');
let prompts = '';
let errors = '';
child.stdout.on('data', chunk => { prompts += chunk; });
child.stderr.on('data', chunk => { errors += chunk; });

async function waitFor(input, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (!prompts.includes(input) && child.exitCode === null && child.signalCode === null && Date.now() < deadline) {
    await delay(25);
  }
  assert.ok(prompts.includes(input), 'Missing facilitator prompt ' + input + '. ' + errors);
}

async function answer(prompt, response) {
  await waitFor(prompt);
  child.stdin.write(response + '\n');
}

try {
  await waitFor('Practice session.');
  await waitFor('Press Enter the moment');
  assert.doesNotMatch(prompts, /answer key follows|customer checkout|payments support/i);
  await answer('Press Enter the moment', '');
  await waitFor('Press Enter when the participant finishes');
  assert.doesNotMatch(prompts, /answer key follows|customer checkout|payments support/i);
  if (checkDeadline) await waitFor('The minute has elapsed.', 65_000);
  else await answer('Press Enter when the participant finishes', '');
  await answer('Did they identify Customer checkout', 'y');
  await answer('Did they identify Payments support', 'y');
  await answer('Did they say to verify the credential', 'y');
  await answer('What slowed the participant down', 'Paused when reading the recovery checklist.');
  await answer('Replay the recovery now', 'y');
  await answer('3 verified recoveries', '');
  assert.deepEqual(await closed, [0, null], errors);
  const receipt = JSON.parse(readFileSync(output, 'utf8'));
  assert.equal(receipt.schemaVersion, 2);
  assert.equal(receipt.scenario, 'enterprise-operator-trial');
  assert.equal(receipt.packageVersion, project.version);
  assert.deepEqual(receipt.identified, identified);
  assert.equal(receipt.thresholdMs, 60_000);
  assert.equal(receipt.endedBy, checkDeadline ? 'time-limit' : 'answers-complete');
  assert.equal(receipt.facilitatorNotes, 'Paused when reading the recovery checklist.');
  assert.ok(Number.isInteger(receipt.elapsedMs) && receipt.elapsedMs >= 0);
  if (checkDeadline) assert.ok(receipt.elapsedMs >= receipt.thresholdMs);
  assert.equal(receipt.firstTime, false);
  assert.equal(receipt.meetsAcceptance, false);
  assert.doesNotMatch(JSON.stringify(receipt), /https?:|token/i);
  console.log('Verified the packaged facilitator practice, ' +
    (checkDeadline ? 'automatic one-minute cutoff, ' : '') + 'assessment record, and three signed recoveries.');
} finally {
  if (child.exitCode === null && child.signalCode === null) child.kill();
  await closed;
  rmSync(directory, { recursive: true, force: true });
}
