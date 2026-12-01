import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { appendFileSync, closeSync, openSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createEnterpriseDemo } from './enterprise-operator-demo.mjs';

const thresholdMs = 60_000;

export function scoreOperatorTrial(elapsedMs, firstTime, { workflow, owner, nextAction }) {
  return firstTime && workflow && owner && nextAction && elapsedMs < thresholdMs;
}

async function main() {
  const { values } = parseArgs({ options: { output: { type: 'string' } } });
  assert.ok(values.output, 'Usage: node fixtures/enterprise-operator-trial.mjs --output operator-trials.ndjson');

  const output = openSync(values.output, 'a', 0o600);
  const input = createInterface({ input: process.stdin, output: process.stdout });
  const lines = input[Symbol.asyncIterator]();
  async function ask(prompt) {
    process.stdout.write(prompt + '\n');
    const line = await lines.next();
    assert.ok(!line.done, 'The facilitator closed the terminal before the walkthrough finished');
    return line.value.trim().toLowerCase();
  }
  async function confirm(prompt) {
    for (;;) {
      const answer = await ask(prompt + ' [y/n]');
      if (answer === 'y' || answer === 'n') return answer === 'y';
      process.stdout.write('Enter y or n.\n');
    }
  }

  let demo;
  try {
    const firstTime = await confirm('Has the participant never seen this demo or the answer key?');
    demo = await createEnterpriseDemo();
    const { url, token } = await demo.reset();
    process.stdout.write('Open ' + url + '\nConnect with the operator token ' + token + '\n');
    process.stdout.write('Read this prompt to the participant.\n' +
      'A shopper reports being unable to complete a purchase. Use the incident inbox to identify the affected workflow, ' +
      'the team to contact, and the next safe action. Say all three aloud.\n');
    await ask('Press Enter the moment the participant can see the incident list.');
    const started = performance.now();
    const timeLimit = setTimeout(() => process.stdout.write('The minute has elapsed. Press Enter to finish the attempt.\n'), thresholdMs);
    try {
      await ask('Press Enter when the participant finishes answering or the minute ends.');
    } finally {
      clearTimeout(timeLimit);
    }
    const elapsedMs = Math.floor(performance.now() - started);
    process.stdout.write('Facilitator answer key follows.\n');
    const identified = {
      workflow: await confirm('Did they identify Customer checkout?'),
      owner: await confirm('Did they identify Payments support?'),
      nextAction: await confirm('Did they say to verify the credential denial with the support group and prepare an approved replacement?'),
    };
    const record = { schemaVersion: 1, scenario: 'enterprise-operator-trial', trialId: randomUUID(),
      recordedAt: new Date().toISOString(), firstTime, elapsedMs, thresholdMs, identified,
      meetsAcceptance: scoreOperatorTrial(elapsedMs, firstTime, identified) };
    appendFileSync(output, JSON.stringify(record) + '\n');
    process.stdout.write('Recorded ' + elapsedMs + ' ms. ' +
      (record.meetsAcceptance ? 'Meets the trial criteria.' : firstTime ? 'Trial criteria remain unmet.' : 'Practice session recorded.') + '\n');
    const replay = await confirm('Replay the recovery now?');
    if (replay) {
      const result = await demo.recover();
      await ask(result.verifiedRecoveries + ' verified recoveries. Select Recovered in the inbox. Press Enter when finished.');
    }
  } finally {
    input.close();
    closeSync(output);
    await demo?.close();
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
