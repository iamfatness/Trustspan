import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { appendFileSync, closeSync, openSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import project from '../package.json' with { type: 'json' };
import { createEnterpriseDemo } from './enterprise-operator-demo.mjs';

const thresholdMs = 60_000;

export function scoreOperatorTrial(elapsedMs, firstTime, { workflow, owner, nextAction }) {
  return firstTime === true && workflow === true && owner === true && nextAction === true &&
    Number.isInteger(elapsedMs) && elapsedMs >= 0 && elapsedMs < thresholdMs;
}

export async function timeOperatorTrial(finish, limitMs = thresholdMs) {
  const started = performance.now();
  const deadline = AbortSignal.timeout(limitMs);
  try {
    await finish(deadline);
  } catch (error) {
    if (error.name !== 'AbortError' || !deadline.aborted) throw error;
  }
  const measuredMs = Math.floor(performance.now() - started);
  const timedOut = deadline.aborted || measuredMs >= limitMs;
  return { elapsedMs: timedOut ? Math.max(measuredMs, limitMs) : measuredMs,
    endedBy: timedOut ? 'time-limit' : 'answers-complete' };
}

async function main() {
  const { values } = parseArgs({ options: { output: { type: 'string' }, practice: { type: 'boolean' } } });
  assert.ok(values.output, 'Usage: node fixtures/enterprise-operator-trial.mjs --output operator-trials.ndjson [--practice]');

  const output = openSync(values.output, 'a', 0o600);
  const input = createInterface({ input: process.stdin, output: process.stdout });
  const closed = new AbortController();
  input.once('close', () => closed.abort());
  async function ask(prompt, deadline) {
    process.stdout.write(prompt + '\n');
    const signal = deadline ? AbortSignal.any([closed.signal, deadline]) : closed.signal;
    try {
      return (await input.question('', { signal })).trim();
    } catch (error) {
      if (closed.signal.aborted) throw new Error('The facilitator closed the terminal before the walkthrough finished');
      throw error;
    }
  }
  async function confirm(prompt) {
    for (;;) {
      const answer = (await ask(prompt + ' [y/n]')).toLowerCase();
      if (answer === 'y' || answer === 'n') return answer === 'y';
      process.stdout.write('Enter y or n.\n');
    }
  }

  let demo;
  try {
    const firstTime = !values.practice && await confirm('Has the participant never seen this demo or the answer key?');
    if (values.practice) process.stdout.write('Practice session.\n');
    demo = await createEnterpriseDemo();
    const { url, token } = await demo.reset();
    process.stdout.write('Open ' + url + '\nConnect with the operator token ' + token + '\n');
    process.stdout.write('Read this prompt to the participant.\n' +
      'A shopper reports being unable to complete a purchase. Use the incident inbox to identify the affected workflow, ' +
      'the team to contact, and the next safe action. Say all three aloud.\n');
    await ask('Press Enter the moment the participant can see the incident list.');
    const { elapsedMs, endedBy } = await timeOperatorTrial(signal =>
      ask('Press Enter when the participant finishes answering.', signal));
    if (endedBy === 'time-limit') process.stdout.write('The minute has elapsed. Score only answers given before the deadline.\n');
    process.stdout.write('Facilitator answer key follows.\n');
    const identified = {
      workflow: await confirm('Did they identify Customer checkout?'),
      owner: await confirm('Did they identify Payments support?'),
      nextAction: await confirm('Did they say to verify the credential denial with the support group and prepare an approved replacement?'),
    };
    const facilitatorNotes = await ask('What slowed the participant down? Enter a brief note or leave blank.');
    const record = { schemaVersion: 2, scenario: 'enterprise-operator-trial', trialId: randomUUID(), packageVersion: project.version,
      recordedAt: new Date().toISOString(), firstTime, elapsedMs, thresholdMs, endedBy, identified, facilitatorNotes,
      meetsAcceptance: scoreOperatorTrial(elapsedMs, firstTime, identified) };
    appendFileSync(output, JSON.stringify(record) + '\n');
    process.stdout.write('Recorded ' + elapsedMs + ' ms. ' +
      (record.meetsAcceptance ? 'Meets the trial criteria.' : firstTime ? 'Trial criteria remain unmet.' : 'Practice session recorded.') +
      '\nTrial ID ' + record.trialId + '\n');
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
