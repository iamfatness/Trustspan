import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { seal } from './operator-evidence.mjs';
import { adcsApproval } from './trust-adcs-actions.mjs';

try {
  const [file, key, ...extra] = process.argv.slice(2);
  assert.ok(file && key && !extra.length, 'Usage: node src/trust-adcs-approve.mjs adcs-proposal.json approver-key.pem');
  const proposal = JSON.parse(readFileSync(file, 'utf8'));
  process.stdout.write(JSON.stringify(seal(adcsApproval(proposal, new Date().toISOString()), readFileSync(key))) + '\n');
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
