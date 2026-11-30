import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { seal } from './operator-evidence.mjs';
import { managedKeyApproval } from './trust-managed-key-actions.mjs';

try {
  const [proposal, key, ...extra] = process.argv.slice(2);
  assert.ok(proposal && key && !extra.length, 'Usage: node src/trust-key-approve.mjs key-proposal.json approver-key.pem');
  const request = JSON.parse(readFileSync(proposal, 'utf8'));
  process.stdout.write(JSON.stringify(seal(managedKeyApproval(request, new Date().toISOString()), readFileSync(key))) + '\n');
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
