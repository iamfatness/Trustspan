import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { seal } from './operator-evidence.mjs';
import { dnsChangeApproval } from './trust-dns-actions.mjs';

try {
  const [proposal, key, ...extra] = process.argv.slice(2);
  assert.ok(proposal && key && !extra.length, 'Usage: node src/trust-dns-approve.mjs dns-proposal.json approver-key.pem');
  const request = JSON.parse(readFileSync(proposal, 'utf8'));
  process.stdout.write(JSON.stringify(seal(dnsChangeApproval(request, new Date().toISOString()), readFileSync(key))) + '\n');
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
