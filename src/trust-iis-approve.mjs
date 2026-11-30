import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { seal } from './operator-evidence.mjs';
import { iisDeploymentApproval } from './trust-iis-deployment.mjs';

try {
  const [file, key, ...extra] = process.argv.slice(2);
  assert.ok(file && key && !extra.length, 'Usage: node src/trust-iis-approve.mjs iis-proposal.json approver-key.pem');
  const proposal = JSON.parse(readFileSync(file, 'utf8'));
  process.stdout.write(JSON.stringify(seal(iisDeploymentApproval(proposal, new Date().toISOString()), readFileSync(key))) + '\n');
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
