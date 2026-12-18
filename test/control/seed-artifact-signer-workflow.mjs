// Seed the synthetic workflow's discovery record in the disposable Helm installation.
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { hash } from './src/release-state.mjs';
import { verificationScope } from './src/release-journal.mjs';
import { TrustOperations } from './src/trust-operations.mjs';

const { verification, coordinatorKeyPath } = JSON.parse(readFileSync('/etc/trustspan/config/config.json', 'utf8')).targets[0];
const scope = { ...verificationScope(verification), privateKey: readFileSync(coordinatorKeyPath, 'utf8') };
const target = scope.selected.targetId;
const workflow = 'artifact-checkout';
const owner = { id: 'artifact-checkout-support', name: 'Artifact checkout support' };
const from = { id: 'entry:' + workflow, name: 'Checkout client' };
const entry = { id: 'artifact-checkout-api', name: 'Checkout application', ci: { id: workflow, owner, support: owner } };
const path = hash({ from: from.id, to: entry.id });
const database = new DatabaseSync('/var/lib/trustspan/release.sqlite');
try {
  database.exec('PRAGMA busy_timeout=5000');
  const trust = new TrustOperations(database, new Map([[target, scope]]));
  trust.discover(target, { workflows: [{ id: workflow, name: 'Artifact checkout', entry,
    edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] }], services: [entry], unmatched: [] });
  console.log(JSON.stringify({ workflow, path }));
} finally {
  database.close();
}
