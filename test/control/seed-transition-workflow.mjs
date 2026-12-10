// Run in the disposable coordinator pod to discover its synthetic checkout workflow.
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { verificationScope } from './src/release-journal.mjs';
import { hash } from './src/release-state.mjs';
import { TrustOperations } from './src/trust-operations.mjs';

const { verification, coordinatorKeyPath } = JSON.parse(readFileSync('/etc/trustspan/config/config.json', 'utf8')).targets[0];
const scope = { ...verificationScope(verification), privateKey: readFileSync(coordinatorKeyPath, 'utf8') };
const target = scope.selected.targetId;
const database = new DatabaseSync('/var/lib/trustspan/release.sqlite');
try {
  database.exec('PRAGMA busy_timeout=5000');
  const trust = new TrustOperations(database, new Map([[target, scope]]));
  const workflow = 'checkout-transition';
  const owner = { id: 'checkout-support', name: 'Checkout support' };
  const entry = { id: 'SERVICE-checkout-transition', name: 'Checkout gateway', ci: { id: workflow, owner, support: owner } };
  const from = { id: 'entry:' + workflow, name: 'Checkout client' };
  const path = hash({ from: from.id, to: entry.id });
  trust.discover(target, { workflows: [{ id: workflow, name: 'Checkout transition', entry,
    edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] }], services: [entry], unmatched: [] });
  console.log(JSON.stringify({ workflow, path }));
} finally {
  database.close();
}
