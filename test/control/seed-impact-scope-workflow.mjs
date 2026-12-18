import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { verificationScope } from './src/release-journal.mjs';
import { hash } from './src/release-state.mjs';
import { TrustOperations } from './src/trust-operations.mjs';

const { targets } = JSON.parse(readFileSync('/etc/trustspan/config/config.json', 'utf8'));
const scopes = new Map(targets.map(({ verification, coordinatorKeyPath }) => {
  const scope = verificationScope(verification);
  return [scope.selected.targetId, { ...scope, privateKey: readFileSync(coordinatorKeyPath, 'utf8') }];
}));
const db = new DatabaseSync('/var/lib/trustspan/release.sqlite');
try {
  db.exec('PRAGMA busy_timeout=5000');
  const trust = new TrustOperations(db, scopes);
  const workflow = 'checkout-scope';
  const from = { id: 'entry:' + workflow, name: 'Checkout client' };
  const service = 'checkout-gateway';
  const path = hash({ from: from.id, to: service });
  for (const id of scopes.keys()) {
    const owner = { id: id + '-support', name: id + ' checkout support' };
    const entry = { id: service, name: 'Checkout gateway', ci: { id: workflow, owner, support: owner } };
    trust.discover(id, { workflows: [{ id: workflow, name: 'Checkout', entry, edges: [
      { id: path, from, to: entry, sources: ['configured-entry'] },
    ] }], services: [entry], unmatched: [] });
  }
  console.log(JSON.stringify({ workflow, path }));
} finally {
  db.close();
}
