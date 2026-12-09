// Run in the disposable coordinator pod to load the two paths for the drill.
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
  const workflow = 'federated-checkout';
  const owner = { id: 'checkout-support', name: 'Checkout support' };
  const entry = { id: 'federation-gateway', name: 'Federation gateway', ci: { id: workflow, owner, support: owner } };
  const ingress = { id: 'entry:' + workflow, name: 'Checkout client', ci: entry.ci };
  const control = { id: 'control-ledger', name: 'Control ledger' };
  const edge = (from, to, source) => ({ id: hash({ from: from.id, to: to.id }), from, to, sources: [source] });
  const affected = edge(ingress, entry, 'configured-entry');
  const unaffected = edge(entry, control, 'manual');
  trust.discover(target, { workflows: [{ id: workflow, name: 'Federated checkout', entry,
    edges: [affected, unaffected] }], services: [entry], unmatched: [] });
  console.log(JSON.stringify({ workflow, affected: affected.id, control: unaffected.id }));
} finally {
  database.close();
}
