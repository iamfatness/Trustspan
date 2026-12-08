// Run inside the disposable predecessor pod to supply its synthetic discovery snapshot.
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId } from './src/operator-evidence.mjs';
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
  const id = 'checkout';
  const owner = { id: 'checkout-support', name: 'Checkout support' };
  const entry = { id: 'SERVICE-checkout', name: 'Checkout gateway', ci: { id: 'checkout', owner, support: owner } };
  const from = { id: 'entry:checkout', name: 'Checkout client' };
  const path = hash({ from: from.id, to: entry.id });
  trust.discover(target, { workflows: [{ id, name: 'Checkout', entry,
    edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] }], services: [entry], unmatched: [] });
  const outcome = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application',
    signer: evidenceKeyId(createPublicKey(verification.trust.evidenceKeys[1])) };
  const workflow = trust.confirm(target, id, 'fixture-operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path],
    successCriterion: 'Checkout order recorded', maxAgeSeconds: 900, outcomes: { [path]: outcome } });
  const policy = hash('checkout upgrade policy');
  trust.monitor(target, id, 'fixture-operator', { version: workflow.version, policy });
  console.log(JSON.stringify({ targetSha256: scope.selected.targetSha256, workflow: id, version: workflow.version, path, policy, lane: 'live' }));
} finally {
  database.close();
}
