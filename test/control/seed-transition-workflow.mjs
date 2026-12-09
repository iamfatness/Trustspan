// Run in the disposable coordinator pod to enroll its synthetic checkout workflow.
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
  const workflow = 'checkout-transition';
  const owner = { id: 'checkout-support', name: 'Checkout support' };
  const entry = { id: 'SERVICE-checkout-transition', name: 'Checkout gateway', ci: { id: workflow, owner, support: owner } };
  const from = { id: 'entry:' + workflow, name: 'Checkout client' };
  const path = hash({ from: from.id, to: entry.id });
  trust.discover(target, { workflows: [{ id: workflow, name: 'Checkout transition', entry,
    edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] }], services: [entry], unmatched: [] });
  const signer = index => evidenceKeyId(createPublicKey(verification.trust.evidenceKeys[index]));
  const { version } = trust.confirm(target, workflow, 'fixture-operator', { snapshot: hash(trust.snapshot(target)),
    requiredPaths: [path], successCriterion: 'Record the checkout order', maxAgeSeconds: 120,
    vantages: { [path]: [{ id: 'storefront', signer: signer(0) }, { id: 'settlement', signer: signer(3) }] },
    outcomes: { [path]: { assertion: 'order-recorded', source: 'checkout-ledger', signer: signer(1), provenance: 'application' } } });
  const policy = hash('Installed checkout hybrid policy');
  const now = Date.now();
  trust.monitor(target, workflow, 'fixture-operator', { version, policy }, now);
  console.log(JSON.stringify({ binding: { targetSha256: scope.selected.targetSha256, workflow, version, path, policy, lane: 'live' },
    monitoringSince: new Date(now).toISOString() }));
} finally {
  database.close();
}
