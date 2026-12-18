// Run inside the disposable predecessor pod to supply its synthetic discovery snapshot.
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId } from './src/operator-evidence.mjs';
import { verificationScope } from './src/release-journal.mjs';
import { hash } from './src/release-state.mjs';
import { TrustOperations } from './src/trust-operations.mjs';

const config = JSON.parse(readFileSync('/etc/trustspan/config/config.json', 'utf8'));
const monitoringRestore = process.argv.includes('--monitoring-restore');
const enrollments = monitoringRestore ? config.targets : config.targets.slice(0, 1);
const scopes = new Map(enrollments.map(({ verification, coordinatorKeyPath }) => {
  const scope = { ...verificationScope(verification), privateKey: readFileSync(coordinatorKeyPath, 'utf8') };
  return [scope.selected.targetId, scope];
}));
const database = new DatabaseSync('/var/lib/trustspan/release.sqlite');
try {
  database.exec('PRAGMA busy_timeout=5000');
  const trust = new TrustOperations(database, scopes);
  function enroll(target, definitions) {
    const scope = scopes.get(target);
    const owner = { id: 'checkout-support', name: 'Checkout support' };
    const drafts = definitions.map(({ id, name }) => {
      const entry = { id: 'SERVICE-' + id, name: name + ' gateway', ci: { id, owner, support: owner } };
      const from = { id: 'entry:' + id, name: name + ' client' };
      const path = hash({ from: from.id, to: entry.id });
      return { id, name, entry, edges: [{ id: path, from, to: entry, sources: ['configured-entry'] }] };
    });
    trust.discover(target, { workflows: drafts, services: drafts.map(draft => draft.entry), unmatched: [] });
    return Object.fromEntries(drafts.map(({ id, edges: [edge] }) => {
      const checkout = id === 'checkout';
      const outcome = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application',
        signer: evidenceKeyId(createPublicKey(scope.verification.trust.evidenceKeys[1])) };
      const workflow = trust.confirm(target, id, 'fixture-operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [edge.id],
        successCriterion: checkout ? 'Checkout order recorded' : 'Standby HTTPS hold response observed', maxAgeSeconds: 900,
        ...(checkout && { outcomes: { [edge.id]: outcome } }) });
      const policy = hash(checkout ? 'checkout upgrade policy' : 'standby HTTPS canary policy');
      trust.monitor(target, id, 'fixture-operator', { version: workflow.version, policy });
      return [id, { targetSha256: scope.selected.targetSha256, workflow: id, version: workflow.version, path: edge.id, policy, lane: 'live' }];
    }));
  }
  const first = enroll(enrollments[0].verification.manifest.targetId, [{ id: 'checkout', name: 'Checkout' },
    ...(monitoringRestore ? [{ id: 'restore-canary', name: 'Restore canary' }] : [])]);
  if (monitoringRestore) {
    const [primary, peer] = scopes.keys();
    const second = enroll(peer, [{ id: 'restore-canary', name: 'Restore canary' }]);
    console.log(JSON.stringify({ checkout: first.checkout, canaries: { [primary]: first['restore-canary'], [peer]: second['restore-canary'] } }));
  } else console.log(JSON.stringify(first.checkout));
} finally {
  database.close();
}
