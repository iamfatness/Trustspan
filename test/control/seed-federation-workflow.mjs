// Load the paths used by the disposable coordinator drills.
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
  const manualPin = process.env.TRUSTSPAN_MANUAL_PIN_DRILL === '1';
  const webhook = process.env.TRUSTSPAN_WEBHOOK_DRILL === '1';
  const delegated = process.env.TRUSTSPAN_DELEGATED_DRILL === '1';
  const ssh = process.env.TRUSTSPAN_SSH_DRILL === '1';
  const [workflow, name, service, gateway] = manualPin ? ['manual-pin-checkout', 'Manual pin checkout', 'pin-gateway', 'Checkout gateway'] :
    webhook ? ['partner-webhook', 'Signed webhook checkout', 'webhook-gateway', 'Webhook gateway'] :
    delegated ? ['delegated-checkout', 'Delegated checkout', 'delegated-gateway', 'Delegated checkout gateway'] :
    ssh ? ['ssh-algorithm-checkout', 'SSH automation checkout', 'automation-gateway', 'SSH automation gateway'] :
    ['federated-checkout', 'Federated checkout', 'federation-gateway', 'Federation gateway'];
  const owner = { id: 'checkout-support', name: 'Checkout support' };
  const entry = { id: service, name: gateway, ci: { id: workflow, owner, support: owner } };
  const ingress = { id: 'entry:' + workflow, name: 'Checkout client', ci: entry.ci };
  const controlOwner = { id: 'control-support', name: 'Control support' };
  const control = { id: 'control-ledger', name: 'Control ledger',
    ...((delegated || ssh) && { ci: { id: 'control-ledger', owner: controlOwner, support: controlOwner } }) };
  const edge = (from, to, source) => ({ id: hash({ from: from.id, to: to.id }), from, to, sources: [source] });
  const affected = edge(ingress, entry, 'configured-entry');
  const unaffected = edge(entry, control, 'manual');
  trust.discover(target, { workflows: [{ id: workflow, name, entry,
    edges: manualPin || webhook ? [affected] : [affected, unaffected] }], services: [entry], unmatched: [] });
  console.log(JSON.stringify({ workflow, affected: affected.id, ...(!manualPin && !webhook && { control: unaffected.id }) }));
} finally {
  database.close();
}
