export const scenarios = [
  { id: 'checkout', title: 'Checkout trust break', workflow: 'Checkout', owner: 'Payments support',
    environment: 'Production', status: 'Open incident', tone: 'blocked',
    impact: 'Customers cannot authorize payment after a revoked credential and DNS mismatch.',
    href: '/demo/', type: 'Incident' },
  { id: 'certificate', title: 'Expiring edge certificate', workflow: 'Customer portal', owner: 'Edge platform',
    environment: 'Production', status: 'Change needed', tone: 'pending',
    impact: 'The current ingress certificate expires soon. Customers can still sign in.',
    href: '#certificate', type: 'Change',
    firstAction: 'Rehearse the replacement against the portal hostname and full certificate chain before requesting approval.',
    investigation: [
      ['Customer path', 'Customer browser → portal TLS ingress → identity provider → account home.'],
      ['Certificate inventory', 'Illustrative record CERT-0187 tracks the certificate for portal.example. It expires in 48 hours, while customer sign-in still works.'],
      ['ServiceNow ownership', 'Illustrative CMDB record CI-PORTAL-021 assigns portal ingress to Edge platform. Change CHG004294 requires independent approval before rollout.'],
      ['What proves the change', 'East and West both see the replacement certificate, accept its chain, and complete customer sign-in.'],
    ],
    steps: [
      ['Rehearse replacement', 'The candidate certificate matches the portal hostname and presents the complete chain.'],
      ['Record independent approval', 'The staged replacement and verification plan have been approved in the simulation.'],
      ['Apply staged certificate', 'The new certificate is served by the portal gateway. Client checks are still required.'],
      ['Verify customer sign-in', 'Both client locations accepted the replacement and completed customer sign-in.'],
    ],
    checks: [
      ['Candidate hostname and chain', 1], ['Independent approval', 2],
      ['Replacement at ingress', 3], ['Signed sign-in at East and West', 4],
    ] },
  { id: 'partner', title: 'Partner signing key rejected', workflow: 'Partner order intake', owner: 'Partner integrations',
    environment: 'Production', status: 'Open incident', tone: 'blocked',
    impact: 'The order verifier rejects the retired signing key. New partner orders are waiting.',
    href: '#partner', type: 'Incident',
    firstAction: 'Acknowledge the incident so the team that owns order intake can review the rejected signature and confirm the approved successor key.',
    investigation: [
      ['Order path', 'Partner sends POST /partner/orders → intake gateway → Orders verifier → order acknowledgment.'],
      ['Dynatrace observation', 'Illustrative trace TR-ORD-042 reaches the verifier over healthy HTTPS. The verifier rejects the order signature because the retired key is still in use.'],
      ['ServiceNow ownership', 'Illustrative CMDB record CI-ORD-042 routes the case to Partner integrations.'],
      ['What proves recovery', 'An order signed by the successor is accepted and acknowledged. A control check confirms the retired key is rejected.'],
    ],
    steps: [
      ['Acknowledge incident', 'Partner integrations is reviewing the rejected order signature.'],
      ['Load approved key', 'The verifier loaded the approved successor. An HTTPS success alone does not verify order intake.'],
      ['Verify order and retired key', 'The order was accepted and acknowledged with the successor. The retired key was rejected.'],
    ],
    checks: [
      ['Owner acknowledged the incident', 1], ['Approved key loaded by verifier', 2],
      ['Signed order accepted and acknowledged', 3], ['Retired signing key rejected', 3],
    ] },
  { id: 'cirg', title: 'CIRG lattice advisory', workflow: 'Checkout and document signing', owner: 'Payments support',
    environment: 'Staging', status: 'Monitoring', tone: 'pending',
    impact: 'Review observed ML-KEM and ML-DSA use and confirm replacement readiness.',
    href: '/demo/cirg/', type: 'Advisory' },
];

export const assets = [
  ['checkout.example', 'DNS zone', 'Production', 'Payments support', 'checkout', 'DNS answer mismatch'],
  ['Checkout payment credential', 'Signing key', 'Production', 'Payments support', 'checkout', 'Credential rejected'],
  ['Checkout ingress TLS', 'Certificate', 'Production', 'Payments support', 'checkout', 'Trust broken'],
  ['portal.example', 'DNS zone', 'Production', 'Edge platform', null, 'Verified'],
  ['Customer portal ingress', 'Certificate', 'Production', 'Edge platform', 'certificate', 'Expires soon'],
  ['Portal test gateway', 'Certificate', 'Staging', 'Edge platform', null, 'Verified'],
  ['Partner order signer', 'Signing key', 'Production', 'Partner integrations', 'partner', 'Retired key in use'],
  ['Partner intake gateway', 'Certificate', 'Production', 'Partner integrations', null, 'Verified'],
  ['Orders verifier', 'Kubernetes workload', 'Production', 'Partner integrations', 'partner', 'Verification blocked'],
  ['Checkout API', 'Kubernetes workload', 'Production', 'Payments support', 'checkout', 'Workflow impacted'],
  ['Portal authentication', 'Kubernetes workload', 'Production', 'Edge platform', null, 'Verified'],
  ['Checkout validation', 'Kubernetes workload', 'Staging', 'Payments support', 'cirg', 'Review recommended'],
  ['Document signing CA', 'Certificate', 'Staging', 'Payments support', 'cirg', 'Declared dependency'],
  ['payments-test.example', 'DNS zone', 'Staging', 'Payments support', null, 'Verified'],
  ['Settlement worker', 'Kubernetes workload', 'Production', 'Payments support', null, 'Verified'],
  ['Account recovery signer', 'Signing key', 'Staging', 'Identity operations', null, 'Verified'],
  ['corporate.example', 'DNS zone', 'Production', 'Directory operations', null, 'Verified'],
  ['Directory gateway TLS', 'Certificate', 'Production', 'Directory operations', null, 'Verified'],
].map(([name, kind, environment, owner, scenario, finding]) => ({ name, kind, environment, owner, scenario, finding }));

const storageKey = 'trustspan-public-demo-v1';
let transient = {};
export function demoState() {
  try { return JSON.parse(localStorage.getItem(storageKey) || '{}') ?? {}; } catch { return transient; }
}
export function setProgress(id, step) {
  transient = { ...demoState(), [id]: step };
  try { localStorage.setItem(storageKey, JSON.stringify(transient)); } catch { /* Browser storage may be unavailable. */ }
}
export function resetWorkspace() {
  transient = {};
  try { localStorage.removeItem(storageKey); } catch { /* Browser storage may be unavailable. */ }
}
export function scenarioStatus(scenario, state) {
  const step = state[scenario.id] ?? 0;
  const finalStep = scenario.id === 'checkout' ? 5 : scenario.steps?.length;
  if (finalStep && step === finalStep) return { status: scenario.type === 'Change' ? 'Change verified' : 'Recovery verified', tone: 'verified' };
  if (scenario.id === 'cirg' && step) return { status: 'Reviewed / Monitor', tone: 'pending' };
  if (step) return { status: 'Response in progress', tone: 'pending' };
  return { status: scenario.status, tone: scenario.tone };
}
