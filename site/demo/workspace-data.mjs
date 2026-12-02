const webServerScenario = (id, name) => ({ id: id + '-certificate', title: name + ' certificate rollout and rollback', workflow: 'Order lookup',
    owner: 'Edge platform', environment: 'Integration fixture', status: 'Replacement ready', tone: 'pending',
    impact: 'A fresh certificate can serve valid TLS while the application routed through it fails.',
    href: '#' + id + '-certificate', type: 'Change', evidenceLink: '/evidence/' + id + '-deployment.json',
    evidenceLabel: 'Download signed ' + name + ' integration evidence', finalStatus: 'Rollback verified',
    firstAction: 'Review the planned replacement for the enrolled ' + name + ' listener.',
    pendingStatus: { 2: 'Serving replacement · client checks pending', 3: 'Replacement verified',
      4: 'Held · order lookup failed', 5: 'Prior certificate restored · client checks pending' },
    pendingTone: { 4: 'blocked' },
    investigation: [
      ['Target', 'One ' + name + ' listener fronts the order lookup service. The private CA issues a new leaf for the exact DNS name.'],
      ['Approval', 'An independent signer approves the exact certificate bundle and binding. The host retains the prior bundle.'],
      ['Evidence source', 'This walkthrough replays an isolated test with a real ' + name + ' listener, a private test CA and two separately signed loopback probes.'],
    ],
    steps: [
      ['Review independent approval', 'The approver signed the exact predecessor and replacement. The private key stays on the host.'],
      ['Deploy the approved certificate', name + ' passes preflight, switches to the new bundle and reloads. The host observes the exact replacement leaf.'],
      ['Verify order lookup', 'Both signed client checks accept the new certificate and complete the order lookup.'],
      ['Inspect a failed follow-up rollout', 'Both clients see the next approved leaf over valid TLS, but order lookup fails. Further rollouts are held.'],
      ['Approve and restore the prior binding', 'A separate approval authorizes restoring the exact last verified bundle. The listener serves the restored leaf.'],
      ['Verify recovery', 'Both clients accept the restored certificate and successfully complete a new order lookup.'],
    ],
    checks: [
      ['Exact certificate bundle and independent approval', 1], ['Replacement leaf served by ' + name, 2],
      ['Order lookup passes on the replacement', 3], ['Failed rollout held', 4],
      ['Prior binding restored with separate approval', 5], ['Order lookup passes after rollback', 6],
    ] });

export const scenarios = [
  webServerScenario('nginx', 'NGINX'),
  webServerScenario('apache', 'Apache HTTP Server'),
  { id: 'digicert-new-order', title: 'First certificate order in CertCentral', workflow: 'New supplier portal',
    owner: 'PKI operations', environment: 'Provider-response fixture', status: 'Purchase approval needed', tone: 'pending',
    impact: 'The new portal needs a certificate. A lost order response could cause a second purchase if the request were sent again.',
    href: '#digicert-new-order', type: 'Change', evidenceLink: '/evidence/digicert-initial-order.json',
    evidenceLabel: 'Download signed CertCentral fixture evidence', finalStatus: 'Certificate issued',
    firstAction: 'Review the approved hostname, product and purchase reference.',
    pendingStatus: { 1: 'Approved · order pending', 2: 'Held · order response lost', 3: 'Order found · awaiting issuance' },
    pendingTone: { 2: 'blocked' },
    investigation: [
      ['Order scope', 'One Standard SSL order uses an existing organization and validated DNS name in the enrolled division.'],
      ['Evidence source', 'The exercise uses simulated CertCentral responses and a disposable private CA. No billable order was placed.'],
    ],
    steps: [
      ['Review independent purchase approval', 'The signer approves the CSR, exact hostname, division, product, validity and purchase reference.'],
      ['Submit the approved order', 'CertCentral creates the order, but the response is lost. Trustspan holds the request.'],
      ['Recover the original order', 'The alternative order ID identifies one matching order, still awaiting CertCentral issuance.'],
      ['Verify certificate issuance', 'The issued serial, public key and DNS name match the order. The public certificate is ready for deployment.'],
    ],
    checks: [
      ['Independent purchase approval', 1], ['Single dispatch held after response loss', 2],
      ['One original order reconciled', 3], ['Issued leaf matches the CSR', 4],
    ] },
  { id: 'vault-initial', title: 'First certificate from Vault PKI', workflow: 'New service enrollment',
    owner: 'PKI operations', environment: 'Integration fixture', status: 'CSR ready', tone: 'pending',
    impact: 'A new service needs a certificate for its DNS name before its TLS listener can be deployed.',
    href: '#vault-initial', type: 'Change', evidenceLink: '/evidence/vault-initial-issuance.json',
    evidenceLabel: 'Download signed Vault issuance evidence', finalStatus: 'Certificate issued',
    firstAction: 'Review the hostname and the CSR generated by the destination.',
    pendingStatus: { 1: 'Awaiting independent approval', 2: 'Approved · signing pending',
      3: 'Signed · serial read-back pending' },
    investigation: [
      ['Issuance scope', 'Trustspan checks the exact DNS name, Vault issuer ID, role and certificate lifetime.'],
      ['Key custody', 'The destination creates the key and submits the public CSR. The private key stays with the destination.'],
      ['Evidence source', 'The report was signed after Trustspan requested and verified a certificate from an isolated Vault 1.21.4 instance.'],
    ],
    steps: [
      ['Review the certificate request', 'The CSR has an enrolled name and a matching public key. The exact CSR digest is ready for approval.'],
      ['Record independent approval', 'A separate approver signs the request for the pinned Vault issuer and signing role.'],
      ['Submit the approved CSR', 'Vault signs the CSR and returns a serial. Trustspan reads the certificate back using the inventory credential.'],
      ['Verify the issued leaf', 'The serial, issuer, key and DNS name match. The signed issuance report is available and the public leaf is ready for deployment.'],
    ],
    checks: [
      ['CSR and exact DNS name', 1], ['Independent approval', 2], ['Vault signing response', 3], ['Serial and issued leaf verified', 4],
    ] },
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
  { id: 'digicert', title: 'DigiCert replacement and retirement', workflow: 'Supplier portal sign-in', owner: 'Supplier platform',
    environment: 'Production', status: 'Change needed', tone: 'pending',
    impact: 'The current certificate still works. The team needs to replace and retire it without interrupting supplier access.',
    href: '#digicert', type: 'Change',
    evidenceLink: '/evidence/digicert-lifecycle.json',
    firstAction: 'Compare the enrolled CertCentral order with the leaf observed by East and West clients. Prepare a CSR with a new key for the same hostname.',
    pendingStatus: { 3: 'Issued · deployment pending', 4: 'Deployed · client checks pending' },
    pendingFeedback: { 4: 'Retirement held. Verify the exact replacement and supplier sign-in in both regions.' },
    investigation: [
      ['Customer path', 'Supplier browser → regional TLS ingress → identity provider → supplier portal.'],
      ['DigiCert CertCentral', 'Division 41, order 14268. The public certificate fingerprint matches the leaf seen on supplier.example.'],
      ['Cloudflare edge', 'The zone reports an active certificate pack. East and West signed checks independently identify the certificate served to suppliers.'],
      ['ServiceNow ownership', 'CMDB record CI-SUP-041 assigns the portal to Supplier platform. Change CHG004306 covers the approved replacement and retirement sequence.'],
      ['What proves the change', 'Both regions see the issued replacement and complete sign-in. The issuer CRL names the exact retired serial, and clients reject the predecessor while the portal still works.'],
    ],
    steps: [
      ['Prepare replacement request', 'The same order and hostname are in scope. The new CSR uses a different key. An independent approver reviews the exact request.'],
      ['Record independent reissue approval', 'Trustspan approves the scoped reissue. CertCentral review is still required.'],
      ['Record CertCentral issuance', 'CertCentral request 51021 is approved. Certificate 782416 is issued on the same order and the public PEM is ready for deployment.'],
      ['Deploy approved replacement', 'The replacement is installed on both ingress targets. Collect fresh client checks before requesting retirement.'],
      ['Verify sign-in in both regions', 'East and West observe the new leaf and complete supplier sign-in. The predecessor is now eligible for independent retirement approval.'],
      ['Record independent revocation approval', 'Trustspan approves revocation of certificate 782415 only. CertCentral must review the request.'],
      ['Verify issuer revocation', 'CertCentral request 51022 is approved. The issuer-signed CRL contains serial 07:F4:21. Client recovery checks are still required.'],
      ['Verify retired leaf rejection and sign-in', 'Both regions reject the retired leaf in the control check and complete sign-in with the replacement.'],
    ],
    checks: [
      ['New CSR and enrolled order reviewed', 1], ['Independent Trustspan reissue approval', 2], ['CertCentral issuance and replacement read-back', 3],
      ['Replacement deployed in both regions', 4], ['East and West sign-in with the new leaf', 5], ['Independent exact-leaf revocation approval', 6],
      ['CertCentral approval and issuer-signed CRL for the retired leaf', 7], ['Retired leaf rejected and supplier sign-in still passes', 8],
    ] },
  { id: 'partner', title: 'Partner order awaiting acknowledgment', workflow: 'Partner order intake', owner: 'Partner integrations',
    environment: 'Staging', status: 'Open incident', tone: 'blocked',
    impact: 'The verifier initially rejected order ORD-1042. A control partner still completes orders.',
    href: '#partner', type: 'Incident',
    firstAction: 'Acknowledge the rejected order and review the route with the team that owns intake.',
    pendingStatus: { 3: 'Open · acknowledgment pending' },
    pendingFeedback: { 3: 'Recovery blocked. Intake has yet to acknowledge order ORD-1042.' },
    evidenceLink: '/evidence/partner-order-outage.json',
    investigation: [
      ['Order path', 'Partner sends POST /partner/orders → intake gateway → Orders verifier → order acknowledgment.'],
      ['Dynatrace coverage', 'Smartscape confirms the ingress. Trace sampling leaves the internal observer Unknown. The operator-reviewed partner link keeps the dependency visible.'],
      ['ServiceNow ownership', 'Illustrative CMDB record CI-ORD-042 routes the case to Partner integrations.'],
      ['What proves recovery', 'Intake signs an acknowledgment for ORD-1042 after the verifier accepts it. The control partner stays healthy throughout.'],
    ],
    steps: [
      ['Acknowledge incident', 'Partner integrations is reviewing the rejected order signature.'],
      ['Load approved key', 'The verifier loaded the approved successor. An HTTPS success alone does not verify order intake.'],
      ['Submit the pending order', 'The verifier accepted ORD-1042. The incident stays open while intake has yet to acknowledge this order.'],
      ['Verify intake acknowledgment', 'Intake acknowledged the same order, ORD-1042. The incident closed. Coverage for the internal observer is still Unknown.'],
    ],
    checks: [
      ['Owner acknowledged the incident', 1], ['Approved key loaded by verifier', 2],
      ['Verifier accepted order ORD-1042', 3], ['Intake acknowledged order ORD-1042', 4],
      ['Control partner stayed healthy', 0],
    ],
    coverageGap: 'Internal observer coverage', },
  { id: 'federation', title: 'Checkout token signed by a retired key', workflow: 'Federated checkout', owner: 'Identity operations',
    environment: 'Staging', status: 'Open incident', tone: 'blocked', type: 'Incident', href: '#federation',
    impact: 'The checkout gateway rejects a token signed with a retired issuer key and the order fails.',
    firstAction: 'Inspect the gateway’s signed decision for the failed checkout.',
    evidenceLink: '/evidence/federated-access-checkout.json',
    pendingStatus: { 2: 'Open · retirement check pending' },
    pendingFeedback: { 2: 'Recovery blocked. Verify that the gateway rejects a token signed with the retired key.' },
    investigation: [
      ['Checkout path', 'Access token issuer → checkout gateway → order acknowledgment.'],
      ['Trust decision', 'The gateway verifies the issuer, audience, signing key, lifetime, and scopes.'],
      ['What proves recovery', 'The gateway accepts the successor token, checkout completes, and a signed control check confirms the predecessor is still rejected.'],
    ],
    steps: [
      ['Inspect rejected token', 'The checkout gateway rejected the token because its signing key was retired. The order did not complete.'],
      ['Retry with successor token', 'The gateway accepted the successor token and checkout completed. The retirement check is still pending.'],
      ['Verify retired-key rejection', 'The gateway signed a rejection for the retired credential. Trustspan verified recovery.'],
    ],
    checks: [
      ['Retired issuer key linked to the failed checkout', 1],
      ['Successor token accepted and checkout completed', 2],
      ['Signed rejection of the retired issuer key', 3],
    ] },
  { id: 'delegated-agent', title: 'Order settlement after agent grant revocation', workflow: 'Delegated order settlement',
    owner: 'Payments support', environment: 'Staging', status: 'Open incident', tone: 'blocked', type: 'Incident', href: '#delegated-agent',
    impact: 'The downstream verifier rejects an agent’s revoked grant. An independent control grant can still settle orders.',
    firstAction: 'Inspect the verifier’s denial for the failed settlement.',
    evidenceLink: '/evidence/delegated-agent-action.json',
    pendingStatus: { 2: 'Open · retirement check pending' },
    pendingFeedback: { 2: 'Recovery blocked. Verify that the downstream verifier still rejects the revoked grant.' },
    investigation: [
      ['Settlement path', 'Agent → downstream grant verifier → order settlement for the customer.'],
      ['Trust decision', 'The verifier binds the grant decision to the agent, customer, audience, action, and settlement operation.'],
      ['What proves recovery', 'Settlement passes with the successor grant, the revoked grant is rejected, and the independent control stays healthy.'],
    ],
    steps: [
      ['Inspect denied settlement', 'The verifier records a revoked grant and the affected settlement fails. The control settlement still passes.'],
      ['Settle with replacement grant', 'The successor grant authorizes settlement for the customer. The incident stays open until the revoked grant is checked.'],
      ['Verify revoked grant rejection', 'The signed rejection confirms that the predecessor grant is still revoked. Trustspan verified recovery.'],
    ],
    checks: [
      ['Revoked grant linked to the failed settlement', 1], ['Successor grant accepted and settlement completed', 2],
      ['Signed rejection of the revoked grant', 3], ['Independent control grant stayed healthy', 0],
    ] },
  { id: 'emergency-rotation', title: 'Emergency certificate rotation', workflow: 'Checkout', owner: 'Edge platform',
    environment: 'Staging', status: 'Rotation required', tone: 'pending', type: 'Change', href: '#emergency-rotation',
    impact: 'The team must retire a certificate across two environments and verify checkout in both.',
    firstAction: 'Rehearse the replacement and inspect which consumers still depend on the old certificate.',
    evidenceLink: '/evidence/emergency-rotation.json',
    pendingStatus: { 1: 'Held · consumers still pinned', 2: 'Held · reload proof pending', 3: 'Ready for retirement checks' },
    pendingFeedback: {
      1: 'Rotation held. Local consumers still depend on the old certificate and the external partner is unobserved.',
      2: 'Retirement held. The first rollout wave passed, but a consumer still has the old certificate loaded.',
    },
    investigation: [
      ['Rollout path', 'Rehearsal → first environment → second environment → verified retirement.'],
      ['Consumer readiness', 'The inventory identifies a pinned consumer and a process that needs a manual reload. An external partner has Unknown coverage.'],
      ['What proves retirement', 'Each enrolled environment completes checkout with the successor and rejects the retired certificate. The partner gap stays visible under a scoped exception.'],
    ],
    steps: [
      ['Review the rehearsal hold', 'Shadow checkout passed. Trustspan held the rollout because two consumers still loaded the predecessor and a partner’s runtime was unobserved.'],
      ['Verify the first rollout wave', 'The first environment passed checkout. A consumer still reports the old certificate loaded, so retirement is held.'],
      ['Confirm reload and continued rollout', 'The enrolled consumers loaded and exercised the replacement. The partner stays Unknown under a scoped exception.'],
      ['Verify retirement in both environments', 'Both environments reject the retired certificate and checkout succeeds with its replacement.'],
    ],
    checks: [
      ['Shadow checkout passed', 1], ['First rollout wave verified', 2],
      ['Enrolled consumers loaded and exercised the successor', 3], ['Both environments passed retirement and checkout checks', 4],
    ],
    coverageGap: 'External partner runtime coverage' },
  { id: 'artifact-recovery', title: 'Artifact admission, rollback, and recovery', workflow: 'Checkout release', owner: 'Release engineering',
    environment: 'Staging', status: 'Change blocked', tone: 'blocked', type: 'Change', href: '#artifact-recovery',
    impact: 'A retired signer and a deployed artifact mismatch both threaten the checkout release.',
    firstAction: 'Check the candidate signature against the enrolled artifact admission policy.',
    evidenceLink: '/evidence/artifact-recovery.json',
    pendingStatus: { 1: 'Blocked · signer retired', 2: 'Blocked · rollback required', 3: 'Rolled back', 4: 'Held · consumer proof pending' },
    pendingFeedback: { 4: 'Change verification blocked. Verify that the consumers loaded the approved bytes and exercised checkout.' },
    investigation: [
      ['Release path', 'Signed candidate → admission policy → deployed bytes → runtime checkout.'],
      ['Deployment check', 'Trustspan compares the deployed digest with the approved artifact and requires rollback if they differ.'],
      ['What proves recovery', 'The approved replacement is installed, its consumers reload, and signed runtime checks verify checkout.'],
    ],
    steps: [
      ['Check candidate admission', 'The retired signer fails admission. This candidate cannot be deployed through the approved release.'],
      ['Inspect the deployed digest', 'A separate deployment reports bytes that differ from its approved artifact. Trustspan requires rollback.'],
      ['Verify the rollback', 'The installed digest matches the known recovery artifact.'],
      ['Inspect the approved replacement', 'The successor digest is installed. Trustspan still needs consumer reload and use evidence.'],
      ['Verify consumer reload and checkout', 'The required consumers exercised the approved bytes and checkout passed. Trustspan verified the change.'],
    ],
    checks: [
      ['Retired signer blocked at admission', 1], ['Deployed digest mismatch detected', 2], ['Recovery artifact verified', 3],
      ['Approved successor digest installed', 4], ['Consumer reload and checkout verified', 5],
    ] },
  { id: 'monitoring-restore', title: 'Restore monitoring without losing incident history', workflow: 'Checkout monitoring',
    owner: 'Platform operations', environment: 'Staging', status: 'Restore needed', tone: 'pending', type: 'Incident', href: '#monitoring-restore',
    impact: 'The coordinator needs to resume from an archived snapshot while a checkout incident is still open.',
    firstAction: 'Archive the snapshot on customer-managed storage using its independently recorded digest.',
    evidenceLink: '/evidence/monitoring-archive-restore.json',
    pendingStatus: { 2: 'Held · reconciliation required', 3: 'Held · one target still pending', 4: 'Monitoring ready · checkout incident open' },
    pendingFeedback: {
      3: 'Restore held. The internal target still needs a passing canary and independent approval.',
      4: 'Monitoring resumed. The original incident stays open until fresh checkout evidence verifies recovery.',
    },
    investigation: [
      ['Archive', 'The snapshot is stored by digest on a customer-managed filesystem. The restore verifies the same bytes.'],
      ['Reconciliation', 'The restored coordinator needs fresh signed canaries and independent approvals for both enrolled monitoring targets.'],
      ['What proves recovery', 'After monitoring resumes, fresh checkout evidence closes the original incident. Its response history and notification identity are preserved.'],
    ],
    steps: [
      ['Archive the verified snapshot', 'The checked snapshot is available on the mounted archive under its recorded digest.'],
      ['Restore from the archive', 'The coordinator shows the stored incident and holds new writes that require reconciliation.'],
      ['Review the external canary', 'One target has signed evidence and independent approval. Trustspan keeps the restore hold in place.'],
      ['Reconcile both monitoring targets', 'Both targets passed reconciliation. Monitoring can resume and the original checkout incident remains open.'],
      ['Verify fresh checkout recovery', 'A fresh checkout check closes the original incident while preserving its prior responses and notification history.'],
    ],
    checks: [
      ['Snapshot digest verified in the customer archive', 1], ['Original incident available during restore hold', 2],
      ['External target canary and approval', 3], ['Both targets reconciled before monitoring resumed', 4],
      ['Original incident closed with fresh checkout proof', 5],
    ] },
  { id: 'coordinator-upgrade', title: 'Upgrade the coordinator during a checkout incident', workflow: 'Checkout monitoring',
    owner: 'Platform operations', environment: 'Staging', status: 'Upgrade due', tone: 'pending', type: 'Incident', href: '#coordinator-upgrade',
    impact: 'An open checkout incident and its response history need to survive the coordinator upgrade.',
    firstAction: 'Record the current release journal and open incident before performing the Helm upgrade.',
    evidenceLink: '/evidence/coordinator-upgrade.json', evidenceLabel: 'Open the signed owned-staging report',
    pendingStatus: { 2: 'Upgraded · incident still open', 3: 'Open · order proof pending' },
    pendingFeedback: { 3: 'Recovery blocked. The application still needs to acknowledge the same checkout order.' },
    investigation: [
      ['Upgrade path', 'Existing Helm release → replacement pod → the same persistent claim.'],
      ['Persistence check', 'The signed record compares release journals, incident checks, and operator actions before and after the upgrade.'],
      ['What proves recovery', 'The new coordinator records fresh evidence and verifies the application acknowledgment for the same checkout order.'],
    ],
    steps: [
      ['Record the existing incident', 'The coordinator recorded the open incident and the operator’s response before the upgrade.'],
      ['Verify the upgraded coordinator', 'The new pod used the same persistent claim and retained the signed release and incident histories.'],
      ['Check the pending checkout', 'The upgraded coordinator accepted the trust check for checkout. Application evidence for the order is still pending.'],
      ['Verify the application acknowledgment', 'The application recorded the same order and the upgraded coordinator verified recovery of the original incident.'],
    ],
    checks: [
      ['Original history recorded before upgrade', 1], ['Persistent claim and original incident history preserved', 2],
      ['New trust check accepted', 3], ['Application confirmed the same order', 4],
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
  ['Supplier portal ingress', 'Certificate', 'Production', 'Supplier platform', 'digicert', 'Replacement planned'],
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
  if (finalStep && step === finalStep) return { status: scenario.finalStatus ??
    (scenario.type === 'Change' ? 'Change verified' : 'Recovery verified'), tone: 'verified' };
  if (scenario.id === 'cirg' && step) return { status: 'Reviewed / Monitor', tone: 'pending' };
  if (scenario.pendingStatus?.[step]) return { status: scenario.pendingStatus[step], tone: scenario.pendingTone?.[step] ?? 'pending' };
  if (step) return { status: 'Response in progress', tone: 'pending' };
  return { status: scenario.status, tone: scenario.tone };
}
