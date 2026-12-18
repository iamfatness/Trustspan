export const demoConnectors = {
  Dynatrace: { purpose: 'Map each customer workflow to the services it calls, using Smartscape topology, Grail spans and synthetic monitors.', direction: 'Read topology, spans and logs from Grail', scope: 'Checkout and partner orders' },
  'ServiceNow CMDB': { purpose: 'Resolve service ownership and link change records.', direction: 'Read configuration items and changes', scope: 'Commerce service portfolio' },
  Slack: { purpose: 'Notify the team that owns a trust incident.', direction: 'Send incident and recovery notices', scope: '#payments-on-call' },
  'Microsoft Teams': { purpose: 'Share incident status with commerce operations.', direction: 'Send incident and recovery notices', scope: 'Commerce Operations / Trust alerts' },
  'Windows DNS': { purpose: 'Show DNS inventory and the address returned by a regional resolver.', direction: 'Read DNS inventory and observations', scope: 'checkout.example' },
  'Argo CD': { purpose: 'Map applications to the workloads and clusters where they run.', direction: 'Read application and resource inventory', scope: 'Commerce namespace in prod-east and prod-west' },
  'DigiCert CertCentral': { purpose: 'Match issuer records to certificates customers see and review certificate changes.', direction: 'Read orders and certificates. Approved reissue and leaf revocation use a separate action key.', scope: 'Division 41 / Supplier portal' },
  Cloudflare: { purpose: 'Inspect edge certificate packs and DNS for the supplier portal.', direction: 'Read zone, DNS, and edge certificate inventory', scope: 'supplier.example' },
  'Azure Key Vault': { purpose: 'Track certificate versions and expiration.', direction: 'Read certificate inventory', scope: 'harbor-commerce-prod vault' },
  'Active Directory': { purpose: 'Find domain hosts and associate them with certificate inventory.', direction: 'Read directory inventory', scope: 'corporate.example' },
};

export const integrationRecords = [
  {
    id: 'cloudflare-supplier-edge', source: 'Cloudflare', kind: 'Edge certificate pack',
    title: 'Supplier portal edge certificate coverage', workflow: 'digicert', observedAt: '2026-11-30T20:58:00Z',
    contribution: 'The pack reports which hostnames Cloudflare covers and its provisioning status. Signed East and West client checks identify the served leaf and verify supplier sign-in.',
    fields: { Zone: 'supplier.example', 'DNS record': 'Proxied', 'Pack type': 'SNI custom', 'Provider status': 'Active',
      'Custom certificate inventory': 'Active upload · expiry and signature visible',
      'Client verification': 'See the East and West checks in the certificate change' },
  },
  {
    id: 'dynatrace-checkout', source: 'Dynatrace', kind: 'Service trace', title: 'Payment authorization rejected',
    workflow: 'checkout', observedAt: '2026-11-30T21:00:00Z',
    contribution: 'The failed gateway span ties the rejected payment credential to the customer checkout workflow. The trace identifies the affected path. The signed client checks determine recovery.',
    fields: {
      'Trace ID': 'DT-PAY-1042', 'Request': 'POST /checkout/authorize', 'Service': 'Checkout API',
      'Downstream service': 'Payment Gateway', 'Region': 'East', 'Result': 'Credential rejected',
    },
  },
  {
    id: 'servicenow-checkout', source: 'ServiceNow CMDB', kind: 'Configuration item', title: 'Checkout service and owners',
    workflow: 'checkout', observedAt: '2026-11-30T20:55:00Z',
    contribution: 'The service record assigns the incident to Payments support. Its dependency record identifies DNS operations as the team responsible for the West record correction.',
    fields: {
      'Configuration item': 'CI-CKO-017', 'Customer workflow': 'Checkout', 'Support group': 'Payments support',
      'Dependency': 'checkout.example', 'Dependency owner': 'DNS operations', 'Incident': 'TS-1042',
    },
  },
  {
    id: 'windows-dns', source: 'Windows DNS', kind: 'DNS inventory observation', title: 'West checkout returns the retired address',
    workflow: 'checkout', observedAt: '2026-11-30T21:01:00Z',
    contribution: 'The West answer explains why East can recover first. The operator verifies the approved answer and performs a new West payment before closing the incident.',
    fields: {
      'Zone': 'checkout.example', 'Resolver': 'dns-west-02.corporate.example', 'Record type': 'A',
      'Observed address': '198.51.100.18', 'Approved address': '203.0.113.42', 'Change request': 'CHG004287',
    },
  },
  {
    id: 'argo-checkout', source: 'Argo CD', kind: 'Kubernetes inventory observation', title: 'Checkout API deployment targets',
    workflow: 'checkout', observedAt: '2026-11-30T20:57:00Z',
    contribution: 'The application’s deployment inventory maps Checkout API to two production clusters. Argo CD reports application health, while the regional payment checks verify whether customers can pay.',
    fields: {
      'Application': 'checkout-api', 'Namespace': 'commerce', 'Clusters': 'prod-east, prod-west',
      'Resource': 'Deployment/checkout-api', 'Sync status': 'Synced', 'Application health': 'Healthy',
    },
  },
  {
    id: 'slack-checkout', source: 'Slack', kind: 'Incident notification', title: 'Payments support incident alert',
    workflow: 'checkout', observedAt: '2026-11-30T21:02:00Z',
    contribution: 'The opening notice gives Payments support the customer impact and the incident link. The recovery notice appears after the final West payment check.',
    fields: { 'Destination': '#payments-on-call', 'Incident': 'TS-1042', 'Opening delivery ID': 'TS-1042-open-slack' },
    recoveryDeliveryId: 'TS-1042-recovery-slack',
  },
  {
    id: 'teams-checkout', source: 'Microsoft Teams', kind: 'Incident notification', title: 'Commerce operations incident alert',
    workflow: 'checkout', observedAt: '2026-11-30T21:02:00Z',
    contribution: 'Commerce operations sees the same incident and customer impact. Each destination has its own simulated delivery ID and status.',
    fields: { 'Destination': 'Commerce Operations / Trust alerts', 'Incident': 'TS-1042', 'Opening delivery ID': 'TS-1042-open-teams' },
    recoveryDeliveryId: 'TS-1042-recovery-teams',
  },
  {
    id: 'digicert-supplier-order', source: 'DigiCert CertCentral', kind: 'Order and issued certificate', title: 'Supplier portal TLS order',
    workflow: 'digicert', observedAt: '2026-11-30T20:45:00Z',
    contribution: 'Trustspan matches the issued leaf to the certificate fingerprint observed by clients. This connects the issuer order to the supplier sign-in workflow.',
    fields: { 'Division': '41', 'Order': '14268', 'Certificate': '782415', 'Serial': '07:F4:21',
      'Hostname': 'supplier.example', 'Order status': 'Issued', 'Client match': 'Same leaf fingerprint in East and West' },
  },
  {
    id: 'digicert-supplier-actions', source: 'DigiCert CertCentral', kind: 'Certificate lifecycle', title: 'Supplier portal reissue and exact-leaf retirement',
    workflow: 'digicert', observedAt: '2026-11-30T20:45:00Z',
    contribution: 'Approval, issuance, deployment, and client verification are tracked separately. Retirement is gated on both regions completing sign-in with the replacement.',
    fields: { 'Division': '41', 'Order': '14268', 'Change request': 'CHG004306', 'Predecessor certificate': '782415' },
  },
  {
    id: 'servicenow-supplier', source: 'ServiceNow CMDB', kind: 'Configuration item and change reference', title: 'Supplier portal certificate ownership',
    workflow: 'digicert', observedAt: '2026-11-30T20:40:00Z',
    contribution: 'The CMDB connects the certificate change to supplier sign-in and identifies the group responsible for keeping it available.',
    fields: { 'Configuration item': 'CI-SUP-041', 'Service': 'Supplier portal', 'Support group': 'Supplier platform', 'Change request': 'CHG004306' },
  },
  {
    id: 'key-vault-portal', source: 'Azure Key Vault', kind: 'Certificate inventory observation', title: 'Customer portal certificate expires in 48 hours',
    workflow: 'certificate', observedAt: '2026-11-30T20:30:00Z',
    contribution: 'The inventory identifies the certificate version behind the portal. The change rehearses the replacement chain and verifies sign-in from both regions before the case is complete.',
    fields: {
      'Inventory record': 'CERT-0187', 'Vault': 'harbor-commerce-prod', 'Certificate': 'portal-ingress',
      'Version': 'demo-v18', 'Hostname': 'portal.example', 'Expires at': '2026-12-02T20:30:00Z',
    },
  },
  {
    id: 'servicenow-portal', source: 'ServiceNow CMDB', kind: 'Configuration item and change reference', title: 'Portal ingress change ownership',
    workflow: 'certificate', observedAt: '2026-11-30T20:35:00Z',
    contribution: 'The portal item assigns the replacement to Edge platform and links the change request that requires independent approval.',
    fields: {
      'Configuration item': 'CI-PORTAL-021', 'Service': 'Customer portal ingress', 'Support group': 'Edge platform',
      'Dependency': 'Portal authentication', 'Change request': 'CHG004294',
    },
  },
  {
    id: 'dynatrace-partner', source: 'Dynatrace', kind: 'Service trace', title: 'Partner order signature rejected',
    workflow: 'partner', observedAt: '2026-11-30T20:44:00Z',
    contribution: 'The trace reaches the Orders verifier over healthy HTTPS. The workflow remains blocked until the successor signature succeeds, an acknowledgment returns, and the retired key is rejected.',
    fields: {
      'Trace ID': 'TR-ORD-042', 'Request': 'POST /partner/orders', 'Downstream service': 'Orders verifier',
      'Transport': 'HTTPS accepted', 'Business operation': 'Order withheld', 'Signer': 'Retired partner signing key',
    },
  },
  {
    id: 'servicenow-partner', source: 'ServiceNow CMDB', kind: 'Configuration item', title: 'Partner order intake ownership',
    workflow: 'partner', observedAt: '2026-11-30T20:41:00Z',
    contribution: 'The service record routes a failed order workflow to Partner integrations for response.',
    fields: {
      'Configuration item': 'CI-ORD-042', 'Service': 'Partner order intake', 'Support group': 'Partner integrations',
      'Dependency': 'Orders verifier',
    },
  },
  {
    id: 'ad-directory', source: 'Active Directory', kind: 'Host and certificate inventory', title: 'Directory gateway certificate and host',
    workflow: 'directory', observedAt: '2026-11-30T20:40:00Z',
    contribution: 'The domain inventory identifies the host and its directory certificate scope. Client-observed LDAPS evidence is needed to establish what the gateway actually serves.',
    fields: {
      'Domain': 'corporate.example', 'Hostname': 'directory-east-01.corporate.example',
      'Certificate store': 'NTDS Personal', 'Inventory asset': 'Directory gateway TLS', 'Owning team': 'Directory operations',
    },
  },
];

export function integrationFields(record, state) {
  if (record.id === 'digicert-supplier-actions') {
    const step = state.digicert ?? 0;
    return {
      ...record.fields,
      'Trustspan reissue review': step >= 2 ? 'Independently approved' : 'Awaiting independent approval',
      'CertCentral issuance': step >= 3 ? 'Request 51021 approved · certificate 782416 issued' : 'Awaiting CertCentral review',
      'Replacement on client path': step >= 5 ? 'Both regions signed in using the new leaf' : 'Awaiting East and West sign-in',
      'Trustspan revocation review': step >= 6 ? 'Independently approved for 782415' : 'Awaiting independent approval',
      'CertCentral revocation': step >= 7 ? 'Request 51022 approved · CRL lists 07:F4:21' : 'Awaiting issuer revocation evidence',
      'Client verification': step >= 8 ? 'Old leaf rejected and sign-in passed in both regions' : 'Awaiting final client checks',
    };
  }
  if (!record.recoveryDeliveryId) return record.fields;
  const recovered = state.checkout === 5;
  return {
    ...record.fields,
    'Opening delivery': 'Delivered in simulation',
    'Opening message': 'Checkout blocked. East rejected the revoked payment credential. West resolves to a retired address.',
    'Recovery delivery': recovered ? 'Delivered in simulation' : 'Waiting for verified recovery',
    ...(recovered && {
      'Recovery delivery ID': record.recoveryDeliveryId,
      'Recovery message': 'Both regions authorized payment and rejected the revoked credential. West DNS returned the approved address.',
    }),
  };
}
