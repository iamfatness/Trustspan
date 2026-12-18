// Dynatrace connector view for the demo workspace.
// The queries, scopes and safeguards below mirror src/trust-discovery.mjs and src/trust-telemetry-collector.mjs.
// Tenant responses are simulated: span rows use the field projection of the coordinator's default trace query.

const scopes = ['storage:smartscape:read', 'storage:spans:read', 'storage:buckets:read'];
// The runtime telemetry collector uses its own OAuth client (src/trust-telemetry-collector.mjs).
const telemetryScopes = ['storage:logs:read', 'storage:buckets:read'];

export const dynatraceSignals = [
  { signal: 'Service call topology', source: 'smartscapeEdges', use: 'Builds the service dependency path behind each customer workflow.', scope: 'storage:smartscape:read' },
  { signal: 'Distributed traces', source: 'fetch spans', use: 'Finds entry routes and the services each request reached in the last 30 minutes.', scope: 'storage:spans:read' },
  { signal: 'Synthetic HTTP monitors', source: 'smartscapeEdges monitors', use: 'Reuses enabled HTTP monitors that already target the workflow entry service.', scope: 'storage:smartscape:read' },
  { signal: 'Envoy mTLS access logs', source: 'Grail log query', use: 'Turns handshake outcomes into signed runtime trust telemetry for each enrolled path.', scope: 'storage:logs:read' },
];

export const dynatraceSafeguards = [
  ['Grail marks the result as sampled', 'Refuses the result. Trace coverage stays unknown.', 'grail-sampled'],
  ['Grail returns a partial result', 'Refuses the result. Trace coverage stays unknown.', 'grail-partial'],
  ['The token is rejected (401 or 403)', 'Reports access denied. No dependency is inferred.', 'grail-access-denied'],
  ['No spans match the entry service', 'Trace coverage is unknown, never "no dependencies".', 'empty'],
  ['The entry Smartscape ID is not visible', 'Preflight stops until the service ID or client scope is corrected.', null],
  ['A service matches no CMDB item, or several', 'The service stays on the path, flagged until an owner is resolved.', 'unmatched-ci · ambiguous-ci'],
];

const entry = 'SERVICE-3F2A9C1D7B04E615';
export const dynatraceQueries = [
  { id: 'topology', label: 'Topology', dql: 'smartscapeEdges "*"\n| filter type == "calls" and source_type == "SERVICE" and target_type == "SERVICE"\n| fields from = toString(source_id), to = toString(target_id)' },
  { id: 'traces', label: 'Traces', dql: 'fetch spans, from: -30m\n| filter trace.id in [fetch spans, from: -30m\n    | filter toString(dt.smartscape.service) == "' + entry + '"\n    | fields trace.id]\n| fields trace = toString(trace.id), span = toString(span.id), parent = toString(span.parent_id),\n    entity = toString(dt.smartscape.service), name = dt.service.name, route = http.route, at = toString(start_time)\n| limit 10000' },
  { id: 'synthetics', label: 'Synthetic monitors', dql: 'smartscapeEdges monitors\n| filter source_type == "HTTP_MONITOR" and target_type == "SERVICE"\n    and toString(target_id) == "' + entry + '"\n| filter getNodeField(source_id, "enabled") == true and getNodeField(source_id, "deleted") == false\n| fields id = toString(source_id), entity = toString(target_id), name = getNodeName(source_id),\n    enabled = getNodeField(source_id, "enabled")\n| dedup id | sort id asc | limit 251' },
];

// Simulated span rows. Trust verdicts come from Trustspan's signed client checks, not from span status.
export const dynatraceTraces = {
  'dynatrace-checkout': {
    trace: 'c41e9a07d2b85f36e19047ab3c6d28f5', workflow: 'Checkout', started: '2026-11-30T21:00:00.112Z',
    spans: [
      { span: '7a1c03e9b4d25f60', entity: entry, name: 'checkout-api', route: '/checkout/authorize', offset: 0, owner: 'Payments support · CI-CKO-017' },
      { span: '2e8d41b07c9a63f5', parent: '7a1c03e9b4d25f60', entity: 'SERVICE-6B0E4D2A91C7F358', name: 'inventory-reservation', route: '/v1/reservations', offset: 14, owner: 'Commerce platform · CI-INV-009', trust: 'unenrolled' },
      { span: '91f5c2a6e03b7d48', parent: '7a1c03e9b4d25f60', entity: 'SERVICE-8C51E0A94D27B3F0', name: 'fraud-score', route: '/v1/score', offset: 29, owner: null, trust: 'unenrolled' },
      { span: 'd03a7e5b19c84f26', parent: '7a1c03e9b4d25f60', entity: 'SERVICE-A7D402B18E6C95F3', name: 'payment-gateway', route: '/v2/authorize', offset: 76, owner: 'Payments support · CI-CKO-017', trust: 'checked' },
    ],
    verdict: recovered => recovered ?
      { tone: 'verified', label: 'Replacement accepted', detail: 'Signed East and West checks authorized payment with the approved credential. Both reject the revoked one.' } :
      { tone: 'blocked', label: 'Credential rejected', detail: 'Signed East check at 21:00 UTC: the gateway rejected the revoked checkout credential. Payment was blocked.' },
  },
  'dynatrace-partner': {
    trace: 'f6b2087c3e1d94a5b70c26e8d1f4a39b', workflow: 'Partner order intake', started: '2026-11-30T20:44:00.020Z',
    spans: [
      { span: '3b90e4c7a1d258f6', entity: 'SERVICE-0D9C3B7E25A1F846', name: 'partner-gateway', route: '/partner/orders', offset: 0, owner: 'Partner integrations · CI-ORD-042' },
      { span: 'a6d17f2c08e5b493', parent: '3b90e4c7a1d258f6', entity: 'SERVICE-E42F18A6C0B97D35', name: 'orders-verifier', route: '/verify', offset: 37, owner: 'Partner integrations · CI-ORD-042', trust: 'checked' },
      { span: '5c2e98b0f4a17d63', parent: 'a6d17f2c08e5b493', entity: 'SERVICE-71A5D0C9E3B28F64', name: 'partner-key-directory', route: '/keys/{partner}', offset: 44, owner: null, trust: 'unenrolled' },
    ],
    verdict: recovered => recovered ?
      { tone: 'verified', label: 'Successor signature accepted', detail: 'The verifier accepted the successor key, an acknowledgment returned, and the retired key is rejected.' } :
      { tone: 'blocked', label: 'Signature rejected', detail: 'HTTPS was accepted, but the order was signed with the retired partner key. The verifier withheld the order.' },
  },
};

const node = (parent, tag, text, className) => {
  const element = document.createElement(tag);
  if (text !== undefined && text !== null) element.textContent = text;
  if (className) element.className = className;
  parent.append(element);
  return element;
};

export function renderDynatraceSignals(table) {
  const body = table.tBodies[0];
  body.replaceChildren();
  for (const item of dynatraceSignals) {
    const row = node(body, 'tr');
    node(row, 'th', item.signal).scope = 'row';
    node(node(row, 'td'), 'code', item.source);
    node(row, 'td', item.use);
    node(node(row, 'td'), 'code', item.scope);
  }
}

export function renderDynatraceSafeguards(list) {
  list.replaceChildren();
  for (const [when, then, code] of dynatraceSafeguards) {
    const row = node(list, 'li');
    node(row, 'strong', when);
    const text = node(row, 'span', then + (code ? ' ' : ''));
    if (code) node(text, 'code', code);
  }
}

export function renderScopes(list, telemetryList) {
  list.replaceChildren();
  for (const scope of scopes) node(node(list, 'li'), 'code', scope);
  telemetryList.replaceChildren();
  for (const scope of telemetryScopes) node(node(telemetryList, 'li'), 'code', scope);
}

export const traceLabel = recordId => {
  const trace = dynatraceTraces[recordId];
  return trace ? trace.workflow + ' · ' + trace.trace.slice(0, 8) + '…' : recordId;
};

export function renderTrace(container, recordId, recovered) {
  container.replaceChildren();
  const trace = dynatraceTraces[recordId];
  container.hidden = !trace;
  if (!trace) return;
  const verdict = trace.verdict(recovered);
  const head = node(container, 'div', undefined, 'trace-head');
  const id = node(head, 'p', undefined, 'trace-id');
  node(id, 'span', 'trace.id ');
  node(id, 'code', trace.trace);
  node(head, 'p', trace.workflow + ' · ' + trace.spans.length + ' spans · started ' + trace.started.slice(11, 23) + ' UTC', 'notice');

  const table = node(container, 'table', undefined, 'trace-tree');
  table.setAttribute('aria-label', 'Spans in trace ' + trace.trace);
  const header = node(node(table, 'thead'), 'tr');
  for (const label of ['Service and route', 'Start', 'Owner (ServiceNow)', 'Trust verdict (Trustspan)']) node(header, 'th', label).scope = 'col';
  const body = node(table, 'tbody');
  const depth = span => span.parent ? 1 + depth(trace.spans.find(item => item.span === span.parent)) : 0;
  for (const span of trace.spans) {
    const row = node(body, 'tr');
    row.dataset.trust = span.trust === 'checked' ? verdict.tone : span.trust ?? 'entry';
    const service = node(row, 'td', undefined, 'trace-service');
    service.style.setProperty('--depth', depth(span));
    node(service, 'strong', span.name);
    node(service, 'code', span.route);
    node(service, 'span', span.entity, 'trace-entity');
    node(row, 'td', '+' + span.offset + ' ms', 'trace-offset');
    const owner = node(row, 'td');
    if (span.owner) owner.textContent = span.owner;
    else {
      const flag = node(owner, 'span', 'No CMDB match ', 'trace-flag');
      node(flag, 'code', 'unmatched-ci');
    }
    const trust = node(row, 'td', undefined, 'trace-verdict');
    if (span.trust === 'checked') {
      const badge = node(trust, 'strong', verdict.label);
      badge.dataset.tone = verdict.tone;
      node(trust, 'span', verdict.detail);
    } else if (span.trust === 'unenrolled') {
      node(trust, 'strong', 'Observed, not yet checked').dataset.tone = 'pending';
      node(trust, 'span', 'Seen in the trace. No trust check is enrolled for this call yet.');
    } else {
      node(trust, 'span', 'Workflow entry · ' + trace.workflow, 'notice');
    }
  }
}

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const reducedMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

export async function runDiscoveryReplay(list, summary, recordId) {
  const trace = dynatraceTraces[recordId] ?? dynatraceTraces['dynatrace-checkout'];
  const services = trace.spans.length;
  const matched = trace.spans.filter(span => span.owner).length;
  const unenrolled = trace.spans.filter(span => span.trust === 'unenrolled').length;
  const stages = [
    ['Authenticate', 'OAuth client credentials from sso.dynatrace.com · ' + scopes.length + ' discovery read scopes', 420],
    ['Topology', 'smartscapeEdges · ' + (services - 1) + ' call edges from the entry service', 520],
    ['Traces', 'fetch spans · ' + services + ' spans in 1 trace · complete, not sampled', 760],
    ['Ownership', 'ServiceNow CMDB · ' + matched + ' of ' + services + ' services matched to a configuration item', 480],
    ['Correlate', '1 checked trust edge · ' + unenrolled + ' observed calls without a trust check', 360],
  ];
  list.replaceChildren();
  summary.textContent = '';
  const rows = stages.map(([label, detail]) => {
    const row = node(list, 'li');
    row.dataset.state = 'queued';
    node(row, 'strong', label);
    const text = node(row, 'span', 'Queued');
    const time = node(row, 'span', '', 'stage-time');
    return { row, text, time, detail };
  });
  const scale = reducedMotion() ? 0.25 : 1;
  for (const [index, item] of rows.entries()) {
    item.row.dataset.state = 'running';
    item.text.textContent = 'Running…';
    const duration = stages[index][2];
    await wait(duration * scale);
    item.row.dataset.state = 'done';
    item.text.textContent = item.detail;
    item.time.textContent = duration + ' ms';
  }
  summary.textContent = 'Replay complete. ' + trace.workflow + ' has ' + services + ' services on its path; ' +
    unenrolled + (unenrolled === 1 ? ' call needs' : ' calls need') + ' a trust check before Trustspan can vouch for the whole workflow.';
}
