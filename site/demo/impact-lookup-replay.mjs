import assert from 'node:assert/strict';
import { evidenceKeyId } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

// Build-time replay for the public "What breaks if I rotate this?" walkthrough. Every lookup below is a signed
// target-wide impact report copied unchanged from the 2.0 RC 26 release evidence package. The replay verifies each
// signature against the pinned coordinator key and keeps only the facts the browser displays.
const sourceRevision = '97cec0157d5078ebf8958e950e1ef55c4a7d3bb0';
const coordinators = {
  'target-ca-coverage.json': 'f98e3acb572c3a69de4b51492486960f30c3ac8c8774a9dac015820f1b857acf',
  'ssh-host-ca.json': '5908373bfd4deed4882092e2c367af0ce6940ec68ddbacc579a4c57d9a4f133c',
  'federated-verifier-refresh.json': '05346ff82fda44ad965a7c9d17059cf5b3079375111a9dc9391e5f97898ccbae',
  'webhook-runtime-recovery.json': '74ad47380995f800404e47399276f940fe4a1ecdd623da2145f02405be99e579',
  'artifact-recovery.json': '8c3678f83b4e34d09c319f661145efb91ecb3ca4a66e027fad8ab79c97fa5c39',
};

export const impactLookups = [
  { id: 'certificate', label: 'Certificate fingerprint', input: 'certificateSha256', change: 'Revoke this certificate',
    explain: 'The same certificate is a trust anchor on one workflow and a server certificate on another.' },
  { id: 'tls-server-key', label: 'HTTPS server key', input: 'tlsServerKeySha256', change: 'Revoke this server key',
    explain: 'One server key sits behind two workflows, even where they present different certificates.' },
  { id: 'ca-bundle', label: 'CA bundle digest', input: 'consumerDigestSha256', change: 'Rotate this trust bundle',
    explain: 'A declared bundle matches before runtime proof arrives. A pin that loaded one digest but exercised another stays Unknown.' },
  { id: 'ssh-user-ca', label: 'SSH user CA key', input: 'subject', change: 'Rotate this SSH certificate authority',
    explain: 'Two automation workflows authenticate with certificates from the same SSH user CA.' },
  { id: 'federated-signing-key', label: 'Federated signing key', input: 'federatedCredentialSha256', change: 'Revoke this token signing key',
    explain: 'A retired signing key is still cached by the payment verifier while checkout fails.' },
  { id: 'webhook-signing-key', label: 'Webhook signing key', input: 'webhookSignerSha256', change: 'Revoke this webhook signing key',
    explain: 'The partner webhook verifier denied a delivery signed with the retired key, and the order failed.' },
  { id: 'artifact-signing-key', label: 'Artifact signing key', input: 'artifactSignerSha256', change: 'Revoke this artifact signing key',
    explain: 'The settlement runtime verifier still accepts a retired publisher key, and the installed artifact has no current evidence.' },
];
export const unseenLookup = { id: 'unseen-certificate', label: 'Certificate Trustspan has not matched', input: 'certificateSha256',
  change: 'Revoke this certificate', explain: 'No workflow matches, but observers that could not report a certificate stay Unknown.' };

const confidenceLabel = { confirmed: 'Confirmed', potential: 'Potential', unknown: 'Unknown' };
const roleLabel = { 'trust-anchor': 'TLS trust anchor', 'tls-server-certificate': 'TLS server certificate' };

function payloadOf(document) {
  return JSON.parse(Buffer.from(document.payload, 'base64url').toString('utf8'));
}

function routeNames(record, route) {
  const names = new Map(record.graph.nodes.map(node => [node.id, node.name]));
  const edges = new Map(record.graph.edges.map(edge => [edge.id, edge]));
  const subject = record.result.subject.id;
  const first = edges.get(route[0]);
  assert.ok(first, 'Impact route does not follow the signed graph');
  // A trust-store digest attaches to the consumer that loads it, so its route starts at that consumer.
  let next = first.from === subject || first.to === subject ? subject : first.to;
  const path = next === subject ? [names.get(next)] : [record.result.subject.name, names.get(next)];
  for (const id of route) {
    const edge = edges.get(id);
    assert.ok(edge && (edge.from === next || edge.to === next), 'Impact route does not follow the signed graph');
    next = edge.from === next ? edge.to : edge.from;
    path.push(names.get(next));
  }
  return path;
}

function bindingFacts(verified) {
  // Values stay as the signed codes (for example "different-key" or "still-accepted"); the browser labels them.
  const rows = [];
  const row = (workflow, binding, facts) => rows.push({
    workflow: workflow.name, verifier: binding.verifier ?? null, owner: binding.owner?.name ?? null,
    servicePath: binding.servicePath ? binding.servicePath.from + ' → ' + binding.servicePath.to : null,
    observer: binding.vantage ?? null, facts: facts.map(([label, value]) => [label, value ?? null]),
  });
  for (const workflow of verified.federatedCredentials ?? []) {
    for (const binding of workflow.bindings) {
      row(workflow, binding, [['Declared retired', binding.declaredRetired ? 'yes' : 'no'], ['In verifier cache', binding.cache],
        ['Accepted for use', binding.accepted], ['Retirement check', binding.retirement], ['Business outcome', binding.businessOutcome]]);
    }
  }
  for (const workflow of [...(verified.webhookSigners ?? []), ...(verified.artifactRuntimeSigners ?? [])]) {
    for (const binding of workflow.bindings) {
      row(workflow, binding, [['Accepted for use', binding.accepted],
        ['Last attempt', binding.attempt ? binding.attempt.status + ' · ' + binding.attempt.reason : null],
        ['Application outcome', binding.applicationOutcome?.status], ['Retirement check', binding.retirement]]);
    }
  }
  return rows;
}

function nextAction(workflows, unknown) {
  const owners = [...new Set(unknown.map(gap => gap.owner).filter(Boolean))];
  if (unknown.length) {
    return 'Hold the change. ' + (owners.length ? owners.join(' and ') : 'The workflow owner') + ' must supply current signed evidence for ' +
      (unknown.length === 1 ? 'the Unknown path' : 'the ' + unknown.length + ' Unknown paths') + ', then rerun this lookup.';
  }
  if (!workflows.length) return 'No workflow depends on this identifier at this cutoff. Confirm the scan covered every target before changing it.';
  const teams = [...new Set(workflows.map(row => row.owner))];
  return 'Plan the change with ' + teams.join(' and ') + ', then verify each workflow’s business outcome after the rollout.';
}

function replayLookup(meta, packet) {
  const file = packet.source.file;
  const scope = verificationScope(packet.verification);
  assert.equal(evidenceKeyId(scope.coordinator), coordinators[file], file + ' is signed by an unexpected coordinator');
  const verified = verifyTrustExport(packet.report, 'trust-target-graph-impact', scope);
  const payload = payloadOf(packet.report);
  assert.equal(payload.input.scope, 'target');
  assert.equal(payload.input.direction, 'consumers');
  const identifier = payload.input[meta.input];
  if (meta.input === 'algorithmRef') assert.equal(identifier.toLowerCase(), meta.algorithmRef.toLowerCase());
  else assert.match(identifier, /^[a-f0-9]{64}$/);
  const records = new Map(payload.records.map(record => [record.graph.workflow, record]));
  const workflows = verified.workflowDependencies.map(dependency => {
    const record = records.get(dependency.workflow);
    return {
      workflow: dependency.workflow, name: record?.graph.name ?? dependency.workflow,
      owner: dependency.owner?.name ?? 'Unknown', confidence: confidenceLabel[dependency.confidence] ?? dependency.confidence,
      role: record?.result.subject.name ?? meta.label, path: record ? routeNames(record, dependency.route) : [],
    };
  });
  const names = new Map([...payload.records, ...(payload.coverageRecords ?? [])].map(record => [record.graph.workflow, record.graph.name]));
  const unknown = (verified.coverageWorkflows ?? []).flatMap(row => row.gaps.map(gap => ({
    workflow: row.workflow, name: names.get(row.workflow) ?? row.name ?? row.workflow,
    observer: gap.vantage ?? gap.consumer?.id ?? null, owner: gap.owner?.name ?? row.owner?.name ?? null,
    role: roleLabel[gap.certificateRole] ?? null, reason: gap.reason,
  })));
  const measurement = verified.queryMeasurement;
  return {
    id: meta.id, label: meta.label, change: meta.change, explain: meta.explain, identifier,
    action: payload.input.action, at: verified.at, scanned: verified.scanned, matched: verified.matched,
    truncated: verified.truncated, coverageReported: Array.isArray(verified.coverageWorkflows),
    query: {
      elapsedMicros: measurement.elapsedMicros, scannedWorkflows: measurement.scannedWorkflows,
      includedNodes: measurement.includedNodes, includedEdges: measurement.includedEdges,
      sourceObservations: measurement.sourceObservations, oldestSourceObservationMs: measurement.oldestSourceObservationMs,
    },
    workflows, unknown, bindings: bindingFacts(verified), next: nextAction(workflows, unknown),
    source: { file, path: packet.source.path, environment: scope.selected.environment },
  };
}

export function impactLookupReplay(evidence) {
  assert.equal(evidence.schemaVersion, 1);
  assert.equal(evidence.evidenceClass, 'fixture');
  assert.equal(evidence.sourceRevision, sourceRevision);
  const all = [...impactLookups, unseenLookup];
  assert.deepEqual(Object.keys(evidence.lookups).sort(), all.map(item => item.id).sort());
  const lookups = all.map(meta => replayLookup(meta, evidence.lookups[meta.id]));
  return { evidenceClass: 'fixture', release: evidence.release, sourceRevision, lookups };
}

// Algorithm migration progress: where each algorithm is in use, and where coverage is still Unknown.
const algorithm = (id, purpose, algorithmRef, label, stage) => ({ id, purpose, algorithmRef, label, stage, input: 'algorithmRef',
  change: 'Change policy for ' + label, explain: '' });
export const migrationRows = [
  { purpose: 'TLS key establishment', direction: 'Adopt', lookups: [algorithm('tls-hybrid', 'TLS key establishment', 'key-establishment:X25519MLKEM768', 'X25519MLKEM768 (hybrid post-quantum)', 'Latest')] },
  { purpose: 'TLS server keys', direction: 'Retire', lookups: [algorithm('tls-rsa', 'TLS server keys', 'SERVER-PUBLIC-KEY:RSA', 'RSA (any size)', 'Latest'),
    algorithm('tls-rsa-2048', 'TLS server keys', 'server-public-key:rsa:2048', 'RSA 2048-bit', 'Latest')] },
  { purpose: 'SSH key exchange', direction: 'Adopt', lookups: [algorithm('ssh-hybrid-earlier', 'SSH key exchange', 'ssh-key-establishment:MLKEM768X25519-SHA256', 'mlkem768x25519-sha256 (hybrid post-quantum)', 'Earlier'),
    algorithm('ssh-hybrid-latest', 'SSH key exchange', 'ssh-key-establishment:MLKEM768X25519-SHA256', 'mlkem768x25519-sha256 (hybrid post-quantum)', 'Latest')] },
  { purpose: 'Federated token signatures', direction: 'Track', lookups: [algorithm('token-es256-earlier', 'Federated token signatures', 'token-signature:ES256', 'ES256', 'Earlier'),
    algorithm('token-es256-latest', 'Federated token signatures', 'token-signature:ES256', 'ES256', 'Latest')] },
  { purpose: 'Webhook signatures', direction: 'Track', lookups: [algorithm('webhook-ed25519-earlier', 'Webhook signatures', 'webhook-signature:ED25519', 'Ed25519', 'Earlier'),
    algorithm('webhook-ed25519-latest', 'Webhook signatures', 'webhook-signature:ED25519', 'Ed25519', 'Latest')] },
  { purpose: 'Artifact signatures', direction: 'Adopt', lookups: [algorithm('artifact-ed25519', 'Artifact signatures', 'artifact-signature:Ed25519', 'Ed25519 (current)', 'Latest'),
    algorithm('artifact-ml-dsa-65', 'Artifact signatures', 'artifact-signature:ML-DSA-65', 'ML-DSA-65 (post-quantum)', 'Latest')] },
];

export function algorithmMigrationReplay(evidence) {
  assert.equal(evidence.schemaVersion, 1);
  assert.equal(evidence.evidenceClass, 'fixture');
  assert.equal(evidence.sourceRevision, sourceRevision);
  const all = migrationRows.flatMap(row => row.lookups);
  assert.deepEqual(Object.keys(evidence.lookups).sort(), all.map(item => item.id).sort());
  const rows = migrationRows.map(row => ({ purpose: row.purpose, direction: row.direction, lookups: row.lookups.map(meta => {
    const { id, label, identifier, at, scanned, matched, truncated, coverageReported, query, workflows, unknown, source } =
      replayLookup(meta, evidence.lookups[meta.id]);
    return { id, label, stage: meta.stage, algorithm: identifier, at, scanned, matched, truncated, coverageReported, query,
      workflows: workflows.map(({ name, owner, confidence }) => ({ name, owner, confidence })), unknown, source };
  }) }));
  return { evidenceClass: 'fixture', release: evidence.release, sourceRevision, rows };
}
