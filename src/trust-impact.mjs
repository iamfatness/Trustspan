import assert from 'node:assert/strict';
import { seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { hasHttpsEndpointPin, pathChecks } from './trust-vantages.mjs';
import { consumerAssociation, unknownConsumerImpact } from './trust-consumers.mjs';
import { ldapsOperation } from './trust-ldaps.mjs';

const types = ['certificate', 'credential', 'consumer-digest', 'dns', 'service'];

export function impactSubjects(map, confirmed, runtime = new Map(), now = Date.now()) {
  const dns = [...new Set(map.corrections.filter(item => item.kind === 'dns').map(item => item.value.config.name))];
  const credentials = new Map();
  const consumerDigests = new Map();
  const certificates = new Map(map.certificates.map(item => [item.sha256,
    [...new Set((item.issuers ?? []).map(issuer => issuer.label))].join(', ') || item.sha256]));
  for (const workflow of confirmed) {
    for (const { rule, stages } of workflow.consumerState ?? []) {
      for (const digest of [rule.declaredDigest, rule.declaredBundle?.digest, ...Object.values(stages).map(item => item.event?.digest)].filter(Boolean)) {
        const subjects = rule.store === 'certificate-pin' ? certificates : consumerDigests;
        if (!subjects.has(digest)) subjects.set(digest, rule.id);
      }
      for (const member of [...(rule.declaredBundle?.members ?? []),
        ...Object.values(stages).flatMap(item => item.event?.bundleMembers ?? [])]) {
        if (!certificates.has(member)) certificates.set(member, 'Trust bundle CA');
      }
    }
    for (const { peers } of runtime.get(workflow.id) ?? []) {
      for (const { certificateSha256, verifiedIssuerSha256 } of peers) {
        if (!certificates.has(certificateSha256)) certificates.set(certificateSha256, 'mTLS client certificate');
        if (!certificates.has(verifiedIssuerSha256)) certificates.set(verifiedIssuerSha256, 'mTLS verified issuer');
      }
    }
    for (const rule of Object.values(workflow.decisions ?? {})) {
      if (rule.retiredCredentialSha256) credentials.set(rule.retiredCredentialSha256, rule.source);
    }
    for (const path of workflow.health.paths) {
      for (const check of pathChecks(path)) {
        const anchor = check.transport?.trustAnchorSha256;
        if (anchor && Date.parse(check.expiresAt) > now && !certificates.has(anchor)) certificates.set(anchor, 'TLS trust anchor');
        for (const { decision } of check.decisions ?? []) {
          if (decision) credentials.set(decision.credentialSha256, decision.source);
        }
      }
    }
  }
  return [
    ...[...certificates].map(([id, name]) => ({ kind: 'certificate', id, name })),
    ...[...credentials].map(([id, name]) => ({ kind: 'credential', id, name })),
    ...[...consumerDigests].map(([id, name]) => ({ kind: 'consumer-digest', id, name })),
    ...dns.map(name => ({ kind: 'dns', id: name, name })),
    ...map.services.filter(item => !item.id.startsWith('entry:')).map(item => ({ kind: 'service', id: item.id, name: item.name })),
  ];
}

function edgeRecord(edge) {
  return { id: edge.id, from: { id: edge.from.id, name: edge.from.name }, to: { id: edge.to.id, name: edge.to.name },
    sources: edge.sources, lastSeen: edge.lastSeen ?? null };
}

// A single shortest route from the workflow entry is sufficient to explain each dependency.
function routesFromEntry(edges, entry) {
  const calls = new Map();
  for (const edge of edges) {
    if (!calls.has(edge.from.id)) calls.set(edge.from.id, []);
    calls.get(edge.from.id).push(edge);
  }
  const roots = edges.filter(edge => edge.sources.includes('configured-entry') && edge.to.id === entry.id);
  const start = roots[0]?.from.id ?? entry.id;
  const previous = new Map([[start, null]]);
  const queue = [start];
  for (let index = 0; index < queue.length; index++) {
    for (const edge of calls.get(queue[index]) ?? []) {
      if (previous.has(edge.to.id)) continue;
      previous.set(edge.to.id, edge);
      queue.push(edge.to.id);
    }
  }
  return endpoint => {
    const path = [];
    for (let edge = previous.get(endpoint); edge; edge = previous.get(edge.from.id)) path.push(edgeRecord(edge));
    return { fromEntry: previous.has(endpoint), edges: path.reverse() };
  };
}

export function assessImpact(map, confirmed, input, now = Date.now(), runtime = new Map()) {
  requireShape(input, ['kind', 'id']);
  assert.ok(types.includes(input.kind) && typeof input.id === 'string' && input.id.length <= 255, 'Choose a trust dependency');
  if (['certificate', 'credential', 'consumer-digest'].includes(input.kind)) assert.match(input.id, sha256, 'Enter a SHA-256 fingerprint');
  const subject = impactSubjects(map, confirmed, new Map(), now).find(item => item.kind === input.kind && item.id === input.id) ??
    (input.kind === 'certificate' && [...runtime.values()].some(entries => entries.length) ?
      { kind: 'certificate', id: input.id, name: 'mTLS certificate dependency' } : null);
  assert.ok(subject, 'Dependency is outside the current target inventory');
  const certificate = input.kind === 'certificate' ? map.certificates.find(item => item.sha256 === input.id) : null;
  const links = new Map((certificate?.paths ?? []).map(item => [hash({ workflow: item.workflow, path: item.path,
    vantage: item.vantage ?? null }), item]));
  const serviceLinks = new Map();
  for (const link of certificate?.services ?? []) {
    if (link.suppressed) continue;
    if (!serviceLinks.has(link.id)) serviceLinks.set(link.id, new Set());
    serviceLinks.get(link.id).add(link.source);
  }
  const dns = new Set(map.corrections.filter(item => item.kind === 'dns' && item.value.config.name === input.id).map(item => item.id));
  const workflows = new Map(map.workflows.map(item => [item.id, item]));
  const definitions = new Map(confirmed.map(item => [item.id, item]));
  const reports = [];
  const gaps = [];
  const graph = [];
  for (const id of new Set([...workflows.keys(), ...definitions.keys()])) {
    const discovery = workflows.get(id);
    const workflow = definitions.get(id);
    const name = workflow?.name ?? discovery.name;
    const paths = new Map(workflow?.health.paths.map(item => [item.path.id, item]));
    const edges = new Map(discovery?.edges.map(edge => [edge.id, edge]));
    for (const { path } of paths.values()) if (!edges.has(path.id)) edges.set(path.id, path);
    const route = routesFromEntry([...edges.values()], discovery?.entry ?? workflow.entry);
    const consumerContext = { at: new Date(now).toISOString(), since: workflow?.monitoringSince, maxAgeSeconds: workflow?.maxAgeSeconds };
    const matches = [];
    for (const edge of edges.values()) {
      const observation = paths.get(edge.id);
      const key = hash({ workflow: id, path: edge.id });
      const serviceLink = serviceLinks.get(edge.to.id);
      for (const check of observation ? pathChecks(observation) : [null]) {
        const vantage = check?.vantage ? { vantage: check.vantage } : {};
        const runtimeAssociations = (runtime.get(id) ?? []).filter(item =>
          item.rule.path === edge.id && item.rule.vantage === (check?.vantage ?? null));
        const consumerRows = ['certificate', 'consumer-digest'].includes(input.kind) ? (workflow?.consumerState ?? [])
          .filter(({ rule }) => rule.path === edge.id && rule.vantage === (check?.vantage ?? null)) : [];
        const consumerAssociations = consumerRows.map(item => consumerAssociation(item, input.id, consumerContext, input.kind)).filter(Boolean);
        const unknownConsumers = consumerRows.map(item => unknownConsumerImpact(item, consumerContext, input)).filter(Boolean);
        const owner = observation?.owner ?? edge.to.ci?.support ?? null;
        const pathLink = links.get(hash({ workflow: id, path: edge.id, vantage: check?.vantage ?? null }));
        const verifierRule = workflow?.decisions?.[edge.id];
        const credentialChecks = input.kind === 'credential' ? (check?.decisions ?? []).filter(item => item.decision?.credentialSha256 === input.id) : [];
        const presented = credentialChecks.find(item => item.purpose === 'operation');
        const retirementControl = credentialChecks.some(item => item.purpose === 'retirement');
        const trustAnchor = input.kind === 'certificate' && check?.trust === 'accepted' &&
          check.transport?.trustAnchorSha256 === input.id && Date.parse(check.expiresAt) > now;
        const basis = input.kind === 'certificate' ? [
          ...(trustAnchor ? ['tls-trust-anchor'] : []),
          ...(pathLink ? [pathLink.source] : []), ...(serviceLink ?? []),
          ...runtimeAssociations.map(item => 'mtls-' + item.role),
        ] : input.kind === 'credential' ? [
          ...(presented ? ['presented-to-verifier'] : []), ...(retirementControl ? ['retirement-control'] : []),
          ...(verifierRule?.retiredCredentialSha256 === input.id ? ['retirement-policy'] : []),
        ] : input.kind === 'dns' ? (dns.has(key) ? ['dns-policy'] : []) : input.kind === 'service' && edge.to.id === input.id ? [...edge.sources] : [];
        for (const link of consumerAssociations) {
          if (link.declared) basis.push('declared-consumer');
          if (link.bundles?.length) basis.push('ca-bundle-membership');
          for (const item of link.matching) basis.push('consumer-' + item.stage);
        }
        const associations = [...new Set(basis)];
        graph.push({ workflow: id, edge: edgeRecord(edge), required: Boolean(check), ...vantage,
          health: check?.status ?? null, observedAt: check?.observedAt ?? null, associations,
          ...(unknownConsumers.length && { unknownConsumers }) });
        if (!check || check.status === 'unverified') gaps.push({ workflow: id, name, path: edgeRecord(edge), ...vantage,
          reason: check ? 'Required path lacks current evidence' : 'Discovered path is outside confirmed monitoring' });
        for (const link of consumerAssociations) {
          if ([link.load, link.use].some(status => ['missing', 'stale', 'unknown', 'source-unenrolled'].includes(status))) {
            gaps.push({ workflow: id, name, path: edgeRecord(edge), ...vantage,
              reason: 'Consumer ' + link.id + ' has incomplete load or use evidence' });
          }
        }
        for (const consumer of unknownConsumers) {
          const support = owner?.id ? ' · Support group ' + owner.id : '';
          gaps.push({ workflow: id, version: workflow.version, name, path: edgeRecord(edge), ...vantage,
            consumer, supportGroup: owner?.id ?? null,
            reason: 'Consumer ' + consumer.id + ' has unknown trust material' + support });
        }
        if (!associations.length) continue;
        const chain = route(edge.from.id);
        const currentPresentation = presented && ['accepted', 'denied', 'policy-violation'].includes(presented.status) &&
          Date.parse(check.expiresAt) > now;
        const evidence = (check?.status !== 'unverified' || currentPresentation || trustAnchor) ? check?.evidence : null;
        const direct = evidence && (input.kind === 'certificate' ? trustAnchor ||
          (!check.ssh && check.identitySha256 === input.id && check.trust === 'accepted') :
          input.kind === 'credential' ? currentPresentation : input.kind === 'dns' ? check.dns?.name === input.id :
            input.kind === 'service' && edge.sources.includes('trace'));
        const observed = direct && chain.fromEntry;
        const confidence = observed ? 'observed' : runtimeAssociations.length && chain.fromEntry ? 'runtime-observed' :
          consumerAssociations.some(item => item.observed) && chain.fromEntry ? 'consumer-observed' : 'potential';
        const location = observed && workflow?.vantages?.[edge.id]?.find(item => item.id === check.vantage);
        const httpsLocation = hasHttpsEndpointPin(location?.endpoint) ? location : null;
        const ldapsLocation = trustAnchor && location?.endpoint?.operation === ldapsOperation ? location : null;
        matches.push({ path: edgeRecord(edge), chain, basis: associations, ...vantage, confidence,
          status: check?.status ?? 'unmonitored', owner,
          observedAt: check?.observedAt ?? null, evidence: observed ? evidence : null,
          ...(httpsLocation && { httpsLocation }),
          ...(ldapsLocation && { ldapsLocation }),
          ...(observed && trustAnchor && { certificateRole: 'trust-anchor' }),
          ...(runtimeAssociations.length && { runtimeAssociations, runtimePolicy: workflow.policy }),
          ...(consumerAssociations.length && { consumerAssociations }),
          ...(input.kind === 'credential' && observed && { verifierRule, verifierReceipt: presented.evidence,
            verifierStatus: presented.status, maxAgeSeconds: workflow.maxAgeSeconds }) });
      }
    }
    if (matches.length) reports.push({ workflow: id, name, version: workflow?.version ?? null, matches });
  }
  return { subject, revision: hash({ topology: map.revision, graph }), workflows: reports, gaps };
}

export function impactReport(trust, topology, target, input, now = Date.now()) {
  const scope = trust.scope(target);
  const workflows = trust.view(target, now).workflows;
  const runtime = input?.kind === 'certificate' && typeof input.id === 'string' && sha256.test(input.id) ?
    new Map(workflows.map(workflow => [workflow.id, trust.telemetry.peerReceipts(workflow, scope.selected.targetSha256, now, input.id)])) :
    new Map();
  const report = assessImpact(topology.map(target), workflows, input, now, runtime);
  for (const row of report.workflows) {
    if (workflows.find(workflow => workflow.id === row.workflow)?.policy && row.matches.some(match => match.consumerAssociations?.length)) {
      row.consumerEvidence = trust.consumerReport(target, row.workflow, now).evidence;
    }
  }
  const gapWorkflows = new Set(report.gaps.filter(gap => gap.consumer).map(gap => gap.workflow));
  const linkedReports = new Set(report.workflows.filter(item => item.consumerEvidence).map(item => item.workflow));
  const consumerCoverage = [...gapWorkflows].filter(workflow => !linkedReports.has(workflow))
    .map(workflow => trust.consumerReport(target, workflow, now).evidence);
  const evidence = seal({ schemaVersion: 1, kind: 'trust-impact', targetSha256: scope.selected.targetSha256,
    at: new Date(now).toISOString(), ...report, ...(gapWorkflows.size && { consumerCoverage }),
    ...(trust.coordinatorBuild && { coordinatorBuild: trust.coordinatorBuild }) }, scope.privateKey);
  return { ...report, evidence };
}

export function currentImpactSubjects(trust, topology, target, now = Date.now()) {
  const workflows = trust.view(target, now).workflows;
  const scope = trust.scope(target).selected.targetSha256;
  const runtime = new Map(workflows.map(workflow => [workflow.id, trust.telemetry.verifiedPeers(workflow, scope, now)]));
  return impactSubjects(topology.map(target), workflows, runtime, now);
}
