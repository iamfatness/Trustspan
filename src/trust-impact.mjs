import assert from 'node:assert/strict';
import { seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';

const types = ['certificate', 'credential', 'dns', 'service'];

export function impactSubjects(map, confirmed) {
  const dns = [...new Set(map.corrections.filter(item => item.kind === 'dns').map(item => item.value.config.name))];
  const credentials = new Map();
  for (const workflow of confirmed) {
    for (const rule of Object.values(workflow.decisions ?? {})) {
      if (rule.retiredCredentialSha256) credentials.set(rule.retiredCredentialSha256, rule.source);
    }
    for (const path of workflow.health.paths) {
      for (const check of pathChecks(path)) {
        for (const { decision } of check.decisions ?? []) {
          if (decision) credentials.set(decision.credentialSha256, decision.source);
        }
      }
    }
  }
  return [
    ...map.certificates.map(item => ({ kind: 'certificate', id: item.sha256,
      name: [...new Set((item.issuers ?? []).map(issuer => issuer.label))].join(', ') || item.sha256 })),
    ...[...credentials].map(([id, name]) => ({ kind: 'credential', id, name })),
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

export function assessImpact(map, confirmed, input, now = Date.now()) {
  requireShape(input, ['kind', 'id']);
  assert.ok(types.includes(input.kind) && typeof input.id === 'string' && input.id.length <= 255, 'Choose a trust dependency');
  if (['certificate', 'credential'].includes(input.kind)) assert.match(input.id, sha256, 'Enter a SHA-256 fingerprint');
  const subject = impactSubjects(map, confirmed).find(item => item.kind === input.kind && item.id === input.id);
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
    const matches = [];
    for (const edge of edges.values()) {
      const observation = paths.get(edge.id);
      const key = hash({ workflow: id, path: edge.id });
      const serviceLink = serviceLinks.get(edge.to.id);
      for (const check of observation ? pathChecks(observation) : [null]) {
        const vantage = check?.vantage ? { vantage: check.vantage } : {};
        const pathLink = links.get(hash({ workflow: id, path: edge.id, vantage: check?.vantage ?? null }));
        const verifierRule = workflow?.decisions?.[edge.id];
        const credentialChecks = input.kind === 'credential' ? (check?.decisions ?? []).filter(item => item.decision?.credentialSha256 === input.id) : [];
        const presented = credentialChecks.find(item => item.purpose === 'operation');
        const retirementControl = credentialChecks.some(item => item.purpose === 'retirement');
        const basis = input.kind === 'certificate' ? [...new Set([
          ...(pathLink ? [pathLink.source] : []), ...(serviceLink ?? []),
        ])] : input.kind === 'credential' ? [
          ...(presented ? ['presented-to-verifier'] : []), ...(retirementControl ? ['retirement-control'] : []),
          ...(verifierRule?.retiredCredentialSha256 === input.id ? ['retirement-policy'] : []),
        ] : input.kind === 'dns' ? (dns.has(key) ? ['dns-policy'] : []) : edge.to.id === input.id ? edge.sources : [];
        graph.push({ workflow: id, edge: edgeRecord(edge), required: Boolean(check), ...vantage,
          health: check?.status ?? null, observedAt: check?.observedAt ?? null, associations: basis });
        if (!check || check.status === 'unverified') gaps.push({ workflow: id, name, path: edgeRecord(edge), ...vantage,
          reason: check ? 'Required path lacks current evidence' : 'Discovered path is outside confirmed monitoring' });
        if (!basis.length) continue;
        const chain = route(edge.from.id);
        const currentPresentation = presented && ['accepted', 'denied', 'policy-violation'].includes(presented.status) &&
          Date.parse(check.expiresAt) > now;
        const evidence = (check?.status !== 'unverified' || currentPresentation) ? check?.evidence : null;
        const direct = evidence && (input.kind === 'certificate' ? !check.ssh && check.identitySha256 === input.id && check.trust === 'accepted' :
          input.kind === 'credential' ? currentPresentation : input.kind === 'dns' ? check.dns?.name === input.id : edge.sources.includes('trace'));
        matches.push({ path: edgeRecord(edge), chain, basis, ...vantage, confidence: direct && chain.fromEntry ? 'observed' : 'potential',
          status: check?.status ?? 'unmonitored', owner: observation?.owner ?? edge.to.ci?.support ?? null,
          observedAt: check?.observedAt ?? null, evidence: direct && chain.fromEntry ? evidence : null,
          ...(input.kind === 'credential' && direct && chain.fromEntry && { verifierRule, verifierReceipt: presented.evidence,
            verifierStatus: presented.status, maxAgeSeconds: workflow.maxAgeSeconds }) });
      }
    }
    if (matches.length) reports.push({ workflow: id, name, version: workflow?.version ?? null, matches });
  }
  return { subject, revision: hash({ topology: map.revision, graph }), workflows: reports, gaps };
}

export function impactReport(trust, topology, target, input, now = Date.now()) {
  const scope = trust.scope(target);
  const report = assessImpact(topology.map(target), trust.view(target, now).workflows, input, now);
  const evidence = seal({ schemaVersion: 1, kind: 'trust-impact', targetSha256: scope.selected.targetSha256,
    at: new Date(now).toISOString(), ...report }, scope.privateKey);
  return { ...report, evidence };
}
