import assert from 'node:assert/strict';
import { verifyReleaseExport } from './release-journal.mjs';
import { hash, requireShape } from './release-state.mjs';
import { unknownArtifactSignerSha256 } from './trust-decisions.mjs';
import { pathChecks } from './trust-vantages.mjs';

export const incidentDeploymentLimit = 8;
export const incidentDeploymentBytes = 512 * 1024;

export function incidentDeploymentWindow({ events, checks }) {
  const freshness = checks[0]?.maxAgeSeconds;
  if (!Number.isSafeInteger(freshness) || freshness < 60 || freshness > 86400) return null;
  const opened = Date.parse(events[0].at);
  if (!Number.isFinite(opened)) return null;
  return { from: new Date(opened - freshness * 1000).toISOString(), to: events.at(-1).at };
}

function linkArtifactDecision(incident, deployment, path, version, maxAgeSeconds) {
  for (const [index, event] of incident.events.entries()) {
    const checkpoint = incident.checks[index];
    if (checkpoint?.version !== version || event.at < deployment.at) continue;
    const group = checkpoint.paths.find(item => item.path.id === path);
    if (!group) continue;
    for (const check of pathChecks(group)) {
      if (!(event.affected ?? event.findings).some(finding => finding.path === path &&
          (finding.vantage ?? null) === (check.vantage ?? null))) continue;
      const decision = check.decisions?.find(record => record.purpose === 'operation');
      if (!decision?.evidence || !['accepted', 'denied', 'policy-violation'].includes(decision.status) ||
          decision.decision.profile !== 'artifact-signature' || decision.decision.artifactSha256 !== deployment.artifactSha256 ||
          !decision.receivedAt || decision.receivedAt > event.at) continue;
      const { credentialSha256, artifactSignatureAlgorithm } = decision.decision;
      if (credentialSha256 === unknownArtifactSignerSha256 ||
          (artifactSignatureAlgorithm && credentialSha256 !== deployment.publisherSha256)) continue;
      const installed = deployment.observations.findLast(observation =>
        observation.receivedAt <= event.at && observation.observedAt <= decision.observedAt);
      if (installed?.status !== 'verified' ||
          Date.parse(decision.observedAt) - Date.parse(installed.observedAt) >= maxAgeSeconds * 1000) continue;
      return { installedAt: installed.observedAt, decisionAt: decision.observedAt, checkpointAt: event.at,
        observer: check.vantage ?? null, policy: checkpoint.policy, operationSha256: decision.decision.operationSha256,
        decision: decision.status, decisionEvidenceSha256: hash(decision.evidence),
        ...(artifactSignatureAlgorithm && { publisherSha256: credentialSha256, artifactSignatureAlgorithm }) };
    }
  }
  return null;
}

export function incidentArtifactDeployments(release, deployments, incident, window, maxAgeSeconds) {
  const { artifact } = release;
  if (!artifact || artifact.workflow.id !== incident.workflow) return [];
  const { path, version } = artifact.workflow;
  if (!incident.events.some((event, index) => incident.checks[index]?.version === version &&
      (event.affected ?? event.findings).some(finding => finding.path === path))) return [];
  return deployments.filter(deployment => deployment.at >= window.from && deployment.at <= window.to)
    .map(deployment => ({ releaseId: release.releaseId, path, version, direction: deployment.direction,
      at: deployment.at, artifactSha256: deployment.artifactSha256,
      link: linkArtifactDecision(incident, deployment, path, version, maxAgeSeconds) }));
}

export function incidentDeploymentContext(window, records, truncated) {
  const changes = records.map(({ link, ...change }, index) => {
    const interrupted = link && records.some((other, otherIndex) => otherIndex !== index && other.path === change.path &&
      other.at >= change.at && other.at <= link.decisionAt);
    return link && !truncated && !interrupted ? { ...change, status: 'decision-linked', ...link } : { ...change, status: 'candidate' };
  }).sort((a, b) => a.at.localeCompare(b.at) || a.releaseId.localeCompare(b.releaseId));
  return { ...window, truncated, changes };
}

export function verifyIncidentDeploymentContext(evidence, incident, scope, now) {
  requireShape(evidence, ['releases', 'truncated']);
  assert.equal(typeof evidence.truncated, 'boolean');
  assert.ok(Array.isArray(evidence.releases) && evidence.releases.length <= incidentDeploymentLimit &&
    Buffer.byteLength(JSON.stringify(evidence.releases)) <= incidentDeploymentBytes, 'Incident deployment context exceeds its evidence limit');
  assert.ok(scope.artifactPolicy, 'Incident deployment context requires an enrolled artifact policy');
  const window = incidentDeploymentWindow(incident);
  assert.ok(window, 'Incident deployment context requires a retained opening checkpoint');
  const ids = new Set();
  const records = evidence.releases.flatMap(document => {
    const release = verifyReleaseExport(document, scope, now, { includeArtifactDeployments: true });
    assert.ok(release.exportedAt <= incident.at, 'Release evidence was recorded after the incident export');
    assert.ok(!ids.has(release.releaseId), 'Incident deployment context repeats a release');
    ids.add(release.releaseId);
    const changes = incidentArtifactDeployments(release, release.artifactDeployments, incident, window, scope.trust.maxObservationAgeSeconds);
    assert.ok(changes.length, 'Deployment is outside the affected incident workflow, path, revision, or time window');
    return changes;
  });
  return incidentDeploymentContext(window, records, evidence.truncated);
}
