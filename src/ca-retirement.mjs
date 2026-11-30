import assert from 'node:assert/strict';
import { sha256 } from './release-state.mjs';

const modes = ['hybrid', 'classical'];
const anchorOf = path => {
  const chain = path.authentication.chain;
  const anchor = chain.at(-1);
  return path.group && path.authentication.status !== 'unknown' &&
    anchor?.role === 'anchor' && chain[0].role === 'leaf' ? anchor : null;
};

export function caRetirementPreview(inventory, requestedFingerprint) {
  const available = new Map();
  for (const row of inventory) {
    if (row.coverage !== 'current') continue;
    const serving = modes.map(mode => anchorOf(row.report.active[mode])).filter(Boolean);
    const published = row.report.trust?.status === 'observed' ? row.report.trust.anchors : [];
    for (const cert of [...serving, ...published]) {
      const entry = available.get(cert.sha256) ?? { sha256: cert.sha256, keyType: cert.keyType, rsaBits: cert.rsaBits,
        environments: [], servingTargets: 0 };
      if (!entry.environments.includes(row.environment)) entry.environments.push(row.environment);
      available.set(cert.sha256, entry);
    }
    for (const fingerprint of new Set(serving.map(cert => cert.sha256))) available.get(fingerprint).servingTargets++;
  }
  const anchors = [...available.values()].sort((left, right) =>
    right.servingTargets - left.servingTargets || (right.rsaBits ?? 0) - (left.rsaBits ?? 0) ||
    left.environments[0].localeCompare(right.environments[0]) || left.sha256.localeCompare(right.sha256));
  const selected = requestedFingerprint?.replaceAll(':', '').toLowerCase() ?? anchors[0]?.sha256 ?? null;
  if (selected !== null) assert.match(selected, sha256, 'Enter a SHA-256 certificate fingerprint');
  if (selected === null) return { anchors, selected, targets: [], outcome: 'needs-evidence' };
  const targets = inventory.map(row => {
    const { target, environment, observedAt, coverage, report } = row;
    const current = coverage === 'current';
    const paths = modes.map(mode => {
      const path = current ? report.active[mode] : null;
      const anchor = path && anchorOf(path);
      return { mode, group: path?.group ?? null, anchor: anchor?.sha256 ?? null,
        state: !anchor ? 'unknown' : anchor.sha256 === selected ? 'uses-anchor' : 'other-anchor' };
    });
    const trust = current && report.trust?.status === 'observed' ? report.trust.anchors : null;
    const bundle = !trust ? 'unknown' : trust.some(cert => cert.sha256 === selected) ? 'contains-anchor' : 'other-anchors';
    const outcome = paths.some(path => path.state === 'uses-anchor') ? 'blocked' :
      bundle === 'contains-anchor' || paths.some(path => path.state === 'unknown') ? 'needs-evidence' : 'clear-in-samples';
    return { target, environment, owner: report?.owner ?? null, observedAt, coverage, paths, bundle, outcome };
  });
  const outcome = targets.some(row => row.outcome === 'blocked') ? 'blocked' :
    targets.length && targets.every(row => row.outcome === 'clear-in-samples') ? 'clear-in-samples' : 'needs-evidence';
  return { anchors, selected, targets, outcome };
}
