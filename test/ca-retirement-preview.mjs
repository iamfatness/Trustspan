import assert from 'node:assert/strict';
import { caRetirementPreview } from '../src/ca-retirement.mjs';

const selected = 'a1'.repeat(32);
const replacement = 'b2'.repeat(32);
const leaf = { role: 'leaf', sha256: 'c3'.repeat(32) };
const cert = sha256 => ({ role: 'anchor', sha256, keyType: 'ec', rsaBits: null });
const path = (anchor, group) => ({ group, authentication: {
  status: anchor ? 'no-rsa-observed' : 'unknown', chain: anchor ? [leaf, cert(anchor)] : [],
} });
const row = (target, hybrid, classical, extras = {}) => ({
  target, environment: 'staging', observedAt: '2026-11-30T04:30:00Z', coverage: extras.coverage ?? 'current',
  report: { owner: 'platform', trust: extras.trust ?? null, active: {
    hybrid: path(hybrid, 'X25519MLKEM768'), classical: path(classical, 'X25519'),
  } },
});

const preview = caRetirementPreview([
  row('uses-currently', selected, null),
  row('partial-client-coverage', replacement, null),
  row('other-anchor', replacement, replacement),
  row('published-overlap', replacement, replacement, { trust: { status: 'observed', anchors: [cert(selected)] } }),
  row('stale-old-route', selected, selected, { coverage: 'stale' }),
  { target: 'unobserved', environment: 'staging', observedAt: null, coverage: 'unobserved', report: null },
], (selected.match(/../g).join(':')).toUpperCase());

assert.equal(preview.selected, selected);
assert.equal(preview.outcome, 'blocked');
assert.deepEqual(preview.anchors.map(item => item.servingTargets), [3, 1]);
assert.deepEqual(preview.targets.map(item => item.outcome),
  ['blocked', 'needs-evidence', 'clear-in-samples', 'needs-evidence', 'needs-evidence', 'needs-evidence']);
assert.equal(preview.targets[3].bundle, 'contains-anchor');
assert.deepEqual(preview.targets[4].paths.map(item => item.state), ['unknown', 'unknown']);
assert.equal(caRetirementPreview([row('other-anchor', replacement, replacement)], selected).outcome, 'clear-in-samples');
assert.equal(caRetirementPreview([row('stale', selected, selected, { coverage: 'stale' })]).selected, null);
assert.equal(caRetirementPreview([], selected).outcome, 'needs-evidence');
assert.throws(() => caRetirementPreview([], 'not-a-fingerprint'), /SHA-256/);
console.log('Verified CA matching, observed-only clearance, incomplete coverage, bundles and stale evidence.');
