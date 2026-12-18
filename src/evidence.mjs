import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

export function writeEvidence(path, content) {
  if (!path) return;
  const absolute = resolve(path);
  mkdirSync(dirname(absolute), { recursive: true });
  writeFileSync(absolute, content);
}

const escaped = value => String(value).replace(/[&<>"']/g,
  char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[char]);

function suiteCases(report) {
  return [
    ...report.kem.cases.flatMap(result => [
      { id: 'TS-KEM-01', name: `${result.direction}: derives the same ML-KEM-768 shared secret` },
      { id: 'TS-KEM-01', name: `${result.direction}: derives a different secret for changed ciphertext` },
    ]),
    ...report.cms.cases.flatMap(result => [
      { id: 'TS-CMS-01', name: `${result.direction}: verifies original CMS` },
      { id: 'TS-CMS-01', name: `${result.direction}: rejects changed signed bytes` },
    ]),
    ...report.tls.cases.map(result => {
      const requirements = {
        'business-policy': 'TS-ID-01',
        'certificate-trust': 'TS-ID-01',
        'duplicate-control': 'TS-REPLAY-01',
        freshness: 'TS-FRESH-01',
        baseline: 'TS-MSG-01',
      };
      return { id: requirements[result.stage] ?? 'TS-KEY-01',
        name: `${result.direction}: ${result.scenario} (${result.verdict})` };
    }),
    ...report.tls.liveCutover.flatMap(sequence => sequence.steps.map(step =>
      ({ id: 'TS-KEY-01', name: `${sequence.direction}: live cutover, ${step.scenario} (${step.verdict})` }))),
    { id: 'TS-TLS-01', name: 'OpenSSL rejects a classical-only key share under the strict profile' },
  ];
}

export function junit(report, error) {
  const cases = report ? suiteCases(report) : [{ id: 'Trustspan', name: 'Interop run' }];
  const testCases = cases.map(test => {
    const start = `<testcase classname="${escaped(test.id)}" name="${escaped(test.name)}"`;
    return error ? `${start}><failure>${escaped(error.message)}</failure></testcase>` : `${start}/>`;
  });
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="Trustspan Interop Lab" tests="${cases.length}" failures="${error ? 1 : 0}">`,
    ...testCases.map(test => '  ' + test),
    '</testsuite>', '',
  ].join('\n');
}

export function summary(report) {
  const cutover = report.tls.liveCutover.flatMap(sequence => sequence.steps);
  return [
    '# Trustspan conformance summary', '',
    `- Evidence class: ${report.evidenceClass}`,
    `- Scope: ${report.scope}`,
    `- Profile: ${report.profile}`,
    `- Freshness policy: ${report.freshnessPolicy.version} at ${report.freshnessPolicy.fixtureReceivedAt}`,
    `- Fixture SHA-256: \`${report.fixtureSha256}\``,
    `- Standalone ML-KEM-768 comparisons: ${report.kem.cases.length}`,
    ...report.kem.cases.map(result => `  - ${result.direction}: matching secret for valid ciphertext, different secret for changed ciphertext`),
    `- Detached CMS comparisons: ${report.cms.cases.length}`,
    `- Signed payment wire outcomes: ${report.tls.cases.length}`,
    `- Outcomes during live cutover: ${cutover.length}`,
    `- Strict classical-only handshake: ${report.tls.strictGroup.verdict}`, '',
    '| Stack direction | Scenario | Result |',
    '|---|---|---|',
    ...report.tls.cases.map(result => `| ${result.direction} | ${result.scenario} | ${result.verdict} |`), '',
  ].join('\n');
}
