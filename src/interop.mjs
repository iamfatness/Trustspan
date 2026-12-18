import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { openSslStack, openSslVerifier } from './openssl.mjs';
import { command } from './process.mjs';
import { kemEvidence } from './interop-kem.mjs';
import { freshnessPolicy, freshnessPolicyPath } from './payment-policy.mjs';
import { junit, summary, writeEvidence } from './evidence.mjs';
import { liveCutoverEvidence, paymentFrame, strictGroupEvidence, tlsEvidence } from './tls.mjs';

const { values: args } = parseArgs({
  options: { output: { type: 'string' }, junit: { type: 'string' }, summary: { type: 'string' },
    'openssl-only': { type: 'boolean' } },
});
const fixture = fileURLToPath(new URL('../fixtures/payment.xml', import.meta.url));
const javaSources = ['Peer.java', 'PaymentPolicy.java', 'PaymentSigner.java', 'Pkcs11PaymentSigner.java', 'KemPeer.java'].map(name =>
  fileURLToPath(new URL(`../java/${name}`, import.meta.url)));
const migrationPolicy = JSON.parse(readFileSync(new URL('../fixtures/migration.json', import.meta.url), 'utf8'));

function javaStack(workspace, material) {
  const jars = process.env.TRUSTSPAN_BC_CLASSPATH;
  if (!jars) throw new Error('Set TRUSTSPAN_BC_CLASSPATH to the Bouncy Castle dependency classpath');
  const compiler = process.env.TRUSTSPAN_JAVAC ?? 'javac';
  const program = process.env.TRUSTSPAN_JAVA ?? 'java';
  command(compiler, ['-cp', jars, '-d', workspace, ...javaSources]);
  const classpath = workspace + delimiter + jars;
  const base = [`-Dtrustspan.freshness.policy=${freshnessPolicyPath}`, '-Dtrustspan.freshness.fixtureClock=true', '-cp', classpath, 'Peer'];
  const java = (args, options) => command(program, [...base, ...args], options);
  return {
    program, base,
    version: java(['version']).stdout.trim(),
    kem: {
      encapsulate: (key, output, secret) => command(program, ['-cp', classpath, 'KemPeer', 'encapsulate', key, output, secret]),
      decapsulate: (key, input, secret) => command(program, ['-cp', classpath, 'KemPeer', 'decapsulate', key, input, secret]),
    },
    sign(output, credential = material.credentials.current, content = material.payload) {
      java(['sign', content, credential.cert, credential.derKey, output]);
    },
    verify(content, signature, signer = material.credentials.current.cert) {
      const result = java(['verify', content, signature, signer, material.root], { allowFailure: true });
      if (result.status === 0) return true;
      if (result.status !== 4) throw new Error(`Bouncy Castle CMS verification failed unexpectedly: ${result.stderr.trim()}`);
      return false;
    },
  };
}

async function run() {
  const workspace = mkdtempSync(join(tmpdir(), 'trustspan-lab-'));
  try {
    const program = process.env.TRUSTSPAN_OPENSSL ?? 'openssl';
    const openssl = openSslStack(program, workspace, fixture);
    const { expired, untrusted, foreignRoot } = openssl.issueRejectionSigners();
    const credentials = { ...openssl.credentials, expired, untrusted };
    const foreignVerifier = openSslVerifier(program, workspace, foreignRoot, untrusted.cert);
    const java = args['openssl-only'] ? null : javaStack(workspace, openssl);
    const cases = [
      { direction: 'OpenSSL → OpenSSL', producer: openssl, consumer: openssl, filename: 'openssl.der' },
    ];
    if (java) {
      cases.push(
        { direction: 'OpenSSL → Bouncy Castle', producer: openssl, consumer: java, filename: 'openssl.der' },
        { direction: 'Bouncy Castle → OpenSSL', producer: java, consumer: openssl, filename: 'bouncy-castle.der' },
      );
    }
    const cms = cases.map(({ direction, producer, consumer, filename }) => {
      const signature = join(workspace, filename);
      producer.sign(signature);
      assert.ok(consumer.verify(openssl.payload, signature), `${direction} rejected the fixture`);
      assert.ok(!consumer.verify(openssl.invalidPayload, signature), `${direction} accepted the altered fixture`);
      return { direction, signatureBytes: readFileSync(signature).length, valid: 'accepted', modified: 'rejected' };
    });
    const fixtureText = readFileSync(openssl.payload, 'utf8');
    function changeHeaderParty(name, from, to) {
      const path = join(workspace, name + '.xml');
      const altered = fixtureText.replace(`>${from}<`, `>${to}<`);
      assert.notEqual(altered, fixtureText, 'Fixture party marker is missing');
      writeFileSync(path, altered);
      return path;
    }
    const wrongRecipient = changeHeaderParty('wrong-recipient', 'LAB-BANK-B', 'LAB-BANK-C');
    const wrongSender = changeHeaderParty('wrong-sender', 'LAB-BANK-A', 'LAB-BANK-C');
    const { version, fixtureReceivedAt, fixtureReceivedAtMs, maxAgeSeconds, maxFutureSkewSeconds } = freshnessPolicy;
    const originalCreatedAt = `<CreDt>${fixtureReceivedAt}</CreDt>`;
    assert.ok(fixtureText.includes(originalCreatedAt), 'Fixture creation time must match the reference clock');
    const at = seconds => new Date(fixtureReceivedAtMs + seconds * 1000).toISOString().replace('.000Z', 'Z');
    const freshnessCases = [
      { scenario: 'signed creation time at the oldest allowed second', time: at(-maxAgeSeconds), expected: 0 },
      { scenario: 'signed creation time at the latest allowed second', time: at(maxFutureSkewSeconds), expected: 0 },
      { scenario: 'stale signed creation time', time: at(-maxAgeSeconds - 1), expected: 4 },
      { scenario: 'future signed creation time', time: at(maxFutureSkewSeconds + 1), expected: 4 },
      { scenario: 'invalid signed creation date', time: '2026-02-30T12:00:00Z', expected: 2 },
      { scenario: 'missing signed creation time', time: null, expected: 2 },
    ];
    const wireCases = java ? cases.slice(1) : cases;
    const tests = wireCases.flatMap(({ direction, filename, producer, consumer }, index) => {
      const signatures = { current: join(workspace, filename) };
      for (const key of ['replacement', 'expired', 'untrusted']) {
        signatures[key] = join(workspace, `${key}-${index}.der`);
        producer.sign(signatures[key], credentials[key]);
      }
      assert.ok(foreignVerifier.verify(openssl.payload, signatures.untrusted),
        'Untrusted signer must produce valid CMS under its actual issuer');
      const sameIdSignature = join(workspace, `same-id-${index}.der`);
      const wrongRecipientSignature = join(workspace, `wrong-recipient-${index}.der`);
      const wrongSenderSignature = join(workspace, `wrong-sender-${index}.der`);
      producer.sign(wrongSenderSignature, credentials.current, wrongSender);
      assert.ok(consumer.verify(wrongSender, wrongSenderSignature), 'Wrong-sender fixture must be cryptographically valid');
      producer.sign(sameIdSignature, openssl.credentials.current, openssl.invalidPayload);
      producer.sign(wrongRecipientSignature, openssl.credentials.current, wrongRecipient);
      assert.ok(consumer.verify(openssl.invalidPayload, sameIdSignature), 'Re-signed duplicate must be cryptographically valid');
      assert.ok(consumer.verify(wrongRecipient, wrongRecipientSignature), 'Wrong-recipient fixture must be cryptographically valid');
      const restartLedger = join(workspace, `ledger-restart-${index}`);
      const raceLedger = join(workspace, `ledger-race-${index}`);
      mkdirSync(restartLedger);
      mkdirSync(raceLedger);
      assert.ok(consumer.verify(openssl.payload, signatures.replacement, openssl.credentials.replacement.cert),
        `${direction} rejected the replacement signature with its own trust pin`);

      function wireTest({ scenario, payment, expected, key, allowed, stage, ledger, signature, crl }, number) {
        const frame = join(workspace, `frame-${index}-${number}`);
        writeFileSync(frame, paymentFrame(readFileSync(payment), readFileSync(signature ?? signatures[key])));
        return { direction, scenario, stage, key, frame, expected, ledger, crl, receivedAtMs: fixtureReceivedAtMs,
          allowedSigners: allowed.map(label => credentials[label].cert) };
      }

      const freshnessLedger = join(workspace, `ledger-freshness-${index}`);
      mkdirSync(freshnessLedger);
      const freshTests = freshnessCases.map(({ scenario, time, expected }, number) => {
        const payment = join(workspace, `freshness-${index}-${number}.xml`);
        const signature = join(workspace, `freshness-${index}-${number}.der`);
        const replacement = time === null ? '' : `<CreDt>${time}</CreDt>`;
        writeFileSync(payment, fixtureText.replace(originalCreatedAt, replacement));
        producer.sign(signature, credentials.current, payment);
        return { scenario, payment, signature, expected, key: 'current', allowed: ['current'],
          stage: 'freshness', ledger: expected === 0 ? undefined : freshnessLedger };
      });
      const all = [
        { scenario: 'original payment', payment: openssl.payload, expected: 0, key: 'current', allowed: ['current'], stage: 'baseline' },
        { scenario: 'altered amount', payment: openssl.invalidPayload, expected: 1, key: 'current', allowed: ['current'], stage: 'baseline' },
        { scenario: 'altered protected header', payment: wrongRecipient, expected: 1,
          key: 'current', allowed: ['current'], stage: 'baseline' },
        { scenario: 'valid signature with wrong sender', payment: wrongSender, signature: wrongSenderSignature,
          expected: 2, key: 'current', allowed: ['current'], stage: 'business-policy' },
        { scenario: 'expired signing certificate under the expected root', payment: openssl.payload, expected: 1,
          key: 'expired', allowed: ['expired'], stage: 'certificate-trust' },
        { scenario: 'pinned signing certificate under a different root key', payment: openssl.payload, expected: 1,
          key: 'untrusted', allowed: ['untrusted'], stage: 'certificate-trust' },
        { scenario: 'valid signature with wrong recipient', payment: wrongRecipient, signature: wrongRecipientSignature,
          expected: 2, key: 'current', allowed: ['current'], stage: 'business-policy' },
        { scenario: 'first delivery', payment: openssl.payload, expected: 0, ledger: restartLedger,
          key: 'current', allowed: ['current'], stage: 'duplicate-control' },
        { scenario: 'duplicate across receiver instances', payment: openssl.payload, expected: 3, ledger: restartLedger,
          key: 'current', allowed: ['current'], stage: 'duplicate-control' },
        { scenario: 're-signed changed amount with an accepted message ID', payment: openssl.invalidPayload,
          signature: sameIdSignature, expected: 3, ledger: restartLedger, key: 'current', allowed: ['current'], stage: 'duplicate-control' },
        { scenario: 'two concurrent deliveries', payment: openssl.payload, expected: [0, 3], ledger: raceLedger,
          key: 'current', allowed: ['current'], stage: 'duplicate-control' },
        { scenario: 'trusted pin whose certificate is on the issuer CRL', payment: openssl.payload, expected: 1,
          key: 'current', allowed: ['current', 'replacement'], stage: 'certificate-revocation', crl: openssl.revocationList },
        { scenario: 'replacement certificate with the same issuer CRL', payment: openssl.payload, expected: 0,
          key: 'replacement', allowed: ['current', 'replacement'], stage: 'certificate-revocation', crl: openssl.revocationList },
        ...freshTests,
        { scenario: 'fresh payment with the same ID after timestamp rejections', payment: openssl.payload, expected: 0,
          key: 'current', allowed: ['current'], stage: 'freshness', ledger: freshnessLedger },
        ...migrationPolicy.cases.map(test => ({
          ...test, payment: openssl.payload, expected: test.verdict === 'accepted' ? 0 : 1,
          allowed: migrationPolicy.stages[test.stage].allowed,
        })),
      ];
      return all.map(wireTest);
    });
    return {
      profile: 'trustspan-lab-0.1-draft',
      evidenceClass: 'fixture',
      scope: java ? 'two-stack' : 'openssl-only',
      message: 'pacs.008.001.08',
      header: 'head.001.001.02',
      fixtureSha256: createHash('sha256').update(readFileSync(fixture)).digest('hex'),
      migrationPolicyVersion: migrationPolicy.version,
      freshnessPolicy: { version, fixtureReceivedAt, maxAgeSeconds, maxFutureSkewSeconds },
      implementations: {
        cmsOpenSsl: openssl.version, tlsNodeOpenSsl: process.versions.openssl,
        ...(java && { bouncyCastle: java.version }),
      },
      kem: kemEvidence(program, workspace, java?.kem),
      cms: { algorithm: 'ML-DSA-65', format: 'detached CMS', cases: cms },
      tls: {
        authentication: 'Lab-pinned RSA-3072 server certificate',
        cases: await tlsEvidence(openssl, java, tests),
        strictGroup: await strictGroupEvidence(openssl),
        liveCutover: await liveCutoverEvidence(openssl, java, tests, workspace),
      },
    };
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

let result;
try {
  result = await run();
} catch (error) {
  if (args.junit) writeEvidence(args.junit, junit(null, error));
  throw error;
}
const report = JSON.stringify(result, null, 2) + '\n';
writeEvidence(args.output, report);
if (args.junit) writeEvidence(args.junit, junit(result));
if (args.summary) writeEvidence(args.summary, summary(result));
process.stdout.write(report);
