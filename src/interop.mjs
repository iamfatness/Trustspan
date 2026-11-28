import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { openSslStack } from './openssl.mjs';
import { command } from './process.mjs';
import { paymentFrame, strictGroupEvidence, tlsEvidence } from './tls.mjs';

const { values: args } = parseArgs({
  options: { output: { type: 'string' }, 'openssl-only': { type: 'boolean' } },
});
const fixture = fileURLToPath(new URL('../fixtures/payment.xml', import.meta.url));
const javaSource = fileURLToPath(new URL('../java/Peer.java', import.meta.url));
const migrationPolicy = JSON.parse(readFileSync(new URL('../fixtures/migration.json', import.meta.url), 'utf8'));

function javaStack(workspace, material) {
  const jars = process.env.TRUSTSPAN_BC_CLASSPATH;
  if (!jars) throw new Error('Set TRUSTSPAN_BC_CLASSPATH to the Bouncy Castle dependency classpath');
  const compiler = process.env.TRUSTSPAN_JAVAC ?? 'javac';
  const program = process.env.TRUSTSPAN_JAVA ?? 'java';
  command(compiler, ['-cp', jars, '-d', workspace, javaSource]);
  const base = ['-cp', workspace + delimiter + jars, 'Peer'];
  const java = (args, options) => command(program, [...base, ...args], options);
  return {
    program, base,
    version: java(['version']).stdout.trim(),
    sign(output, credential = material.credentials.current) {
      java(['sign', material.payload, credential.cert, credential.derKey, output]);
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
    const openssl = openSslStack(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', workspace, fixture);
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
    const wireCases = java ? cases.slice(1) : cases;
    const tests = wireCases.flatMap(({ direction, filename, producer, consumer }, index) => {
      const signatures = { current: join(workspace, filename), replacement: join(workspace, `replacement-${index}.der`) };
      producer.sign(signatures.replacement, openssl.credentials.replacement);
      assert.ok(consumer.verify(openssl.payload, signatures.replacement, openssl.credentials.replacement.cert),
        `${direction} rejected the replacement signature with its own trust pin`);

      function wireTest({ scenario, payment, expected, key, allowed, stage }, number) {
        const frame = join(workspace, `frame-${index}-${number}`);
        writeFileSync(frame, paymentFrame(readFileSync(payment), readFileSync(signatures[key])));
        return { direction, scenario, stage, key, frame, expected,
          allowedSigners: allowed.map(label => openssl.credentials[label].cert) };
      }

      const all = [
        { scenario: 'original payment', payment: openssl.payload, expected: 0, key: 'current', allowed: ['current'], stage: 'baseline' },
        { scenario: 'altered amount', payment: openssl.invalidPayload, expected: 1, key: 'current', allowed: ['current'], stage: 'baseline' },
        ...migrationPolicy.cases.map(test => ({
          ...test, payment: openssl.payload, expected: test.verdict === 'accepted' ? 0 : 1,
          allowed: migrationPolicy.stages[test.stage].allowed,
        })),
      ];
      return all.map(wireTest);
    });
    return {
      profile: 'trustspan-lab-0.1-draft',
      scope: java ? 'two-stack' : 'openssl-only',
      message: 'pacs.008.001.08',
      header: 'head.001.001.02',
      fixtureSha256: createHash('sha256').update(readFileSync(fixture)).digest('hex'),
      migrationPolicyVersion: migrationPolicy.version,
      implementations: {
        cmsOpenSsl: openssl.version, tlsNodeOpenSsl: process.versions.openssl,
        ...(java && { bouncyCastle: java.version }),
      },
      cms: { algorithm: 'ML-DSA-65', format: 'detached CMS', cases: cms },
      tls: {
        authentication: 'Lab-pinned RSA-3072 server certificate',
        cases: await tlsEvidence(openssl, java, tests),
        strictGroup: await strictGroupEvidence(openssl),
      },
    };
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

const report = JSON.stringify(await run(), null, 2) + '\n';
if (args.output) {
  const output = resolve(args.output);
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, report);
}
process.stdout.write(report);
