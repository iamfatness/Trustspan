import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { command } from './process.mjs';

export function openSslStack(program, workspace, fixture) {
  const path = name => join(workspace, name);
  const openssl = (args, options) => command(program, args, options);
  const version = openssl(['version']).stdout.trim();
  const payload = path('payment.xml');
  const invalidPayload = path('changed-payment.xml');
  copyFileSync(fixture, payload);
  const original = readFileSync(payload, 'utf8');
  const changed = original.replace('>42.00<', '>43.00<');
  if (original === changed) throw new Error('Fixture amount marker is missing');
  writeFileSync(invalidPayload, changed);

  const root = path('root.pem');
  const rootKey = path('root-key.pem');
  const signerExtensions = path('signer-extensions.cnf');
  function issueRoot(certificate, key) {
    openssl(['req', '-x509', '-newkey', 'ML-DSA-65', '-noenc', '-days', '2', '-subj', '/CN=Trustspan Lab Root',
      '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
      '-keyout', key, '-out', certificate]);
  }
  issueRoot(root, rootKey);
  writeFileSync(signerExtensions, '[payment_signer]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n');

  function issueSigner(label, serial, { issuer = root, issuerKey = rootKey, validity = ['-days', '1'] } = {}) {
    const cert = path(`${label}-signer.pem`);
    const key = path(`${label}-signer-key.pem`);
    const request = path(`${label}-signer.csr`);
    const derKey = path(`${label}-signer-key.der`);
    openssl(['req', '-new', '-newkey', 'ML-DSA-65', '-noenc', '-subj', '/CN=LAB-BANK-A',
      '-keyout', key, '-out', request]);
    openssl(['x509', '-req', '-in', request, '-CA', issuer, '-CAkey', issuerKey, '-set_serial', serial, ...validity,
      '-extfile', signerExtensions, '-extensions', 'payment_signer', '-out', cert]);
    openssl(['pkcs8', '-topk8', '-nocrypt', '-in', key, '-outform', 'DER', '-out', derKey]);
    return { cert, key, derKey };
  }

  const credentials = { current: issueSigner('current', '1'), replacement: issueSigner('replacement', '2') };
  const revocationList = path('issuer-crl.pem');
  const index = path('ca-index.txt');
  const config = path('ca.cnf');
  const configPath = value => value.replaceAll('\\', '/');
  writeFileSync(index, '');
  writeFileSync(config, [
    '[ca]', 'default_ca=lab', '[lab]', `database="${configPath(index)}"`,
    `certificate="${configPath(root)}"`, `private_key="${configPath(rootKey)}"`,
    'default_md=default', 'default_crl_days=1',
  ].join('\n') + '\n');
  openssl(['ca', '-config', config, '-revoke', credentials.current.cert, '-crl_reason', 'keyCompromise', '-batch']);
  openssl(['ca', '-config', config, '-gencrl', '-out', revocationList, '-batch']);

  const transportCert = path('transport.pem');
  const transportKey = path('transport-key.pem');
  openssl(['req', '-x509', '-newkey', 'rsa:3072', '-noenc', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature',
    '-addext', 'extendedKeyUsage=serverAuth', '-addext', 'subjectAltName=DNS:localhost', '-keyout', transportKey,
    '-out', transportCert]);
  const transportStore = path('transport.p12');
  openssl(['pkcs12', '-export', '-inkey', transportKey, '-in', transportCert, '-name', 'localhost',
    '-passout', 'pass:trustspan-fixture', '-out', transportStore]);

  return {
    ...openSslVerifier(program, workspace, root, credentials.current.cert),
    version, payload, invalidPayload, root, credentials, revocationList, transportCert, transportKey, transportStore,
    issueRejectionSigners() {
      const foreignRoot = path('foreign-root.pem');
      const foreignKey = path('foreign-root-key.pem');
      issueRoot(foreignRoot, foreignKey);
      return {
        expired: issueSigner('expired', '3', {
          validity: ['-not_before', '20200101000000Z', '-not_after', '20200102000000Z'],
        }),
        // Keep the issuer DN identical so that a name match cannot establish trust.
        untrusted: issueSigner('untrusted', '4', { issuer: foreignRoot, issuerKey: foreignKey }),
        foreignRoot,
      };
    },
    sign(output, credential = credentials.current, content = payload) {
      openssl(['cms', '-sign', '-binary', '-md', 'sha512', '-in', content, '-signer', credential.cert, '-inkey', credential.key,
        '-outform', 'DER', '-out', output]);
    },
  };
}

export function openSslVerifier(program, workspace, root, defaultSigner) {
  const path = name => join(workspace, name);
  const openssl = (args, options) => command(program, args, options);
  function checkRevocation(signer, crl) {
    if (!crl) return true;
    const result = openssl(['verify', '-CAfile', root, '-no-CApath', '-no-CAstore', '-crl_check',
      '-CRLfile', crl, signer], { allowFailure: true });
    if (result.status === 0) return true;
    if (result.status === 2 && /error 23 at 0 depth/.test(result.stderr)) return false;
    throw new Error(`OpenSSL CRL validation failed unexpectedly: ${result.stderr.trim()}`);
  }

  const verifier = {
    verify(content, signature, signer = defaultSigner, { at } = {}) {
      const result = openssl(['cms', '-verify', '-binary', '-inform', 'DER', '-in', signature, '-content', content,
        '-CAfile', root, '-no-CApath', '-no-CAstore', '-nointern', '-certfile', signer, '-purpose', 'any',
        ...(at === undefined ? [] : ['-attime', String(at)]), '-out', path('verified-content')], { allowFailure: true });
      if (result.status === 0) return true;
      // A process failure or a usage error cannot count as a valid rejection.
      if (result.status !== 4) throw new Error(`OpenSSL CMS verification failed unexpectedly: ${result.stderr.trim()}`);
      return false;
    },
    verifyBytes(payloadBytes, signatureBytes, allowedSigners, crl) {
      const received = mkdtempSync(path('received-'));
      try {
        const receivedPayload = join(received, 'payment.xml');
        const receivedSignature = join(received, 'signature.der');
        writeFileSync(receivedPayload, payloadBytes);
        writeFileSync(receivedSignature, signatureBytes);
        return allowedSigners.some(signer => verifier.verify(receivedPayload, receivedSignature, signer) && checkRevocation(signer, crl));
      } finally {
        rmSync(received, { recursive: true, force: true });
      }
    },
  };
  return verifier;
}
