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
  openssl(['req', '-x509', '-newkey', 'ML-DSA-65', '-noenc', '-days', '2', '-subj', '/CN=Trustspan Lab Root',
    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', rootKey, '-out', root]);
  writeFileSync(signerExtensions, '[payment_signer]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n');

  function issueSigner(label, serial) {
    const cert = path(`${label}-signer.pem`);
    const key = path(`${label}-signer-key.pem`);
    const request = path(`${label}-signer.csr`);
    const derKey = path(`${label}-signer-key.der`);
    openssl(['req', '-new', '-newkey', 'ML-DSA-65', '-noenc', '-subj', '/CN=LAB-BANK-A',
      '-keyout', key, '-out', request]);
    openssl(['x509', '-req', '-in', request, '-CA', root, '-CAkey', rootKey, '-set_serial', serial, '-days', '1',
      '-extfile', signerExtensions, '-extensions', 'payment_signer', '-out', cert]);
    openssl(['pkcs8', '-topk8', '-nocrypt', '-in', key, '-outform', 'DER', '-out', derKey]);
    return { cert, key, derKey };
  }

  const credentials = { current: issueSigner('current', '1'), replacement: issueSigner('replacement', '2') };
  const transportCert = path('transport.pem');
  const transportKey = path('transport-key.pem');
  openssl(['req', '-x509', '-newkey', 'rsa:3072', '-noenc', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature',
    '-addext', 'extendedKeyUsage=serverAuth', '-addext', 'subjectAltName=DNS:localhost', '-keyout', transportKey,
    '-out', transportCert]);
  const transportStore = path('transport.p12');
  openssl(['pkcs12', '-export', '-inkey', transportKey, '-in', transportCert, '-name', 'localhost',
    '-passout', 'pass:trustspan-fixture', '-out', transportStore]);

  const stack = {
    version, payload, invalidPayload, root, credentials, transportCert, transportKey, transportStore,
    sign(output, credential = credentials.current, content = payload) {
      openssl(['cms', '-sign', '-binary', '-md', 'sha512', '-in', content, '-signer', credential.cert, '-inkey', credential.key,
        '-outform', 'DER', '-out', output]);
    },
    verify(content, signature, signer = credentials.current.cert) {
      const result = openssl(['cms', '-verify', '-binary', '-inform', 'DER', '-in', signature, '-content', content,
        '-CAfile', root, '-no-CApath', '-no-CAstore', '-nointern', '-certfile', signer, '-purpose', 'any',
        '-out', path('verified-content')], { allowFailure: true });
      if (result.status === 0) return true;
      // A process failure or a usage error cannot count as a valid rejection.
      if (result.status !== 4) throw new Error(`OpenSSL CMS verification failed unexpectedly: ${result.stderr.trim()}`);
      return false;
    },
    verifyBytes(payloadBytes, signatureBytes, allowedSigners) {
      const received = mkdtempSync(path('received-'));
      try {
        const receivedPayload = join(received, 'payment.xml');
        const receivedSignature = join(received, 'signature.der');
        writeFileSync(receivedPayload, payloadBytes);
        writeFileSync(receivedSignature, signatureBytes);
        return allowedSigners.some(signer => stack.verify(receivedPayload, receivedSignature, signer));
      } finally {
        rmSync(received, { recursive: true, force: true });
      }
    },
  };
  return stack;
}
