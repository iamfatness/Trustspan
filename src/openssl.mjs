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
  const signer = path('signer.pem');
  const signerKey = path('signer-key.pem');
  const signerRequest = path('signer.csr');
  const signerExtensions = path('signer-extensions.cnf');
  openssl(['req', '-x509', '-newkey', 'ML-DSA-65', '-noenc', '-days', '2', '-subj', '/CN=Trustspan Lab Root',
    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', rootKey, '-out', root]);
  openssl(['req', '-new', '-newkey', 'ML-DSA-65', '-noenc', '-subj', '/CN=LAB-BANK-A',
    '-keyout', signerKey, '-out', signerRequest]);
  writeFileSync(signerExtensions, '[payment_signer]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    + 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n');
  openssl(['x509', '-req', '-in', signerRequest, '-CA', root, '-CAkey', rootKey, '-set_serial', '1', '-days', '1',
    '-extfile', signerExtensions, '-extensions', 'payment_signer', '-out', signer]);
  const signerDerKey = path('signer-key.der');
  openssl(['pkcs8', '-topk8', '-nocrypt', '-in', signerKey, '-outform', 'DER', '-out', signerDerKey]);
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
    version, payload, invalidPayload, root, signer, signerDerKey, transportCert, transportKey, transportStore,
    sign(output) {
      openssl(['cms', '-sign', '-binary', '-md', 'sha512', '-in', payload, '-signer', signer, '-inkey', signerKey,
        '-outform', 'DER', '-out', output]);
    },
    verify(content, signature) {
      const result = openssl(['cms', '-verify', '-binary', '-inform', 'DER', '-in', signature, '-content', content,
        '-CAfile', root, '-no-CApath', '-no-CAstore', '-nointern', '-certfile', signer, '-purpose', 'any',
        '-out', path('verified-content')], { allowFailure: true });
      if (result.status === 0) return true;
      // A process failure or a usage error cannot count as a valid rejection.
      if (result.status !== 4) throw new Error(`OpenSSL CMS verification failed unexpectedly: ${result.stderr.trim()}`);
      return false;
    },
    verifyBytes(payloadBytes, signatureBytes) {
      const received = mkdtempSync(path('received-'));
      try {
        const receivedPayload = join(received, 'payment.xml');
        const receivedSignature = join(received, 'signature.der');
        writeFileSync(receivedPayload, payloadBytes);
        writeFileSync(receivedSignature, signatureBytes);
        return stack.verify(receivedPayload, receivedSignature);
      } finally {
        rmSync(received, { recursive: true, force: true });
      }
    },
  };
  return stack;
}
