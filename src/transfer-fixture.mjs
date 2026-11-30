import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const blockSize = 65536;
export const uploadFixture = Buffer.concat(Array.from({ length: 64 }, (_, i) => Buffer.alloc(blockSize, i)));
export const sha256 = data => createHash('sha256').update(data).digest('hex');
export const contentDigest = data => 'sha-256=:' + createHash('sha256').update(data).digest('base64') + ':';

export function createCredentials(workspace, id, usage, options = {}) {
  const cert = join(workspace, id + '.crt');
  const key = join(workspace, id + '.key');
  const algorithm = options.keyType === 'ec' ? ['ec', '-pkeyopt', 'ec_paramgen_curve:P-256'] : ['rsa:2048'];
  const common = ['-newkey', ...algorithm, '-noenc', '-subj', '/CN=' + id, '-keyout', key];
  const openssl = (...args) => execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', args, {
    stdio: 'ignore', timeout: 10000, cwd: workspace,
  });
  if (options.issuer) {
    const csr = join(workspace, id + '.csr');
    openssl('req', '-new', ...common, '-out', csr, '-addext', 'basicConstraints=critical,CA:FALSE',
      '-addext', 'extendedKeyUsage=' + usage, '-addext', 'subjectAltName=DNS:' + options.identity);
    openssl('x509', '-req', '-in', csr, '-CA', options.issuer.cert, '-CAkey', options.issuer.key,
      '-CAcreateserial', '-copy_extensions', 'copy', '-days', '1', '-out', cert);
  } else {
    const extensions = usage === 'ca'
      ? ['-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign']
      : ['-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=' + usage];
    if (usage === 'serverAuth') extensions.push('-addext', 'subjectAltName=DNS:' + id);
    openssl('req', '-new', '-x509', ...common, '-days', '1', ...extensions, '-out', cert);
  }
  return { cert, key, pem: readFileSync(cert) };
}
