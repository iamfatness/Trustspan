import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { requireShape, sha256 } from './release-state.mjs';
import { windowsHostname } from './trust-windows-store.mjs';

export const sshOperation = 'ssh-user-certificate';
export const sshKeyExchangePurpose = 'ssh-key-establishment';
export const sshKeyExchangeName = /^[a-z0-9][a-z0-9.+_@-]{0,127}$/;
const suffix = '-cert-v01@openssh.com';
const algorithms = new Map([
  ['ssh-ed25519', 256], ['ssh-rsa', null], ['ecdsa-sha2-nistp256', 256], ['ecdsa-sha2-nistp384', 384], ['ecdsa-sha2-nistp521', 521],
]);
const fingerprint = blob => createHash('sha256').update(blob).digest('hex');
const date = value => Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

export function sshEndpoint(url, hostKeySha256, userCaSha256, hostCaSha256) {
  const parsed = new URL(url);
  const hostname = parsed.hostname.toLowerCase();
  const port = Number(parsed.port || 22);
  assert.ok(parsed.protocol === 'ssh:' && !parsed.username && !parsed.password && !parsed.search && !parsed.hash &&
    ['', '/'].includes(parsed.pathname) && windowsHostname.test(hostname) &&
    Number.isInteger(port) && port >= 1 && port <= 65535, 'Use the exact SSH hostname and port');
  assert.ok((hostKeySha256 === undefined) !== (hostCaSha256 === undefined), 'Pin one SSH host key or host CA');
  assert.match(hostKeySha256 ?? hostCaSha256, sha256, 'Pin the SSH host trust SHA-256 fingerprint');
  assert.match(userCaSha256, sha256, 'Pin the SSH user CA SHA-256 fingerprint');
  return { hostname, port, operation: sshOperation, ...(hostCaSha256 ? { hostCaSha256 } : { hostKeySha256 }), userCaSha256 };
}

export function validateSshEndpointPin(endpoint) {
  const { hostname, port, hostKeySha256, userCaSha256, hostCaSha256 } = endpoint;
  assert.deepEqual(endpoint, sshEndpoint('ssh://' + hostname + ':' + port, hostKeySha256, userCaSha256, hostCaSha256),
    'Use the exact enrolled SSH endpoint and fingerprints');
}

function reader(buffer) {
  let offset = 0;
  return {
    field() {
      const length = buffer.readUInt32BE(offset);
      offset += 4;
      assert.ok(length <= buffer.length - offset, 'Incomplete SSH public material');
      offset += length;
      return buffer.subarray(offset - length, offset);
    },
    int() {
      const value = buffer.readUInt32BE(offset);
      offset += 4;
      return value;
    },
    long() {
      const value = buffer.readBigUInt64BE(offset);
      offset += 8;
      return value;
    },
    done() { return offset === buffer.length; },
  };
}

function publicKey(reader, algorithm) {
  assert.ok(algorithms.has(algorithm), 'Unsupported SSH public key algorithm');
  if (algorithm === 'ssh-rsa') {
    const exponent = reader.field();
    const bytes = reader.field();
    assert.ok(exponent.length > 0 && bytes.length > 0, 'Incomplete RSA public key');
    const first = bytes.findIndex(byte => byte !== 0);
    assert.ok(first !== -1, 'Empty RSA modulus');
    const bits = (bytes.length - first - 1) * 8 + 32 - Math.clz32(bytes[first]);
    assert.ok(bits >= 2048 && bits <= 16384, 'Use an SSH RSA key between 2048 and 16384 bits');
    return bits;
  }
  if (algorithm.startsWith('ecdsa-')) {
    const curve = reader.field().toString('latin1');
    assert.equal(algorithm, 'ecdsa-sha2-' + curve);
  }
  const publicPoint = reader.field();
  const bits = algorithms.get(algorithm);
  assert.equal(publicPoint.length, algorithm === 'ssh-ed25519' ? 32 : 1 + 2 * Math.ceil(bits / 8));
  return bits;
}

function filePath(value) {
  assert.ok(typeof value === 'string' && value.length > 0 && !/[\x00-\x1f\x7f"%]/.test(value), 'Use a local SSH credential path');
  const absolute = resolve(value);
  return process.platform === 'win32' ? absolute.replaceAll('\\', '/') : absolute;
}

function publicFile(path) {
  const filename = filePath(path);
  const stat = lstatSync(filename);
  assert.ok(stat.isFile() && stat.size <= 16384, 'Provide one OpenSSH public key or certificate file');
  const lines = readFileSync(filename, 'utf8').trim().split(/\r?\n/);
  assert.equal(lines.length, 1, 'Provide one OpenSSH public key or certificate');
  const [line] = lines;
  const [type, encoded] = line.split(/[ \t]+/);
  assert.ok(/^[A-Za-z0-9+/]+={0,2}$/.test(encoded ?? ''), 'Expected OpenSSH public material');
  const blob = Buffer.from(encoded, 'base64');
  const fields = reader(blob);
  assert.equal(fields.field().toString('latin1'), type, 'SSH public material has a different key type');
  return { type, blob, fields };
}

function hostMaterial(path) {
  const { type, blob, fields } = publicFile(path);
  const bits = publicKey(fields, type);
  assert.ok(fields.done(), 'Extra data in SSH host key');
  return { type, blob, key: { fingerprint: fingerprint(blob), algorithm: type, bits } };
}

function userMaterial(path) {
  const { type, blob, fields } = publicFile(path);
  assert.ok(type.endsWith(suffix), 'Provide an OpenSSH user certificate');
  fields.field(); // nonce
  const algorithm = type.slice(0, -suffix.length);
  const bits = publicKey(fields, algorithm);
  fields.long(); // serial
  assert.equal(fields.int(), 1, 'The certificate must be issued for an SSH user');
  fields.field(); // key ID
  fields.field(); // principals
  fields.long(); // valid-after time, enforced by the verifier
  const expires = fields.long();
  fields.field(); // critical options
  fields.field(); // extensions
  fields.field(); // reserved
  const caFingerprint = fingerprint(fields.field());
  fields.field(); // signature, verified by the SSH server
  assert.ok(fields.done(), 'Extra data in SSH user certificate');
  const expiresAt = expires === (1n << 64n) - 1n ? null : new Date(Number(expires * 1000n)).toISOString();
  return { type, blob, certificate: { fingerprint: fingerprint(blob), algorithm, bits, caFingerprint, expiresAt } };
}

function matchesKey(key) {
  assert.match(key.fingerprint, sha256);
  assert.ok(algorithms.has(key.algorithm) && (key.algorithm === 'ssh-rsa' ?
    Number.isInteger(key.bits) && key.bits >= 2048 && key.bits <= 16384 : key.bits === algorithms.get(key.algorithm)),
  'Invalid SSH public key algorithm or size');
}

export function validateSshObservation(check) {
  const { ssh, endpoint } = check;
  const authority = Boolean(endpoint.hostCaSha256);
  const hasKeyExchange = Object.hasOwn(ssh, 'keyExchange');
  requireShape(ssh, [authority ? 'hostCertificate' : 'hostKey', 'hostTrust', 'userCertificate', 'userTrust',
    ...(hasKeyExchange ? ['keyExchange'] : [])]);
  if (authority) {
    if (ssh.hostTrust === 'verified') {
      const certificate = ssh.hostCertificate;
      requireShape(certificate, ['publicKeyFingerprint', 'algorithm', 'serial', 'caFingerprint']);
      assert.match(certificate.publicKeyFingerprint, sha256);
      assert.ok(algorithms.has(certificate.algorithm), 'Unknown SSH host certificate public key algorithm');
      assert.ok(typeof certificate.serial === 'string' && /^\d{1,20}$/.test(certificate.serial) &&
        BigInt(certificate.serial) < (1n << 64n), 'Invalid SSH host certificate serial');
      assert.equal(certificate.caFingerprint, endpoint.hostCaSha256, 'Observed host certificate belongs to another CA');
    } else assert.equal(ssh.hostCertificate, null, 'Host certificate evidence requires verification by the enrolled CA');
  } else {
    requireShape(ssh.hostKey, ['fingerprint', 'algorithm', 'bits']);
    matchesKey(ssh.hostKey);
    assert.equal(ssh.hostKey.fingerprint, endpoint.hostKeySha256);
  }
  requireShape(ssh.userCertificate, ['fingerprint', 'algorithm', 'bits', 'caFingerprint', 'expiresAt']);
  matchesKey(ssh.userCertificate);
  assert.equal(ssh.userCertificate.caFingerprint, endpoint.userCaSha256);
  assert.ok(ssh.userCertificate.expiresAt === null || date(ssh.userCertificate.expiresAt));
  assert.ok(['verified', 'rejected', 'unverified'].includes(ssh.hostTrust));
  if (hasKeyExchange) assert.ok(ssh.hostTrust === 'verified' && typeof ssh.keyExchange === 'string' && sshKeyExchangeName.test(ssh.keyExchange),
    'SSH key establishment requires a normalized algorithm and verified host trust');
  assert.ok(['accepted', 'rejected', 'unverified'].includes(ssh.userTrust));
  assert.ok(ssh.hostTrust === 'verified' || ssh.userTrust === 'unverified', 'User evidence requires a verified SSH host');
  assert.equal(check.identitySha256, ssh.hostTrust === 'verified' ?
    (authority ? ssh.hostCertificate.publicKeyFingerprint : ssh.hostKey.fingerprint) : null);
  assert.equal(check.trust, { verified: 'accepted', rejected: 'rejected', unverified: 'unknown' }[ssh.hostTrust]);
  assert.equal(check.operation, { accepted: 'passed', rejected: 'failed', unverified: 'unverified' }[ssh.userTrust]);
}

export function readSshOutcome(log, fingerprint) {
  const offered = /^debug1: Server host key: [a-z0-9.-]+ SHA256:([A-Za-z0-9+/]+)\r?$/m.exec(log);
  const host = offered && Buffer.from(offered[1], 'base64').toString('hex') === fingerprint &&
    /^debug1: Host .+ is known and matches the .+ host key\.\r?$/m.test(log);
  if (host && /^Authenticated to [^\r\n]+ using "publickey"\.\r?$/m.test(log)) return ['verified', 'accepted'];
  if (host && /^[^\r\n]+: Permission denied \(publickey[^)]*\)\.\r?$/m.test(log)) return ['verified', 'rejected'];
  if (/^Host key verification failed\.\r?$/m.test(log)) return ['rejected', 'unverified'];
  return [host ? 'verified' : 'unverified', 'unverified'];
}

export function readSshCaOutcome(log, fingerprint, hostname) {
  if (/^(?:error: )?(?:Host key verification failed\.|Certificate invalid: [^\r\n]+|No [^\r\n]+ host key is known for [^\r\n]+ strict checking\.)\r?$/m.test(log) ||
      /^Unable to negotiate with [^\r\n]+: no matching host key type found\./m.test(log)) return ['rejected', 'unverified', null];
  const offered = /^debug1: Server host certificate: ([a-z0-9.-]+)-cert-v01@openssh\.com SHA256:([A-Za-z0-9+/]{43}), serial (\d{1,20}) ID "[^\r\n]*" CA [a-z0-9.-]+ SHA256:([A-Za-z0-9+/]{43}) valid [^\r\n]+\r?$/m.exec(log);
  if (offered && Buffer.from(offered[4], 'base64').toString('hex') !== fingerprint) return ['rejected', 'unverified', null];
  const matching = log.split(/\r?\n/).some(line => line.startsWith("debug1: Host '" + hostname.slice(0, 200) + "' is known and matches the ") &&
    line.endsWith(' host certificate.'));
  // OpenSSH logs the CA match before it verifies the host principal and validity.
  const completed = /^debug[12]: SSH2_MSG_SERVICE_ACCEPT received\r?$/m.test(log) ||
    /^Authenticated to [^\r\n]+ using "publickey"\.\r?$/m.test(log) ||
    /^[^\r\n]+: Permission denied \(publickey[^)]*\)\.\r?$/m.test(log);
  if (!offered || !matching || !completed || !algorithms.has(offered[1])) return ['unverified', 'unverified', null];
  const certificate = { publicKeyFingerprint: Buffer.from(offered[2], 'base64').toString('hex'),
    algorithm: offered[1], serial: offered[3], caFingerprint: fingerprint };
  if (/^Authenticated to [^\r\n]+ using "publickey"\.\r?$/m.test(log)) return ['verified', 'accepted', certificate];
  if (/^[^\r\n]+: Permission denied \(publickey[^)]*\)\.\r?$/m.test(log)) return ['verified', 'rejected', certificate];
  return ['verified', 'unverified', certificate];
}

function initialKeyExchange(log) {
  const selected = /^debug1: kex: algorithm: ([a-z0-9.+_@-]{1,128})\r?$/m.exec(log);
  const completed = /^debug1: SSH2_MSG_NEWKEYS received\r?$/m.exec(log);
  return selected && completed && selected.index < completed.index && sshKeyExchangeName.test(selected[1]) ? selected[1] : null;
}

async function authenticate(config, endpoint, host, user) {
  const dir = mkdtempSync(join(tmpdir(), 'trustspan-ssh-'));
  try {
    const knownHosts = join(dir, 'known-hosts');
    const log = join(dir, 'client.log');
    const authority = Boolean(endpoint.hostCaSha256);
    const alias = authority ? endpoint.hostname : 'trustspan-probe';
    writeFileSync(knownHosts, [...(authority ? ['@cert-authority'] : []), alias, host.type, host.blob.toString('base64')].join(' ') + '\n',
      { mode: 0o600, flag: 'wx' });
    writeFileSync(log, '', { mode: 0o600, flag: 'wx' });
    const hostAlgorithms = authority ? [...algorithms.keys()].flatMap(type =>
      type === 'ssh-rsa' ? ['rsa-sha2-512' + suffix, 'rsa-sha2-256' + suffix] : [type + suffix]).join(',') :
      host.type === 'ssh-rsa' ? 'rsa-sha2-512,rsa-sha2-256' : host.type;
    const userAlgorithms = user.certificate.algorithm === 'ssh-rsa' ? 'rsa-sha2-512' + suffix + ',rsa-sha2-256' + suffix : user.type;
    const options = ['BatchMode=yes', 'IdentitiesOnly=yes', 'IdentityAgent=none', 'PreferredAuthentications=publickey', 'ClearAllForwardings=yes',
      'StrictHostKeyChecking=yes', 'UpdateHostKeys=no', 'CheckHostIP=no', 'GlobalKnownHostsFile=none', 'HostKeyAlias=' + alias,
      'UserKnownHostsFile="' + filePath(knownHosts) + '"',
      'HostKeyAlgorithms=' + hostAlgorithms, 'PubkeyAcceptedAlgorithms=' + userAlgorithms, 'ConnectTimeout=5'];
    const args = ['-F', 'none', '-N', '-T', '-a', '-x', '-n', '-v', '-E', log, '-i', filePath(config.identityFile),
      '-p', String(endpoint.port), '-l', config.user, ...options.flatMap(option => ['-o', option]), '--', endpoint.hostname];
    return await new Promise(resolve => {
      const child = spawn('ssh', args, { stdio: 'ignore', windowsHide: true });
      let outcome = ['unverified', 'unverified', null];
      function collect() {
        try {
          const stat = lstatSync(log);
          if (stat.size > 131072) return child.kill();
          const diagnostic = readFileSync(log, 'utf8');
          const [hostTrust, userTrust, certificate = null] = authority ? readSshCaOutcome(diagnostic, host.key.fingerprint, alias) :
            readSshOutcome(diagnostic, host.key.fingerprint);
          outcome = [hostTrust, userTrust, certificate, hostTrust === 'verified' ? initialKeyExchange(diagnostic) : null];
        } catch {
          return child.kill();
        }
        if (outcome[1] === 'accepted') child.kill(); // No command or shell is started.
      }
      const poll = setInterval(collect, 50);
      const timeout = setTimeout(() => child.kill(), 8000);
      child.on('error', () => {}); // A missing client is recorded as unverified at close.
      child.once('close', () => {
        clearInterval(poll);
        clearTimeout(timeout);
        collect();
        resolve(outcome);
      });
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export async function probeSsh(config, endpoint, connection = authenticate) {
  assert.match(config.user, /^[a-z_][a-z0-9_.-]{0,63}$/i, 'Supply the enrolled SSH probe account');
  const identity = filePath(config.identityFile);
  const certificatePath = filePath(config.userCertificateFile);
  assert.equal(certificatePath, identity + '-cert.pub', 'Use the OpenSSH certificate beside its private key with the -cert.pub suffix');
  assert.ok(!existsSync(identity + '-cert'), 'Remove the alternate certificate filename from the dedicated SSH identity');
  const authority = Boolean(endpoint.hostCaSha256);
  const host = hostMaterial(authority ? config.hostCaPublicKeyFile : config.hostPublicKeyFile);
  const user = userMaterial(certificatePath);
  assert.equal(host.key.fingerprint, endpoint.hostCaSha256 ?? endpoint.hostKeySha256, 'SSH host trust key differs from the enrolled fingerprint');
  assert.equal(user.certificate.caFingerprint, endpoint.userCaSha256, 'User certificate differs from the enrolled issuing CA');
  const [hostTrust, userTrust, hostCertificate = null, keyExchange] = await connection(config, endpoint, host, user);
  assert.ok(!existsSync(identity + '-cert') && userMaterial(certificatePath).certificate.fingerprint === user.certificate.fingerprint,
    'The SSH user certificate changed during collection');
  return { trust: { verified: 'accepted', rejected: 'rejected', unverified: 'unknown' }[hostTrust],
    operation: { accepted: 'passed', rejected: 'failed', unverified: 'unverified' }[userTrust],
    identitySha256: hostTrust === 'verified' ? (authority ? hostCertificate.publicKeyFingerprint : host.key.fingerprint) : null,
    detail: userTrust === 'accepted' ? 'Pinned SSH host trust and user certificate authenticated' :
      userTrust === 'rejected' ? 'SSH server rejected user certificate authentication' :
        hostTrust === 'rejected' ? 'SSH host trust verification failed' : 'SSH authentication evidence is incomplete',
    ssh: { ...(authority ? { hostCertificate } : { hostKey: host.key }), hostTrust, userCertificate: user.certificate, userTrust,
      ...(keyExchange && { keyExchange }) } };
}
