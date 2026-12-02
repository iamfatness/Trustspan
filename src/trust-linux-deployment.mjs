import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readlinkSync, realpathSync,
  renameSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { connect } from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId } from './operator-evidence.mjs';
import { hash, requireShape } from './release-state.mjs';
import { authorizedDeployment, deploymentScope, openDeploymentReceipt, sealDeploymentReceipt,
  verifyDeployment } from './trust-certificate-deployment.mjs';

const leafDigest = leaf => digest(leaf.raw);
const iso = () => new Date().toISOString();

function restrictedDirectory(path) {
  assert.equal(realpathSync(path), path, 'Use a canonical host directory');
  const info = lstatSync(path);
  assert.ok(info.isDirectory() && info.uid === process.geteuid() && (info.mode & 0o022) === 0,
    'Runner directories must be runner-owned and protected against other writers');
}

function regularFile(path, secret = false) {
  const info = lstatSync(path);
  assert.ok(info.isFile() && (info.mode & 0o022) === 0, 'Use protected regular files');
  if (secret) assert.ok(info.uid === process.geteuid() && (info.mode & 0o077) === 0, 'Use an owner-only private key');
  return readFileSync(path);
}

export function certificateBundle(path) {
  const chain = regularFile(path);
  return { bundleSha256: digest(chain), leafSha256: leafDigest(new X509Certificate(chain)) };
}

function durableDirectory(path) {
  const fd = openSync(path, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function record(path, document) {
  const fd = openSync(path, 'wx', 0o600);
  try {
    writeFileSync(fd, JSON.stringify(document) + '\n');
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

function validateConfiguration(enrollment, directory, upstreamPort, version) {
  assert.match(directory, /^\/[a-zA-Z0-9_/-]+$/);
  assert.match(enrollment.hostname, /^[a-z0-9.-]+$/);
  for (const port of [upstreamPort, enrollment.port]) assert.ok(Number.isInteger(port) && port > 0 && port <= 65535);
  assert.notEqual(upstreamPort, enrollment.port);
  assert.ok(version === 'current' || /^versions\/[a-f0-9]{64}$/.test(version));
}

export function nginxConfiguration(enrollment, directory, upstreamPort, version = 'current') {
  validateConfiguration(enrollment, directory, upstreamPort, version);
  return [
    'pid ' + directory + '/nginx.pid;',
    'error_log stderr;',
    'events {}',
    'http {',
    '  access_log off;',
    '  server {',
    '    listen ' + enrollment.port + ' ssl;',
    '    server_name ' + enrollment.hostname + ';',
    '    ssl_protocols TLSv1.2 TLSv1.3;',
    '    ssl_certificate ' + directory + '/' + version + '/fullchain.pem;',
    '    ssl_certificate_key ' + directory + '/' + version + '/privkey.pem;',
    '    location / { proxy_pass http://127.0.0.1:' + upstreamPort + '; }',
    '  }',
    '}',
    '',
  ].join('\n');
}

export function apacheConfiguration(enrollment, directory, upstreamPort, version = 'current') {
  validateConfiguration(enrollment, directory, upstreamPort, version);
  const modules = ['mpm_event', 'authz_core', 'ssl', 'proxy', 'proxy_http'].map(name =>
    'LoadModule ' + name + '_module /usr/lib/apache2/modules/mod_' + name + '.so');
  return [
    'ServerRoot ' + directory,
    ...modules,
    'ServerName ' + enrollment.hostname,
    'PidFile ' + directory + '/apache.pid',
    'ErrorLog /dev/stderr',
    'User www-data',
    'Group www-data',
    'Listen ' + enrollment.port + ' https',
    '<VirtualHost *:' + enrollment.port + '>',
    '  ServerName ' + enrollment.hostname,
    '  SSLEngine on',
    '  SSLProtocol -all +TLSv1.2 +TLSv1.3',
    '  SSLCertificateFile ' + directory + '/' + version + '/fullchain.pem',
    '  SSLCertificateKeyFile ' + directory + '/' + version + '/privkey.pem',
    '  ProxyRequests Off',
    '  ProxyPass / http://127.0.0.1:' + upstreamPort + '/',
    '  ProxyPassReverse / http://127.0.0.1:' + upstreamPort + '/',
    '</VirtualHost>',
    '',
  ].join('\n');
}

const profiles = new Map([
  ['nginx', { configuration: nginxConfiguration, startFile: 'nginx.conf',
    preflight: (directory, file) => ['-t', '-q', '-p', directory + '/', '-c', file],
    reload: (directory, file) => ['-s', 'reload', '-p', directory + '/', '-c', file] }],
  ['apache', { configuration: apacheConfiguration, startFile: 'httpd.conf',
    preflight: (directory, file) => ['-t', '-d', directory, '-f', file],
    reload: (directory, file) => ['-k', 'graceful', '-d', directory, '-f', file] }],
]);

export function linuxConfiguration(enrollment, directory, upstreamPort) {
  const profile = profiles.get(enrollment.adapter);
  assert.ok(profile, 'Choose the NGINX or Apache profile');
  return profile.configuration(enrollment, directory, upstreamPort);
}

function tlsOptions(enrollment, address, ca) {
  assert.ok(isIP(address), 'Use a probe destination IP');
  assert.equal(digest(ca), enrollment.caSha256, 'The probe trust anchors changed');
  return { host: address, port: enrollment.port, servername: enrollment.hostname, ca, rejectUnauthorized: true,
    minVersion: 'TLSv1.2' };
}

function servingLeaf(options) {
  return new Promise(resolve => {
    const socket = connect(options, () => {
      const leaf = leafDigest(socket.getPeerX509Certificate());
      socket.destroy();
      resolve(leaf);
    });
    socket.setTimeout(2000, () => socket.destroy());
    socket.on('error', () => resolve(null));
    socket.on('close', () => resolve(null));
  });
}

export async function probeLinuxListener(enrollment, address, ca) {
  deploymentScope(enrollment);
  const options = tlsOptions(enrollment, address, ca);
  return new Promise(resolve => {
    let leafSha256 = null;
    const unresolved = () => resolve({ leafSha256, responseSha256: null, status: null });
    const req = request({ ...options, method: 'GET', path: enrollment.path, agent: false, signal: AbortSignal.timeout(5000),
      headers: { host: enrollment.hostname, connection: 'close' } }, response => {
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 65_536) response.destroy();
        else chunks.push(chunk);
      });
      response.on('close', () => {
        if (!response.complete || size > 65_536) return unresolved();
        resolve({ leafSha256, responseSha256: digest(Buffer.concat(chunks)), status: response.statusCode });
      });
      response.on('error', unresolved);
    });
    req.on('socket', socket => socket.once('secureConnect', () => {
      leafSha256 = leafDigest(socket.getPeerX509Certificate());
    }));
    req.on('error', unresolved);
    req.end();
  });
}

function command(binary, args) {
  const result = spawnSync(binary, args, { timeout: 8000, maxBuffer: 65_536 });
  return result.status === 0 && !result.error;
}

export async function runLinuxDeployment(operation, enrollment, local, input, key) {
  assert.equal(process.platform, 'linux', 'Run the adapter on the enrolled Linux host');
  deploymentScope(enrollment);
  requireShape(local, ['directory', 'upstreamPort', enrollment.adapter, 'caFile']);
  requireShape(input, ['proposal', 'approval', 'predecessor', 'previousReport']);
  assert.ok(['apply', 'inspect'].includes(operation));
  const binary = local[enrollment.adapter];
  assert.match(binary, /^\/[a-zA-Z0-9_/-]+$/);
  assert.equal(evidenceKeyId(createPrivateKey(key)), evidenceKeyId(createPublicKey(enrollment.runner.publicKey)));
  const { directory } = local;
  const profile = profiles.get(enrollment.adapter);
  const config = profile.configuration(enrollment, directory, local.upstreamPort);
  assert.equal(digest(config), enrollment.bindingSha256, 'The local binding differs from enrollment');
  const configPath = join(directory, profile.startFile);
  const pointer = join(directory, 'current');
  const state = join(directory, 'dispatch');
  for (const path of [directory, join(directory, 'versions'), state]) restrictedDirectory(path);
  const options = tlsOptions(enrollment, '127.0.0.1', regularFile(local.caFile));
  const id = hash(input.proposal);
  const journal = join(state, id + '.json');
  const marker = join(state, id + '.activate');
  const lock = join(state, 'active');
  const latest = join(state, 'latest.json');
  const { proposal, approval, predecessor } = input;
  const intent = authorizedDeployment(enrollment, proposal, approval, predecessor, Date.now(), operation === 'apply');
  const assertConfig = () => assert.equal(digest(regularFile(configPath)), enrollment.bindingSha256, 'The listener configuration changed');
  function inspectBundle(relative) {
    assert.match(relative, /^versions\/[a-f0-9]{64}$/);
    const bundlePath = join(directory, relative);
    restrictedDirectory(bundlePath);
    const certPath = join(bundlePath, 'fullchain.pem');
    const ref = certificateBundle(certPath);
    assert.equal(relative, 'versions/' + ref.bundleSha256, 'Version directory does not match its chain');
    return { ref, certPath, keyPath: join(bundlePath, 'privkey.pem') };
  }

  async function readback(dispatchAt, execution, reason) {
    let configured = null;
    try {
      assertConfig();
      configured = inspectBundle(readlinkSync(pointer)).ref;
    } catch {}
    const served = await servingLeaf(options);
    return sealDeploymentReceipt(proposal, approval, { dispatchAt, execution, reason, configured, served, at: iso() }, key);
  }

  if (operation === 'inspect') {
    const dispatch = JSON.parse(regularFile(journal));
    assert.equal(dispatch.approval, hash(approval));
    try { assert.equal(JSON.parse(regularFile(marker)).dispatchAt, dispatch.at); }
    catch { return readback(dispatch.at, 'held', 'activation-not-dispatched'); }
    return readback(dispatch.at, 'read-back', 'reconciled');
  }

  mkdirSync(lock, { mode: 0o700 });
  try {
    let previous = null;
    try { previous = JSON.parse(regularFile(latest)); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const prior = intent.action === 'rollback' ? predecessor : input.previousReport;
    if (previous || prior) {
      assert.ok(previous && prior && previous.proposal === hash(prior.proposal),
        'Resolve the most recent deployment before dispatching another change');
      const disposition = verifyDeployment(enrollment, prior);
      if (intent.action === 'deploy') assert.ok(['verified', 'rollback-verified'].includes(disposition.status),
        'Verify or roll back the previous change before deploying again');
    }
    const served = await servingLeaf(options);
    authorizedDeployment(enrollment, proposal, approval, predecessor, Date.now());
    const dispatchAt = iso();
    record(journal, { at: dispatchAt, approval: hash(approval) });
    durableDirectory(state);
    let reason = 'binding-drift';
    try {
      assertConfig();
      assert.deepEqual(inspectBundle(readlinkSync(pointer)).ref, intent.before);
      assert.ok(served === intent.before.leafSha256 ||
        (intent.action === 'rollback' && served === intent.after.leafSha256));
      reason = 'candidate-rejected';
      const version = 'versions/' + intent.after.bundleSha256;
      const candidate = inspectBundle(version);
      assert.deepEqual(candidate.ref, intent.after);
      const leaf = new X509Certificate(regularFile(candidate.certPath));
      assert.ok(leaf.checkPrivateKey(createPrivateKey(regularFile(candidate.keyPath, true))));
      assert.ok(leaf.checkHost(enrollment.hostname, { subject: 'never', wildcards: false }));
      tlsOptions(enrollment, '127.0.0.1', regularFile(local.caFile));
      assert.ok(command('/usr/bin/openssl', ['verify', '-CAfile', local.caFile, '-no-CApath', '-no-CAstore', '-purpose', 'sslserver',
        '-untrusted', candidate.certPath, candidate.certPath]));
      reason = 'configuration-test-failed';
      const trial = join(directory, id + '.conf');
      writeFileSync(trial, profile.configuration(enrollment, directory, local.upstreamPort, version), { flag: 'wx', mode: 0o600 });
      try { assert.ok(command(binary, profile.preflight(directory, trial))); }
      finally { unlinkSync(trial); }
      reason = 'binding-drift';
      assertConfig();
      assert.deepEqual(inspectBundle(readlinkSync(pointer)).ref, intent.before);
      reason = 'approval-expired';
      authorizedDeployment(enrollment, proposal, approval, predecessor, Date.now());
      reason = 'activation-not-dispatched';
      record(marker, { dispatchAt });
      const latestCandidate = join(state, id + '.latest');
      record(latestCandidate, { proposal: id });
      renameSync(latestCandidate, latest);
      durableDirectory(state);
      const staged = join(directory, id + '.next');
      symlinkSync(version, staged);
      try { renameSync(staged, pointer); } catch (error) {
        unlinkSync(staged);
        throw error;
      }
    } catch {
      return await readback(dispatchAt, 'held', reason);
    }

    try {
      durableDirectory(directory);
      if (command(binary, profile.reload(directory, configPath))) {
        for (let attempt = 0; attempt < 12; attempt++) {
          const receipt = await readback(dispatchAt, 'read-back', 'reload-observed');
          if (openDeploymentReceipt(enrollment, receipt).served === intent.after.leafSha256) return receipt;
          await delay(250);
        }
      }
    } catch {}
    return await readback(dispatchAt, 'uncertain', 'reload-unconfirmed');
  } finally {
    rmdirSync(lock);
  }
}
