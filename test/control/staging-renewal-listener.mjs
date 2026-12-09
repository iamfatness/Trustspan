import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { approveDeployment, openDeploymentReceipt, prepareDeploymentReport, proposeDeployment,
  sealDeploymentCheck } from '../../src/trust-certificate-deployment.mjs';
import { certificateBundle, linuxConfiguration, probeLinuxListener, runLinuxDeployment } from '../../src/trust-linux-deployment.mjs';
import { verifyRenewalDeployment } from '../../src/trust-renewal-deployment.mjs';

async function listen(app, address) {
  app.listen(0, address);
  await once(app, 'listening');
  return app.address().port;
}

export async function exerciseRenewalListener({ directory: state, binding, issuerReport, hostname, anchor, prior, successor, key, clients }) {
  const directory = mkdtempSync(join(state, 'nginx-'));
  const nginx = '/usr/sbin/nginx';
  const response = 'checkout order acknowledged\n';
  const path = '/checkout';
  const pointer = join(directory, 'current');
  let listener;
  let pendingOrder = false;
  const app = createServer((req, res) => {
    res.writeHead(req.url !== path ? 404 : pendingOrder ? 503 : 200);
    res.end(pendingOrder ? 'checkout order pending\n' : response);
  });
  const actors = ['rollout-operator', 'rollout-approver', 'nginx-runner'].map(id => ({ id, ...key() }));
  const [operator, approver, runner] = actors;
  const publicRole = ({ id, publicKey }) => ({ id, publicKey });
  function write(name, body) {
    const file = join(directory, name);
    writeFileSync(file, body, { mode: 0o600 });
    return file;
  }
  function stage(name, { cert, key: privateKey }) {
    const ref = certificateBundle(write(name + '.pem', cert));
    const version = 'versions/' + ref.bundleSha256;
    mkdirSync(join(directory, version), { mode: 0o700 });
    write(version + '/fullchain.pem', cert);
    write(version + '/privkey.pem', privateKey);
    return { ref, version };
  }
  try {
    const version = spawnSync(nginx, ['-v'], { encoding: 'utf8', timeout: 5000 });
    assert.equal(version.status, 0, 'Use an installed NGINX binary for the native renewal rehearsal');
    const [, nginxVersion] = /^nginx version: nginx\/(\d+\.\d+\.\d+)\s*$/.exec(version.stderr) ?? [];
    assert.ok(nginxVersion, 'Record the exact NGINX version');
    const host = '127.0.0.1';
    const upstreamPort = await listen(app, host);
    const reserved = createServer();
    const port = await listen(reserved, host);
    await new Promise(resolve => reserved.close(resolve));
    mkdirSync(join(directory, 'versions'), { mode: 0o700 });
    mkdirSync(join(directory, 'dispatch'), { mode: 0o700 });
    const caFile = write('ca.pem', anchor);
    const old = stage('prior', prior);
    const next = stage('successor', successor);
    const deployment = { schemaVersion: 1, target: 'vault-nginx-stage', revision: 1, adapter: 'nginx', hostname, port, path,
      responseSha256: digest(response), caSha256: digest(anchor), deniedLeaves: [], operator: publicRole(operator),
      approver: publicRole(approver), runner: publicRole(runner),
      observers: clients.map(client => ({ id: client.id, publicKey: client.key.publicKey, address: client.address })), bindingSha256: '' };
    const config = linuxConfiguration(deployment, directory, upstreamPort);
    deployment.bindingSha256 = digest(config);
    symlinkSync(old.version, pointer);
    listener = spawn(nginx, ['-p', directory + '/', '-c', write('nginx.conf', config), '-g', 'daemon off;'], { stdio: 'ignore' });
    const probe = client => probeLinuxListener(deployment, client.address, anchor);
    async function observe(client, leaf) {
      for (let attempt = 0; attempt < 40 && listener.exitCode === null; attempt++) {
        const check = await probe(client);
        if (check.leafSha256 === leaf && check.status !== null) return check;
        await delay(100);
      }
      assert.fail('NGINX observer did not serve the intended leaf');
    }
    for (const client of clients) assert.equal((await observe(client, old.ref.leafSha256)).status, 200);

    async function change(before, after, predecessor, previousReport) {
      const proposal = proposeDeployment(deployment, { action: predecessor ? 'rollback' : 'deploy', before: before.ref, after: after.ref,
        predecessor: predecessor ? hash(predecessor) : null }, operator.privateKey);
      const approval = approveDeployment(deployment, proposal, approver.privateKey);
      const input = { proposal, approval, predecessor, previousReport };
      const local = { directory, nginx, upstreamPort, caFile };
      const receipt = await runLinuxDeployment('apply', deployment, local, input, runner.privateKey);
      assert.equal(openDeploymentReceipt(deployment, receipt).execution, 'read-back');
      const checks = [];
      for (const client of clients) {
        const observation = await observe(client, after.ref.leafSha256);
        assert.equal(observation.status, pendingOrder ? 503 : 200);
        await delay(2);
        checks.push(sealDeploymentCheck(deployment, receipt, client.id, observation, client.key.privateKey));
      }
      return prepareDeploymentReport(deployment, input, receipt, checks);
    }
    const pinned = { ...binding, deployment };
    pendingOrder = true;
    const held = await change(old, next, null, null);
    const first = verifyRenewalDeployment(pinned, issuerReport, held);
    assert.equal(first.status, 'held');
    assert.ok(first.deployment.configured && first.deployment.served);
    assert.ok(first.deployment.checks.every(check => check.outcome === 'failed'));
    pendingOrder = false;
    const rollback = await change(next, old, held, null);
    assert.equal(verifyRenewalDeployment(pinned, issuerReport, held, rollback).status, 'rollback-verified');
    const installed = await change(old, next, null, rollback);
    assert.equal(verifyRenewalDeployment(pinned, issuerReport, installed).status, 'verified');
    assert.throws(() => verifyRenewalDeployment(pinned, issuerReport, installed, rollback), /held installation/);
    assert.throws(() => verifyRenewalDeployment({ ...pinned, policy: hash('different policy') }, issuerReport, installed), /bound workflow path/);
    assert.throws(() => verifyRenewalDeployment({ ...pinned, provider: 'unrelated-issuer' }, issuerReport, installed), /different enrolled issuer/);
    return { binding: pinned, nginxVersion, held, rollback, installed };
  } finally {
    if (listener && listener.exitCode === null) {
      const stopped = once(listener, 'exit');
      listener.kill('SIGQUIT');
      await stopped;
    }
    if (app.listening) await new Promise(resolve => app.close(resolve));
    rmSync(directory, { recursive: true });
  }
}
