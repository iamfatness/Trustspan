import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { digest, openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { hash } from '../../src/release-state.mjs';
import { gateExternalDeployment } from '../../src/trust-certificate-deployment.mjs';

const [imageName = 'trustspan-linux-tls-test:latest', destination] = process.argv.slice(2);
const sourceRevision = process.env.GITHUB_SHA;
if (sourceRevision) assert.match(sourceRevision, /^[a-f0-9]{40}$/);
const source = fileURLToPath(new URL('../../src', import.meta.url));
const output = resolve(destination ?? 'artifacts/external-certificate-staging');
const workspace = mkdtempSync(join(tmpdir(), 'trustspan-external-'));
const publicDir = join(workspace, 'public');
mkdirSync(publicDir);
const prefix = 'trustspan-external-' + randomBytes(5).toString('hex');
const containers = [];
const cli = '/src/trust-certificate-deploy.mjs';
const hostname = 'orders.trustspan.test';
const path = '/orders/ORDER-41';
const success = '{"id":"ORDER-41","state":"acknowledged"}\n';
const pending = '{"id":"ORDER-41","state":"pending"}\n';

function docker(args, expected = 0, diagnostic) {
  const result = spawnSync('docker', args, { encoding: 'utf8', timeout: 60_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, expected, result.stderr || result.stdout);
  if (diagnostic) assert.match(result.stderr, diagnostic);
  return result.stdout.trim();
}

let image;
const mount = (local, remote) => ['--mount', `type=bind,source=${local},target=${remote},readonly`];
const shared = [...mount(source, '/src'), ...mount(publicDir, '/evidence')];
const file = name => '/evidence/' + name + '.json';
const put = (name, value) => writeFileSync(join(publicDir, name + '.json'), JSON.stringify(value) + '\n');

function identity(id) {
  const directory = join(workspace, id);
  mkdirSync(directory);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  writeFileSync(join(directory, 'key.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  return { role: { id, publicKey: publicKey.export({ type: 'spki', format: 'pem' }) }, publicKey, directory };
}

function run(args, { actor, container, status = 0, diagnostic } = {}) {
  const command = ['node', cli, ...args];
  if (actor) command.push('/role/key.pem');
  const invocation = container ? ['exec', container, ...command] : [
    'run', '--rm', '--network', 'none', ...shared, ...(actor ? mount(actor.directory, '/role') : []), image, ...command,
  ];
  const result = docker(invocation, status, diagnostic);
  return status === 2 ? null : JSON.parse(result);
}

function start(name, args = []) {
  const container = prefix + '-' + name;
  docker(['run', '-d', '--name', container, '--network', prefix, ...args, image, 'sleep', 'infinity']);
  containers.push(container);
  return container;
}

function ip(container) {
  return docker(['inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', container]);
}

try {
  image = docker(['image', 'inspect', imageName, '--format', '{{.Id}}']);
  const operator = identity('operator');
  const approver = identity('approver');
  const writer = identity('external-pipeline');
  const east = identity('east');
  const west = identity('west');
  docker(['network', 'create', '--internal', prefix]);
  const eastClient = start('east', [...shared, ...mount(east.directory, '/role')]);
  const westClient = start('west', [...shared, ...mount(west.directory, '/role')]);
  const listener = start('nginx', mount(source, '/src'));
  const onListener = (script, ...args) => docker(['exec', listener, 'sh', '-ec', script, 'stage', ...args]);
  const config = `pid /stage/nginx.pid;
events {}
http {
  access_log off;
  server {
    listen 8443 ssl;
    server_name ${hostname};
    ssl_certificate /stage/current/leaf.pem;
    ssl_certificate_key /stage/current/leaf.key;
    location /orders/ {
      proxy_set_header X-Stage-Client $remote_addr;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}`;
  const app = `import { createServer } from 'node:http';
import { readlinkSync } from 'node:fs';
createServer((req, res) => {
  const hold = req.headers['x-stage-client'] === ${JSON.stringify(ip(westClient))} && readlinkSync('/stage/current') === 'candidate';
  res.writeHead(req.url !== ${JSON.stringify(path)} ? 404 : hold ? 503 : 200);
  res.end(hold ? ${JSON.stringify(pending)} : ${JSON.stringify(success)});
}).listen(8080, '127.0.0.1');`;
  onListener(`
    umask 077
    mkdir /stage
    cd /stage
    printf '%s' "$1" > nginx.conf
    printf '%s' "$2" > orders.mjs
    printf 'subjectAltName=DNS:%s\\nextendedKeyUsage=serverAuth\\n' "$3" > leaf.cnf
    openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 4 \\
      -subj '/CN=Trustspan owned staging CA' -keyout ca.key -out ca.pem
    for version in initial retained candidate; do
      mkdir "$version"
      openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \\
        -subj "/CN=$3" -keyout "$version/leaf.key" -out "$version/leaf.csr"
      openssl x509 -req -in "$version/leaf.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \\
        -days 3 -extfile leaf.cnf -out "$version/leaf.pem"
    done
    ln -s initial current
  `, config, app, hostname);
  docker(['exec', '-d', listener, 'node', '/stage/orders.mjs']);
  onListener('nginx -c /stage/nginx.conf');
  const ca = onListener('cat /stage/ca.pem') + '\n';
  writeFileSync(join(publicDir, 'ca.pem'), ca);
  const bundle = version => JSON.parse(docker(['exec', listener, 'node', cli, 'bundle', '/stage/' + version + '/leaf.pem']));
  const enrollment = { schemaVersion: 1, adapter: 'external', target: 'owned-staging-orders', revision: 1,
    hostname, port: 8443, path, responseSha256: digest(success), bindingSha256: digest(config), caSha256: digest(ca),
    deniedLeaves: [], operator: operator.role, approver: approver.role, runner: writer.role,
    observers: [east, west].map(actor => ({ ...actor.role, address: ip(listener) })) };
  put('enrollment', enrollment);
  let retainedProposal;
  let rollbackDenial;

  async function exercise(changeId, before, after, { predecessor = null, held = false } = {}) {
    const action = predecessor ? 'rollback' : 'deploy';
    put('operation', { changeId, action, before: bundle(before), after: bundle(after),
      predecessor: predecessor ? hash(predecessor) : null });
    const proposal = run(['propose', file('enrollment'), file('operation')], { actor: operator });
    put('proposal', proposal);
    const approval = run(['approve', file('enrollment'), file('proposal')], { actor: approver });
    put('input', { proposal, approval, predecessor });
    const authorized = run(['external-authorize', file('enrollment'), file('input')]);
    assert.equal(authorized.changeId, changeId);
    assert.deepEqual(bundle('current'), authorized.before);
    assert.equal(digest(onListener('cat /stage/nginx.conf')), authorized.bindingSha256);
    if (action === 'rollback') {
      // Test a separate enrollment with the retained leaf prohibited before trying the allowed rollback.
      const deniedEnrollment = { ...enrollment, revision: enrollment.revision + 1, deniedLeaves: [authorized.after.leafSha256] };
      const rollbackInput = { proposal, approval, predecessor };
      put('denied-rollback-enrollment', deniedEnrollment);
      run(['propose', file('denied-rollback-enrollment'), file('operation')], {
        actor: operator, status: 2, diagnostic: /destination leaf is prohibited/,
      });
      run(['external-authorize', file('denied-rollback-enrollment'), file('input')], {
        status: 2, diagnostic: /deployment enrollment changed/,
      });
      assert.deepEqual(bundle('current'), authorized.before);
      put('held-receipt', predecessor.receipt);
      const checks = [[east, eastClient], [west, westClient]].map(([actor, container]) =>
        run(['probe', file('enrollment'), actor.role.id, '/evidence/ca.pem', file('held-receipt')], { actor, container }));
      const heldAfterDenial = { ...predecessor, checks, at: new Date().toISOString() };
      put('held-after-denial', heldAfterDenial);
      const retained = run(['verify', file('enrollment'), file('held-after-denial')]);
      assert.equal(retained.status, 'held');
      assert.ok(retained.configured && retained.served);
      rollbackDenial = { deniedEnrollment, rollbackInput, heldAfterDenial, candidateLeafSha256: authorized.before.leafSha256 };
    }
    // The staging pipeline owns the only listener write path and invokes NGINX directly.
    onListener('cd /stage; test "$(readlink current)" = "$1"; ln -s "$2" next; mv -Tf next current; nginx -t -c nginx.conf -p /stage/; nginx -s reload -c nginx.conf -p /stage/', before, after);
    const readback = { changeId, appliedAt: new Date().toISOString(),
      bindingSha256: digest(onListener('cat /stage/nginx.conf')), configured: bundle('current') };
    put('readback', { ...readback, changeId: 'unrelated-run' });
    run(['external-record', file('enrollment'), file('input'), file('readback')], { actor: writer, status: 2 });
    put('readback', { ...readback, bindingSha256: digest('different binding') });
    run(['external-record', file('enrollment'), file('input'), file('readback')], { actor: writer, status: 2 });
    put('readback', readback);
    const receipt = run(['external-record', file('enrollment'), file('input'), file('readback')], { actor: writer });
    put('receipt', receipt);
    for (const [actor, container] of [[east, eastClient], [west, westClient]]) {
      let observation;
      let check;
      for (let attempt = 0; attempt < 15; attempt++) {
        observation = run(['probe', file('enrollment'), actor.role.id, '/evidence/ca.pem', file('receipt')], { actor, container });
        check = openSignedEnvelope(observation, 'certificate-deployment-check', [actor.publicKey]).payload;
        if (check.leafSha256 === authorized.after.leafSha256 && check.status !== null) break;
        await delay(100);
      }
      assert.equal(check.responseSha256, digest(held && actor === west ? pending : success),
        'The signed check must identify the expected order state');
      put(actor.role.id, observation);
    }
    const reportArgs = ['report', file('enrollment'), file('input'), file('receipt')];
    const report = run([...reportArgs, file('east'), file('west')]);
    put(changeId, report);
    const expected = predecessor ? 'rollback-verified' : held ? 'held' : 'verified';
    const offline = run(['verify', file('enrollment'), file(changeId)]);
    assert.equal(offline.status, expected);
    assert.equal(offline.changeId, changeId);
    assert.ok(offline.configured && offline.served);
    assert.deepEqual(offline.checks.map(check => check.httpStatus), [200, held ? 503 : 200]);
    const gate = run(['external-gate', file('enrollment'), file('proposal'), file(changeId)],
      { status: expected === 'verified' ? 0 : 3 });
    assert.deepEqual(gate, offline);
    assert.throws(() => gateExternalDeployment(enrollment, proposal, report, Date.parse(report.at) + 901_000), /Stale/);
    if (retainedProposal) {
      put('unrelated-proposal', retainedProposal);
      run(['external-gate', file('enrollment'), file('unrelated-proposal'), file(changeId)], { status: 2 });
    }
    if (expected === 'verified') {
      retainedProposal = proposal;
      put('missing-observer', run([...reportArgs, file('east')]));
      run(['external-gate', file('enrollment'), file('proposal'), file('missing-observer')], { status: 3 });
    }
    return { report, offline };
  }

  const baseline = await exercise('stage-baseline', 'initial', 'retained');
  const held = await exercise('stage-candidate', 'retained', 'candidate', { held: true });
  const restored = await exercise('stage-rollback', 'candidate', 'retained', { predecessor: held.report });
  mkdirSync(output, { recursive: true });
  const summary = { evidenceClass: 'owned-staging', topology: 'isolated Docker network, real NGINX and two client containers',
    ...(sourceRevision && { sourceRevision }),
    image, stage: prefix, order: 'ORDER-41', completedAt: restored.report.at,
    baseline: baseline.offline, hold: held.offline, rollback: restored.offline,
    retiredRollback: { deniedLeafSha256: rollbackDenial.deniedEnrollment.deniedLeaves[0],
      candidateLeafSha256: rollbackDenial.candidateLeafSha256, rejectedProposal: true, rejectedPriorApproval: true,
      bothObserversStillServedCandidate: true } };
  for (const [name, value] of Object.entries({ enrollment, baseline: baseline.report, hold: held.report,
    rollback: restored.report, 'denied-rollback-enrollment': rollbackDenial.deniedEnrollment,
    'prior-rollback-input': rollbackDenial.rollbackInput, 'held-after-denial': rollbackDenial.heldAfterDenial, summary })) {
    writeFileSync(join(output, name + '.json'), JSON.stringify(value, null, 2) + '\n');
  }
  process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
} finally {
  for (const container of containers.reverse()) spawnSync('docker', ['rm', '-f', container], { stdio: 'ignore' });
  spawnSync('docker', ['network', 'rm', prefix], { stdio: 'ignore' });
  rmSync(workspace, { recursive: true, force: true });
}
