import { execFile } from 'node:child_process';
import { constants, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { saveReport } from './profile-report.mjs';
import { GROUP, listen, observedConnection } from './tls.mjs';
import { contentDigest, createCredentials, sha256, uploadFixture } from './transfer-fixture.mjs';

export const rotationFixture = Object.freeze({
  bytes: uploadFixture.length, sha256: sha256(uploadFixture), interruptAfterBytes: 512 * 1024,
});

const run = promisify(execFile);
const originName = 'rotation.trustspan.test';
const principal = 'uploader.trustspan.test';
const retired = 'retired-credential-accepted';

function clientIdentity(workspace, issuer, role, name = principal) {
  const credential = createCredentials(workspace, role, 'clientAuth', { issuer, identity: name });
  const fingerprint = new X509Certificate(credential.pem).fingerprint256;
  return { ...credential, role, fingerprint };
}

async function exercise(workspace, report, policy, variant) {
  const curl = process.env.TRUSTSPAN_CURL ?? 'curl';
  const options = { timeout: 14000, cwd: workspace };
  const { stdout } = await run(curl, ['--version'], options);
  report.stacks = { sender: stdout.split(/\r?\n/)[0], receiver: 'Node ' + process.version + ' / OpenSSL ' + process.versions.openssl };
  const issuer = createCredentials(workspace, 'Trustspan-Lab-CA', 'ca');
  const serverIdentity = createCredentials(workspace, originName, 'serverAuth');
  const a = clientIdentity(workspace, issuer, 'A');
  const b = clientIdentity(workspace, issuer, 'B');
  const wrong = clientIdentity(workspace, issuer, 'wrong-principal', 'other.trustspan.test');
  const identities = new Map([a, b, wrong].map(cert => [cert.fingerprint, cert.role]));
  const attempts = new Map();
  const journal = new Map();
  const stored = new Map();
  const commitCounts = new Map();
  let active;
  const advance = (revision, allowed) => {
    active = { revision, allowed: new Set(allowed.map(cert => cert.fingerprint)) };
    report.policyTimeline.push({ revision, allowedRoles: allowed.map(cert => cert.role) });
  };

  advance('a-active', [a]);
  const server = https.createServer({
    cert: serverIdentity.pem, key: readFileSync(serverIdentity.key), ca: issuer.pem,
    requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP,
    secureOptions: constants.SSL_OP_NO_TICKET,
  }, async (req, res) => {
    const id = req.headers['x-trustspan-attempt'];
    const attempt = attempts.get(id);
    if (!attempt || req.url !== '/objects/' + attempt.uploadId || req.method !== attempt.method || journal.has(id)) {
      res.writeHead(404).end();
      return;
    }
    const peer = req.socket.getPeerX509Certificate();
    const cert = peer?.fingerprint256;
    const samePrincipal = Boolean(req.socket.authorized && peer?.checkHost(principal, { subject: 'never' }));
    const observation = { revision: active.revision, role: identities.get(cert) ?? null, fingerprint: cert ?? null,
      principal: samePrincipal ? principal : null, bytes: 0 };
    journal.set(id, observation);
    const decide = (outcome, status, body) => {
      observation.outcome = outcome;
      res.writeHead(status).end(body);
    };

    try {
      if (!samePrincipal) return decide('wrong-principal', 403);
      if (!active.allowed.has(cert)) return decide('credential-denied', 403);
      const key = principal + '/' + attempt.uploadId;
      const existing = stored.get(key);
      if (req.method === 'GET') {
        if (!existing) return decide('not-committed', 404);
        observation.outcome = 'readback';
        res.writeHead(200, { 'Content-Length': existing.bytes.length, 'Content-Digest': existing.digest });
        res.end(existing.bytes);
        return;
      }
      if (req.headers['content-length'] !== String(policy.bytes)) return decide('length-rejected', 422);
      const chunks = [];
      for await (const chunk of req) {
        observation.bytes += chunk.length;
        if (attempt.fault === 'interruption' && observation.bytes >= policy.interruptAfterBytes) {
          observation.outcome = 'interrupted';
          req.socket.destroy();
          return;
        }
        if (observation.bytes > policy.bytes) return decide('length-rejected', 422);
        chunks.push(chunk);
      }
      const bytes = Buffer.concat(chunks);
      const digest = contentDigest(bytes);
      if (!req.complete || bytes.length !== policy.bytes || req.headers['content-digest'] !== digest) {
        return decide('digest-rejected', 422);
      }
      if (attempt.beforeCommit) await attempt.beforeCommit();
      observation.commitRevision = active.revision;
      if (!active.allowed.has(cert)) return decide('credential-retired-before-commit', 403);

      // There is no await between lookup and commit. Concurrent requests share this decision.
      const committed = stored.get(key);
      if (committed) {
        if (committed.digest !== digest) return decide('operation-conflict', 409);
        return decide('existing-receipt', 200, committed.receipt);
      }
      const receipt = JSON.stringify({ uploadId: attempt.uploadId, bytes: bytes.length, sha256: sha256(bytes) });
      stored.set(key, { bytes, digest, receipt });
      commitCounts.set(key, (commitCounts.get(key) ?? 0) + 1);
      if (attempt.fault === 'lost-response') {
        observation.outcome = 'commit-response-lost';
        req.socket.destroy();
        return;
      }
      decide('committed', 201, receipt);
    } catch {
      observation.outcome ??= 'incomplete';
      res.destroy();
    }
  });

  try {
    const port = await listen(server);
    let sequence = 0;
    async function request(id, credential, { uploadId = 'rotation', method = 'PUT', body = uploadFixture, digest = contentDigest(body),
      fault, beforeCommit } = {}) {
      const attempt = String(++sequence);
      attempts.set(attempt, { uploadId, method, fault, beforeCommit });
      const input = join(workspace, attempt + '.in');
      const output = join(workspace, attempt + '.out');
      if (method === 'PUT') writeFileSync(input, body);
      const response = await observedConnection(port, async relay => {
        const args = ['-q', '--silent', '--show-error', '--max-time', '12', '--noproxy', '*', '--tlsv1.3',
          '--tls-max', '1.3', '--curves', GROUP, '--cacert', serverIdentity.cert, '--cert', credential.cert,
          '--key', credential.key, '--resolve', originName + ':' + relay + ':127.0.0.1',
          '--header', 'X-Trustspan-Attempt: ' + attempt, '--output', output, '--write-out', '%{http_code}\n%header{content-digest}'];
        if (method === 'PUT') args.push('--header', 'Expect:', '--header', 'Content-Digest: ' + digest, '--upload-file', input);
        args.push('https://' + originName + ':' + relay + '/objects/' + uploadId);
        try {
          const result = await run(curl, args, options);
          const [status, declaredDigest] = result.stdout.split(/\r?\n/);
          return { exitCode: 0, status: Number(status), declaredDigest };
        } catch (error) {
          if (typeof error.code !== 'number') throw error;
          return { exitCode: error.code, status: Number((error.stdout ?? '0').split(/\r?\n/)[0]) };
        }
      });
      const { exitCode, status, declaredDigest } = response.verdictCode;
      const observed = journal.get(attempt);
      const bytes = exitCode === 0 && [200, 201].includes(status) ? readFileSync(output) : null;
      const result = { id, attempt, uploadId, hopId: 'client-to-receiver', group: response.negotiatedGroup, tlsVersion: 'TLSv1.3',
        observationSource: 'ServerHello and receiver observation', exitCode, httpStatus: status || null,
        observed: observed ?? null, ...(bytes && method === 'GET' ? { verifiedBytes: bytes.length, verifiedSha256: sha256(bytes), contentDigest: declaredDigest } : {}) };
      report.attempts.push(result);
      return { ...result, bytes };
    }

    const check = (id, condition, expected, observed, evidence) => {
      report.rules.push({ id, verdict: condition == null ? 'unknown' : condition ? 'pass' : 'fail',
        expected, observed, evidence: evidence.map(result => result.attempt) });
    };
    const committed = uploadId => commitCounts.get(principal + '/' + uploadId) ?? 0;
    const first = await request('interruption', a, { fault: 'interruption' });
    const partial = await request('partial-readback', a, { method: 'GET' });
    const partialState = { receivedBytes: first.observed?.bytes ?? null, firstResponse: first.httpStatus,
      readback: partial.httpStatus, commits: committed('rotation') };
    check('rotation.incomplete-not-committed', first.observed && first.observed.role === 'A' &&
      first.observed.outcome === 'interrupted' && first.exitCode !== 0 && first.httpStatus === null &&
      first.observed.bytes >= policy.interruptAfterBytes && first.observed.bytes < policy.bytes &&
      partial.httpStatus === 404 && partialState.commits === 0, { readback: 404, commits: 0 }, partialState, [first, partial]);

    advance('overlap', [a, b]);
    const overlap = await request('overlap-old-credential', a, { method: 'GET' });
    const retry = await request('retry-with-replacement', b);
    const retryState = { principalBefore: first.observed?.principal, principalAfter: retry.observed?.principal,
      roles: [overlap.observed?.role, retry.observed?.role], distinctLeaves: a.fingerprint !== b.fingerprint,
      group: retry.group, status: retry.httpStatus, commits: committed('rotation') };
    check('rotation.retry-committed-once', overlap.observed && retry.observed &&
      overlap.observed.principal === principal && overlap.observed.role === 'A' && overlap.httpStatus === 404 &&
      retry.observed.principal === principal && retry.observed.role === 'B' && retryState.distinctLeaves &&
      retry.httpStatus === 201 && retryState.commits === 1,
    { roles: ['A', 'B'], status: 201, commits: 1 }, retryState, [first, overlap, retry]);

    const entered = Promise.withResolvers();
    const resume = Promise.withResolvers();
    const held = request('held-across-retirement', a, { uploadId: 'held',
      beforeCommit: () => { entered.resolve(); return resume.promise; } });
    try {
      await Promise.race([entered.promise, held.then(() => { throw new Error('The retirement barrier was not reached'); })]);
    } finally {
      advance('a-retired', variant === retired ? [a, b] : [b]);
      resume.resolve();
    }
    const pending = await held;
    const rejected = await request('retired-credential', a, { uploadId: 'retired-attempt' });
    const retirementState = { verdict: rejected.observed?.outcome, status: rejected.httpStatus, commits: committed('retired-attempt'),
      heldStatus: pending.httpStatus, heldCommits: committed('held') };
    check('rotation.retired-credential-denied', rejected.observed && pending.observed &&
      rejected.observed.outcome === 'credential-denied' && rejected.observed.bytes === 0 && rejected.httpStatus === 403 &&
      pending.observed.outcome === 'credential-retired-before-commit' && pending.httpStatus === 403 &&
      retirementState.commits === 0 && retirementState.heldCommits === 0,
    { verdict: 'credential-denied', status: 403, commits: 0, heldStatus: 403, heldCommits: 0 }, retirementState, [rejected, pending]);

    const get = await request('readback', b, { method: 'GET' });
    check('rotation.readback-integrity', get.httpStatus === 200 && get.verifiedBytes === policy.bytes &&
      get.verifiedSha256 === policy.sha256 && get.contentDigest === contentDigest(uploadFixture) && get.bytes?.equals(uploadFixture) && get.observed?.role === 'B',
    { status: 200, bytes: policy.bytes, sha256: policy.sha256, role: 'B' },
    { status: get.httpStatus, bytes: get.verifiedBytes, sha256: get.verifiedSha256, role: get.observed?.role }, [get]);

    const replay = await request('same-operation-replay', b);
    const different = Buffer.from(uploadFixture);
    different[0] ^= 1;
    const conflict = await request('different-content-replay', b, { body: different });
    const afterConflict = await request('readback-after-conflict', b, { method: 'GET' });
    const replayState = { replayStatus: replay.httpStatus, conflictStatus: conflict.httpStatus, commits: committed('rotation'),
      sameReceipt: Boolean(retry.bytes?.equals(replay.bytes ?? Buffer.alloc(0))), sha256: afterConflict.verifiedSha256 };
    check('rotation.replay-and-conflict', replayState.replayStatus === 200 && replayState.conflictStatus === 409 &&
      replayState.commits === 1 && replayState.sameReceipt && replayState.sha256 === policy.sha256,
    { replayStatus: 200, conflictStatus: 409, commits: 1, sameReceipt: true, sha256: policy.sha256 },
    replayState, [replay, conflict, afterConflict]);

    const lost = await request('commit-response-lost', b, { uploadId: 'lost', fault: 'lost-response' });
    const restored = await request('recover-committed-receipt', b, { uploadId: 'lost' });
    const race = await Promise.all([request('concurrent-first', b, { uploadId: 'concurrent' }),
      request('concurrent-second', b, { uploadId: 'concurrent' })]);
    const raceState = { lostCommits: committed('lost'), restoredStatus: restored.httpStatus, lostOutcome: lost.observed?.outcome,
      raceStatuses: race.map(result => result.httpStatus).sort(), raceCommits: committed('concurrent'),
      sameReceipt: Boolean(race[0].bytes?.equals(race[1].bytes ?? Buffer.alloc(0))) };
    check('rotation.concurrent-and-lost-response', lost.exitCode !== 0 && raceState.lostOutcome === 'commit-response-lost' &&
      raceState.lostCommits === 1 && raceState.restoredStatus === 200 &&
      raceState.raceStatuses.join(',') === '200,201' && raceState.raceCommits === 1 && raceState.sameReceipt,
    { lostCommits: 1, restoredStatus: 200, raceStatuses: [200, 201], raceCommits: 1, sameReceipt: true },
    raceState, [lost, restored, ...race]);

    const wrongPrincipal = await request('wrong-principal', wrong, { uploadId: 'wrong-principal' });
    const wrongDigest = await request('wrong-digest', b, { uploadId: 'wrong-digest', digest: contentDigest(different) });
    const deniedState = { principalStatus: wrongPrincipal.httpStatus, digestStatus: wrongDigest.httpStatus,
      commits: committed('wrong-principal') + committed('wrong-digest') };
    check('rotation.invalid-principal-and-digest', wrongPrincipal.observed?.outcome === 'wrong-principal' &&
      wrongDigest.observed?.outcome === 'digest-rejected' && deniedState.principalStatus === 403 &&
      deniedState.digestStatus === 422 && deniedState.commits === 0,
    { principalStatus: 403, digestStatus: 422, commits: 0 }, deniedState, [wrongPrincipal, wrongDigest]);
  } finally {
    server.closeAllConnections();
    if (server.listening) await new Promise(resolveClose => server.close(resolveClose));
  }
}

export async function runDataRotation({ policy = rotationFixture, variant = 'reference' } = {}) {
  const workspace = mkdtempSync(join(tmpdir(), 'trustspan-rotation-'));
  const report = { schemaVersion: 1, scenarioVersion: 1, profile: 'upload-rotation', variant,
    recordedAt: new Date().toISOString(), fixture: policy, attempts: [], rules: [], policyTimeline: [] };
  try {
    await exercise(workspace, report, policy, variant);
  } catch {
    report.rules.push({ id: 'rotation.execution', verdict: 'unknown',
      observed: 'The runner could not complete the scenario. Check curl/OpenSSL support and loopback access.', evidence: [] });
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
  report.verdict = report.rules.some(rule => rule.verdict === 'fail') ? 'fail'
    : report.rules.some(rule => rule.verdict === 'unknown') ? 'unknown' : 'pass';
  return report;
}

export const rotationSummary = report => [
  '# Trustspan client certificate rotation', '', '**' + report.verdict + '**', '',
  '| Rule | Verdict |', '| --- | --- |',
  ...report.rules.map(rule => '| ' + rule.id + ' | ' + rule.verdict + ' |'),
].join('\n');

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: {
    output: { type: 'string', default: 'artifacts/data-rotation.json' },
    summary: { type: 'string', default: 'artifacts/data-rotation.md' },
  } });
  const report = await runDataRotation();
  saveReport(report, rotationSummary(report), values);
  process.exitCode = { pass: 0, fail: 1, unknown: 2 }[report.verdict];
}
