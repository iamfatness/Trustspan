import { execFile } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { parseArgs, promisify } from 'node:util';
import { approvalFor, compare, digest, measurement, nonce, readJson, rsaRetirementProfile, seal, target, trustPolicy, verifyBundle, verifyProfileBundle } from './operator-evidence.mjs';

const [command, ...args] = process.argv.slice(2);
const options = Object.fromEntries(['manifest', 'trust', 'out', 'key', 'source-commit', 'adapter', 'revision', 'baseline', 'approval',
  'candidate', 'phase', 'bundle', 'at', 'policy', 'workload-git'].map(name => [name, { type: 'string' }]));
options['adapter-arg'] = { type: 'string', multiple: true };
options.enforce = { type: 'boolean' };
const run = promisify(execFile);

try {
  const { values } = parseArgs({ args, options });
  const file = key => readJson(values[key]);
  const selected = target(file('manifest'));
  const now = values.at ? Date.parse(values.at) : Date.now();
  if (!Number.isFinite(now) || (values.at && command !== 'verify')) throw new Error('Historical verification is available only through verify');
  const trust = command === 'validate' || command === 'collect' ? null : trustPolicy(file('trust'), selected);
  let result;
  if (command === 'validate') {
    result = selected;
  } else if (command === 'collect') {
    if (!values.adapter || !isAbsolute(values.adapter)) throw new Error('The trusted adapter path must be absolute');
    const policy = readFileSync(values.policy);
    if (digest(policy) !== selected.policySha256) throw new Error('Policy bytes do not match the manifest');
    if (selected.profile === rsaRetirementProfile) {
      const rules = JSON.parse(policy);
      if (rules.schemaVersion !== 1 || rules.profile !== rsaRetirementProfile || rules.serverAuthentication !== 'rsa-denied') {
        throw new Error('Expected the RSA retirement policy');
      }
    }
    const requestId = nonce();
    const source = values['source-commit'] || process.env.GITHUB_SHA;
    const env = { ...process.env, TRUSTSPAN_STAGE_CHALLENGE: requestId, TRUSTSPAN_STAGE_TARGET: selected.targetSha256,
      TRUSTSPAN_STAGE_REVISION: values.revision, TRUSTSPAN_STAGE_POLICY_SHA256: selected.policySha256 };
    const { stdout } = await run(values.adapter, values['adapter-arg'] ?? [], { env, timeout: 180000, maxBuffer: 2048 * 1024 });
    const data = measurement(JSON.parse(stdout), selected, requestId, values.revision, new Date().toISOString(), source, values.phase, values['workload-git']);
    result = seal(data, readFileSync(values.key));
  } else if (command === 'approve') {
    result = seal(approvalFor(file('baseline'), selected, trust, now), readFileSync(values.key));
  } else if (command === 'gate') {
    if (!/^[a-f0-9]{64}$/.test(values.revision ?? '')) throw new Error('Gate requires a candidate revision');
    result = compare({ baseline: file('baseline'), approval: file('approval'), candidate: file('candidate') },
      selected, trust, now, values.phase, values.revision);
    if (values.enforce && result.verdict !== 'pass') process.exitCode = result.verdict === 'fail' ? 1 : 2;
  } else if (command === 'verify') {
    const bundle = file('bundle');
    result = bundle.kind === 'profile-matrix' ? verifyProfileBundle(bundle, selected, trust, now)
      : verifyBundle(bundle, selected, trust, now);
  } else {
    throw new Error('Choose validate, collect, approve, gate, or verify');
  }
  const output = JSON.stringify(result, null, 2) + '\n';
  if (values.out) writeFileSync(values.out, output);
  if (command !== 'collect' && command !== 'approve' || !values.out) process.stdout.write(output);
} catch (error) {
  console.error(error.cmd ? 'Staging adapter failed. Review its local diagnostics.' : error.message);
  process.exitCode = 2;
}
