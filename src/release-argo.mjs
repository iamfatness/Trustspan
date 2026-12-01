import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { gitCommit, identifier, requireShape } from './release-state.mjs';

const run = promisify(execFile);
const operationAnnotation = 'trustspan.iamfatness.us/operation';
const operationInfo = 'trustspan-operation';

export function argoConfig(config) {
  requireShape(config, ['context', 'namespace', 'application', 'project', 'repoURL', 'path', 'destinationNamespace']);
  for (const name of ['context', 'namespace', 'application', 'project', 'destinationNamespace']) {
    assert.match(config[name], identifier, 'Invalid Argo CD resource name');
  }
  assert.match(config.repoURL, /^https?:\/\/[a-z0-9./:-]+$/i, 'Expected a configured Git HTTP repository');
  assert.match(config.path, /^[a-zA-Z0-9][a-zA-Z0-9/_-]*$/, 'Invalid repository path');
  return config;
}

export function checkApplication(app, config) {
  assert.equal(app.metadata.name, config.application);
  assert.equal(app.metadata.namespace, config.namespace);
  assert.equal(app.spec.project, config.project, 'Application changed its project');
  assert.equal(app.spec.destination.namespace, config.destinationNamespace, 'Application changed its destination');
  assert.equal(app.spec.destination.server, 'https://kubernetes.default.svc', 'Application must target its enrolled cluster');
  assert.equal(app.spec.source.repoURL, config.repoURL, 'Application changed its Git repository');
  assert.equal(app.spec.source.path, config.path, 'Application changed its Git path');
  assert.ok(!app.spec.sources && !app.spec.syncPolicy?.automated, 'Enroll a single source with manual sync');
}

export function argoStep(app, config, intent) {
  checkApplication(app, config);
  const sent = app.metadata.annotations?.[operationAnnotation];
  const progress = app.status?.operationState;
  const info = progress?.operation?.info ?? [];
  const actual = progress?.syncResult?.revision;
  if (sent === intent.operationId) {
    if (!info.some(entry => entry.name === operationInfo && entry.value === intent.operationId)) return {};
    if (['Failed', 'Error'].includes(progress.phase)) {
      return { receipt: { operationId: intent.operationId, requestedGit: intent.git,
        observedGit: gitCommit.test(actual ?? '') ? actual : null, outcome: 'failed' } };
    }
    if (progress.phase !== 'Succeeded') return {};
    assert.equal(actual, intent.git, 'Argo CD completed with a different revision');
    return { receipt: { operationId: intent.operationId, requestedGit: intent.git, observedGit: actual, outcome: 'applied' } };
  }
  if (app.operation) return {};
  if (intent.direction === 'promotion') {
    assert.equal(app.spec.source.targetRevision, intent.baselineGit, 'Argo CD desired baseline revision differs from approval');
    assert.equal(app.status?.sync?.revision, intent.baselineGit, 'Argo CD observed baseline revision differs from approval');
    assert.equal(app.status?.sync?.status, 'Synced', 'Argo CD baseline is not synchronized');
  }
  if (intent.expectedCurrentGit) {
    assert.equal(app.spec.source.targetRevision, intent.expectedCurrentGit, 'Argo CD desired revision changed before recovery');
    assert.equal(app.status?.sync?.revision, intent.expectedCurrentGit, 'Argo CD observed revision changed before recovery');
  }
  const annotationKey = '/metadata/annotations/' + operationAnnotation.replace('/', '~1');
  const patch = [{ op: 'test', path: '/metadata/resourceVersion', value: app.metadata.resourceVersion }];
  if (!app.metadata.annotations) patch.push({ op: 'add', path: '/metadata/annotations', value: {} });
  patch.push(
    { op: 'add', path: annotationKey, value: intent.operationId },
    { op: 'replace', path: '/spec/source/targetRevision', value: intent.git },
    { op: 'add', path: '/operation', value: { initiatedBy: { username: 'trustspan' },
      info: [{ name: operationInfo, value: intent.operationId }],
      sync: { revision: intent.git, prune: true } } },
  );
  return { patch };
}

function argoCall(config, command, flags) {
  const cli = ['--context', config.context, '--namespace', config.namespace, 'applications.argoproj.io', config.application];
  return run('kubectl', [command, ...cli, ...flags], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
}

export async function readArgoApplication(config) {
  const { stdout } = await argoCall(config, 'get', ['-o', 'json']);
  return JSON.parse(stdout);
}

export async function reconcileArgo(config, intent, beforeDispatch = () => {}) {
  const before = await readArgoApplication(config);
  const { patch, receipt } = argoStep(before, config, intent);
  if (patch) {
    beforeDispatch();
    try {
      await argoCall(config, 'patch', ['--type=json', '-p', JSON.stringify(patch), '-o', 'name']);
    } catch (error) {
      const after = await readArgoApplication(config);
      if (after.metadata.resourceVersion === before.metadata.resourceVersion) throw error;
      return argoStep(after, config, intent).receipt;
    }
  }
  return receipt;
}
