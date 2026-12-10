import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { checkStream, hasHttpsEndpointPin, validateHttpsEndpointPin, verifyHttpsEndpointPin, verifyLdapsAnchorEnrollment } from './trust-vantages.mjs';
import { ldapsOperation, validateLdapsEndpoint } from './trust-ldaps.mjs';
import { evaluateDecision, matchDecisionRule, validateDecision, validateDecisionRequirements, verifierDecisionReasons } from './trust-decisions.mjs';
import { sshKeyExchangeName, sshKeyExchangePurpose, sshOperation, validateSshEndpointPin, validateSshObservation } from './trust-ssh.mjs';

const date = value => new Date(value).toISOString();
const isoTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) && date(Date.parse(value)) === value;
const selections = ['legacy', 'successor', 'hybrid'];
const valuePattern = /^[a-z0-9.:_+-]{1,201}$/;
const profiles = { 'delegated-credential': 'delegated-action', 'webhook-credential': 'signed-webhook',
  'federation-credential': 'federated-session', 'artifact-verifier-credential': 'artifact-signature' };
const signatures = {
  'federation-token-signature': { profile: 'federated-session', field: 'tokenSignatureAlgorithm' },
  'artifact-signature': { profile: 'artifact-signature', field: 'artifactSignatureAlgorithm' },
  'webhook-signature': { profile: 'signed-webhook', field: 'webhookSignatureAlgorithm' },
};
const purposes = ['tls-key-establishment', 'tls-certificate-signature', 'tls-server-public-key', sshKeyExchangePurpose,
  ...Object.keys(signatures), ...Object.keys(profiles)];
const sampleLimit = 1500;
const receiptLimit = 250;
const verifierOutcomesByResult = {
  succeeded: verifierDecisionReasons.accepted,
  failed: ['policy-violation', ...verifierDecisionReasons.denied],
  inconclusive: ['missing-decision', ...verifierDecisionReasons.unverified],
};

export const transitionVerifierProfile = purpose => Object.hasOwn(signatures, purpose) ? signatures[purpose].profile :
  Object.hasOwn(profiles, purpose) ? profiles[purpose] : null;

function verifierSelection(purpose, event, signedOutcomes = false) {
  if (signedOutcomes && (event?.result === 'unverified' || event?.reason === 'invalid-signature')) return null;
  const field = Object.hasOwn(signatures, purpose) ? signatures[purpose].field : 'credentialSha256';
  const value = event?.[field];
  return value?.toLowerCase() ?? null;
}

export function sshTransitionPaths(paths, locations) {
  return paths.filter(({ id }) => locations?.[id]?.[0]?.endpoint?.operation === sshOperation).map(({ id }) => id).sort();
}

function selectionPattern(purpose) {
  if (purpose === sshKeyExchangePurpose) return sshKeyExchangeName;
  return Object.hasOwn(profiles, purpose) ? sha256 : valuePattern;
}

export function normalizeTransitionSelections(input, purpose) {
  assert.ok(purposes.includes(purpose), 'Choose a cryptographic purpose');
  requireShape(input, selections);
  const dictionary = Object.fromEntries(selections.map(bucket => {
    assert.ok(Array.isArray(input[bucket]) && input[bucket].length <= 20, 'Choose up to twenty values per transition category');
    const values = input[bucket].map(value => {
      assert.ok(typeof value === 'string', 'A transition selection must be text');
      const id = value.trim().toLowerCase();
      assert.match(id, selectionPattern(purpose), 'Invalid transition selection');
      return id;
    });
    return [bucket, [...new Set(values)].sort()];
  }));
  const all = Object.values(dictionary).flat();
  assert.equal(new Set(all).size, all.length, 'A transition value can belong to only one category');
  return dictionary;
}

function transportSelection(check, purpose) {
  if (purpose === sshKeyExchangePurpose) return check.ssh?.keyExchange ?? null;
  const tls = check.transport;
  if (!tls) return null;
  if (purpose === 'tls-key-establishment') return tls.keyExchange;
  if (purpose === 'tls-certificate-signature') return tls.signatureOid;
  return tls.publicKeyAlgorithm ? [tls.publicKeyAlgorithm, tls.rsaBits ?? tls.curve].filter(Boolean).join(':') : null;
}

function transportResult(check, selection) {
  if (selection && check.trust === 'accepted') return 'succeeded';
  return ['rejected', 'disallowed'].includes(check.trust) ? 'failed' : 'inconclusive';
}

function credentialOutcome(rule, decision, maxAgeSeconds) {
  if (!decision) return { result: 'inconclusive', verifierOutcome: 'missing-decision' };
  const status = evaluateDecision(rule, decision, Date.parse(decision.observedAt), maxAgeSeconds);
  return { result: status === 'accepted' ? 'succeeded' : ['denied', 'policy-violation'].includes(status) ? 'failed' : 'inconclusive',
    verifierOutcome: status === 'policy-violation' ? status : decision.reason };
}

function verifierOutcomeCounts(rows) {
  const outcomes = {};
  for (const { verifierOutcome } of rows) outcomes[verifierOutcome] = (outcomes[verifierOutcome] ?? 0) + 1;
  return outcomes;
}

function classify(values, sample) {
  if (!sample.selection) return 'unknown';
  return selections.find(bucket => values[bucket].includes(sample.selection)) ?? 'other';
}

function counts(rows, values) {
  const result = { attempts: rows.length, legacy: 0, successor: 0, hybrid: 0, other: 0, unknown: 0, succeeded: 0, failed: 0, inconclusive: 0 };
  for (const row of rows) {
    result[classify(values, row)]++;
    result[row.result]++;
  }
  return result;
}

function summarize(cohort, values, to, maxAgeSeconds) {
  const latest = cohort.latest;
  const coverage = cohort.available > cohort.samples.length ? 'truncated' :
    cohort.probeReceiptTimeUnknown ? 'receipt-time-unknown' : 'complete';
  return { counts: counts(cohort.samples, values), coverage,
    freshness: !latest ? 'no-observations' : Date.parse(latest) + maxAgeSeconds * 1000 <= Date.parse(to) ? 'stale' : 'current' };
}

export function transitionReport(trust, target, input, now = Date.now()) {
  requireShape(input, ['workflow', 'purpose', 'lane', 'policy', 'from', 'to', 'selections',
    ...(Object.hasOwn(input, 'includeReceipts') ? ['includeReceipts'] : [])]);
  assert.match(input.workflow, identifier);
  assert.ok(purposes.includes(input.purpose), 'Choose a cryptographic purpose');
  assert.ok(['live', 'rehearsal'].includes(input.lane), 'Choose a probe lane');
  const workflow = trust.workflow(target, input.workflow);
  const policy = input.lane === 'live' ? workflow.policy : input.policy;
  assert.match(policy, sha256, 'Specify a rehearsal policy or enable live monitoring');
  if (input.lane === 'live') assert.ok(input.policy === null || input.policy === policy, 'Live reports use the current monitoring policy');
  const from = input.from;
  const to = input.to ?? date(now);
  assert.ok(isoTime(from) && isoTime(to) && Date.parse(from) < Date.parse(to) && Date.parse(to) <= now &&
    Date.parse(to) - Date.parse(from) <= 7 * 86400000, 'Select an observation window of up to seven days ending no later than now');
  const lowerBound = input.lane === 'live' && workflow.monitoringSince > from ? workflow.monitoringSince : from;
  const choices = normalizeTransitionSelections(input.selections, input.purpose);
  const scope = trust.scope(target);
  const profile = transitionVerifierProfile(input.purpose);
  const sshOnly = input.purpose === sshKeyExchangePurpose;
  const { includeReceipts = false } = input;
  assert.ok(typeof includeReceipts === 'boolean', 'Choose whether to include signed receipts');
  const sshPaths = profile ? [] : sshTransitionPaths(workflow.paths, workflow.vantages);
  const sshScope = new Set(sshPaths);
  const cohorts = workflow.paths.filter(path => profile ? workflow.decisions?.[path.id]?.profile === profile :
    sshScope.has(path.id) === sshOnly).flatMap(path =>
    (workflow.vantages?.[path.id] ?? [null]).map(location => ({ path: path.id, from: path.from.name, to: path.to.name,
      vantage: location?.id ?? null, available: 0, probeReceiptTimeUnknown: 0, latest: null, samples: [],
      ...(includeReceipts && { observerKey: location?.signer ?? null,
        ...(hasHttpsEndpointPin(location?.endpoint) && { httpsEndpoint: location.endpoint }),
        ...(location?.endpoint?.operation === ldapsOperation && { ldapsEndpoint: location.endpoint }),
        ...(sshOnly && { sshEndpoint: location.endpoint }) }) })));
  assert.ok(cohorts.length || (!sshOnly && sshPaths.length), 'No required paths are enrolled for this cryptographic purpose');
  const probeReceipts = {};
  const verifierReceipts = {};
  if (cohorts.length) {
    const streams = cohorts.flatMap((row, index) => [index, row.path, checkStream(policy, input.lane, row.vantage)]);
    const enrolled = `WITH enrolled (cohort,path,stream) AS (VALUES ${cohorts.map(() => '(?,?,?)').join(',')}) `;
    const clause = ' FROM enrolled s JOIN trust_checks c ON c.path=s.path AND c.policy=s.stream' +
      ' WHERE c.scope=? AND c.workflow=? AND c.version=? AND c.observed_at>? AND c.observed_at>=? AND c.observed_at<=?' +
      ' AND (c.received_at IS NULL OR c.received_at<=?)';
    const select = columns => enrolled + 'SELECT ' + columns + clause;
    const params = [...streams, scope.selected.targetSha256, workflow.id, workflow.version, from, lowerBound, to, to];
    for (const { cohort, ...coverage } of trust.db.prepare(select('s.cohort, count(c.received_at) AS available,' +
      ' count(*) - count(c.received_at) AS probeReceiptTimeUnknown, max(CASE WHEN c.received_at IS NOT NULL THEN c.observed_at END) AS latest') +
      ' GROUP BY s.cohort').all(...params)) Object.assign(cohorts[cohort], coverage);
    for (const row of trust.db.prepare(select('s.cohort,c.document,c.received_at') +
      ' AND c.received_at IS NOT NULL ORDER BY c.observed_at DESC,s.cohort LIMIT ?').all(...params, includeReceipts ? receiptLimit : sampleLimit)) {
      const evidence = JSON.parse(row.document);
      const { payload: check } = openSignedEnvelope(evidence, 'workflow-check', scope.trust.evidenceKeys);
      const rule = workflow.decisions?.[check.path];
      const verifier = profile ? trust.decisions.operationInWindow(check, rule, scope.trust.evidenceKeys, lowerBound, to,
        { includeUnverified: true }) : null;
      const selection = profile ? verifierSelection(input.purpose, verifier?.payload, true) : transportSelection(check, input.purpose);
      const outcome = profile ? credentialOutcome(rule, verifier?.payload, workflow.maxAgeSeconds) : { result: transportResult(check, selection) };
      const observationSha256 = hash(evidence);
      const verifierSha256 = verifier ? hash(verifier.evidence) : null;
      if (includeReceipts) probeReceipts[observationSha256] = evidence;
      if (includeReceipts && verifier) verifierReceipts[verifierSha256] = verifier.evidence;
      cohorts[row.cohort].samples.push({ at: check.observedAt, selection: selection?.toLowerCase() ?? null, ...outcome, observationSha256,
        probeReceivedAt: row.received_at,
        ...(verifier && { verifierSha256, verifierAt: verifier.payload.observedAt, verifierReceivedAt: verifier.receivedAt }) });
    }
  }
  const attempts = cohorts.flatMap(item => item.samples);
  const report = { workflow: { id: workflow.id, name: workflow.name, version: workflow.version }, environment: scope.selected.environment,
    audience: 'signed-probe-attempts', purpose: input.purpose, lane: input.lane, policy, from, to, lowerBound, selections: choices,
    probeReceiptCutoff: true,
    maxAgeSeconds: workflow.maxAgeSeconds, cohorts: cohorts.map(cohort => ({ ...cohort, ...summarize(cohort, choices, to, workflow.maxAgeSeconds),
      ...(profile && { verifierOutcomes: verifierOutcomeCounts(cohort.samples) }) })),
    ...(!profile && (sshOnly ? { sshPaths } : { excludedSshPaths: sshPaths })),
    totals: counts(attempts, choices), ...(profile && { verifierOutcomes: verifierOutcomeCounts(attempts) }) };
  const decisionRules = profile && Object.fromEntries(Object.entries(workflow.decisions).filter(([, rule]) => rule.profile === profile));
  return { ...report, evidence: seal({ schemaVersion: 1, kind: 'trust-transition', targetSha256: scope.selected.targetSha256,
    at: date(now), ...report, ...(trust.coordinatorBuild && { coordinatorBuild: trust.coordinatorBuild }),
    ...(includeReceipts && { probeReceipts }), ...(includeReceipts && profile && { decisionRules, verifierReceipts }) },
  scope.privateKey) };
}

function verifyProbeReceipt(report, cohort, sample, scope, receipts, signedOutcomes) {
  const proof = report.probeReceipts[sample.observationSha256];
  assert.ok(proof && hash(proof) === sample.observationSha256, 'Missing or mismatched transition probe receipt');
  const { payload, signer } = openSignedEnvelope(proof, 'workflow-check', scope.trust.evidenceKeys);
  verifyHttpsEndpointPin(payload, signer, { id: cohort.vantage, signer: cohort.observerKey, endpoint: cohort.httpsEndpoint });
  verifyLdapsAnchorEnrollment(payload, signer, { id: cohort.vantage, signer: cohort.observerKey, endpoint: cohort.ldapsEndpoint });
  if (cohort.ldapsEndpoint) assert.deepEqual(payload.endpoint, cohort.ldapsEndpoint, 'Transition probe uses a different LDAPS endpoint');
  if (cohort.vantage !== null) assert.equal(signer, cohort.observerKey, 'Transition probe uses a different observer key');
  assert.equal(payload.targetSha256, report.targetSha256);
  assert.equal(payload.workflow, report.workflow.id);
  assert.equal(payload.version, report.workflow.version);
  assert.equal(payload.policy, report.policy);
  assert.equal(payload.lane, report.lane);
  assert.equal(payload.path, cohort.path);
  assert.equal(payload.vantage ?? null, cohort.vantage);
  assert.equal(payload.observedAt, sample.at);
  if (report.purpose === sshKeyExchangePurpose) {
    assert.deepEqual(payload.endpoint, cohort.sshEndpoint, 'Transition probe uses a different SSH endpoint');
    validateSshObservation(payload);
  }
  const rule = report.decisionRules?.[cohort.path];
  if (rule) {
    assert.ok(!receipts.verifierKeys.has(signer), 'A verifier key cannot sign credential transition probes');
    assert.match(payload.operationSha256, sha256, 'Credential transition probes require an operation reference');
    const operation = hash({ path: cohort.path, observer: cohort.vantage, operation: payload.operationSha256 });
    assert.ok(!receipts.operations.has(operation), 'Transition repeats a credential operation');
    receipts.operations.add(operation);
    let decision;
    if (sample.verifierSha256) {
      const receipt = report.verifierReceipts[sample.verifierSha256];
      assert.ok(receipt && hash(receipt) === sample.verifierSha256, 'Missing or mismatched transition verifier receipt');
      const { payload: event, signer: decisionSigner } = openSignedEnvelope(receipt, 'workflow-verifier', scope.trust.evidenceKeys);
      validateDecision(event);
      matchDecisionRule(event, decisionSigner, rule);
      for (const field of ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage', 'operationSha256']) {
        assert.equal(event[field], payload[field], 'Verifier receipt belongs to another transition probe operation');
      }
      assert.equal(event.purpose, 'operation', 'Only operation receipts count in a credential transition');
      assert.ok((signedOutcomes || event.result !== 'unverified') && event.observedAt === sample.verifierAt,
        'Verifier decision differs from the transition observation window');
      decision = event;
      receipts.decisions.add(sample.verifierSha256);
    }
    const outcome = credentialOutcome(rule, decision, report.maxAgeSeconds);
    assert.equal(sample.selection, verifierSelection(report.purpose, decision, signedOutcomes), 'Transition selection differs from the signed verifier receipt');
    assert.equal(sample.result, outcome.result, 'Transition result differs from the signed verifier receipt');
    if (signedOutcomes) assert.equal(sample.verifierOutcome, outcome.verifierOutcome, 'Transition outcome differs from the signed verifier receipt');
    return;
  }
  const selection = transportSelection(payload, report.purpose);
  assert.equal(sample.selection, selection?.toLowerCase() ?? null, 'Transition selection differs from the signed probe receipt');
  assert.equal(sample.result, transportResult(payload, selection), 'Transition result differs from the signed probe receipt');
}

function validateSshPathList(paths) {
  assert.ok(Array.isArray(paths) && paths.length <= 100 && paths.every(value => typeof value === 'string' && sha256.test(value)),
    'Invalid SSH transition path list');
  assert.deepEqual(paths, [...new Set(paths)].sort(), 'Duplicate or unsorted SSH transition paths');
}

export function verifyTransition(report, scope) {
  if (Object.hasOwn(report, 'coordinatorBuild')) validateCoordinatorBuild(report.coordinatorBuild);
  assert.equal(report.targetSha256, scope.selected.targetSha256);
  assert.equal(report.environment, scope.selected.environment);
  assert.equal(report.audience, 'signed-probe-attempts');
  assert.ok(purposes.includes(report.purpose) && ['live', 'rehearsal'].includes(report.lane));
  assert.match(report.workflow.id, identifier);
  assert.match(report.workflow.version, sha256);
  assert.match(report.policy, sha256);
  assert.ok(isoTime(report.from) && isoTime(report.lowerBound) && isoTime(report.to) && report.from < report.to &&
    report.from <= report.lowerBound && report.to <= report.at && Date.parse(report.to) - Date.parse(report.from) <= 7 * 86400000);
  assert.ok(Number.isSafeInteger(report.maxAgeSeconds) && report.maxAgeSeconds >= 60 && report.maxAgeSeconds <= 86400);
  assert.deepEqual(report.selections, normalizeTransitionSelections(report.selections, report.purpose));
  const distinct = new Set();
  const distinctSamples = new Set();
  const receipts = { decisions: new Set(), operations: new Set(), verifierKeys: new Set() };
  const includesReceipts = Object.hasOwn(report, 'probeReceipts');
  const receiptCutoff = Object.hasOwn(report, 'probeReceiptCutoff');
  if (receiptCutoff) assert.equal(report.probeReceiptCutoff, true);
  const profile = transitionVerifierProfile(report.purpose);
  const signedOutcomes = Object.hasOwn(report, 'verifierOutcomes');
  if (signedOutcomes) assert.ok(profile, 'Verifier outcome counts require a verifier transition purpose');
  const includesDecisions = includesReceipts && Boolean(profile);
  const observerKeys = includesReceipts ? new Set(scope.trust.evidenceKeys.map(evidenceKeyId)) : null;
  assert.equal(Object.hasOwn(report, 'decisionRules'), includesDecisions, 'Credential receipt exports require enrolled verifier rules');
  assert.equal(Object.hasOwn(report, 'verifierReceipts'), includesDecisions, 'Credential receipt exports require a verifier receipt manifest');
  if (includesReceipts) {
    assert.ok(report.probeReceipts && typeof report.probeReceipts === 'object' && !Array.isArray(report.probeReceipts) &&
      Object.keys(report.probeReceipts).length <= receiptLimit, 'Invalid transition probe receipts');
  }
  const { excludedSshPaths, sshPaths } = report;
  const sshOnly = report.purpose === sshKeyExchangePurpose;
  if (sshOnly) {
    validateSshPathList(sshPaths);
    assert.ok(sshPaths.length, 'SSH transition requires an enrolled SSH path');
  } else assert.equal(sshPaths, undefined, 'SSH enrollment paths require an SSH key establishment report');
  if (excludedSshPaths !== undefined) {
    assert.ok(!profile && !sshOnly, 'SSH transition exclusions apply to TLS reports');
    validateSshPathList(excludedSshPaths);
  }
  const excluded = new Set(excludedSshPaths);
  assert.ok((report.cohorts.length > 0 || excluded.size) && report.cohorts.length <= 1200);
  if (includesDecisions) {
    assert.ok(report.verifierReceipts && typeof report.verifierReceipts === 'object' && !Array.isArray(report.verifierReceipts) &&
      Object.keys(report.verifierReceipts).length <= receiptLimit, 'Invalid transition verifier receipts');
    const paths = [...new Set(report.cohorts.map(cohort => cohort.path))].map(id => ({ id }));
    const observers = report.cohorts.filter(cohort => cohort.observerKey).map(cohort => ({ signer: cohort.observerKey }));
    const rules = validateDecisionRequirements(report.decisionRules, paths, scope.trust.evidenceKeys, { observers });
    assert.ok(paths.every(path => rules[path.id]?.profile === profile), 'Credential cohorts must use the enrolled verifier profile');
    for (const rule of Object.values(rules)) receipts.verifierKeys.add(rule.signer);
  }
  for (const cohort of report.cohorts) {
    assert.match(cohort.path, sha256);
    assert.ok(!excluded.has(cohort.path), 'Transition report includes an excluded SSH path');
    if (sshOnly && includesReceipts) {
      assert.ok(cohort.vantage !== null && cohort.sshEndpoint && !Object.hasOwn(cohort, 'httpsEndpoint'),
        'SSH transition requires an enrolled SSH observer endpoint');
      validateSshEndpointPin(cohort.sshEndpoint);
    } else assert.equal(cohort.sshEndpoint, undefined, 'SSH endpoint evidence requires signed SSH transition receipts');
    if (cohort.vantage !== null) assert.match(cohort.vantage, identifier);
    if (Object.hasOwn(cohort, 'httpsEndpoint')) {
      assert.ok(includesReceipts && cohort.vantage !== null, 'An HTTPS endpoint requires signed observer receipts');
      validateHttpsEndpointPin(cohort.httpsEndpoint);
    }
    if (Object.hasOwn(cohort, 'ldapsEndpoint')) {
      assert.ok(includesReceipts && !profile && !sshOnly && cohort.vantage !== null && !Object.hasOwn(cohort, 'httpsEndpoint'),
        'An LDAPS endpoint requires signed TLS transition observer receipts');
      validateLdapsEndpoint(cohort.ldapsEndpoint);
    }
    if (includesReceipts) {
      assert.ok(cohort.vantage === null ? cohort.observerKey === null : observerKeys.has(cohort.observerKey),
        'Transition observer key is outside target enrollment');
    }
    distinct.add(hash({ path: cohort.path, vantage: cohort.vantage }));
    assert.ok(Number.isSafeInteger(cohort.available) && cohort.available >= cohort.samples.length);
    if (receiptCutoff) assert.ok(Number.isSafeInteger(cohort.probeReceiptTimeUnknown) && cohort.probeReceiptTimeUnknown >= 0,
      'Invalid count of probes without receipt timestamps');
    else assert.equal(cohort.probeReceiptTimeUnknown, undefined, 'Unknown probe timing requires a receipt cutoff');
    assert.ok(cohort.available ? isoTime(cohort.latest) && cohort.latest > report.from && cohort.latest >= report.lowerBound &&
      cohort.latest <= report.to : cohort.latest === null);
    for (const sample of cohort.samples) {
      assert.match(sample.observationSha256, sha256);
      assert.ok(!distinctSamples.has(sample.observationSha256), 'Transition repeats an observation');
      distinctSamples.add(sample.observationSha256);
      assert.ok(isoTime(sample.at) && sample.at > report.from && sample.at >= report.lowerBound && sample.at <= cohort.latest &&
        ['succeeded', 'failed', 'inconclusive'].includes(sample.result));
      if (receiptCutoff) assert.ok(isoTime(sample.probeReceivedAt) && sample.probeReceivedAt <= report.to &&
        Date.parse(sample.at) <= Date.parse(sample.probeReceivedAt) + 5000, 'Probe receipt arrived outside the transition window');
      else assert.equal(sample.probeReceivedAt, undefined, 'Probe receipt times require a receipt cutoff');
      if (sample.selection !== null) assert.match(sample.selection, selectionPattern(report.purpose));
      if (Object.hasOwn(sample, 'verifierSha256')) {
        assert.ok(profile && isoTime(sample.verifierAt) && sample.verifierAt >= report.lowerBound && sample.verifierAt <= report.to);
        assert.match(sample.verifierSha256, sha256);
      }
      if (signedOutcomes) {
        assert.ok(verifierOutcomesByResult[sample.result].includes(sample.verifierOutcome), 'Verifier outcome differs from the transition result');
        assert.equal(sample.verifierOutcome === 'missing-decision', !Object.hasOwn(sample, 'verifierSha256'),
          'Verifier outcome differs from receipt availability');
        if (sample.result === 'inconclusive' || sample.verifierOutcome === 'invalid-signature') {
          assert.equal(sample.selection, null, 'An unverified credential cannot supply a transition selection');
        }
        if (sample.verifierSha256) {
          assert.ok(isoTime(sample.verifierReceivedAt) && sample.verifierReceivedAt <= report.to &&
            Date.parse(sample.verifierAt) <= Date.parse(sample.verifierReceivedAt) + 5000,
          'Verifier decision arrived outside the transition window');
        }
      } else assert.equal(sample.verifierOutcome, undefined, 'Unexpected verifier outcome outside an outcome report');
      assert.equal(Object.hasOwn(sample, 'verifierReceivedAt'), signedOutcomes && Object.hasOwn(sample, 'verifierSha256'),
        'Verifier receipt time is outside its transition evidence');
      if (includesReceipts) verifyProbeReceipt(report, cohort, sample, scope, receipts, signedOutcomes);
    }
    if (cohort.samples.length) assert.ok(cohort.samples.some(sample => sample.at === cohort.latest),
      'Transition cohort latest observation differs from the sample manifest');
    assert.deepEqual({ counts: cohort.counts, coverage: cohort.coverage, freshness: cohort.freshness },
      summarize(cohort, report.selections, report.to, report.maxAgeSeconds), 'Transition cohort totals or freshness differ from the sample manifest');
    assert.deepEqual(cohort.verifierOutcomes, signedOutcomes ? verifierOutcomeCounts(cohort.samples) : undefined,
      'Transition cohort verifier outcomes differ from the sample manifest');
  }
  assert.equal(distinct.size, report.cohorts.length, 'Transition repeats a cohort');
  if (sshOnly) assert.deepEqual([...new Set(report.cohorts.map(cohort => cohort.path))].sort(), sshPaths,
    'Transition cohorts differ from the signed SSH path list');
  assert.ok(distinctSamples.size <= sampleLimit);
  if (includesReceipts) assert.equal(Object.keys(report.probeReceipts).length, distinctSamples.size, 'Unused transition probe receipts');
  if (includesDecisions) assert.equal(Object.keys(report.verifierReceipts).length, receipts.decisions.size, 'Unused transition verifier receipts');
  const attempts = report.cohorts.flatMap(item => item.samples);
  assert.deepEqual(report.totals, counts(attempts, report.selections), 'Transition totals differ from the sample manifest');
  if (signedOutcomes) assert.deepEqual(report.verifierOutcomes, verifierOutcomeCounts(attempts),
    'Transition verifier outcomes differ from the sample manifest');
  return { kind: report.kind, workflow: report.workflow.id, purpose: report.purpose, lane: report.lane, totals: report.totals,
    cohorts: report.cohorts.length, stale: report.cohorts.filter(item => item.freshness === 'stale').length,
    truncated: report.cohorts.some(item => item.coverage === 'truncated'), at: report.at,
    ...(excludedSshPaths !== undefined && { excludedSshPaths }),
    ...(sshOnly && { sshPaths }),
    ...(report.coordinatorBuild && { coordinatorBuild: report.coordinatorBuild }),
    ...(includesReceipts && { probeReceiptsVerified: distinctSamples.size }),
    ...(receiptCutoff && { probeReceiptCutoff: true,
      probeReceiptTimeUnknown: report.cohorts.reduce((total, cohort) => total + cohort.probeReceiptTimeUnknown, 0) }),
    ...(includesDecisions && { verifierReceiptsVerified: receipts.decisions.size }),
    ...(signedOutcomes && { verifierOutcomes: report.verifierOutcomes }) };
}
