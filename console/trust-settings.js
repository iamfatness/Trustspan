function node(parent, tag, text = '', className) {
  const item = document.createElement(tag);
  if (text) item.textContent = text;
  if (className) item.className = className;
  parent.append(item);
  return item;
}

let fieldCount = 0;

function field(container, title, { type = 'text', value = '', choices, optional = false, hint } = {}) {
  const label = node(container, 'label', '', 'trust-field');
  const name = node(label, 'span', title);
  name.id = 'trust-setting-label-' + ++fieldCount;
  const input = node(label, choices ? 'select' : type === 'textarea' ? 'textarea' : 'input');
  input.setAttribute('aria-labelledby', name.id);
  if (choices) for (const [key, name] of choices) node(input, 'option', name).value = key;
  if (input.tagName === 'INPUT') input.type = type;
  if (type === 'checkbox') input.checked = Boolean(value);
  else {
    input.value = value;
    input.required = !optional;
  }
  if (type === 'password') input.autocomplete = 'new-password';
  if (hint) {
    const description = node(label, 'span', hint, 'meta');
    description.id = name.id + '-hint';
    input.setAttribute('aria-describedby', description.id);
  }
  return input;
}

function section(parent, title) {
  const block = node(parent, 'section', '', 'trust-settings-section');
  node(block, 'h2', title);
  return block;
}

export function discoveryStatusSummary(discovery) {
  const { coverage, refreshing, error, snapshotAt, failure } = discovery;
  const descriptions = {
    unconfigured: 'Dynatrace and ServiceNow are unconfigured.',
    unknown: snapshotAt ? 'Saved topology has no verified freshness.' : 'Waiting for a successful discovery run.',
    stale: 'Saved topology is stale.',
    partial: 'Topology is available. Trace coverage is Unknown.',
    current: 'Discovery is current.',
  };
  const stages = {
    'dynatrace-authentication': 'Dynatrace authentication',
    'dynatrace-topology': 'Dynatrace topology',
    'dynatrace-traces': 'Dynatrace traces',
    'dynatrace-synthetics': 'Dynatrace synthetic monitors',
    'servicenow-authentication': 'ServiceNow authentication',
    'servicenow-cmdb': 'ServiceNow CMDB',
    'workflow-entry': 'Workflow entry mapping',
    'workflow-refresh': 'Workflow refresh',
  };
  const reasons = {
    'access-denied': 'access denied',
    'rate-limited': 'rate limited',
    unavailable: 'unavailable',
    'request-rejected': 'request rejected',
    'incomplete-result': 'returned incomplete data',
    'invalid-data': 'could not validate the configuration or result',
    unclassified: 'did not complete',
  };
  const issues = coverage?.reason === 'refresh-failed' ? (failure?.issues ?? [])
    .filter(({ stage, reason }) => Object.hasOwn(stages, stage) && Object.hasOwn(reasons, reason))
    .map(({ stage, reason }) => stages[stage] + ' ' + reasons[reason]) : [];
  return [refreshing ? 'Refreshing Dynatrace and ServiceNow…' : null, descriptions[coverage?.status], error, ...issues,
    snapshotAt && 'Last successful discovery ' + new Date(snapshotAt).toLocaleString(),
    failure && 'Last failed attempt ' + new Date(failure.at).toLocaleString()].filter(Boolean).join(' · ');
}

function perform(form, title, handler, { pending = 'Saving…', success = 'Saved.' } = {}) {
  const button = node(form, 'button', title);
  button.type = 'submit';
  const message = node(form, 'p', '', 'meta');
  message.setAttribute('role', 'status');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    button.disabled = true;
    message.textContent = pending;
    try {
      await handler();
      message.textContent = success;
    } catch (error) {
      message.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
  return button;
}

const authChoices = [['bearer', 'Bearer token'], ['oauth', 'OAuth client credentials']];
const routeChoices = [['slack', 'Slack webhook'], ['teams', 'Microsoft Teams workflow'], ['webhook', 'Generic webhook']];
const split = value => value.split(/[,\s]+/).filter(Boolean);
const graphKinds = ['service', 'gateway', 'queue', 'workload', 'service-account', 'verifier', 'issuer', 'audience', 'partner',
  'trust-store', 'certificate', 'credential', 'bundle', 'artifact', 'algorithm'];
const graphRelations = ['calls', 'publishes-to', 'reads-from', 'acts-as', 'delegates-to', 'authenticates-with', 'verifies-with',
  'federates-with', 'accepts-audience', 'trusts', 'issued-by', 'loads-from', 'contains', 'distributed-to', 'runs', 'uses-algorithm', 'alternative'];
const words = value => value.replaceAll('-', ' ');

export function mountTrustSettings(request, downloadTrustRecord) {
  const root = document.getElementById('trust-settings-content');
  const select = document.getElementById('trust-settings-target');
  const status = document.getElementById('trust-settings-notice');
  const menu = document.getElementById('trust-settings-view');
  let targets = [];
  let generation = 0;
  let nextRoute = 0;
  const api = (action, data) => request('/' + select.value + '/' + action, undefined, data, '/trust-settings');

  function renderRiskAdvisories(parent, data, current) {
    const block = section(parent, 'Risk recommendations');
    if (data.reviewTemplate) {
      const review = node(block, 'details', '', 'trust-draft');
      review.open = !data.reviewed.length;
      node(review, 'summary', 'Review an advisory');
      const form = node(review, 'form', '', 'trust-settings-form');
      const document = field(form, 'Advisory JSON', { type: 'textarea',
        hint: 'Review the source, applicability, recommended action, and verification checks before saving.' });
      const cirg = node(form, 'button', 'Load CIRG assessment', 'plain');
      cirg.type = 'button';
      cirg.addEventListener('click', () => {
        document.value = JSON.stringify(data.reviewTemplate, null, 2);
        document.focus();
      });
      perform(form, 'Save reviewed advisory', async () => {
        await api('risk-advisories?operation=review', JSON.parse(document.value));
        await render();
      });
    }
    if (!data.reviewed.length) {
      node(block, 'p', 'This target has no reviewed advisories.', 'meta');
      return;
    }
    const choose = field(block, 'Reviewed advisory', { value: data.reviewed[0].advisory.id,
      choices: data.reviewed.map(({ advisory }) => [advisory.id,
        advisory.id === 'cirg-lattice-initial-assessment' ? 'CIRG lattice assessment' :
          advisory.title.length > 40 ? advisory.title.slice(0, 39).trimEnd() + '…' : advisory.title]) });
    const notice = node(block, 'p', '', 'meta');
    notice.setAttribute('role', 'status');
    const output = node(block, 'div');
    let latest = 0;
    function notificationDownload(parent, notificationId) {
      const form = node(parent, 'form', '', 'trust-form');
      perform(form, 'Download signed notification evidence', async () => {
        const evidence = await api('risk-advisories?' + new URLSearchParams({ notification: notificationId }));
        downloadTrustRecord('risk-notification-' + notificationId.slice(0, 12), evidence);
      }, { pending: 'Preparing evidence…', success: 'Evidence downloaded.' });
    }
    async function load(offset = 0) {
      const version = ++latest;
      notice.textContent = 'Evaluating signed observations…';
      try {
        const report = await api('risk-advisories?' + new URLSearchParams({ advisory: choose.value, offset: String(offset) }));
        if (current !== generation || version !== latest) return;
        output.replaceChildren();
        const { advisory } = report;
        const source = node(output, 'a', advisory.title);
        source.href = advisory.source;
        source.target = '_blank';
        source.rel = 'noreferrer';
        node(output, 'p', ['Published ' + advisory.publishedOn, 'Reviewed by ' + report.reviewer,
          advisory.disposition === 'monitor' ? 'Monitoring guidance' : 'Actionable finding'].join(' · '), 'meta');
        node(output, 'p', advisory.rationale);
        notice.textContent = report.total === 0 ? 'No matching workflows or evidence gaps.' :
          report.total === 1 ? '1 workflow to review' : report.total + ' workflows to review';
        const results = node(output, 'ul', '', 'trust-paths');
        for (const row of report.results) {
          const result = node(results, 'li', '', 'trust-path');
          node(result, 'h3', row.name);
          node(result, 'p', row.operation);
          const ownerNames = row.recipients.length ? row.recipients.map(owner => owner.name).join(', ') : row.owner?.name;
          node(result, 'p', 'Owner · ' + (ownerNames ?? 'Unassigned'), 'meta');
          node(result, 'p', ['Priority ' + row.priority.score, words(row.priority.urgency) + ' urgency',
            row.priority.criticality + ' criticality', words(row.priority.confidence) + ' evidence'].join(' · '), 'meta');
          node(result, 'p', row.action);
          const verify = node(result, 'ul');
          for (const check of row.verification) node(verify, 'li', check);
          const evidence = node(result, 'details', '', 'trust-draft');
          node(evidence, 'summary', 'Algorithm matches and coverage');
          for (const check of row.checks) {
            node(evidence, 'p', [check.from + ' → ' + check.to, check.location, words(check.purpose), check.algorithm,
              check.parameter, words(check.state), check.detail,
              check.verifierReceiptStatus && 'Verifier receipt ' + words(check.verifierReceiptStatus)].filter(Boolean).join(' · '), 'meta');
          }
          for (const declaration of row.declarations) node(evidence, 'p', [declaration.from, words(declaration.purpose),
            declaration.algorithm, declaration.parameter, 'Declared dependency'].filter(Boolean).join(' · '), 'meta');
          if (row.notification) node(result, 'p', 'Owner notification · ' + row.notification, 'meta');
          if (row.notificationEvidence) notificationDownload(result, row.notificationId);
          if (data.notify && row.canNotify && !row.notification) {
            const form = node(result, 'form', '', 'trust-form');
            perform(form, 'Notify responsible team', async () => {
              await api('risk-advisories?operation=notify', { advisory: advisory.id, revision: report.revision, workflow: row.workflow,
                notificationId: row.notificationId });
              await load(offset);
            });
          }
        }
        if (offset || report.next !== null) {
          const pages = node(output, 'div', '', 'trust-heading');
          for (const [label, position] of [['Previous recommendations', offset ? offset - 25 : null], ['Next recommendations', report.next]]) {
            if (position === null) continue;
            const button = node(pages, 'button', label, 'plain');
            button.type = 'button';
            button.addEventListener('click', () => void load(position));
          }
        }
        if (report.priorNotifications?.length) {
          const history = node(output, 'details', '', 'trust-draft');
          history.open = report.total === 0;
          node(history, 'summary', 'Earlier notifications');
          const items = node(history, 'ul', '', 'trust-paths');
          for (const row of report.priorNotifications) {
            const item = node(items, 'li', '', 'trust-path');
            node(item, 'h3', row.name ?? row.workflow);
            node(item, 'p', [row.notification, row.holdReason && words(row.holdReason), row.at].filter(Boolean).join(' · '), 'meta');
            if (row.notificationEvidence) notificationDownload(item, row.notificationId);
          }
        }
      } catch (error) {
        if (current === generation && version === latest) {
          output.replaceChildren();
          notice.textContent = error.message;
        }
      }
    }
    choose.addEventListener('change', () => void load());
    void load();
  }

  function renderCbom(parent, { coverage, rows, artifactReleases, bom }) {
    const block = section(parent, 'Cryptographic inventory');
    node(block, 'p', `${coverage.covered} of ${coverage.tlsRequired ?? coverage.required} required paths have current TLS metadata · ${coverage.inventoryCertificates} inventoried certificates`, 'meta');
    const paths = node(block, 'ul', '', 'trust-paths');
    if (coverage.sshRequired) node(block, 'p', coverage.sshHostVerified + ' of ' + coverage.sshRequired +
      ' SSH host checks verified · ' + coverage.sshUserVerified + ' user certificates accepted', 'meta');
    if (coverage.verifierRequired) node(block, 'p',
      `${coverage.verifierObserved} of ${coverage.verifierRequired} required verifier decisions have current signed evidence`, 'meta');
    for (const { workflow, from, to, vantage, probeReceipt, transport, verifiers, ssh, peerEvidence = [], bundles = [] } of rows) {
      const path = node(paths, 'li', '', 'trust-path');
      node(path, 'strong', [workflow, from + ' → ' + to, vantage].filter(Boolean).join(' · '));
      if (probeReceipt?.timing === 'unknown') node(path, 'p', 'Probe receipt time is Unknown.', 'meta');
      if (ssh) {
        node(path, 'p', (ssh.hostAuthority ? 'SSH host certificate' : 'SSH host key') + ' · ' + words(ssh.hostTrust) +
          ' · User certificate · ' + words(ssh.userTrust), 'meta');
        if (ssh.hostKey) node(path, 'p', 'Pinned key · ' + ssh.hostKey.algorithm + ' · ' + ssh.hostKey.bits + ' bits', 'meta');
      } else if (!transport) {
        if (probeReceipt?.timing !== 'unknown') node(path, 'p', 'Current TLS client probe metadata is unavailable.', 'meta');
      } else {
        node(path, 'p', [transport.protocol, transport.cipher, transport.keyExchange ? 'Key establishment · ' + transport.keyExchange :
          'Key establishment unverified'].filter(Boolean).join(' · '), 'meta');
        node(path, 'p', [transport.publicKeyAlgorithm ? 'Server public key · ' + transport.publicKeyAlgorithm : 'Server public key algorithm unverified',
          transport.rsaBits ? transport.rsaBits + ' bits' : transport.curve, transport.signatureOid ? 'Certificate signature OID · ' + transport.signatureOid :
            'Certificate signature algorithm unverified'].filter(Boolean).join(' · '), 'meta');
      }
      for (const source of peerEvidence) {
        const details = node(path, 'details', '', 'trust-draft');
        node(details, 'summary', ['Verified mTLS client certificates', source.source, words(source.status)].join(' · '));
        for (const peer of source.peers) {
          node(details, 'p', 'Client certificate SHA-256', 'meta');
          node(details, 'code', peer.certificateSha256, 'trust-fingerprint');
          node(details, 'p', 'Verified issuer SHA-256', 'meta');
          node(details, 'code', peer.verifiedIssuerSha256, 'trust-fingerprint');
          node(details, 'p', 'Observed ' + new Date(peer.observedAt).toLocaleString(), 'meta');
        }
        if (source.truncated) node(details, 'p', 'Showing the 20 most recently observed certificate and issuer pairs.', 'meta');
      }
      for (const bundle of bundles) {
        const details = node(path, 'details', '', 'trust-draft');
        node(details, 'summary', ['CA trust bundle', bundle.consumer, bundle.current ? 'Current runtime evidence' : 'Runtime use unverified'].join(' · '));
        node(details, 'p', 'Bundle SHA-256', 'meta');
        node(details, 'code', bundle.digest, 'trust-fingerprint');
        node(details, 'p', 'Sources · ' + bundle.sources.map(words).join(', '), 'meta');
        node(details, 'p', 'Member CA certificates', 'meta');
        for (const member of bundle.members) node(details, 'code', member, 'trust-fingerprint');
      }
      for (const item of verifiers) {
        node(path, 'p', [item.profile ?? 'Verifier', item.purpose, item.status].join(' · ').replaceAll('-', ' '), 'meta');
        if (item.credential) node(path, 'code', item.credential, 'trust-fingerprint');
      }
    }
    if (artifactReleases.length) {
      const details = node(block, 'details', '', 'trust-draft');
      node(details, 'summary', 'Signed artifact releases · ' + coverage.releaseRecords);
      if (coverage.releaseHistoryTruncated) node(details, 'p', 'Showing the most recent 100 artifact release records.', 'meta');
      const releases = node(details, 'ul', '', 'trust-paths');
      for (const release of artifactReleases) {
        const row = node(releases, 'li', '', 'trust-path');
        node(row, 'strong', 'Release ' + release.id);
        for (const [name, record] of [['Candidate', release.candidate], ['Recovery', release.recovery]]) {
          node(row, 'p', [name, record.reason.replaceAll('-', ' '), record.sha256.slice(0, 12) + '…'].join(' · '), 'meta');
        }
        node(row, 'p', 'Installed byte evidence · ' + (release.deployment?.status ?? 'no deployment intent'), 'meta');
      }
    }
    const download = node(block, 'button', 'Download CycloneDX CBOM', 'plain');
    download.type = 'button';
    download.addEventListener('click', () => downloadTrustRecord('trustspan-cbom', bom));
  }

  function renderTransitions(parent, { workflows }, current) {
    const block = section(parent, 'Cryptographic transitions');
    if (!workflows.length) {
      node(block, 'p', 'Enroll a workflow to measure cryptographic change.');
      return;
    }
    const form = node(block, 'form', '', 'trust-form');
    const workflow = field(form, 'Workflow', { choices: workflows.map(item => [item.id, item.name]), value: workflows[0].id });
    const purposes = [['tls-key-establishment', 'TLS key establishment'], ['ssh-key-establishment', 'SSH key establishment'],
      ['tls-certificate-signature', 'TLS certificate signature'],
      ['tls-server-public-key', 'TLS server public key'], ['delegated-credential', 'Delegated credential'],
      ['webhook-credential', 'Signed webhook credential'], ['federation-credential', 'Federation credential'],
      ['federation-token-signature', 'Federated token signature'], ['artifact-verifier-credential', 'Artifact verifier credential'],
      ['artifact-signature', 'Artifact signature algorithm'], ['webhook-signature', 'Webhook signature algorithm']];
    const purpose = field(form, 'Cryptographic purpose', { choices: purposes, value: purposes[0][0] });
    const lane = field(form, 'Probe lane', { choices: [['live', 'Live monitoring'], ['rehearsal', 'Rehearsal']], value: 'live' });
    const policy = field(form, 'Rehearsal policy SHA-256', { optional: true });
    const updateLane = () => {
      const rehearsal = lane.value === 'rehearsal';
      policy.closest('label').style.display = rehearsal ? '' : 'none';
      policy.required = rehearsal;
    };
    lane.addEventListener('change', updateLane);
    updateLane();
    const hours = field(form, 'Lookback in hours', { type: 'number', value: '24' });
    hours.min = '1';
    hours.max = '168';
    const selectionFields = ['Legacy', 'Successor', 'Hybrid'].map(label => [label.toLowerCase(), field(form, label + ' selections', { optional: true })]);
    const receipts = field(form, 'Include signed receipts', { type: 'checkbox' });
    const hint = node(form, 'p', '', 'meta');
    const updatePurpose = () => {
      const credentialPurpose = purpose.value.endsWith('-credential');
      hint.textContent = credentialPurpose ? 'Enter comma-separated credential SHA-256 digests.' :
        purpose.value === 'federation-token-signature' ? 'Enter comma-separated token signing algorithms, such as RS256 or ES256.' :
        purpose.value === 'artifact-signature' ? 'Enter comma-separated artifact signing algorithms, such as Ed25519.' :
        purpose.value === 'webhook-signature' ? 'Enter comma-separated webhook signing algorithms, such as Ed25519.' :
          purpose.value === 'tls-server-public-key' ? 'Enter comma-separated algorithm and key sizes or curves, such as rsa:2048.' :
          purpose.value === 'tls-certificate-signature' ? 'Enter comma-separated certificate signature OIDs.' :
          purpose.value === 'ssh-key-establishment' ? 'Enter comma-separated SSH key exchange names, such as curve25519-sha256.' :
            'Enter comma-separated TLS group names, such as X25519.';
    };
    purpose.addEventListener('change', updatePurpose);
    updatePurpose();
    const run = node(form, 'button', 'Measure transition');
    run.type = 'submit';
    const message = node(form, 'p', '', 'meta');
    message.setAttribute('role', 'status');
    const output = node(block, 'div');
    form.addEventListener('input', () => output.replaceChildren());
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const controls = [...form.elements].filter(input => !input.disabled);
      const request = { workflow: workflow.value, purpose: purpose.value, lane: lane.value,
        policy: lane.value === 'rehearsal' ? policy.value.trim() : null, from: new Date(Date.now() - hours.valueAsNumber * 3600000).toISOString(),
        to: null, selections: Object.fromEntries(selectionFields.map(([key, input]) => [key, split(input.value)])),
        ...(receipts.checked && { includeReceipts: true }) };
      controls.forEach(input => { input.disabled = true; });
      output.replaceChildren();
      message.textContent = 'Measuring transition…';
      try {
        const report = await api('transitions', request);
        if (generation !== current) return;
        const title = node(output, 'h3', 'Signed probe attempts · ' + report.lane);
        title.tabIndex = -1;
        title.focus();
        const selections = counts => ['legacy', 'successor', 'hybrid', 'other', 'unknown'].map(key => counts[key] + ' ' + key).join(' · ');
        const results = counts => ['succeeded', 'failed', 'inconclusive'].map(key => counts[key] + ' ' + key).join(' · ');
        const verifierResults = (parent, outcomes) => {
          const counts = Object.entries(outcomes ?? {});
          if (counts.length) node(parent, 'p', 'Verifier outcomes · ' +
            counts.sort(([left], [right]) => left.localeCompare(right)).map(([reason, count]) => count + ' ' + words(reason)).join(' · '), 'meta');
        };
        if (report.excludedSshPaths?.length) {
          const count = report.excludedSshPaths.length;
          node(output, 'p', count === 1 ? '1 enrolled SSH path is outside TLS transition coverage.' :
            count + ' enrolled SSH paths are outside TLS transition coverage.', 'meta');
        }
        if (report.cohorts.length) {
          node(output, 'p', report.totals.attempts + (report.totals.attempts === 1 ? ' attempt · ' : ' attempts · ') + selections(report.totals), 'meta');
          node(output, 'p', results(report.totals), 'meta');
          verifierResults(output, report.verifierOutcomes);
        } else node(output, 'p', 'TLS transition readiness does not apply to this workflow.', 'meta');
        const list = report.cohorts.length ? node(output, 'ul', '', 'trust-paths') : null;
        for (const cohort of report.cohorts) {
          const item = node(list, 'li', '', 'trust-path');
          node(item, 'strong', [cohort.from + ' → ' + cohort.to, cohort.vantage].filter(Boolean).join(' · '));
          const captured = cohort.coverage === 'truncated' ? `${cohort.counts.attempts} of ${cohort.available} attempts included` :
            cohort.available + (cohort.available === 1 ? ' attempt' : ' attempts');
          const freshness = cohort.freshness === 'no-observations' ? 'No observations' : 'Latest probe ' + cohort.freshness;
          node(item, 'p', freshness + ' · ' + captured, 'meta');
          if (cohort.probeReceiptTimeUnknown) node(item, 'p', cohort.probeReceiptTimeUnknown +
            (cohort.probeReceiptTimeUnknown === 1 ? ' probe has an unknown receipt time' : ' probes have unknown receipt times'), 'meta');
          node(item, 'p', selections(cohort.counts) + ' · ' + results(cohort.counts), 'meta');
          verifierResults(item, cohort.verifierOutcomes);
        }
        const download = node(output, 'button', 'Download signed transition report', 'plain');
        download.type = 'button';
        download.addEventListener('click', () => downloadTrustRecord('trust-transition-' + report.workflow.id, report.evidence));
        message.textContent = '';
      } catch (error) {
        if (generation === current) message.textContent = error.message;
      } finally {
        controls.forEach(input => { input.disabled = false; });
      }
    });
  }

  function renderImpact(parent, { subjects }, current) {
    const block = section(parent, 'Workflow impact');
    if (!subjects.length) {
      node(block, 'p', 'Discover services, enroll a DNS policy, or collect a certificate observation to assess impact.');
      return;
    }
    const form = node(block, 'form', '', 'trust-form');
    const labels = { certificate: 'Certificate', credential: 'Verifier credential', 'consumer-digest': 'Consumer trust material',
      dns: 'DNS hostname', service: 'Service' };
    const kind = field(form, 'Dependency type', { choices: Object.entries(labels).filter(([id]) => subjects.some(item => item.kind === id)),
      value: subjects[0].kind });
    const subject = field(form, 'Dependency', { choices: [] });
    const run = node(form, 'button', 'Assess impact');
    run.type = 'submit';
    const message = node(form, 'p', '', 'meta');
    message.setAttribute('role', 'status');
    const output = node(block, 'div');
    const fingerprintSubject = item => ['certificate', 'credential', 'consumer-digest'].includes(item.kind);
    const display = item => fingerprintSubject(item) ?
      (item.name === item.id ? '' : item.name + ' · ') + item.id.slice(0, 16) + '…' : item.name;
    function updateChoices() {
      subject.replaceChildren();
      for (const item of subjects.filter(item => item.kind === kind.value)) node(subject, 'option', display(item)).value = item.id;
      output.replaceChildren();
      message.textContent = '';
    }
    updateChoices();
    kind.addEventListener('change', updateChoices);
    subject.addEventListener('change', () => { output.replaceChildren(); message.textContent = ''; });
    form.addEventListener('submit', async event => {
      event.preventDefault();
      run.disabled = kind.disabled = subject.disabled = true;
      message.textContent = 'Assessing impact…';
      output.replaceChildren();
      try {
        const report = await api('impact', { kind: kind.value, id: subject.value });
        if (current !== generation) return;
        const title = node(output, 'h3', report.workflows.length ? 'Workflows with this dependency' : 'No linked workflows');
        title.tabIndex = -1;
        run.disabled = kind.disabled = subject.disabled = false;
        title.focus();
        message.textContent = '';
        if (fingerprintSubject(report.subject)) node(output, 'code', report.subject.id, 'trust-fingerprint');
        for (const workflow of report.workflows) {
          const item = node(output, 'details', '', 'trust-draft');
          const observed = workflow.matches.filter(match => match.confidence === 'observed').length;
          const runtime = workflow.matches.filter(match => match.confidence === 'runtime-observed').length;
          const consumer = workflow.matches.filter(match => match.confidence === 'consumer-observed').length;
          node(item, 'summary', [workflow.name, observed + ' observed', runtime ? runtime + ' observed at listener' : '',
            consumer ? consumer + ' observed at consumer' : '',
            (workflow.matches.length - observed - runtime - consumer) + ' potential'].filter(Boolean).join(' · '));
          if (report.workflows.length === 1) item.open = true;
          const paths = node(item, 'ul', '', 'trust-paths');
          for (const match of workflow.matches) {
            const path = node(paths, 'li', '', 'trust-path');
            const chain = match.chain.edges.map(edge => edge.from.name).concat(match.path.from.name, match.path.to.name);
            node(path, 'strong', chain.join(' → '));
            const confidence = { observed: 'Observed dependency', 'runtime-observed': 'Observed at mTLS listener',
              'consumer-observed': 'Observed at trust consumer', potential: 'Potential dependency' };
            const status = words(match.status);
            node(path, 'p', [confidence[match.confidence],
              match.vantage, ['runtime-observed', 'consumer-observed'].includes(match.confidence) ? 'Workflow ' + status : status,
              match.owner?.name ?? 'Support group unresolved'].filter(Boolean).join(' · '), 'meta');
            node(path, 'p', 'Sources: ' + match.basis.join(', ').replaceAll('-', ' ') +
              (match.chain.fromEntry ? '' : ' · Connection to workflow entry is unverified'), 'meta');
            for (const proof of match.runtimeAssociations ?? []) {
              const role = proof.role === 'client' ? 'Client certificate' : 'Verified issuer';
              node(path, 'p', [role, proof.rule.source, words(proof.status), new Date(proof.observedAt).toLocaleString()].join(' · '), 'meta');
            }
            for (const link of match.consumerAssociations ?? []) {
              const stageStatus = status => status === 'different-digest' ? 'differs from issued or distributed digest' : words(status);
              node(path, 'p', [link.id, words(link.store), link.refresh === 'unknown' ? 'Refresh unknown' : words(link.refresh) + ' refresh',
                link.declared ? 'Declared digest' : null].filter(Boolean).join(' · '), 'meta');
              node(path, 'p', ['Load · ' + stageStatus(link.load), 'Use · ' + stageStatus(link.use)].join(' · '), 'meta');
              if (link.bundles?.length) {
                node(path, 'p', 'CA found in bundle SHA-256', 'meta');
                for (const digest of link.bundles) node(path, 'code', digest, 'trust-fingerprint');
              }
              for (const stage of link.matching) {
                const detail = ['stale', 'expired'].includes(stage.status) ? words(stage.status) : null;
                const subject = link.bundles?.length ? 'Containing bundle ' : 'Selected digest ';
                node(path, 'p', [subject + words(stage.stage), detail, new Date(stage.at).toLocaleString()].filter(Boolean).join(' · '), 'meta');
              }
            }
          }
        }
        if (report.gaps.length) {
          const coverage = node(output, 'details', '', 'trust-draft');
          node(coverage, 'summary', 'Coverage gaps · ' + report.gaps.length);
          const gaps = node(coverage, 'ul', '', 'trust-paths');
          for (const gap of report.gaps) node(gaps, 'li', [gap.name, gap.path.from.name + ' → ' + gap.path.to.name, gap.vantage, gap.reason]
            .filter(Boolean).join(' · '), 'trust-path');
        }
        const download = node(output, 'button', 'Download signed impact report', 'plain');
        download.type = 'button';
        download.addEventListener('click', () => downloadTrustRecord('trust-impact-' + report.revision.slice(0, 12), report.evidence));
      } catch (error) {
        if (current === generation) message.textContent = error.message + ' Select a current dependency and try again.';
      } finally {
        run.disabled = kind.disabled = subject.disabled = false;
      }
    });
  }

  function renderGraph(parent, { workflows }, selected, current) {
    const block = section(parent, 'Directed trust graph');
    const label = item => item.name + ' · ' + words(item.kind) +
      (['certificate', 'credential', 'artifact', 'bundle', 'issuer', 'audience'].includes(item.kind) ? ' · ' + item.ref.slice(0, 12) + '…' : '');

    function displayReport(output, report, graph) {
      const results = report.workflows ?? [report];
      const selectedSubject = report.subject ?? results[0].subject;
      if (selectedSubject.kind !== 'service') node(output, 'code', selectedSubject.ref, 'trust-fingerprint');
      const heading = node(output, 'h3', (report.workflows || report.direction === 'consumers') ? 'Affected consumers' : 'Workflow dependencies');
      heading.tabIndex = -1;
      heading.focus();
      if (report.scanned !== undefined) {
        const reached = results.filter(item => item.rootAffected).length;
        node(output, 'p', report.scanned + (report.scanned === 1 ? ' workflow searched · ' : ' workflows searched · ') +
          reached + (reached === 1 ? ' workflow entry reached' : ' workflow entries reached'), 'meta');
      }
      if (!results.length) {
        const material = { certificate: 'certificate', issuer: 'issuer', audience: 'audience', credential: 'key', algorithm: 'algorithm',
          workload: 'agent', 'service-account': 'principal', policy: 'policy', 'consumer-digest': 'trust material' };
        const name = selectedSubject.purpose === 'installed-artifact-signer' ? 'artifact signing key' : material[selectedSubject.kind];
        node(output, 'p', 'No workflows matched this ' + name + ' in the search.');
      }
      if (report.truncated) node(output, 'p', 'The search reached a coverage, depth, or result limit.', 'meta');
      for (const item of results) {
        const group = report.workflows ? node(output, 'details', '', 'trust-draft') : output;
        if (report.workflows) node(group, 'summary', item.name + ' · ' + item.matches.length +
          (item.matches.length === 1 ? ' relationship' : ' relationships'));
        const members = item.nodes ? new Map(item.nodes.map(record => [record.id, record])) : new Map(graph.nodes.map(record => [record.id, record]));
        const links = item.edges ? new Map(item.edges.map(record => [record.id, record])) : new Map(graph.edges.map(record => [record.id, record]));
        if (item.rootAffected) node(group, 'p', 'Reaches the workflow entry.', 'meta');
        if (!item.matches.length) node(group, 'p', 'No dependency paths found in this direction.');
        for (const match of item.matches) {
          const detail = node(group, 'details', '', 'trust-draft');
          node(detail, 'summary', label(match.node) + ' · ' + words(match.confidence));
          node(detail, 'p', (match.ownerSource === 'node' ? 'Support group · ' : 'Workflow support group · ') + match.owner.name, 'meta');
          const chain = node(detail, 'ol', '', 'trust-paths');
          const route = item.direction === 'consumers' ? [...match.route].reverse() : match.route;
          for (const id of route) {
            const edge = links.get(id);
            const link = node(chain, 'li', '', 'trust-path');
            node(link, 'strong', members.get(edge.from).name + ' → ' + members.get(edge.to).name);
            node(link, 'p', words(edge.relation), 'meta');
            const evidence = node(link, 'ul', '', 'trust-paths');
            const stages = { consumer: 'Loaded', 'consumer-exercised': 'Exercised', 'consumer-digest-declaration': 'Declared',
              'consumer-declaration': 'Declared' };
            for (const provenance of edge.sources) node(evidence, 'li', [provenance.name, stages[provenance.kind], words(provenance.status),
              provenance.at && new Date(provenance.at).toLocaleString()].filter(Boolean).join(' · '), 'meta');
          }
        }
        if (item.alternatives.length) {
          const alternatives = node(group, 'details', '', 'trust-draft');
          node(alternatives, 'summary', 'Observed alternatives · ' + item.alternatives.length);
          for (const item of item.alternatives) node(alternatives, 'p', item.consumer.name + ' → ' + item.alternative.name, 'meta');
        }
        if (report.workflows && item.gaps.length) {
          const gaps = node(group, 'details', '', 'trust-draft');
          node(gaps, 'summary', 'Coverage gaps · ' + item.gaps.length);
          for (const gap of item.gaps) node(gaps, 'p', [members.get(gap.node)?.name, gap.source, gap.reason].filter(Boolean).join(' · '), 'meta');
        }
      }
      if (report.policyEvaluations?.length) {
        node(output, 'h4', 'Live policy evidence');
        for (const review of report.policyEvaluations) {
          node(output, 'p', review.name + ' · ' + words(review.status) + ' · ' + review.evaluatedPairs + ' of ' +
            review.requiredPairs + ' observers evaluated · ' + review.coveredPairs + ' with complete workflow evidence', 'meta');
        }
      }
      if (report.coverageWorkflows?.length) {
        const hasConsumerGaps = report.coverageWorkflows.some(item => item.gaps.some(gap => gap.consumer));
        const certificateRoles = { 'trust-anchor': 'TLS trust anchor', 'tls-server-certificate': 'TLS server certificate',
          'mtls-peer': 'mTLS client or issuer' };
        const coverageTitles = { 'federated-issuer': 'Unknown issuer coverage', 'federated-audience': 'Unknown audience coverage',
          'token-signature': 'Unknown token signature coverage', 'artifact-signature': 'Unknown artifact signature coverage',
          'tls-server-key': 'Unknown HTTPS server key coverage',
          ssh: 'Unknown SSH coverage', 'delegated-identity': 'Unknown delegated identity coverage',
          'monitoring-policy': 'Unknown policy coverage', 'consumer-material': 'Unknown trust-store coverage',
          'federated-credential': 'Unknown federated key coverage', 'installed-artifact-signer': 'Unknown installed artifact coverage',
          'webhook-signer': 'Unknown webhook signing coverage', 'webhook-signature': 'Unknown webhook signature algorithm coverage' };
        const coverageTitle = (report.artifactRuntimeSigners?.length ? 'Unknown artifact signing coverage' : coverageTitles[report.coverageProtocol]) ??
          (report.subject?.kind === 'certificate' ? 'Unknown certificate coverage' : null);
        node(output, 'h4', coverageTitle ?? (hasConsumerGaps ? 'Unknown trust coverage' : 'Unknown TLS coverage'));
        for (const item of report.coverageWorkflows) {
          const group = node(output, 'details', '', 'trust-draft');
          node(group, 'summary', item.name);
          if (item.owner?.name) node(group, 'p', 'Workflow support group · ' + item.owner.name, 'meta');
          const list = node(group, 'ul', '', 'trust-paths');
          for (const gap of item.gaps) {
            const name = item.nodes.find(candidate => candidate.id === gap.node)?.name ?? (gap.path ? 'Path ' + gap.path.slice(0, 12) : item.name);
            const row = node(list, 'li', '', 'trust-path');
            const location = report.coverageProtocol === 'installed-artifact-signer' && gap.source !== 'Artifact runtime verifier' ?
              'Deployment observer' : 'Default observer';
            node(row, 'strong', name + ' · ' + (gap.vantage ?? location));
            const ownerLabel = gap.ownerSource === 'workflow-fallback' ? 'Workflow support group ' : 'Support group ';
            node(row, 'p', [certificateRoles[gap.certificateRole], gap.source, gap.reason, gap.owner?.name && ownerLabel + gap.owner.name]
              .filter(Boolean).join(' · '), 'meta');
          }
        }
      }
      if (report.federatedCredentials?.length) {
        node(output, 'h4', 'Federated signing key evidence');
        for (const workflow of report.federatedCredentials) {
          const details = node(output, 'details', '', 'trust-draft');
          node(details, 'summary', workflow.name);
          const list = node(details, 'ul', '', 'trust-paths');
          for (const binding of workflow.bindings) {
            const row = node(list, 'li', '', 'trust-path');
            node(row, 'strong', [binding.verifier, binding.vantage ?? 'Default observer', binding.owner?.name].filter(Boolean).join(' · '));
            node(row, 'p', ['Cache ' + words(binding.cache), 'Accepted use ' + words(binding.accepted),
              binding.retirement && 'Retirement check ' + words(binding.retirement),
              binding.businessOutcome && 'Application outcome ' + words(binding.businessOutcome)].filter(Boolean).join(' · '), 'meta');
          }
        }
      }
      if (report.artifactRuntimeSigners?.length) {
        node(output, 'h4', 'Runtime artifact signing evidence');
        for (const workflow of report.artifactRuntimeSigners) {
          const details = node(output, 'details', '', 'trust-draft');
          node(details, 'summary', workflow.name);
          const list = node(details, 'ul', '', 'trust-paths');
          for (const binding of workflow.bindings) {
            const row = node(list, 'li', '', 'trust-path');
            node(row, 'strong', [binding.verifier, binding.vantage ?? 'Default observer', binding.owner?.name].filter(Boolean).join(' · '));
            node(row, 'p', ['Accepted use ' + words(binding.accepted), binding.attempt && 'Verifier decision ' + words(binding.attempt.status),
              binding.applicationOutcome && 'Application outcome ' + words(binding.applicationOutcome.status),
              binding.retirement && 'Retirement check ' + words(binding.retirement)].filter(Boolean).join(' · '), 'meta');
            if (binding.artifactSha256) node(row, 'code', binding.artifactSha256, 'trust-fingerprint');
          }
        }
      }
      if (report.webhookSigners?.length) {
        node(output, 'h4', 'Webhook signing evidence');
        for (const workflow of report.webhookSigners) {
          const details = node(output, 'details', '', 'trust-draft');
          node(details, 'summary', workflow.name);
          const list = node(details, 'ul', '', 'trust-paths');
          for (const binding of workflow.bindings) {
            const row = node(list, 'li', '', 'trust-path');
            node(row, 'strong', [binding.verifier, binding.vantage ?? 'Default observer', binding.owner?.name].filter(Boolean).join(' · '));
            node(row, 'p', ['Accepted use ' + words(binding.accepted), binding.attempt && 'Verifier decision ' + words(binding.attempt.status),
              binding.retirement && 'Retirement check ' + words(binding.retirement),
              binding.applicationOutcome && 'Application outcome ' + words(binding.applicationOutcome.status)].filter(Boolean).join(' · '), 'meta');
          }
        }
      }
      if (report.retirementControls?.length && !report.webhookSigners) {
        node(output, 'h4', 'Retired credential checks');
        const statuses = { rejected: 'Rejection verified', 'still-accepted': 'Still accepted', unknown: 'Unknown' };
        for (const group of report.retirementControls) {
          const details = node(output, 'details', '', 'trust-draft');
          node(details, 'summary', group.name);
          const list = node(details, 'ul', '', 'trust-paths');
          for (const check of group.checks) {
            const row = node(list, 'li', '', 'trust-path');
            node(row, 'strong', check.service + ' · ' + (check.vantage ?? 'Default observer') + ' · ' + statuses[check.status]);
            node(row, 'p', [check.verifier, check.owner?.name, check.at && new Date(check.at).toLocaleString()]
              .filter(Boolean).join(' · '), 'meta');
          }
        }
      }
      if (report.federation?.length) {
        node(output, 'h4', 'Issuer and audience bindings');
        for (const group of report.federation) {
          const details = node(output, 'details', '', 'trust-draft');
          node(details, 'summary', group.name);
          const list = node(details, 'ul', '', 'trust-paths');
          for (const binding of group.bindings) {
            const row = node(list, 'li', '', 'trust-path');
            node(row, 'strong', binding.verifier + ' · ' + (binding.vantage ?? 'Default observer') +
              (binding.status === 'verified' ? ' · Verified' : ' · Unknown'));
            node(row, 'p', binding.servicePath.from + ' → ' + binding.servicePath.to, 'meta');
            const issuer = binding.issuerSha256 ?? binding.enrolledIssuerSha256;
            const audience = binding.audienceSha256 ?? binding.enrolledAudienceSha256;
            const enrolled = binding.status === 'unknown';
            node(row, 'p', [issuer && (enrolled ? 'Enrolled issuer ' : 'Issuer ') + issuer.slice(0, 12),
              audience && (enrolled ? 'Enrolled audience ' : 'Audience ') + audience.slice(0, 12), binding.owner?.name]
              .filter(Boolean).join(' · '), 'meta');
          }
        }
      }
      if (report.delegation?.length) {
        node(output, 'h4', 'Agent and principal bindings');
        for (const group of report.delegation) {
          const details = node(output, 'details', '', 'trust-draft');
          node(details, 'summary', group.name);
          const list = node(details, 'ul', '', 'trust-paths');
          for (const binding of group.bindings) {
            const row = node(list, 'li', '', 'trust-path');
            const verified = binding.status === 'verified';
            node(row, 'strong', binding.verifier + ' · ' + (binding.vantage ?? 'Default observer') + (verified ? ' · Verified' : ' · Unknown'));
            node(row, 'p', binding.servicePath.from + ' → ' + binding.servicePath.to, 'meta');
            const agent = verified ? binding.actorSha256 : binding.enrolledActorSha256;
            const principal = verified ? binding.principalSha256 : binding.enrolledPrincipalSha256;
            node(row, 'p', [agent && (verified ? 'Agent ' : 'Enrolled agent ') + agent.slice(0, 12),
              principal && (verified ? 'Principal ' : 'Enrolled principal ') + principal.slice(0, 12), binding.owner?.name]
              .filter(Boolean).join(' · '), 'meta');
          }
        }
      }
      const download = node(output, 'button', 'Download signed graph report', 'plain');
      download.type = 'button';
      download.addEventListener('click', () => downloadTrustRecord('trust-graph-' + report.revision.slice(0, 12), report.evidence));
    }

    function targetLookup(title, button, pending, setup) {
      const lookup = node(block, 'details', '', 'trust-draft');
      node(lookup, 'summary', title);
      const form = node(lookup, 'form', '', 'trust-form');
      const queryInput = setup(form);
      const output = node(lookup, 'div');
      let requestVersion = 0;
      form.addEventListener('input', () => {
        requestVersion++;
        output.replaceChildren();
      });
      perform(form, button, async () => {
        const request = ++requestVersion;
        output.replaceChildren();
        const input = await queryInput();
        if (request !== requestVersion || current !== generation) return;
        const report = await api('graph-impact', { action: 'revoke', ...input, scope: 'target', direction: 'consumers' });
        if (request === requestVersion && current === generation) displayReport(output, report);
      }, { pending, success: '' });
    }

    function fingerprintSearch({ title, label, hint, parameter, material, action }) {
      targetLookup(title, 'Trace ' + material + ' consumers', 'Tracing ' + material + ' consumers…', form => {
        const fingerprint = field(form, label, { hint });
        fingerprint.spellcheck = false;
        fingerprint.autocomplete = 'off';
        return () => {
          const digest = fingerprint.value.trim().toLowerCase();
          if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error('Enter a 64-character hexadecimal ' + label.toLowerCase() + '.');
          return { [parameter]: digest, ...(action && { action }) };
        };
      });
    }

    fingerprintSearch({ title: 'Find an HTTPS server key', label: 'Public key fingerprint', parameter: 'tlsServerKeySha256',
      hint: 'Enter the 64-character SHA-256 SubjectPublicKeyInfo fingerprint.', material: 'key' });
    fingerprintSearch({ title: 'Find an X.509 certificate', label: 'Certificate fingerprint', parameter: 'certificateSha256',
      hint: 'Enter the 64-character SHA-256 fingerprint of the certificate.', material: 'certificate' });
    fingerprintSearch({ title: 'Find a workflow policy', label: 'Policy digest', parameter: 'policySha256',
      hint: 'Enter the 64-character SHA-256 digest of the monitoring policy.', material: 'policy', action: 'change-policy' });
    fingerprintSearch({ title: 'Find a trust-store digest', label: 'Trust-store digest', parameter: 'consumerDigestSha256',
      hint: 'Enter the 64-character SHA-256 digest of a CA bundle or public-key pin.', material: 'trust material' });
    fingerprintSearch({ title: 'Find a federated signing key', label: 'Federated key thumbprint', parameter: 'federatedCredentialSha256',
      hint: 'Enter the 64-character hexadecimal JWK thumbprint.', material: 'key' });
    fingerprintSearch({ title: 'Find a webhook signing key', label: 'Webhook signing key fingerprint', parameter: 'webhookSignerSha256',
      hint: 'Enter the 64-character SHA-256 SubjectPublicKeyInfo fingerprint.', material: 'webhook signer' });
    fingerprintSearch({ title: 'Find an artifact signing key', label: 'Artifact signing key fingerprint', parameter: 'artifactSignerSha256',
      hint: 'Enter the 64-character SHA-256 SubjectPublicKeyInfo fingerprint.', material: 'artifact signer' });
    targetLookup('Find a federated issuer or audience', 'Trace verifier consumers', 'Tracing verifier consumers…', form => {
      const format = field(form, 'Search by', { choices: [
        ['issuer-url', 'Issuer URL'], ['issuer-digest', 'Issuer SHA-256'], ['audience-value', 'Token audience'], ['audience-digest', 'Audience SHA-256'],
      ], value: 'issuer-url' });
      const value = field(form, 'Issuer or audience value', { hint: 'Use the exact claim, including case and any trailing slash, or its stored SHA-256 digest.' });
      value.spellcheck = false;
      value.autocomplete = 'off';
      return async () => {
        const issuer = format.value.startsWith('issuer');
        const parameter = issuer ? 'issuerSha256' : 'audienceSha256';
        if (format.value.endsWith('digest')) {
          const digest = value.value.trim().toLowerCase();
          if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error('Enter a 64-character hexadecimal digest.');
          return { [parameter]: digest };
        }
        const claim = issuer ? value.value.trim() : value.value;
        if (claim.length > 512) throw new Error('Enter a claim of at most 512 characters or search by digest.');
        if (issuer) {
          const url = URL.canParse(claim) ? new URL(claim) : null;
          if (!url || !/^https:\/\//i.test(claim) || url.username || url.password || /[?#\s]/u.test(claim)) {
            throw new Error('Enter the exact HTTPS issuer URL without credentials, a query, or a fragment.');
          }
        }
        if (!crypto.subtle) throw new Error('Open the console over HTTPS or loopback, or search by digest.');
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(claim)));
        return { [parameter]: Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('') };
      };
    });
    targetLookup('Find a cryptographic algorithm', 'Trace algorithm consumers', 'Tracing algorithm consumers…', form => {
      const purpose = field(form, 'Algorithm purpose', { choices: [
        ['key-establishment', 'TLS key establishment'], ['certificate-signature', 'TLS certificate signature'],
        ['server-public-key', 'TLS server public key'], ['cipher-suite', 'TLS cipher suite'],
        ['ssh-key-establishment', 'SSH key exchange'], ['token-signature', 'Token signing algorithm'],
        ['artifact-signature', 'Artifact signing algorithm'], ['webhook-signature', 'Webhook signing algorithm'],
      ], value: 'key-establishment' });
      const value = field(form, 'Algorithm', { hint: 'Enter the observed name or identifier, such as X25519MLKEM768, a certificate signature OID, or rsa:2048.' });
      value.spellcheck = false;
      value.autocomplete = 'off';
      return () => ({ algorithmRef: purpose.value + ':' + value.value.trim(), action: 'change-policy' });
    });
    targetLookup('Find a delegated identity', 'Trace identity consumers', 'Tracing identity consumers…', form => {
      const role = field(form, 'Identity role', { choices: [
        ['actorSha256', 'Acting agent'], ['principalSha256', 'Represented principal'],
      ], value: 'actorSha256' });
      const fingerprint = field(form, 'Identity digest', { hint: 'Enter the SHA-256 digest recorded by the enrolled verifier for this role.' });
      fingerprint.spellcheck = false;
      fingerprint.autocomplete = 'off';
      return () => {
        const digest = fingerprint.value.trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error('Enter a 64-character hexadecimal identity digest.');
        return { [role.value]: digest };
      };
    });
    if (!workflows.length) {
      node(block, 'p', 'Confirm a workflow to trace its trust relationships.');
      return;
    }
    const workflow = field(block, 'Workflow', { choices: workflows.map(item => [item.id, item.name]), value: workflows[0].id });
    const reload = node(block, 'button', 'Reload graph', 'plain');
    reload.type = 'button';
    const notice = node(block, 'p', '', 'meta');
    notice.setAttribute('role', 'status');
    const content = node(block, 'div');
    let requestVersion = 0;

    function show(graph, route, version) {
      const nodes = new Map(graph.nodes.map(item => [item.id, item]));
      node(content, 'p', graph.edges.length + ' relationships · ' + graph.gaps.length + ' coverage gaps' +
        (graph.truncated ? ' · Graph exceeds the relationship limit' : ''), 'meta');
      const form = node(content, 'form', '', 'trust-form');
      const subject = field(form, 'Start at', { choices: [...nodes.values()].sort((a, b) => a.name.localeCompare(b.name))
        .map(item => [item.id, label(item)]), value: graph.root });
      const direction = field(form, 'Trace', { choices: [['dependencies', 'Dependencies'], ['consumers', 'Consumers']], value: 'dependencies' });
      const searchScope = field(form, 'Search scope', { choices: [['workflow', 'Selected workflow'], ['target', 'All workflows in this target']], value: 'workflow' });
      const updateSearchScope = () => { searchScope.disabled = direction.value !== 'consumers'; };
      direction.addEventListener('change', updateSearchScope);
      updateSearchScope();
      const action = field(form, 'Proposed action', { choices: [['change-policy', 'Change policy'], ['rotate', 'Rotate'], ['revoke', 'Revoke']], value: 'change-policy' });
      const output = node(content, 'div', '');
      let runVersion = 0;
      perform(form, 'Trace trust relationships', async () => {
        const request = ++runVersion;
        output.replaceChildren();
        const report = await api(route.replace('graph?', 'graph-impact?'), { revision: graph.revision,
          subject: subject.value, direction: direction.value, action: action.value, scope: searchScope.disabled ? 'workflow' : searchScope.value });
        if (version !== requestVersion || request !== runVersion || current !== generation) return;
        displayReport(output, report, graph);
      }, { pending: 'Tracing relationships…', success: '' });
      const clearResults = () => { runVersion++; output.replaceChildren(); };
      form.addEventListener('change', clearResults);
      if (graph.gaps.length) {
        const gaps = node(content, 'details', '', 'trust-draft');
        node(gaps, 'summary', 'Coverage gaps · ' + graph.gaps.length);
        const list = node(gaps, 'ul', '', 'trust-paths');
        for (const gap of graph.gaps) node(list, 'li',
          [nodes.get(gap.node)?.name, gap.source, gap.vantage, gap.reason].filter(Boolean).join(' · '), 'trust-path');
      }
      const sources = node(content, 'details', '', 'trust-draft');
      node(sources, 'summary', 'Graph sources and declared relationships');
      const config = graph.configuration;
      const saved = config.sources.map(({ enrollment, ...rule }) => rule);
      const save = async (sourceList, declared = config.declared) => {
        await api(route, { version: graph.version, revision: config.revision, sources: sourceList, declared });
        if (version === requestVersion && current === generation) await load();
      };
      for (const source of graph.sources) {
        const record = node(sources, 'details', '', 'trust-draft');
        node(record, 'summary', source.id + ' · ' + words(source.status));
        if (source.observedAt) node(record, 'p', 'Last snapshot ' + new Date(source.observedAt).toLocaleString(), 'meta');
        if (selected.topology) {
          node(record, 'p', 'Collector enrollment', 'meta');
          node(record, 'code', source.enrollment, 'trust-fingerprint');
          perform(node(record, 'form', '', 'trust-form'), 'Remove source ' + source.id, () => save(saved.filter(rule => rule.id !== source.id)));
        }
      }
      for (const item of config.declared) {
        const record = node(sources, 'div', '', 'trust-path');
        node(record, 'p', item.from.name + ' → ' + item.to.name + ' · ' + words(item.relation), 'meta');
        if (selected.topology) perform(node(record, 'form', '', 'trust-form'), 'Remove declaration',
          () => save(saved, config.declared.filter(candidate => candidate !== item)));
      }
      if (!selected.topology) return;
      const enrollment = node(sources, 'details', '', 'trust-draft');
      node(enrollment, 'summary', 'Enroll or update a graph source');
      const sourceForm = node(enrollment, 'form', '', 'trust-form');
      const id = field(sourceForm, 'Graph source ID');
      const kind = field(sourceForm, 'Graph source kind', { choices: [['runtime', 'Runtime observation'], ['configuration', 'Configuration inventory']], value: 'runtime' });
      const signer = field(sourceForm, 'Graph source signing key digest');
      signer.pattern = '[a-f0-9]{64}';
      const freshness = field(sourceForm, 'Graph source freshness (seconds)', { type: 'number', value: '300' });
      freshness.min = 60;
      freshness.max = 86400;
      id.addEventListener('change', () => {
        const existing = saved.find(rule => rule.id === id.value.trim());
        if (!existing) return;
        kind.value = existing.kind;
        signer.value = existing.signer;
        freshness.value = existing.maxAgeSeconds;
      });
      perform(sourceForm, 'Save graph source', () => save([...saved.filter(rule => rule.id !== id.value.trim()),
        { id: id.value.trim(), kind: kind.value, signer: signer.value.trim(), maxAgeSeconds: freshness.valueAsNumber }]));
      const editor = node(sources, 'details', '', 'trust-draft');
      node(editor, 'summary', 'Declare a directed relationship');
      const declaration = node(editor, 'form', '', 'trust-form');
      const endpoint = title => {
        const group = node(declaration, 'fieldset', '', 'trust-path');
        node(group, 'legend', title);
        const existing = field(group, title + ' from graph', { choices: [['', 'Enter a new endpoint'],
          ...[...nodes.values()].map(item => [item.id, label(item)])], optional: true });
        const kind = field(group, title + ' type', { choices: graphKinds.map(value => [value, words(value)]), value: 'service' });
        const ref = field(group, title + ' reference');
        const name = field(group, title + ' name');
        existing.addEventListener('change', () => {
          const item = nodes.get(existing.value);
          if (!item) return;
          kind.value = item.kind;
          ref.value = item.ref;
          name.value = item.name;
        });
        return () => ({ kind: kind.value, ref: ref.value.trim(), name: name.value.trim() });
      };
      const from = endpoint('Consumer');
      const to = endpoint('Dependency');
      const relationship = field(declaration, 'Relationship', { choices: graphRelations.map(value => [value, words(value)]), value: 'calls' });
      perform(declaration, 'Save relationship', () =>
        save(saved, [...config.declared, { from: from(), to: to(), relation: relationship.value }]));
    }

    async function load() {
      const version = ++requestVersion;
      const route = 'graph?workflow=' + encodeURIComponent(workflow.value);
      content.replaceChildren();
      reload.disabled = true;
      notice.textContent = 'Loading graph…';
      try {
        const graph = await api(route);
        if (version !== requestVersion || current !== generation) return;
        show(graph, route, version);
        notice.textContent = '';
      } catch (error) {
        if (version === requestVersion && current === generation) notice.textContent = error.message;
      } finally {
        if (version === requestVersion) reload.disabled = false;
      }
    }
    workflow.addEventListener('change', load);
    reload.addEventListener('click', load);
    void load();
  }

  function renderIntegrations(parent, view) {
    const config = view.config ?? {};
    const { entry = {}, dynatrace = {}, serviceNow = {} } = config;
    const discovery = view.discovery;
    const info = section(parent, 'Discovery status');
    const status = node(info, 'p', discoveryStatusSummary(discovery), 'meta');
    status.dataset.discoveryStatus = '';
    status.setAttribute('role', 'status');
    if (discovery.configured && !discovery.credentialsUnavailable) perform(node(info, 'form', '', 'trust-form'), 'Discover now', async () => {
      await api('discover', {});
      void refreshDiscovery();
    });
    if (view.source === 'console') {
      perform(node(info, 'form', '', 'trust-form'), 'Download signed integration history', async () => {
        const target = select.value;
        const evidence = await api('integration-history');
        if (select.value === target) downloadTrustRecord(target + '-integration-history', evidence);
      }, { pending: 'Preparing history…', success: 'History downloaded.' });
    }
    if (view.credentialsUnavailable) return;
    if (!view.storageReady) {
      node(parent, 'p', 'Set the integration storage key on this coordinator to save connection credentials here.');
      return;
    }
    if (view.source === 'deployment') node(parent, 'p',
      'This target currently uses deployment settings. Saving here activates the console settings for this target.', 'meta');
    const form = node(parent, 'form', '', 'trust-settings-form');
    const discoveryScope = section(form, 'Starting workflow');
    const workflowId = field(discoveryScope, 'Workflow ID', { value: entry.id ?? '' });
    workflowId.pattern = '[a-z][a-z0-9-]{0,62}';
    const workflowName = field(discoveryScope, 'Workflow name', { value: entry.name ?? '' });
    const entryService = field(discoveryScope, 'Dynatrace entry service ID', { value: entry.entity ?? '', optional: true,
      hint: 'Leave blank to use the first ServiceNow CI’s Dynatrace correlation ID.' });
    const entryRoute = field(discoveryScope, 'Entry route', { value: entry.route ?? '', optional: true,
      hint: 'Leave blank to discover routes from traces.' });
    const interval = field(discoveryScope, 'Refresh interval in seconds', { type: 'number', value: config.refreshSeconds ?? 300 });
    interval.min = '60';
    interval.max = '86400';

    const connectors = node(form, 'div', '', 'trust-connector-grid');
    function provider(title, id, data) {
      const block = section(connectors, title);
      const origin = field(block, 'Tenant URL', { type: 'url', value: data.origin ?? '' });
      const mode = field(block, 'Credential type', { choices: authChoices, value: data.authMode ?? 'oauth' });
      const credentialInputs = {};
      for (const [suffix, label, match] of [['Token', 'Bearer token', 'bearer'],
        ['ClientId', 'OAuth client ID', 'oauth'], ['ClientSecret', 'OAuth client secret', 'oauth']]) {
        credentialInputs[id + suffix] = { match, input: field(block, label, { type: 'password', optional: true,
          hint: view.credentials.includes(id + suffix) ? 'Stored. Leave blank to keep it.' : 'Required for this credential type.' }) };
      }
      function toggle() {
        for (const { match, input } of Object.values(credentialInputs)) input.parentElement.hidden = mode.value !== match;
      }
      mode.addEventListener('change', toggle);
      toggle();
      return { block, origin, mode, credentialInputs };
    }

    const dt = provider('Dynatrace', 'dynatrace', dynatrace);
    const resource = field(dt.block, 'Dynatrace account resource', { value: dynatrace.resource ?? '', optional: true });
    const discoverSynthetic = field(dt.block, 'Discover Dynatrace HTTP monitors', { type: 'checkbox',
      value: dynatrace.discoverSynthetic ?? !view.config,
      hint: 'Propose workflows for enabled monitors that Smartscape links to this entry service.' });
    const dtAdvanced = node(dt.block, 'details', '', 'trust-draft');
    node(dtAdvanced, 'summary', 'Advanced discovery queries');
    const topology = field(dtAdvanced, 'Service topology query', { type: 'textarea', value: dynatrace.topologyQuery ?? '', optional: true,
      hint: 'Leave blank to use the default service topology query.' });
    const trace = field(dtAdvanced, 'Trace query', { type: 'textarea', value: dynatrace.traceQuery ?? '', optional: true,
      hint: 'Leave blank to discover traces from the configured entry service.' });
    const synthetic = field(dtAdvanced, 'Synthetic journey query', { type: 'textarea', value: dynatrace.syntheticQuery ?? '', optional: true,
      hint: 'A custom query overrides automatic HTTP monitor discovery.' });

    const snow = provider('ServiceNow CMDB', 'serviceNow', serviceNow);
    const ids = field(snow.block, 'Seed CI sys IDs', { value: serviceNow.ciIds?.join(', ') ?? '',
      hint: 'Enter the starting CI first. Add other in-scope CI IDs separated by commas.' });
    const depth = field(snow.block, 'Dependency discovery depth', { type: 'number', value: serviceNow.relationshipDepth ?? 0 });
    depth.min = '0';
    depth.max = '5';
    const relationship = field(snow.block, 'Dependency relationship type sys IDs', {
      value: serviceNow.relationshipTypeIds?.join(', ') ?? '', optional: true });
    const snowAdvanced = node(snow.block, 'details', '', 'trust-draft');
    node(snowAdvanced, 'summary', 'Ownership field mapping');
    const ownership = Object.fromEntries(Object.entries({ owner: 'owned_by', support: 'support_group',
      change: 'change_control', criticality: 'business_criticality' }).map(([key, fallback]) =>
      [key, field(snowAdvanced, key + ' field', { value: serviceNow.fields?.[key] ?? fallback })]));

    const deliveries = section(form, 'Incident destinations');
    const incidentOrigin = field(deliveries, 'Incident console origin', { type: 'url', value: config.incidentOrigin ?? '',
      optional: true, hint: 'Use the allowlisted HTTPS address of this console to add a link to incident alerts.' });
    const backupHint = node(deliveries, 'p', 'One backup can receive failed alerts for this target and follow those incidents through recovery.', 'meta');
    backupHint.id = 'trust-incident-backup-hint';
    const destinationList = node(deliveries, 'div', '', 'trust-notification-list');
    const rows = [];
    const add = node(deliveries, 'button', 'Add destination', 'plain');
    add.type = 'button';
    const makeRoute = (current = {}) => {
      let id = current.id;
      if (!id) do id = 'route-' + ++nextRoute; while (rows.some(row => row.id === id));
      const panel = node(destinationList, 'fieldset', '', 'trust-notification');
      node(panel, 'legend', 'Destination');
      const type = field(panel, 'Delivery type', { choices: routeChoices, value: current.type ?? 'slack' });
      const backup = field(panel, 'Use as incident backup', { type: 'checkbox', value: current.backup });
      backup.setAttribute('aria-describedby', backupHint.id);
      const group = field(panel, 'ServiceNow support group sys ID', { value: current.group ?? '', optional: true,
        hint: 'Leave blank to receive incidents for all support groups on this target.' });
      const showScope = () => { group.closest('label').hidden = backup.checked; };
      backup.addEventListener('change', showScope);
      showScope();
      const url = field(panel, 'Webhook URL', { type: 'password', optional: true,
        hint: view.credentials.includes('route:' + id) ? 'Stored. Leave blank to keep it.' : 'Use the URL supplied by the destination.' });
      const receiptSigner = field(panel, 'Receiver signing key ID', { value: current.receiptSigner ?? '', optional: true,
        hint: 'Use an enrolled evidence key ID to require signed incident receipts from this webhook.' });
      const showReceiptSigner = () => { receiptSigner.closest('label').hidden = type.value !== 'webhook'; };
      type.addEventListener('change', showReceiptSigner);
      showReceiptSigner();
      const remove = node(panel, 'button', 'Remove destination', 'plain');
      remove.type = 'button';
      const row = { id, type, backup, group, url, receiptSigner };
      rows.push(row);
      remove.addEventListener('click', () => {
        rows.splice(rows.indexOf(row), 1);
        panel.remove();
      });
    };
    for (const route of config.notifications ?? []) makeRoute(route);
    add.addEventListener('click', () => makeRoute());
    perform(form, 'Save and discover', async () => {
      const credentials = {};
      for (const provider of [dt, snow]) for (const [key, { input, match }] of Object.entries(provider.credentialInputs)) {
        if (input.value && provider.mode.value === match) credentials[key] = input.value;
      }
      for (const row of rows) if (row.url.value) credentials['route:' + row.id] = row.url.value;
      await api('integrations', { revision: view.revision, credentials, config: {
        refreshSeconds: Number(interval.value),
        incidentOrigin: incidentOrigin.value.trim(),
        entry: { id: workflowId.value.trim(), name: workflowName.value, entity: entryService.value.trim(), route: entryRoute.value.trim() },
        dynatrace: { origin: dt.origin.value.trim(), authMode: dt.mode.value, resource: resource.value.trim(),
          topologyQuery: topology.value, traceQuery: trace.value, syntheticQuery: synthetic.value,
          discoverSynthetic: discoverSynthetic.checked },
        serviceNow: { origin: snow.origin.value.trim(), authMode: snow.mode.value, ciIds: split(ids.value.toLowerCase()),
          relationshipDepth: Number(depth.value), relationshipTypeIds: split(relationship.value.toLowerCase()),
          fields: Object.fromEntries(Object.entries(ownership).map(([key, input]) => [key, input.value.trim()])) },
        notifications: rows.map(row => ({ id: row.id, type: row.type.value,
          group: row.backup.checked ? '' : row.group.value.trim().toLowerCase(), ...(row.backup.checked && { backup: true }),
          ...(row.type.value === 'webhook' && row.receiptSigner.value.trim() && { receiptSigner: row.receiptSigner.value.trim() }) })),
      } });
      await refreshDiscovery();
    });
  }

  async function refreshDiscovery() {
    const selected = select.value;
    await render();
    for (let attempt = 0; attempt < 18 && select.value === selected && menu.value === 'integrations'; attempt++) {
      const current = generation;
      const view = await api('integrations').catch(() => null);
      if (select.value !== selected || current !== generation || !view) return;
      if (!view.discovery.refreshing) {
        const updated = root.querySelector('[data-discovery-status]');
        if (updated) updated.textContent = discoveryStatusSummary(view.discovery);
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  }

  function renderAccess(parent, result) {
    node(parent, 'p', 'Manage permissions for identities already enrolled on this target.');
    for (const principal of result.principals) {
      const form = node(parent, 'form', '', 'trust-settings-section trust-form');
      node(form, 'h2', principal.id);
      node(form, 'p', 'Release role · ' + principal.role, 'meta');
      if (principal.role === 'collector') {
        node(form, 'p', 'Can submit signed runtime telemetry and graph snapshots for this target.', 'meta');
        continue;
      }
      const integrations = field(form, 'Manage integrations and notification destinations', { type: 'checkbox', value: principal.integrations });
      const topology = field(form, 'Edit service and certificate relationships', { type: 'checkbox', value: principal.topology });
      if (principal.role === 'admin') {
        integrations.disabled = topology.disabled = true;
        continue;
      }
      perform(form, 'Save permissions', () => api('access', { principal: principal.id,
        integrations: integrations.checked, topology: topology.checked }));
    }
  }

  function adcsAccess(parent, source, view, target) {
    const access = source.adcsAccess;
    if (target.integrations) {
      const panel = node(parent, 'details', '', 'trust-draft');
      node(panel, 'summary', 'Delegated AD CS enrollment · ' + (access?.active ? 'Enabled' : 'Disabled'));
      const form = node(panel, 'form', '', 'trust-settings-form');
      const templates = source.inventory?.templates ?? [];
      const template = field(form, 'Published AD CS template', { choices: [...new Set([...(access ? [access.template] : []), ...templates])]
        .map(value => [value, value]), value: access?.template });
      const templateOid = field(form, 'AD CS template OID', { value: access?.templateOid });
      const suffix = field(form, 'Allowed DNS suffix', { value: access?.suffix });
      const runner = field(form, 'Windows action runner key', { choices: (view.adcsRunnerKeys ?? []).map(key => [key, key]), value: access?.runner });
      const maxDays = field(form, 'Maximum issued lifetime in days', { type: 'number', value: access?.maxDays ?? 90 });
      maxDays.min = '1';
      maxDays.max = '730';
      const issuer = field(form, 'Issuing CA certificate (PEM)', { type: 'textarea', value: access?.issuerCertificate });
      const configure = async configuration => {
        await api('adcs-action-access', { provider: source.id, revision: access?.revision ?? null, configuration });
        await render();
      };
      if (!templates.length) node(panel, 'p', 'Run the signed inventory collector to refresh the published template list.', 'meta');
      perform(form, 'Save AD CS enrollment access', () => configure({ template: template.value, templateOid: templateOid.value.trim(),
        suffix: suffix.value.trim().toLowerCase(), runner: runner.value, maxDays: maxDays.valueAsNumber, issuerCertificate: issuer.value.trim() }));
      if (access) perform(node(panel, 'form', '', 'trust-form'), 'Disable AD CS enrollment access', () => configure(null));
    }
    if (target.issuerActions !== 'operator' || !access?.active) return;
    const runner = node(parent, 'details', '', 'trust-draft');
    node(runner, 'summary', 'Windows enrollment runner configuration');
    node(runner, 'pre', JSON.stringify({ coordinatorOrigin: window.location.origin, tokenEnv: 'TRUSTSPAN_ADCS_RUNNER_TOKEN',
      verificationFile: 'verification.json', signingKeyFile: 'adcs-runner.pem', stateDirectory: 'adcs-action-state',
      ca: source.scope, template: access.template }, null, 2), 'trust-collector-config');
    const panel = node(parent, 'details', '', 'trust-draft');
    node(panel, 'summary', 'Request AD CS issuance or renewal');
    const form = node(panel, 'form', '', 'trust-settings-form');
    const action = field(form, 'AD CS request type', { choices: [['issue', 'Issue a certificate'], ['renew', 'Renew with a new key']], value: 'issue' });
    const csr = field(form, 'Certificate signing request (PEM)', { type: 'textarea',
      hint: 'Use a DNS-only CSR generated where the private key will be held.' });
    const predecessor = field(form, 'Current certificate (PEM)', { type: 'textarea' });
    const reason = field(form, 'AD CS request reason', { type: 'textarea' });
    const change = () => {
      predecessor.required = action.value === 'renew';
      predecessor.parentElement.hidden = !predecessor.required;
    };
    change();
    action.addEventListener('change', change);
    perform(form, 'Request AD CS approval', async () => {
      await api('adcs-action?operation=propose', { provider: source.id, action: action.value, csr: csr.value.trim() + '\n',
        predecessor: predecessor.required ? predecessor.value.trim() + '\n' : null, reason: reason.value });
      await render();
    });
  }

  function adcsHistory(parent, records, target) {
    if (!records?.length) return;
    const group = section(parent, 'AD CS issuance and renewal requests');
    const statuses = { pending: 'Awaiting approval', approved: 'Approved', queued: 'Ready for Windows runner', dispatching: 'Claimed by Windows runner',
      'provider-pending': 'Pending in AD CS', 'provider-issued': 'Issued by AD CS', 'provider-denied': 'Denied by AD CS',
      'provider-held': 'CA identity preflight held submission',
      uncertain: 'AD CS result unconfirmed', cancelled: 'Withdrawn' };
    for (const record of records) {
      const { proposal, status } = record;
      const panel = node(group, 'details', '', 'trust-draft');
      const query = 'adcs-action?id=' + encodeURIComponent(proposal.id);
      node(panel, 'summary', [proposal.replacement.commonName, proposal.action === 'issue' ? 'Issuance' : 'Renewal', statuses[status]].join(' · '));
      node(panel, 'p', proposal.reason);
      node(panel, 'p', [proposal.ca, proposal.template, 'Requested by ' + proposal.operator,
        record.approval && 'Approved by ' + record.approval.actor].filter(Boolean).join(' · '), 'meta');
      node(panel, 'p', 'DNS names · ' + proposal.replacement.dns.join(', '), 'meta');
      node(panel, 'p', 'Action ID · ' + proposal.id, 'meta trust-fingerprint');
      if (record.requestId) node(panel, 'p', 'CA request ID · ' + record.requestId, 'meta');
      const paths = node(panel, 'ul', '', 'trust-paths');
      for (const path of proposal.impact) node(paths, 'li', [path.workflow, path.owner, path.vantage].filter(Boolean).join(' · '), 'trust-path');
      if (target.issuerActions === 'approver' && ['pending', 'approved'].includes(status)) {
        const download = node(panel, 'button', 'Download AD CS approval request', 'plain');
        download.type = 'button';
        download.addEventListener('click', () => downloadTrustRecord('adcs-approval-' + proposal.id.slice(0, 12), proposal));
        const form = node(panel, 'form', '', 'trust-form');
        const signed = field(form, 'Signed AD CS approval', { type: 'file' });
        signed.accept = '.json,application/json';
        perform(form, 'Submit AD CS approval', async () => {
          if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
          await api(query + '&operation=approve', JSON.parse(await signed.files[0].text()));
          await render();
        });
      }
      if (target.issuerActions === 'operator' && proposal.operator === target.principal) {
        const control = (operation, label) => perform(node(panel, 'form', '', 'trust-form'), label, async () => {
          await api(query + '&operation=' + operation, {});
          await render();
        });
        if (status === 'approved') control('queue', 'Queue approved AD CS request');
        if (['pending', 'approved', 'queued'].includes(status)) control('cancel', 'Withdraw AD CS request');
      }
      if (status === 'provider-issued') {
        const cert = node(panel, 'details', '', 'trust-draft');
        node(cert, 'summary', 'Issued certificate (PEM)');
        node(cert, 'pre', record.result.certificate, 'trust-collector-config');
        const client = node(panel, 'p', '', 'meta');
        client.setAttribute('role', 'status');
        panel.addEventListener('toggle', async () => {
          if (!panel.open) return;
          client.textContent = 'Checking signed client evidence…';
          try {
            const report = await api(query);
            client.textContent = report.client === 'verified' ? 'Affected client paths verified' : 'Awaiting fresh signed client evidence';
          } catch (error) {
            client.textContent = error.message;
          }
        });
      }
      perform(node(panel, 'form', '', 'trust-form'), 'Download signed AD CS report', async () => {
        const { evidence } = await api(query);
        downloadTrustRecord('adcs-action-' + proposal.id.slice(0, 12), evidence);
      }, { pending: 'Reading evidence…', success: '' });
    }
  }

  function renderIssuers(parent, view, target, openRenewal) {
    const labels = { 'vault-pki': 'HashiCorp Vault PKI', digicert: 'DigiCert CertCentral', adcs: 'Active Directory Certificate Services',
      'aws-acm': 'AWS Certificate Manager', 'azure-key-vault': 'Azure Key Vault', 'certificate-transparency': 'Certificate transparency',
      'google-ca': 'Google Cloud Certificate Authority Service',
      acme: 'ACME issuer' };
    const findings = { 'compromise-reported': 'Compromise reported by issuer', revoked: 'Revoked by issuer', expired: 'Expired',
      'renewal-window': 'Renewal window', 'client-rejected': 'Client rejected trust',
      'renewed-order-prior-certificate-observed': 'Renewed order · prior certificate still observed',
      'acm-renewal-failed': 'ACM managed renewal failed', 'acm-replaced-leaf-observed': 'ACM leaf replaced · prior certificate still observed',
      'key-vault-certificate-disabled': 'Certificate version disabled in Azure Key Vault',
      'key-vault-issuance-failed': 'Azure Key Vault certificate issuance failed',
      'key-vault-prior-leaf-observed': 'Key Vault version changed · prior certificate still observed' };
    const saveCt = (id, source, token, label, intervalMinutes, ct) => api('issuers', {
      id, revision: source?.revision ?? null, token, provider: { kind: 'certificate-transparency', label, origin: '',
        scope: '', namespace: '', intervalMinutes, renewalDays: 30, ct },
    });
    function ctEditor(container, source) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'CT source ID', { value: source?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(source);
      const label = field(form, 'CT source name', { value: source?.label ?? '' });
      const choices = [...new Set([...(view.ctDomains ?? []), source?.ct.domain].filter(Boolean))].sort();
      const domain = field(form, 'Public workflow hostname', { choices: [['', 'Choose a public workflow hostname'], ...choices.map(name => [name, name])],
        value: source?.ct.domain ?? '' });
      const key = field(form, 'CT Search API key', { type: 'password', optional: Boolean(source) });
      const expectedKeys = field(form, 'Expected public key digests', { type: 'textarea', optional: true,
        value: source?.ct.expectedKeys.join('\n') ?? '', hint: 'Use one hexadecimal SHA-256 digest of the public key per line.' });
      const expectedIssuances = field(form, 'Expected issuance digests', { type: 'textarea', optional: true,
        value: source?.ct.expectedIssuances.join('\n') ?? '', hint: 'Use one Certificate Transparency TBSCertificate digest per line.' });
      const interval = field(form, 'CT refresh interval in minutes', { type: 'number', value: source?.intervalMinutes ?? 15 });
      interval.min = '5';
      interval.max = '1440';
      const values = input => input.value.split(/\s+/).filter(Boolean).map(value => value.toLowerCase());
      perform(form, 'Save certificate transparency source', async () => {
        await saveCt(id.value.trim(), source, key.value, label.value, interval.valueAsNumber,
          { domain: domain.value, expectedKeys: values(expectedKeys), expectedIssuances: values(expectedIssuances) });
        await render();
      });
    }
    function renderCt(block, source) {
      node(block, 'p', source.ct.domain + (source.coverageLinked ? '' : ' · Awaiting an owned workflow binding'), 'meta');
      for (const path of source.paths) node(block, 'p', path.name + ' · ' + path.from + ' → ' + path.to + ' · ' + path.owner.name, 'meta');
      for (const row of source.inventory?.issuances ?? []) {
        const details = node(block, 'details', '', 'trust-draft');
        const unexpected = row.finding.status === 'unexpected-issuance';
        node(details, 'summary', (unexpected ? 'Unexpected issuance' : 'Expected issuance') + ' · ' + row.matchedName +
          (row.finding.observed ? ' · Observed on a workflow' : ''));
        node(details, 'p', 'Discovered ' + new Date(row.seenAt).toLocaleString(), 'meta');
        node(details, 'p', 'Issuance digest · ' + row.issuance, 'meta trust-fingerprint');
        node(details, 'p', 'Public key digest · ' + row.key, 'meta trust-fingerprint');
        if (target.integrations && unexpected && source.ct.expectedIssuances.length < 100) {
          perform(node(details, 'form', '', 'trust-form'), 'Record as expected issuance', async () => {
            await saveCt(source.id, source, '', source.label, source.intervalMinutes, { ...source.ct,
              expectedIssuances: [...source.ct.expectedIssuances, row.issuance] });
            await render();
          });
        }
      }
      perform(node(block, 'form', '', 'trust-form'), 'Download signed certificate transparency report', async () => {
        const { evidence } = await api('certificate-transparency-report?source=' + encodeURIComponent(source.id));
        downloadTrustRecord('certificate-transparency-' + source.id, evidence);
      }, { pending: 'Reading evidence…', success: '' });
    }
    function actionAccess(parent, source) {
      if (source.kind === 'google-ca') {
        if (!target.integrations || !view.storageReady) return;
        const saved = source.actionAccess;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', saved?.active ? 'Edit Google CA revocation access' : 'Enable Google CA revocation');
        const form = node(details, 'form', '', 'trust-form');
        const account = field(form, 'Google CA action service account', { type: 'email', value: saved?.serviceAccount ?? '' });
        const key = field(form, 'Google CA action JSON key', { type: 'file', optional: Boolean(saved?.active) });
        key.accept = '.json,application/json';
        const issuer = field(form, 'Google issuing CA certificate (PEM)', { type: 'textarea', value: saved?.issuerCertificate });
        const issuance = field(form, 'Allow Google CA replacement issuance', { type: 'checkbox', value: saved?.allowIssue });
        const binding = { provider: source.id, providerRevision: source.revision, revision: saved?.revision ?? null };
        perform(form, 'Save Google CA revocation access', async () => {
          if (key.files[0]?.size > 16384) throw new Error('The Google service account JSON key must be under 16 KiB.');
          await api('issuer-write-access', { ...binding, token: key.files[0] ? await key.files[0].text() : '',
            configuration: { serviceAccount: account.value.trim(), issuerCertificate: issuer.value.trim(),
              ...(issuance.checked && { allowIssue: true }) } });
          await render();
        });
        if (saved) perform(node(details, 'form', '', 'trust-form'), 'Remove Google CA revocation access', async () => {
          await api('issuer-write-access', { ...binding, token: '', configuration: null });
          await render();
        });
        return;
      }
      if (source.kind === 'acme') {
        if (!target.integrations || !view.storageReady) return;
        const saved = source.actionAccess;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', saved?.active ? 'Edit ACME revocation access' : 'Enable ACME revocation');
        const form = node(details, 'form', '', 'trust-form');
        const issuer = field(form, 'ACME issuing CA certificate (PEM)', { type: 'textarea', value: saved?.issuerCertificate });
        const binding = { provider: source.id, providerRevision: source.revision, revision: saved?.revision ?? null, token: '' };
        perform(form, 'Save ACME revocation access', async () => {
          await api('issuer-write-access', { ...binding, configuration: { issuerCertificate: issuer.value.trim() } });
          await render();
        });
        if (saved) perform(node(details, 'form', '', 'trust-form'), 'Remove ACME revocation access', async () => {
          await api('issuer-write-access', { ...binding, configuration: null });
          await render();
        });
        return;
      }
      if (source.kind === 'azure-key-vault') {
        if (!target.integrations || !view.storageReady) return;
        const saved = source.actionAccess;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', saved?.active ? 'Edit Key Vault action access' : 'Enable Key Vault certificate actions');
        const form = node(details, 'form', '', 'trust-form');
        const clientId = field(form, 'Key Vault action application ID', { value: saved?.clientId });
        const secret = field(form, 'Key Vault action application secret', { type: 'password', optional: Boolean(saved?.active),
          hint: 'Use a separate Entra application with certificate create permission for renewal and merge or update permission for retirement.' });
        const issuer = field(form, 'Key Vault issuing CA certificate (PEM)', { type: 'textarea', value: saved?.issuerCertificate });
        const binding = { provider: source.id, providerRevision: source.revision, revision: saved?.revision ?? null };
        perform(form, 'Save Key Vault action access', async () => {
          await api('issuer-write-access', { ...binding, token: secret.value,
            configuration: { clientId: clientId.value.trim(), issuerCertificate: issuer.value.trim() } });
          await render();
        });
        if (saved) perform(node(details, 'form', '', 'trust-form'), 'Remove Key Vault action access', async () => {
          await api('issuer-write-access', { ...binding, token: '', configuration: null });
          await render();
        });
        return;
      }
      if (source.kind === 'aws-acm') {
        if (!target.integrations || !source.actionAccess && !source.acmWriteRoles?.length) return;
        const saved = source.actionAccess;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', saved?.active ? 'Edit ACM renewal access' : 'Enable ACM renewal actions');
        const form = node(details, 'form', '', 'trust-form');
        const role = field(form, 'ACM renewal role', { choices: [['', 'Choose a scoped action role'],
          ...(source.acmWriteRoles ?? []).map(arn => [arn, arn])], value: saved?.awsRole ?? '' });
        const issuer = field(form, 'ACM issuing CA certificate (PEM)', { type: 'textarea', value: saved?.issuerCertificate });
        const publicAcm = field(form, 'Enable revocation for exported public ACM certificates', { type: 'checkbox', value: saved?.publicAcmEnabled });
        const allowRevoke = field(form, 'Enable exact-leaf AWS Private CA revocation', { type: 'checkbox', value: saved?.privateCaEnabled });
        const authority = field(form, 'AWS Private CA ARN', { value: saved?.privateCa?.authority });
        const crlUrl = field(form, 'AWS Private CA CRL URL', { type: 'url', value: saved?.privateCa?.crlUrl,
          hint: 'Enter the allowed HTTPS URL for the predecessor’s certificate revocation list.' });
        const toggleRevocation = () => {
          for (const input of [authority, crlUrl]) {
            input.closest('label').hidden = !allowRevoke.checked;
            input.required = allowRevoke.checked;
          }
        };
        allowRevoke.addEventListener('change', toggleRevocation);
        toggleRevocation();
        const binding = { provider: source.id, providerRevision: source.revision, revision: saved?.revision ?? null, token: '' };
        perform(form, 'Save ACM renewal access', async () => {
          await api('issuer-write-access', { ...binding, configuration: { awsRole: role.value, issuerCertificate: issuer.value.trim(),
            ...(publicAcm.checked && { publicAcm: true }),
            ...(allowRevoke.checked && { privateCa: { authority: authority.value.trim(), crlUrl: crlUrl.value.trim() } }) } });
          await render();
        });
        if (saved) perform(node(details, 'form', '', 'trust-form'), 'Remove ACM renewal access', async () => {
          await api('issuer-write-access', { ...binding, configuration: null });
          await render();
        });
        return;
      }
      if (!target.integrations || !view.storageReady || !['vault-pki', 'digicert'].includes(source.kind)) return;
      const digi = source.kind === 'digicert';
      const details = node(parent, 'details', '', 'trust-draft');
      node(details, 'summary', source.actionAccess?.active ? 'Edit issuer action access' : 'Enable issuer actions');
      const saved = source.actionAccess;
      const form = node(details, 'form', '', 'trust-form');
      const role = digi ? null : field(form, 'Vault signing role (optional)', { value: saved?.role, optional: true });
      const ttl = digi ? null : field(form, 'Maximum certificate lifetime in hours', { type: 'number', value: saved?.ttlHours ?? 720 });
      const initialIssuer = digi ? null : field(form, 'Issuer ID for initial Vault issuance', {
        value: saved?.initialIssue?.issuerId, optional: true, hint: 'Leave blank to limit this role to replacement and revocation.',
      });
      const initialNames = digi ? null : field(form, 'DNS names for initial Vault issuance', {
        type: 'textarea', value: saved?.initialIssue?.names.join('\n'), optional: true, hint: 'Enter one exact DNS name per line.',
      });
      const orderHost = digi ? field(form, 'Hostname for a new CertCentral order', { value: saved?.initialOrder?.hostname, optional: true }) : null;
      const orderDomain = digi ? field(form, 'CertCentral domain ID', { value: saved?.initialOrder?.domainId, optional: true }) : null;
      const orderOrganization = digi ? field(form, 'CertCentral organization ID', { value: saved?.initialOrder?.organizationId, optional: true }) : null;
      const orderValidity = digi ? field(form, 'New certificate validity in days', {
        type: 'number', value: saved?.initialOrder?.validityDays ?? 90, optional: true,
      }) : null;
      const orderBudget = digi ? field(form, 'Approved CertCentral purchase reference', { value: saved?.initialOrder?.budgetReference, optional: true }) : null;
      if (ttl) {
        ttl.min = '1';
        ttl.max = '2160';
      }
      const issuer = field(form, 'Issuing CA certificate (PEM)', { type: 'textarea', value: saved?.issuerCertificate });
      const token = field(form, digi ? 'Separate CertCentral action key' : 'Separate Vault action credential', { type: 'password', optional: Boolean(saved?.active),
        hint: digi ? 'Use a key scoped to this division with CertCentral approval enabled.' : 'Limit this credential to the selected signing role or revocation endpoint.' });
      const reissue = digi ? field(form, 'Allow same-order TLS reissue', { type: 'checkbox', value: saved?.allowReissue }) : null;
      const revoke = field(form, 'Allow approved leaf revocation', { type: 'checkbox', value: saved?.allowRevoke,
        hint: digi ? 'Set Certificate Revocations (API Only) to Revoke individual certificates in CertCentral.' : null });
      const crl = digi ? field(form, 'Issuer CRL URL', { type: 'url', optional: true, value: saved?.crlUrl,
        hint: 'Use the HTTPS endpoint for the pinned issuer CRL.' }) : null;
      if (crl) {
        const requirements = () => { crl.required = revoke.checked; crl.closest('label').style.display = revoke.checked ? '' : 'none'; };
        revoke.addEventListener('change', requirements);
        requirements();
      }
      const binding = { provider: source.id, providerRevision: source.revision, revision: saved?.revision ?? null };
      perform(form, 'Save issuer action access', async () => {
        await api('issuer-write-access', { ...binding, token: token.value,
          configuration: { role: role?.value.trim() || null, ttlHours: ttl?.valueAsNumber ?? null, issuerCertificate: issuer.value.trim(),
            allowRevoke: revoke.checked, ...(digi && { allowReissue: reissue.checked, crlUrl: revoke.checked ? crl.value.trim() : null,
              initialOrder: orderHost.value.trim() ? { hostname: orderHost.value.trim().toLowerCase(), domainId: orderDomain.value.trim(),
                organizationId: orderOrganization.value.trim(), validityDays: orderValidity.valueAsNumber, budgetReference: orderBudget.value.trim() } : null }),
            ...(!digi && { initialIssue: initialIssuer.value.trim() ? { issuerId: initialIssuer.value.trim(),
              names: initialNames.value.trim().split(/\s+/) } : null }) } });
        await render();
      });
      if (saved) perform(node(details, 'form', '', 'trust-form'), 'Remove issuer action access', async () => {
        await api('issuer-write-access', { ...binding, token: '', configuration: null });
        await render();
      });
    }

    const renewalPolicies = view.renewals?.policies ?? [];
    function scheduleRenewal(parent, source, certificate) {
      if (target.issuerActions !== 'operator' || !source.actionAccess?.active || certificate.providerStatus !== 'issued' ||
          certificate.historical || Date.parse(certificate.expiresAt) <= Date.now() ||
          !(source.kind === 'vault-pki' && source.actionAccess.role || source.kind === 'digicert' && source.actionAccess.allowReissue)) return;
      const existing = renewalPolicies.find(row => row.provider === source.id && row.fingerprint === certificate.fingerprint);
      if (existing && existing.owner !== target.principal) return;
      const details = node(parent, 'details', '', 'trust-draft');
      node(details, 'summary', existing ? 'Edit renewal schedule' : 'Schedule certificate renewal');
      const form = node(details, 'form', '', 'trust-form');
      const lineage = field(form, 'Certificate lineage ID', { value: existing?.lineage });
      lineage.pattern = '[a-z][a-z0-9-]{0,62}';
      const lead = field(form, 'Renewal lead time in hours', { type: 'number', value: existing?.leadHours ?? 720 });
      lead.min = '2';
      lead.max = '2160';
      const escalation = field(form, 'Urgent before expiry in hours', { type: 'number', value: existing?.escalationHours ?? 168 });
      escalation.min = '1';
      escalation.max = '2159';
      const lifetime = field(form, 'Maximum replacement lifetime in hours', {
        type: 'number', value: existing?.maximumReplacementLifetimeHours, optional: true,
      });
      lifetime.min = '1';
      perform(form, 'Save renewal schedule', async () => {
        const lineageId = lineage.value.trim();
        const prior = renewalPolicies.find(row => row.lineage === lineageId);
        await api('issuer-renewal?operation=schedule', { lineage: lineageId, provider: source.id, fingerprint: certificate.fingerprint,
          leadHours: lead.valueAsNumber, escalationHours: escalation.valueAsNumber, revision: prior?.revision ?? null,
          ...((lifetime.value || existing?.maximumReplacementLifetimeHours !== undefined) && {
            maximumReplacementLifetimeHours: lifetime.value ? lifetime.valueAsNumber : null,
          }),
        });
        await render();
      });
    }

    function paintRenewalChecks(output, review) {
      output.replaceChildren();
      node(output, 'p', 'Captured ' + new Date(review.at).toLocaleString(), 'meta');
      if (review.maximumReplacementLifetimeHours !== undefined) {
        const issued = (review.replacementValiditySeconds / 3600).toLocaleString();
        node(output, 'p', 'Issued validity · ' + issued + ' hours · approved limit ' + review.maximumReplacementLifetimeHours +
          ' hours · ' + (review.replacementLifetimeLimitMet ? 'Within limit' : 'Limit exceeded'));
      }
      if (review.clientBlocker) node(output, 'p', 'The approved client scope is unavailable.');
      const labels = {
        'approved-scope-unavailable': 'Approved client scope is unavailable',
        'probe-missing': 'Awaiting a signed probe',
        'probe-stale': 'Probe evidence has expired',
        'replacement-not-observed': 'Probe did not see the issued leaf',
        'probe-receipt-time-unknown': 'Probe receipt time is Unknown',
        'application-outcome-missing': 'Awaiting acknowledgment for this operation',
        'application-outcome-unverified': 'Application outcome is unverified',
        'application-outcome-failed': 'Application outcome failed',
      };
      const list = node(output, 'ul', '', 'trust-paths');
      for (const check of review.clientChecks) {
        const row = node(list, 'li', '', 'trust-path');
        node(row, 'strong', [check.workflow, check.observer ?? 'Workflow observer'].join(' · '));
        node(row, 'p', 'Approved support group · ' + (check.supportGroup ?? 'Unknown'), 'meta');
        node(row, 'p', check.blocker ? labels[check.blocker] ?? words(check.blocker) : 'Client check verified');
        node(row, 'p', 'Current replacement observation · ' + (check.replacementObserved ? 'Verified' : 'Unknown'), 'meta');
        node(row, 'p', 'Probe received · ' + (check.probeReceivedAt ? new Date(check.probeReceivedAt).toLocaleString() : 'Unknown'), 'meta');
        if (check.applicationOutcome) node(row, 'p', 'Application outcome · ' + words(check.applicationOutcome));
        if (check.operationSha256) node(node(row, 'p', 'Operation ', 'meta'), 'code', check.operationSha256, 'trust-fingerprint');
      }
    }

    function renewalQueue() {
      if (!renewalPolicies.length) return;
      const block = section(parent, 'Scheduled certificate renewals');
      const jobs = view.renewals.jobs ?? [];
      for (const policy of renewalPolicies) {
        const row = node(block, 'details', '', 'trust-draft');
        row.open = openRenewal === policy.lineage;
        const job = jobs.find(item => item.lineage === policy.lineage && item.current);
        node(row, 'summary', [policy.lineage, job?.escalation ? words(job.escalation) : null,
          job ? words(job.status) : 'Scheduled'].filter(Boolean).join(' · '));
        node(row, 'p', 'Owner ' + policy.owner + ' · Due ' + new Date(policy.dueAt).toLocaleString(), 'meta');
        node(row, 'p', 'Expires ' + new Date(policy.expiresAt).toLocaleString(), 'meta');
        if (policy.maximumReplacementLifetimeHours !== undefined) {
          node(row, 'p', 'Maximum replacement lifetime · ' + policy.maximumReplacementLifetimeHours + ' hours', 'meta');
        }
        node(row, 'code', policy.fingerprint, 'trust-fingerprint');
        if (job?.replacementFingerprint) node(row, 'p', 'Issued leaf SHA-256 · ' + job.replacementFingerprint, 'meta trust-fingerprint');
        if (job?.actionId) node(row, 'p', 'Issuer request · ' + job.actionId.slice(0, 12), 'meta');
        if (job?.status === 'issuer-review-required') node(row, 'p', 'Refresh the issuer inventory and check the enrolled permissions.', 'meta');
        if (job && ['issued-awaiting-client', 'replacement-lifetime-exceeded', 'client-verified'].includes(job.status)) {
          const route = 'issuer-renewal?operation=progress&id=' + job.id;
          let reviewedEvidence;
          const canAdvance = target.issuerActions === 'operator' && policy.owner === target.principal;
          const form = node(row, 'form', '', 'trust-form');
          let advance;
          const checks = node(form, 'div');
          perform(form, 'Review client checks', async () => {
            const { evidence, review } = await api(route + '&format=review');
            paintRenewalChecks(checks, review);
            reviewedEvidence = evidence;
            if (advance) advance.hidden = review.status !== 'client-verified' || review.scheduleRevision !== policy.revision ||
              review.replacementFingerprint !== job.replacementFingerprint || review.replacementExpiresAt <= policy.expiresAt;
          }, { pending: 'Reading evidence…', success: 'Client checks loaded.' });
          perform(node(row, 'form', '', 'trust-form'), 'Download signed renewal progress', async () => {
            const evidence = reviewedEvidence ?? await api(route);
            downloadTrustRecord('renewal-progress-' + job.id.slice(0, 12), evidence);
          }, { pending: 'Reading evidence…', success: 'Downloaded.' });
          if (canAdvance) {
            advance = node(row, 'form', '', 'trust-form');
            advance.hidden = job.status !== 'client-verified' || !job.replacementFingerprint;
            perform(advance, 'Advance renewal schedule', async () => {
              await api('issuer-renewal?operation=advance&id=' + job.id, { revision: policy.revision });
              await render({ openRenewal: { target: target.id, lineage: policy.lineage } });
            }, { pending: 'Verifying client checks…', success: 'Schedule advanced.' });
          }
        }
        for (const completed of jobs.filter(item => item.lineage === policy.lineage && item.completedAt)) {
          const form = node(row, 'form', '', 'trust-form');
          const label = 'Completed ' + new Date(completed.completedAt).toLocaleString();
          node(form, 'p', label + ' · Job ' + completed.id.slice(0, 12), 'meta');
          const download = perform(form, 'Download signed completion', async () => {
            const evidence = await api('issuer-renewal?operation=evidence&id=' + completed.id);
            downloadTrustRecord('renewal-completion-' + completed.id.slice(0, 12), evidence);
          }, { pending: 'Reading evidence…', success: 'Downloaded.' });
          download.setAttribute('aria-label', 'Download signed completion · ' + label + ' · Job ' + completed.id.slice(0, 12));
        }
        if (!job || !['awaiting-csr', 'cancelled', 'provider-rejected'].includes(job.status) ||
            target.issuerActions !== 'operator' || policy.owner !== target.principal) continue;
        const form = node(row, 'form', '', 'trust-form');
        const csr = field(form, 'Renewal certificate signing request (PEM)', { type: 'file' });
        csr.accept = '.csr,.pem';
        perform(form, 'Request scheduled renewal approval', async () => {
          if (csr.files[0].size > 16384) throw new Error('Choose a PEM CSR under 16 KiB.');
          await api('issuer-renewal?operation=propose&id=' + job.id, { csr: await csr.files[0].text() });
          await render();
        });
      }
    }

    function proposeInitialCertificate(parent, source) {
      const access = source.actionAccess;
      if (target.issuerActions !== 'operator' || !access?.active || !(access.initialIssue || access.initialOrder)) return;
      const digi = source.kind === 'digicert';
      const details = node(parent, 'details', '', 'trust-draft');
      node(details, 'summary', digi ? 'Request a new CertCentral order' : 'Request a new Vault certificate');
      const form = node(details, 'form', '', 'trust-form');
      node(form, 'p', digi ? 'Enrolled hostname · ' + access.initialOrder.hostname :
        'Enrolled DNS names · ' + access.initialIssue.names.join(', '), 'meta');
      const csr = field(form, 'Certificate signing request (PEM)', { type: 'file' });
      csr.accept = '.pem,.csr';
      const note = field(form, 'Issuance reason', { type: 'textarea' });
      note.minLength = 10;
      note.maxLength = 1200;
      perform(form, digi ? 'Request CertCentral purchase approval' : 'Request Vault issuance approval', async () => {
        if (csr.files[0].size > 16384) throw new Error('Choose a PEM CSR under 16 KiB.');
        await api('issuer-action?operation=propose', { provider: source.id, action: 'issue',
          reason: note.value.trim(), csr: await csr.files[0].text() });
        await render();
      });
    }

    function propose(parent, source, certificate) {
      const access = source.actionAccess;
      if (target.issuerActions !== 'operator' || !access?.active || !['current', 'partial'].includes(source.coverage) ||
        !['issued', 'revoked', 'published'].includes(certificate.providerStatus)) return;
      if (source.kind === 'google-ca' && access.allowIssue && certificate.providerStatus !== 'published' && !certificate.historical) {
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', 'Request Google CA replacement');
        const form = node(details, 'form', '', 'trust-form');
        const csr = field(form, 'Google CA replacement CSR (PEM)', { type: 'file' });
        csr.accept = '.pem,.csr';
        const lifetime = field(form, 'Google CA replacement lifetime in hours', { type: 'number', value: 720 });
        lifetime.min = '24';
        lifetime.max = '2160';
        const note = field(form, 'Google CA replacement reason', { type: 'textarea' });
        note.minLength = 10;
        note.maxLength = 1200;
        perform(form, 'Request Google CA issuance approval', async () => {
          if (csr.files[0].size > 16384) throw new Error('Upload a PEM CSR under 16 KiB.');
          await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint,
            certificateId: certificate.externalId, action: 'renew', reason: note.value.trim(),
            csr: await csr.files[0].text(), ttlHours: lifetime.valueAsNumber });
          await render();
        });
      }
      if (['acme', 'google-ca'].includes(source.kind)) {
        const google = source.kind === 'google-ca';
        const issuer = google ? 'Google CA' : 'ACME';
        const status = google ? 'issued' : 'published';
        if (certificate.providerStatus !== status || certificate.historical) return;
        const successors = source.inventory.certificates.filter(row => row.externalId !== certificate.externalId &&
          row.fingerprint && row.providerStatus === status && !row.historical && Date.parse(row.expiresAt) > Date.now() &&
          (!google || row.issuerResource === certificate.issuerResource));
        if (!successors.length) return;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', 'Request ' + issuer + ' revocation');
        const form = node(details, 'form', '', 'trust-form');
        const successor = field(form, 'Replacement ' + issuer + ' certificate', { choices: [['', 'Choose a replacement'], ...successors.map(row =>
          [row.externalId, [row.subject, row.externalId].join(' · ')])] });
        const crl = field(form, issuer + ' issuer CRL URL', { type: 'url' });
        const reason = field(form, issuer + ' revocation reason', { choices: [['SUPERSEDED', 'Superseded'], ['KEY_COMPROMISE', 'Key compromise'],
          ['CESSATION_OF_OPERATION', 'Cessation of operation']] });
        const note = field(form, issuer + ' change note', { type: 'textarea' });
        note.minLength = 10;
        note.maxLength = 1200;
        perform(form, 'Request ' + issuer + ' revocation approval', async () => {
          const selected = successors.find(row => row.externalId === successor.value);
          if (!selected) throw new Error('Choose a replacement certificate.');
          await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint,
            certificateId: certificate.externalId, ...(google ? { replacementId: selected.externalId } : { replacementUrl: selected.externalId }),
            replacementFingerprint: selected.fingerprint,
            action: 'revoke', reason: note.value.trim(), revocationReason: reason.value, crlUrl: crl.value.trim() });
          await render();
        });
        return;
      }
      if (source.kind === 'azure-key-vault') {
        if (certificate.azureUnverified || certificate.providerStatus !== 'issued' || !certificate.azureVersion) return;
        if (!certificate.historical) {
          const details = node(parent, 'details', '', 'trust-draft');
          node(details, 'summary', 'Request Key Vault renewal');
          const form = node(details, 'form', '', 'trust-form');
          node(form, 'p', 'Key Vault uses the saved issuance policy. For an external CA, you can download the CSR after approval.', 'meta');
          const reason = field(form, 'Key Vault renewal reason', { type: 'textarea' });
          reason.minLength = 10;
          reason.maxLength = 1200;
          perform(form, 'Request Key Vault renewal approval', async () => {
            await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint,
              certificateName: certificate.externalId, certificateVersion: certificate.azureVersion,
              action: 'renew', reason: reason.value.trim() });
            await render();
          });
          return;
        }
        const successor = source.inventory.certificates.find(row => !row.historical && !row.azureUnverified &&
          row.externalId === certificate.externalId && row.providerStatus === 'issued');
        if (!successor || successor.fingerprint === certificate.fingerprint) return;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', 'Request Key Vault version disable');
        const form = node(details, 'form', '', 'trust-form');
        node(form, 'p', 'Current replacement version · ' + successor.azureVersion, 'meta trust-fingerprint');
        node(form, 'p', 'Verify the replacement on the affected client paths before requesting this change.', 'meta');
        const note = field(form, 'Key Vault retirement reason', { type: 'textarea' });
        note.minLength = 10;
        note.maxLength = 1200;
        perform(form, 'Request Key Vault retirement approval', async () => {
          await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint,
            certificateName: certificate.externalId, certificateVersion: certificate.azureVersion,
            replacementVersion: successor.azureVersion, replacementFingerprint: successor.fingerprint,
            action: 'disable-version', reason: note.value.trim() });
          await render();
        });
        return;
      }
      if (source.kind === 'aws-acm') {
        if (access.publicAcmEnabled && certificate.acmPublicRevocationCandidate && !certificate.historical) {
          const successors = (source.inventory?.certificates ?? []).filter(row => row.externalId !== certificate.externalId &&
            row.fingerprint && row.providerStatus === 'issued' && row.acmCertificateType === 'AMAZON_ISSUED' && !row.historical && !row.acmUnverified);
          if (successors.length) {
            const revocation = node(parent, 'details', '', 'trust-draft');
            node(revocation, 'summary', 'Request public ACM revocation');
            const revoke = node(revocation, 'form', '', 'trust-form');
            const successor = field(revoke, 'Replacement ACM certificate', { choices: [['', 'Choose an issued replacement'], ...successors.map(row =>
              [row.fingerprint, [row.dnsNames?.[0], row.externalId].filter(Boolean).join(' · ')])] });
            const crlUrl = field(revoke, 'Public ACM issuer CRL URL', { type: 'url' });
            const reason = field(revoke, 'Public ACM revocation reason', { choices: [['SUPERSEDED', 'Superseded'], ['KEY_COMPROMISE', 'Key compromise'],
              ['CESSATION_OF_OPERATION', 'Cessation of operation']] });
            const note = field(revoke, 'Public ACM change note', { type: 'textarea' });
            note.minLength = 10;
            note.maxLength = 1200;
            perform(revoke, 'Request public ACM revocation approval', async () => {
              const selected = successors.find(row => row.fingerprint === successor.value);
              if (!selected) throw new Error('Choose an issued replacement.');
              await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint,
                certificateArn: certificate.externalId, replacementArn: selected.externalId, replacementFingerprint: selected.fingerprint,
                action: 'revoke', reason: note.value.trim(), csr: null, revocationReason: reason.value, crlUrl: crlUrl.value.trim() });
              await render();
            });
          }
        }
        if (!certificate.acmRenewable) return;
        const details = node(parent, 'details', '', 'trust-draft');
        node(details, 'summary', 'Request ACM renewal');
        const form = node(details, 'form', '', 'trust-form');
        node(form, 'p', 'Use a certificate previously exported from ACM. AWS charges a fee for forced renewal of exportable public certificates.', 'meta');
        const reason = field(form, 'ACM renewal reason', { type: 'textarea' });
        reason.minLength = 10;
        reason.maxLength = 1200;
        perform(form, 'Request ACM renewal approval', async () => {
          await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint, certificateArn: certificate.externalId,
            action: 'renew', reason: reason.value.trim(), csr: null });
          await render();
        });
        return;
      }
      const choices = [...(access.role || (access.allowReissue && !certificate.historical && certificate.providerStatus === 'issued') ?
        [['renew', access.allowReissue ? 'Reissue on the current order' : 'Issue a replacement from a CSR']] : []),
        ...(access.allowRevoke && certificate.providerStatus === 'issued' ? [['revoke', 'Revoke this leaf']] : [])];
      if (!choices.length) return;
      const details = node(parent, 'details', '', 'trust-draft');
      node(details, 'summary', 'Request an issuer action');
      const form = node(details, 'form', '', 'trust-form');
      const action = field(form, 'Issuer action', { choices, value: choices[0][0] });
      const csr = field(form, 'Certificate signing request (PEM)', { type: 'textarea', optional: true, hint: 'Use a new key and the same DNS names.' });
      const setCsr = () => { csr.closest('label').style.display = action.value === 'renew' ? '' : 'none'; csr.required = action.value === 'renew'; };
      action.addEventListener('change', setCsr);
      setCsr();
      const reason = field(form, 'Issuer change reason', { type: 'textarea' });
      reason.minLength = 10;
      reason.maxLength = 1200;
      perform(form, 'Request issuer approval', async () => {
        await api('issuer-action?operation=propose', { provider: source.id, fingerprint: certificate.fingerprint,
          action: action.value, reason: reason.value.trim(), csr: action.value === 'renew' ? csr.value.trim() : null });
        await render();
      });
    }

    function actionReview(parent, records) {
      if (!records.length) return;
      const block = section(parent, 'Issuer action requests');
      for (const record of records) {
        const proposal = record.proposal;
        const acm = proposal.providerKind === 'aws-acm';
        const pca = proposal.providerKind === 'aws-pca';
        const publicAcm = proposal.providerKind === 'aws-acm-public';
        const acme = proposal.providerKind === 'acme';
        const google = proposal.providerKind === 'google-ca';
        const googleIssue = proposal.providerKind === 'google-ca-issue';
        const vaultIssue = proposal.providerKind === 'vault-pki' && proposal.action === 'issue';
        const digiInitial = proposal.providerKind === 'digicert-initial';
        const initial = vaultIssue || digiInitial;
        const azure = proposal.providerKind === 'azure-key-vault';
        const azureRenewal = azure && proposal.action === 'renew';
        const azureExternal = azureRenewal && /^unknown$/i.test(proposal.azureRenewal.issuer);
        const azureSigning = azureExternal && record.status === 'provider-pending' && record.providerRequestId && !record.mergeDispatchedAt;
        const azureLabel = azureRenewal ? 'Key Vault renewal' : 'Key Vault version retirement';
        const query = 'issuer-action?id=' + proposal.id;
        const item = node(block, 'details', '', 'trust-draft');
        const statusLabel = { pending: 'Awaiting approval', approved: 'Approved', dispatching: 'Request sent to issuer',
          uncertain: 'Issuer result unconfirmed', 'provider-pending': azureSigning ? record.mergeApproval ? 'Certificate merge approved' :
            record.mergeProposal ? 'Awaiting certificate approval' : 'Awaiting signed certificate' : azureRenewal ? 'Awaiting Key Vault issuance' :
            azure ? 'Awaiting Key Vault read-back' : pca ? 'Awaiting signed Private CA CRL' :
            publicAcm ? 'Awaiting ACM status and signed issuer CRL' : google ? 'Awaiting Google CA status and signed issuer CRL' :
            googleIssue ? 'Awaiting Google CA issuance' : digiInitial ? 'Awaiting CertCentral order issuance' :
            acme ? 'Awaiting signed issuer CRL' : acm ? 'ACM renewal pending' :
            record.providerRequest?.status === 'approved' ? 'Awaiting issuer evidence' : 'CertCentral request pending',
          'provider-rejected': azure ? 'Key Vault declined the change' : pca ? 'Private CA revocation unsuccessful' :
            publicAcm ? 'Public ACM revocation unsuccessful' : google ? 'Google CA revocation unsuccessful' :
              googleIssue ? 'Google CA issuance unsuccessful' : vaultIssue ? 'Vault declined issuance' :
              acme ? 'ACME revocation unsuccessful' : acm ? 'ACM renewal unsuccessful' : 'Rejected by CertCentral',
          'provider-applied': azureRenewal ? 'Key Vault certificate issued' : azure ? 'Key Vault version disabled' :
            vaultIssue ? 'Vault certificate issued' : digiInitial ? 'CertCentral certificate issued' : 'Issuer confirmed', cancelled: 'Withdrawn' };
        node(item, 'summary', [azure ? azureLabel : pca ? 'AWS Private CA revocation' : publicAcm ? 'Public ACM revocation' : acme ? 'ACME revocation' :
          google ? 'Google CA revocation' : googleIssue ? 'Google CA replacement' : acm ? 'ACM renewal' :
          vaultIssue ? 'New Vault certificate' : digiInitial ? 'New CertCentral order' : proposal.action === 'renew' ? 'Replacement' : 'Revocation',
          proposal.provider, proposal.fingerprint.slice(0, 12) + '…', statusLabel[record.status] ?? words(record.status)].join(' · '));
        node(item, 'p', proposal.reason);
        node(item, 'p', 'Requested by ' + proposal.operator + (record.approval ? ' · Approved by ' + record.approval.actor : ''), 'meta');
        node(item, 'code', proposal.fingerprint, 'trust-fingerprint');
        if (proposal.replacement) node(item, 'p', 'Approved names · ' + proposal.replacement.dns.join(', ') + (acm ? '' : ' · ' +
          (digiInitial ? proposal.digiInitial.validityDays + ' days' :
            proposal.orderValidThrough ? 'Order expires ' + proposal.orderValidThrough : proposal.ttlHours + ' hours')), 'meta');
        if (acm) {
          node(item, 'code', proposal.certificateArn, 'trust-fingerprint');
          if (proposal.certificateType === 'AMAZON_ISSUED') node(item, 'p', 'AWS charges a fee for this public ACM renewal.', 'meta');
        }
        if (pca) {
          node(item, 'code', proposal.privateCa.authority, 'trust-fingerprint');
          node(item, 'p', 'Approved serial · ' + proposal.serial + ' · ' + words(proposal.revocationReason), 'meta');
        }
        if (publicAcm) {
          node(item, 'p', 'ARN to revoke · ' + proposal.certificateArn, 'meta trust-fingerprint');
          node(item, 'p', 'Replacement ARN · ' + proposal.replacementArn, 'meta trust-fingerprint');
          node(item, 'p', 'Approved serial · ' + proposal.serial + ' · ' + words(proposal.revocationReason), 'meta');
        }
        if (acme) {
          node(item, 'p', 'Certificate URL · ' + proposal.certificateId, 'meta trust-fingerprint');
          node(item, 'p', 'Replacement URL · ' + proposal.replacementUrl, 'meta trust-fingerprint');
          node(item, 'p', 'Approved serial · ' + proposal.serial + ' · ' + words(proposal.revocationReason), 'meta');
        }
        if (google) {
          node(item, 'p', 'Certificate resource · ' + proposal.certificateId, 'meta trust-fingerprint');
          node(item, 'p', 'Replacement resource · ' + proposal.replacementId, 'meta trust-fingerprint');
          node(item, 'p', 'Approved serial · ' + proposal.serial + ' · ' + words(proposal.revocationReason), 'meta');
        }
        if (googleIssue) {
          node(item, 'p', 'Replacement resource · ' + proposal.replacementId, 'meta trust-fingerprint');
          if (proposal.template) node(item, 'p', 'Approved template · ' + proposal.template, 'meta trust-fingerprint');
          if (proposal.replacement.csrSha256) node(item, 'p', 'Approved CSR SHA-256 · ' + proposal.replacement.csrSha256, 'meta trust-fingerprint');
        }
        if (vaultIssue) {
          node(item, 'p', 'Approved Vault issuer · ' + proposal.initialIssue.issuerId + ' · ' + proposal.signingRole, 'meta');
          node(item, 'p', 'Approved CSR SHA-256 · ' + proposal.replacement.csrSha256, 'meta trust-fingerprint');
        }
        if (digiInitial) {
          node(item, 'p', 'Standard SSL · Division ' + proposal.division + ' · Organization ' + proposal.digiInitial.organizationId, 'meta');
          node(item, 'p', 'Purchase approval · ' + proposal.digiInitial.budgetReference, 'meta');
          node(item, 'p', 'Alternative order ID · ' + proposal.id, 'meta trust-fingerprint');
          if (record.order) node(item, 'p', 'CertCentral order ' + record.order.id + ' · ' + words(record.order.status), 'meta');
        }
        if (azure) {
          node(item, 'p', 'Certificate · ' + proposal.certificateName, 'meta');
          node(item, 'p', (azureRenewal ? 'Version at approval' : 'Version to disable') + ' · ' + proposal.certificateVersion, 'meta trust-fingerprint');
          if (azureRenewal) {
            node(item, 'p', azureExternal ? 'External certificate authority' : 'Integrated issuer · ' + proposal.azureRenewal.issuer, 'meta');
            node(item, 'p', 'Approved policy SHA-256 · ' + proposal.azureRenewal.policySha256, 'meta trust-fingerprint');
            if (record.providerRequestId) node(item, 'p', 'Key Vault request · ' + record.providerRequestId, 'meta trust-fingerprint');
            if (record.mergeProposal) {
              node(item, 'p', 'External certificate SHA-256 · ' + record.mergeProposal.fingerprint, 'meta trust-fingerprint');
              node(item, 'p', 'External certificate expires ' + record.mergeProposal.expiresAt, 'meta');
            }
            if (record.providerResult) node(item, 'p', 'Issued version · ' + record.providerResult.certificateVersion, 'meta trust-fingerprint');
          } else node(item, 'p', 'Verified replacement version · ' + proposal.replacementVersion, 'meta trust-fingerprint');
        }
        if (proposal.orderId) node(item, 'p', 'CertCentral order ' + proposal.orderId + ' · Certificate ' + proposal.certificateId, 'meta');
        if (record.providerRequest) node(item, 'p', 'CertCentral request ' + record.providerRequest.id + ' · ' + record.providerRequest.status, 'meta');
        if (!proposal.impact.length) node(item, 'p', 'No affected client paths are known.', 'meta');
        else {
          const paths = node(item, 'ul', '', 'trust-paths');
          for (const path of proposal.impact) node(paths, 'li', [path.workflow, path.vantage, path.owner,
            path.monitored ? 'Monitored path' : 'Unverified coverage'].filter(Boolean).join(' · '), 'trust-path');
        }
        if (record.diagnostic) node(item, 'p', record.diagnostic, 'meta');
        const unfinished = ['pending', 'approved'].includes(record.status);
        const approvalRequest = unfinished ? proposal : azureSigning ? record.mergeProposal : null;
        if (approvalRequest && target.issuerActions === 'approver') {
          const download = node(item, 'button', azureSigning ? 'Download certificate merge approval request' : 'Download issuer approval request', 'plain');
          download.type = 'button';
          download.addEventListener('click', () => downloadTrustRecord('issuer-approval-' + approvalRequest.id.slice(0, 12), approvalRequest));
          const upload = node(item, 'form', '', 'trust-form');
          const signed = field(upload, 'Signed issuer approval', { type: 'file' });
          signed.accept = '.json,application/json';
          perform(upload, 'Submit issuer approval', async () => {
            if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
            await api(query + '&operation=approve', JSON.parse(await signed.files[0].text()));
            await render();
          });
        }
        if (target.issuerActions === 'operator' && proposal.operator === target.principal) {
          if (azureSigning) {
            perform(node(item, 'form', '', 'trust-form'), 'Download Key Vault CSR', async () => {
              const { csr } = await api(query + '&operation=download-azure-csr', {});
              const url = URL.createObjectURL(new Blob([csr], { type: 'application/pkcs10' }));
              const link = document.createElement('a');
              link.href = url;
              link.download = proposal.certificateName + '.csr';
              link.click();
              setTimeout(() => URL.revokeObjectURL(url), 1000);
            });
            if (record.mergeApproval) perform(node(item, 'form', '', 'trust-form'), 'Merge approved certificate into Key Vault', async () => {
              await api(query + '&operation=execute-azure-merge', {});
              await render();
            });
            const upload = node(item, 'form', '', 'trust-form');
            const signed = field(upload, 'CA-signed certificate (PEM)', { type: 'file' });
            signed.accept = '.pem,.crt,.cer';
            perform(upload, 'Request certificate merge approval', async () => {
              if (signed.files[0].size > 16 * 1024) throw new Error('Choose one PEM certificate no larger than 16 KB.');
              await api(query + '&operation=prepare-azure-merge', { certificate: await signed.files[0].text() });
              await render();
            });
          }
          if (record.status === 'approved') perform(node(item, 'form', '', 'trust-form'),
            azureRenewal ? 'Submit approved renewal to Key Vault' : azure ? 'Disable approved Key Vault version' : pca ? 'Submit approved revocation to Private CA' :
              publicAcm ? 'Submit approved revocation to ACM' : google ? 'Submit approved Google CA revocation' : acme ? 'Submit approved ACME revocation' :
              googleIssue ? 'Issue approved Google CA replacement' : acm ? 'Submit approved renewal to ACM' :
                (digiInitial || proposal.providerKind === 'digicert') ?
              'Submit to CertCentral' : 'Execute approved ' + proposal.action, async () => {
            await api(query + '&operation=execute', {});
            await render();
          });
          if (unfinished) perform(node(item, 'form', '', 'trust-form'), 'Withdraw request', async () => {
            await api(query + '&operation=cancel', {});
            await render();
          });
          if (['uncertain', 'dispatching', 'provider-pending'].includes(record.status)) {
            const form = node(item, 'form', '', 'trust-form');
            const serial = vaultIssue ? field(form, 'Issued serial from Vault', { value: record.issuedSerial, optional: Boolean(record.issuedSerial) }) :
              proposal.providerKind === 'vault-pki' && proposal.action === 'renew' ? field(form, 'Replacement serial from Vault') : null;
            perform(form, azureRenewal ? 'Check Key Vault issuance status' : azure ? 'Check Key Vault version status' : pca ? 'Check Private CA CRL' :
              publicAcm ? 'Check ACM revocation evidence' : google ? 'Check Google CA revocation evidence' : acme ? 'Check ACME issuer CRL' :
              googleIssue ? 'Check Google CA issuance evidence' : acm ? 'Check ACM renewal status' :
                (digiInitial || proposal.providerKind === 'digicert') ?
              'Check CertCentral status' : 'Reconcile issuer result', async () => {
              await api(query + '&operation=reconcile', { serial: serial?.value.trim() || null });
              await render();
            });
          }
        }
        if (record.status === 'provider-applied') {
          node(item, 'p', 'Confirmed by issuer ' + new Date(record.providerResult.at).toLocaleString(), 'meta');
          const details = node(item, 'details', '', 'trust-draft');
          node(details, 'summary', 'Client evidence');
          const status = node(details, 'p', '', 'meta');
          status.setAttribute('role', 'status');
          details.addEventListener('toggle', async () => {
            if (!details.open) return;
            status.textContent = 'Checking current evidence…';
            try {
              const report = await api(query);
              status.textContent = report.client === 'verified' ? 'Affected client paths verified' : 'Awaiting fresh evidence for affected client paths';
            } catch (error) {
              status.textContent = error.message;
            }
          });
          if (record.providerResult.certificate) {
            const cert = node(item, 'details', '', 'trust-draft');
            node(cert, 'summary', initial ? 'Certificate deployment handoff' : 'Replacement deployment handoff');
            node(cert, 'p', initial ? 'Deploy the public certificate with the destination-held private key. Verify the served fingerprint and business operation after deployment.' :
              'Use the issued public certificate with its destination-held key. Check the replacement fingerprint and business outcome at every affected client location before retiring the predecessor.', 'meta');
            node(cert, 'p', (initial ? 'Issued leaf SHA-256 · ' : 'Replacement SHA-256 · ') + record.providerResult.fingerprint, 'meta trust-fingerprint');
            node(cert, 'pre', record.providerResult.certificate, 'trust-collector-config');
            const download = node(cert, 'button', googleIssue ? 'Download issued Google CA certificate' :
              vaultIssue ? 'Download issued Vault certificate' : digiInitial ? 'Download issued CertCentral certificate' : 'Download replacement certificate', 'plain');
            download.type = 'button';
            download.addEventListener('click', () => {
              const url = URL.createObjectURL(new Blob([record.providerResult.certificate], { type: 'application/x-pem-file' }));
              const link = document.createElement('a');
              link.href = url;
              link.download = (proposal.replacementId?.split('/').at(-1) ?? (initial ? 'issued-' : 'replacement-') + proposal.id.slice(0, 12)) + '.pem';
              link.click();
              setTimeout(() => URL.revokeObjectURL(url), 1000);
            });
          }
          if (acm && proposal.certificateType === 'PRIVATE' && target.issuerActions === 'operator' &&
            view.issuers.some(source => source.id === proposal.provider && source.actionAccess?.active && source.actionAccess.privateCaEnabled)) {
            const revoke = node(item, 'details', '', 'trust-draft');
            node(revoke, 'summary', 'Request Private CA predecessor revocation');
            const form = node(revoke, 'form', '', 'trust-form');
            node(form, 'p', 'Every affected location must verify the replacement before the predecessor can be revoked.', 'meta');
            const reason = field(form, 'Private CA revocation reason', { choices: [['SUPERSEDED', 'Superseded'], ['KEY_COMPROMISE', 'Key compromise'],
              ['CESSATION_OF_OPERATION', 'Cessation of operation']] });
            const note = field(form, 'Private CA change note', { type: 'textarea' });
            note.minLength = 10;
            note.maxLength = 1200;
            perform(form, 'Request Private CA revocation approval', async () => {
              await api('issuer-action?operation=propose', { provider: proposal.provider, fingerprint: proposal.fingerprint,
                certificateArn: proposal.certificateArn, renewal: proposal.id, action: 'revoke', reason: note.value.trim(), csr: null,
                revocationReason: reason.value });
              await render();
            });
          }
        }
        const exportForm = node(item, 'form', '', 'trust-form');
        perform(exportForm, 'Download signed issuer report', async () => {
          const report = await api(query);
          downloadTrustRecord('issuer-action-' + proposal.id.slice(0, 12), report.evidence);
        }, { pending: 'Reading evidence…', success: '' });
      }
    }
    function acmeEditor(container, current) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'ACME connection ID', { value: current?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(current);
      const label = field(form, 'ACME connection name', { value: current?.label ?? '' });
      const directory = field(form, 'ACME directory URL', { type: 'url', value: current?.acme.directory ?? '' });
      const account = field(form, 'ACME account URL', { type: 'url', value: current?.acme.account ?? '' });
      const fingerprint = field(form, 'ACME account public key SHA-256', { value: current?.acme.keySha256 ?? '' });
      const key = field(form, 'ACME account key PEM file', { type: 'file', optional: Boolean(current) });
      key.accept = '.pem,.key';
      const certificates = field(form, 'Enrolled ACME certificate URLs', { type: 'textarea', value: current?.acme.certificateUrls.join('\n') ?? '',
        hint: 'Enter one exact certificate URL per line.' });
      const interval = field(form, 'ACME refresh interval in minutes', { type: 'number', value: current?.intervalMinutes ?? 15 });
      interval.min = '5';
      interval.max = '1440';
      perform(form, 'Save ACME connection', async () => {
        if (key.files[0]?.size > 16384) throw new Error('The ACME account key must be a PEM file under 16 KiB.');
        await api('issuers', { id: id.value.trim(), revision: current?.revision ?? null, token: key.files[0] ? await key.files[0].text() : '',
          provider: { kind: 'acme', label: label.value.trim(), origin: '', scope: '', namespace: '', intervalMinutes: interval.valueAsNumber,
            renewalDays: 30, acme: { directory: directory.value.trim(), account: account.value.trim(), keySha256: fingerprint.value.trim().toLowerCase(),
              certificateUrls: certificates.value.split(/\s+/).filter(Boolean) } } });
        await render();
      });
    }
    function googleCaEditor(container, current) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'Google CA connection ID', { value: current?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(current);
      const label = field(form, 'Google CA connection name', { value: current?.label ?? '' });
      const project = field(form, 'Google Cloud project ID', { value: current?.gcp.project ?? '' });
      const location = field(form, 'Google CA location', { value: current?.gcp.location ?? '' });
      const pool = field(form, 'Google CA pool ID', { value: current?.gcp.pool ?? '' });
      const account = field(form, 'Google service account email', { type: 'email', value: current?.gcp.serviceAccount ?? '' });
      const key = field(form, 'Google service account JSON key', { type: 'file', optional: Boolean(current),
        hint: 'Use a service account with certificate listing access on the enrolled pool.' });
      key.accept = '.json,application/json';
      const interval = field(form, 'Google CA refresh interval in minutes', { type: 'number', value: current?.intervalMinutes ?? 15 });
      interval.min = '5';
      interval.max = '1440';
      const renewal = field(form, 'Google CA renewal warning in days', { type: 'number', value: current?.renewalDays ?? 30 });
      renewal.min = '1';
      renewal.max = '90';
      perform(form, 'Save Google CA connection', async () => {
        if (key.files[0]?.size > 16384) throw new Error('The Google service account JSON key must be under 16 KiB.');
        await api('issuers', { id: id.value.trim(), revision: current?.revision ?? null, token: key.files[0] ? await key.files[0].text() : '',
          provider: { kind: 'google-ca', label: label.value.trim(), origin: '', scope: '', namespace: '', intervalMinutes: interval.valueAsNumber,
            renewalDays: renewal.valueAsNumber, gcp: { project: project.value.trim(), location: location.value.trim(),
              pool: pool.value.trim(), serviceAccount: account.value.trim() } } });
        await render();
      });
    }
    function acmEditor(container, current) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'ACM connection ID', { value: current?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(current);
      const label = field(form, 'ACM connection name', { value: current?.label ?? '' });
      const roles = view.acmRoles ?? [];
      const role = field(form, 'ACM inventory role', { choices: [['', 'Choose an approved role'], ...roles.map(arn => [arn, arn])],
        value: current?.aws.roleArn ?? '' });
      const region = field(form, 'ACM AWS Region', { value: current?.aws.region ?? '' });
      const certificates = field(form, 'Enrolled ACM certificate ARNs', { type: 'textarea', value: current?.aws.certificates.join('\n') ?? '',
        hint: 'Enter up to sixteen certificate ARNs, one per line, or select discovered certificates.' });
      const interval = field(form, 'ACM refresh interval in minutes', { type: 'number', value: current?.intervalMinutes ?? 15 });
      interval.min = '5';
      interval.max = '1440';
      const renewal = field(form, 'ACM renewal warning in days', { type: 'number', value: current?.renewalDays ?? 30 });
      renewal.min = '1';
      renewal.max = '90';
      const search = node(form, 'button', 'Find ACM certificates', 'plain');
      search.type = 'button';
      const status = node(form, 'p', '', 'meta');
      status.setAttribute('role', 'status');
      const results = node(form, 'div', '', 'trust-settings-form');
      const selected = () => certificates.value.split(/\r?\n/).map(arn => arn.trim()).filter(Boolean);
      const refreshChoices = () => results.querySelectorAll('input').forEach(input => { input.checked = selected().includes(input.value); });
      for (const input of [role, region]) input.addEventListener('change', () => { results.replaceChildren(); status.textContent = ''; });
      certificates.addEventListener('input', refreshChoices);
      search.addEventListener('click', async () => {
        if (!role.value || !region.value.trim()) { status.textContent = 'Choose an inventory role and enter its Region.'; return; }
        search.disabled = true;
        const requested = { roleArn: role.value, region: region.value.trim() };
        try {
          const found = await api('acm-discovery', requested);
          if (requested.roleArn !== role.value || requested.region !== region.value.trim()) return;
          results.replaceChildren();
          for (const row of found.certificates) {
            const choice = field(results, [row.domain, row.state, row.arn].filter(Boolean).join(' · '), { type: 'checkbox' });
            choice.value = row.arn;
            choice.addEventListener('change', () => {
              const arns = new Set(selected());
              if (choice.checked && arns.size >= 16) { choice.checked = false; status.textContent = 'Select up to sixteen certificates.'; return; }
              if (choice.checked) arns.add(row.arn);
              else arns.delete(row.arn);
              certificates.value = [...arns].join('\n');
              status.textContent = arns.size + ' certificates selected';
            });
          }
          refreshChoices();
          status.textContent = found.certificates.length + ' certificates found' + (found.partial ? ' · partial discovery' : '');
        } catch (error) { status.textContent = error.message; }
        finally { search.disabled = false; }
      });
      perform(form, 'Save ACM connection', async () => {
        await api('issuers', { id: id.value.trim(), revision: current?.revision ?? null, token: '', provider: {
          kind: 'aws-acm', label: label.value, origin: '', scope: '', namespace: '', intervalMinutes: interval.valueAsNumber,
          renewalDays: renewal.valueAsNumber, aws: { roleArn: role.value, region: region.value.trim(), certificates: selected() },
        } });
        await render();
      });
    }
    function editor(container, current) {
      if (current?.kind === 'aws-acm') return acmEditor(container, current);
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'Connection ID', { value: current?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(current);
      const label = field(form, 'Connection name', { value: current?.label ?? '' });
      const choices = Object.entries(labels).filter(([id]) => !['aws-acm', 'acme', 'certificate-transparency', 'google-ca'].includes(id) &&
        (view.storageReady || id === 'adcs' || id === current?.kind));
      const kind = field(form, 'Issuer provider', { choices, value: current?.kind ?? choices[0][0] });
      const certCentralOrigin = 'https://www.digicert.com';
      const origin = field(form, 'Issuer URL', { type: 'url', value: current?.origin ?? '', optional: true });
      const scope = field(form, 'Issuer scope', { value: current?.scope ?? '',
        hint: 'Enter the scope used for certificate inventory.' });
      const namespace = field(form, 'Vault namespace', { value: current?.namespace ?? '', optional: true });
      const tenantId = field(form, 'Microsoft Entra tenant ID', { value: current?.azure?.tenantId ?? '', optional: true });
      const clientId = field(form, 'Microsoft Entra application ID', { value: current?.azure?.clientId ?? '', optional: true });
      const vaultNames = field(form, 'Key Vault certificate names', { type: 'textarea', value: current?.azure?.certificates.join('\n') ?? '',
        optional: true, hint: 'Enter one name per line, or leave blank to discover all certificates in the vault.' });
      const token = field(form, 'Provider credential', { type: 'password', optional: true,
        hint: current ? 'Leave blank to keep the stored credential.' : 'Use a read-only token or API key.' });
      const interval = field(form, 'Refresh interval in minutes', { type: 'number', value: current?.intervalMinutes ?? 15 });
      interval.min = '5';
      interval.max = '1440';
      const renewal = field(form, 'Renewal warning in days', { type: 'number', value: current?.renewalDays ?? 30 });
      renewal.min = '1';
      renewal.max = '90';
      const showKind = () => {
        const azure = kind.value === 'azure-key-vault';
        const digicert = kind.value === 'digicert';
        const directory = kind.value === 'adcs';
        origin.parentElement.firstElementChild.textContent = digicert ? 'CertCentral origin' : 'Issuer URL';
        scope.parentElement.firstElementChild.textContent = digicert ? 'CertCentral division ID' : directory ? 'CA configuration name' : 'PKI mount';
        scope.parentElement.querySelector('.meta').textContent = digicert ?
          'Use the division ID assigned to the read-only API key. Configure a separate action key after saving.' :
          directory ? 'Use the Windows machine and CA name separated by a backslash.' : 'Enter the Vault PKI secrets engine mount.';
        token.parentElement.firstElementChild.textContent = digicert ? 'CertCentral inventory API key' : 'Provider credential';
        if (digicert) scope.pattern = '[1-9][0-9]{0,14}';
        else scope.removeAttribute('pattern');
        for (const control of [tenantId, clientId, vaultNames]) control.parentElement.hidden = !azure;
        tenantId.required = clientId.required = azure;
        scope.parentElement.hidden = azure;
        scope.required = !azure;
        const hint = token.parentElement.querySelector('.meta');
        hint.textContent = azure ? (current ? 'Leave blank to keep the Entra application secret.' : 'Enter the Entra application client secret.') :
          (current ? 'Leave blank to keep the stored credential.' : digicert ? 'Use a read-only key for the selected division.' : 'Use a read-only token or API key.');
        namespace.parentElement.hidden = kind.value !== 'vault-pki';
        origin.parentElement.hidden = token.parentElement.hidden = kind.value === 'adcs';
        origin.placeholder = digicert ? certCentralOrigin : '';
        origin.required = !directory && !digicert;
        token.required = !directory && !current;
      };
      kind.addEventListener('change', showKind);
      showKind();
      perform(form, 'Save issuer connection', async () => {
        await api('issuers', { id: id.value.trim(), revision: current?.revision ?? null, token: kind.value === 'adcs' ? '' : token.value,
          provider: { kind: kind.value, label: label.value, origin: kind.value === 'adcs' ? '' : origin.value || (kind.value === 'digicert' ? certCentralOrigin : ''), scope: kind.value === 'azure-key-vault' ? '' : scope.value.trim(),
            namespace: kind.value === 'vault-pki' ? namespace.value.trim() : '', intervalMinutes: Number(interval.value),
            renewalDays: Number(renewal.value), ...(kind.value === 'azure-key-vault' && { azure: {
              tenantId: tenantId.value.trim(), clientId: clientId.value.trim(),
              certificates: vaultNames.value.split(/\r?\n/).map(name => name.trim()).filter(Boolean),
            } }) } });
        await render();
      });
    }
    node(parent, 'p', 'Compare issuer records with certificate evidence from your monitored client paths.');
    const renewalRows = view.issuers.flatMap(source => (source.inventory?.certificates ?? [])
      .filter(cert => !cert.historical && cert.findings.some(finding => ['expired', 'renewal-window', 'acm-renewal-failed',
        'key-vault-issuance-failed', 'renewed-order-prior-certificate-observed'].includes(finding)))
      .map(cert => ({ source, cert }))).sort((a, b) => a.cert.remaining - b.cert.remaining);
    const renewalLinks = new Map();
    if (renewalRows.length) {
      const queue = section(parent, 'Certificate lifecycle work');
      if (renewalRows.length > 20) node(queue, 'p', 'Showing the 20 nearest expiry dates. Open an issuer below to see its full inventory.', 'meta');
      for (const { source, cert } of renewalRows.slice(0, 20)) {
        const row = node(queue, 'div', '', 'trust-path');
        const button = node(row, 'button', 'Review ' + (cert.dnsNames?.[0] ?? cert.subject ?? cert.serial), 'plain');
        button.type = 'button';
        const owner = [...new Set(cert.paths.map(path => path.owner?.name).filter(Boolean))].join(', ');
        node(row, 'p', [source.label, cert.expiresAt && 'Expires ' + new Date(cert.expiresAt).toLocaleDateString(),
          owner || 'Workflow owner unverified', source.coverage === 'stale' ? 'Stale inventory' : null].filter(Boolean).join(' · '), 'meta');
        renewalLinks.set(cert, button);
      }
    }
    for (const source of view.issuers) {
      const block = section(parent, source.label);
      node(block, 'p', [labels[source.kind], source.refreshing ? 'Refreshing inventory' : source.coverage,
        source.checkedAt ? new Date(source.checkedAt).toLocaleString() : 'Waiting for first sync'].join(' · '), 'meta');
      if (source.error) node(block, 'p', source.error, 'meta');
      if (source.gcp) {
        node(block, 'p', [source.gcp.project, source.gcp.location, source.gcp.pool].join(' · '), 'meta');
        const exportForm = node(block, 'form', '', 'trust-settings-form');
        perform(exportForm, 'Download signed Google CA report', async () => {
          const { evidence } = await api('google-ca-report?source=' + encodeURIComponent(source.id));
          downloadTrustRecord('google-ca-' + source.id, evidence);
        });
      }
      if (source.kind === 'adcs') {
        node(block, 'p', 'Run the Windows read-only collector against ' + source.scope + '.', 'meta');
        const config = node(block, 'details', '', 'trust-draft');
        node(config, 'summary', 'Collector enrollment');
        node(config, 'pre', JSON.stringify({ targetSha256: view.targetSha256, provider: source.id, revision: source.revision,
          signingKeyFile: 'observer.pem', coordinator: { origin: window.location.origin, target: target.id,
            tokenEnv: 'TRUSTSPAN_COLLECTOR_TOKEN' } }, null, 2), 'trust-collector-config');
        if (source.inventory?.directory === 'unverified') node(block, 'p', 'Published template coverage is unverified.', 'meta');
        if (source.inventory?.templates?.length) node(block, 'p', 'Published templates · ' + source.inventory.templates.join(', '), 'meta');
        adcsAccess(block, source, view, target);
      }
      if (target.integrations && source.kind !== 'adcs') {
        const refresh = node(block, 'button', 'Refresh issuer', 'plain');
        refresh.type = 'button';
        refresh.addEventListener('click', async () => {
          refresh.disabled = true;
          const message = node(block, 'p', '', 'meta');
          message.setAttribute('role', 'status');
          try {
            await api('refresh-issuer', { id: source.id });
            message.textContent = 'Refresh requested.';
          } catch (error) {
            message.textContent = error.message;
          } finally {
            refresh.disabled = false;
          }
        });
      }
      if (target.integrations) {
        const settings = node(block, 'details', '', 'trust-draft');
        node(settings, 'summary', 'Edit issuer connection');
        if (source.ct) ctEditor(settings, source);
        else if (source.acme) acmeEditor(settings, source);
        else if (source.gcp) googleCaEditor(settings, source);
        else editor(settings, source);
        const disconnect = node(settings, 'details', '', 'trust-draft');
        node(disconnect, 'summary', 'Remove this issuer connection');
        perform(node(disconnect, 'form', '', 'trust-form'), 'Confirm removal', async () => {
          await api('issuers', { id: source.id, revision: source.revision, token: '', provider: null });
          await render();
        });
      }
      if (source.ct) {
        renderCt(block, source);
        continue;
      }
      actionAccess(block, source);
      proposeInitialCertificate(block, source);
      if (!source.inventory) continue;
      if (source.kind === 'aws-acm') for (const resource of source.inventory.resources) {
        const details = node(block, 'details', '', 'trust-draft trust-path');
        node(details, 'summary', [resource.domain || resource.arn, resource.state, resource.coverage === 'current' ? '' : 'Coverage ' + resource.coverage]
          .filter(Boolean).join(' · '));
        if (resource.domain) node(details, 'code', resource.arn, 'trust-fingerprint');
        if (resource.renewalStatus) node(details, 'p', 'Managed renewal · ' + resource.renewalStatus, 'meta');
        if (resource.renewalEligibility) node(details, 'p', 'Managed renewal eligibility · ' + resource.renewalEligibility, 'meta');
        if (Number.isInteger(resource.inUse)) node(details, 'p', resource.inUse + ' AWS attachments reported', 'meta');
      }
      if (source.kind === 'azure-key-vault') {
        const operations = source.inventory.operations ?? [];
        const operationStatus = { 'in-progress': 'In progress', completed: 'Completed', failed: 'Failed', canceled: 'Canceled', unverified: 'Unverified' };
        const currentNames = new Set(source.inventory.certificates.filter(certificate => !certificate.historical && !certificate.azureUnverified)
          .map(certificate => certificate.externalId));
        for (const operation of operations) {
          const item = node(block, 'details', '', 'trust-draft trust-path');
          node(item, 'summary', 'Key Vault issuance · ' + operation.name + ' · ' + operationStatus[operation.status]);
          if (operation.requestId) node(item, 'p', 'Request · ' + operation.requestId, 'meta');
          if (!currentNames.has(operation.name)) node(item, 'p', 'Awaiting a verified public certificate.', 'meta');
        }
      }
      const entries = [...source.inventory.certificates].sort((a, b) => b.findings.length - a.findings.length || a.remaining - b.remaining);
      node(block, 'p', entries.length + ' certificates in the latest scan. ' + (source.inventory.skipped ?
        source.inventory.skipped + ' certificates could not be read.' : ''), 'meta');
      for (const certificate of entries) {
        const item = node(block, 'details', '', 'trust-draft');
        const summary = node(item, 'summary', (certificate.subject || certificate.serial) + ' · ' + certificate.providerStatus +
          (certificate.acmUnverified || certificate.azureUnverified ? ' · Last verified leaf' : certificate.historical ? ' · Prior leaf' : ''));
        renewalLinks.get(certificate)?.addEventListener('click', () => {
          item.open = true;
          summary.focus();
        });
        node(item, 'p', 'Expires ' + new Date(certificate.expiresAt).toLocaleDateString(), 'meta');
        if (certificate.azureVersion) node(item, 'p', 'Key Vault · ' + certificate.externalId + ' · ' + certificate.azureVersion, 'meta');
        if (source.gcp && certificate.issuerResource) {
          node(item, 'p', 'Issuing CA · ' + certificate.issuerResource.split('/').at(-1), 'meta');
          if (certificate.revokedAt) node(item, 'p', 'Provider reported revocation ' + new Date(certificate.revokedAt).toLocaleString(), 'meta');
        }
        if (certificate.template) node(item, 'p', 'Template · ' + certificate.template, 'meta');
        node(item, 'code', certificate.fingerprint, 'trust-fingerprint');
        for (const finding of certificate.findings) node(item, 'p', findings[finding], 'meta');
        for (const path of certificate.paths) node(item, 'p', path.workflow + ' · ' + path.connection.from + ' → ' + path.connection.to +
          ' · ' + (path.source === 'last-observed-before-rejection' ? 'Last seen before rejection' : path.source) +
          (path.owner?.name ? ' · ' + path.owner.name : ''), 'meta');
        if (!certificate.paths.length) node(item, 'p', 'No matching client-path evidence yet.', 'meta');
        scheduleRenewal(item, source, certificate);
        propose(item, source, certificate);
      }
    }
    if (target.integrations) {
      const add = node(parent, 'details', '', 'trust-draft');
      node(add, 'summary', 'Add issuer connection');
      add.open = view.issuers.length === 0;
      editor(add);
      if (view.storageReady) {
        const addAcme = node(parent, 'details', '', 'trust-draft');
        node(addAcme, 'summary', 'Add ACME issuer connection');
        acmeEditor(addAcme);
        const addGoogleCa = node(parent, 'details', '', 'trust-draft');
        node(addGoogleCa, 'summary', 'Add Google CA issuer connection');
        googleCaEditor(addGoogleCa);
      }
      if (view.ctDomains?.length) {
        const ct = node(parent, 'details', '', 'trust-draft');
        node(ct, 'summary', 'Watch certificate transparency');
        ctEditor(ct);
      }
      if (view.acmRoles?.length) {
        const addAcm = node(parent, 'details', '', 'trust-draft');
        node(addAcm, 'summary', 'Add AWS Certificate Manager connection');
        acmEditor(addAcm);
      }
    } else if (!view.issuers.length) node(parent, 'p', 'An integration manager can add issuer connections.');
    actionReview(parent, view.actions ?? []);
    renewalQueue();
    adcsHistory(parent, view.adcsActions, target);
  }

  function renderTopology(parent, map, selected) {
    const labels = new Map(map.services.map(item => [item.id, item.name]));
    const workflowBlock = section(parent, 'Workflow dependencies');
    if (!map.workflows.length) node(workflowBlock, 'p', 'Run discovery or add a workflow and its entry service.');
    for (const workflow of map.workflows) {
      const details = node(workflowBlock, 'details', '', 'trust-draft');
      node(details, 'summary', workflow.name + ' · ' + workflow.edges.length + ' connections');
      const paths = node(details, 'ul', '', 'trust-paths');
      for (const edge of workflow.edges) {
        const item = node(paths, 'li', '', 'trust-path');
        node(item, 'strong', edge.from.name + ' → ' + edge.to.name);
        node(item, 'p', edge.sources.join(' · ') + ' · ' + (edge.to.ci?.support?.name || 'Support group unresolved'), 'meta');
      }
    }
    const services = section(parent, 'Services and ownership');
    if (!map.services.length) node(services, 'p', 'No services are mapped.');
    const list = node(services, 'ul', '', 'trust-paths');
    for (const service of map.services.filter(item => !item.id.startsWith('entry:'))) {
      const item = node(list, 'li', service.name, 'trust-path');
      node(item, 'p', [service.id, service.ci?.name || 'CI not linked', service.ci?.support?.name || 'Support group unresolved',
        service.manual ? 'Manual correction' : 'Discovered'].join(' · '), 'meta');
    }
    const certificates = section(parent, 'Certificates and trust anchors');
    if (!map.certificates.length) node(certificates, 'p', 'No signed certificate observations or manual links are available.');
    for (const cert of map.certificates) {
      const details = node(certificates, 'details', '', 'trust-draft');
      node(details, 'summary', cert.sha256.slice(0, 12) + '… · ' + (cert.keyType || 'Certificate') +
        ' · ' + (cert.services.some(link => !link.suppressed) ? 'Linked' : 'Unlinked'));
      node(details, 'code', cert.sha256, 'trust-fingerprint');
      for (const issuer of cert.issuers ?? []) node(details, 'p', issuer.label + ' · ' + issuer.status, 'meta');
      for (const link of cert.sources) node(details, 'p', link.kind + (link.coverage ? ' · ' + link.coverage : ''), 'meta');
      for (const link of cert.services) node(details, 'p', (labels.get(link.id) ?? link.id) + ' · ' + link.source +
        (link.suppressed ? ' · Hidden by operator' : ''), 'meta');
    }
    const dnsPolicies = map.corrections.filter(item => item.kind === 'dns');
    if (dnsPolicies.length) {
      const dns = section(parent, 'Workflow DNS policies');
      for (const { value } of dnsPolicies) {
        const entry = node(dns, 'details', '', 'trust-draft');
        node(entry, 'summary', value.config.name + ' · ' + value.config.recordType + ' · ' + value.workflow);
        node(entry, 'p', 'Apply this DNS configuration to the observer for this path.', 'meta');
        node(entry, 'pre', JSON.stringify({ path: value.path, dns: value.config }, null, 2), 'trust-collector-config');
      }
    }
    if (map.windowsStores.length) {
      const windows = section(parent, 'Windows certificate stores');
      for (const source of map.windowsStores) {
        const entry = node(windows, 'details', '', 'trust-draft');
        node(entry, 'summary', source.host + ' · ' + (labels.get(source.service) ?? source.service));
        node(entry, 'p', source.observedAt ? 'Last collected ' + new Date(source.observedAt).toLocaleString() : 'Awaiting signed collection', 'meta');
        for (const store of source.stores) node(entry, 'p', store.name + ' · ' + store.certificates.length + ' public certificates · ' + store.state, 'meta');
        const enrollment = node(entry, 'details', '', 'trust-draft');
        node(enrollment, 'summary', 'Windows store collector enrollment');
        node(enrollment, 'pre', JSON.stringify({ targetSha256: map.targetSha256, enrollment: source.id, revision: source.revision,
          signingKeyFile: 'observer.pem', coordinator: { origin: window.location.origin, target: selected.id,
            tokenEnv: 'TRUSTSPAN_COLLECTOR_TOKEN' } }, null, 2), 'trust-collector-config');
      }
    }
    if (!selected.topology) return;
    const corrections = section(parent, 'Manual corrections');
    node(corrections, 'p', 'Corrections stay in place when discovery runs again. You can reset them to use discovery evidence.');
    const allServices = map.services.filter(item => !item.id.startsWith('entry:')).map(item => [item.id, item.name]);
    const ciChoices = [['', 'No CI change'], ['unlink', 'Unlink the current CI'], ...map.cis.map(ci => [ci.id, ci.name])];
    const workflows = map.workflows.map(item => [item.id, item.name]);
    const edit = async (kind, id, value) => {
      await api('topology', { revision: map.revision, kind, id, value });
      await render();
    };
    const serviceEditor = node(corrections, 'details', '', 'trust-draft');
    node(serviceEditor, 'summary', 'Add or correct a service');
    const serviceForm = node(serviceEditor, 'form', '', 'trust-form');
    const service = field(serviceForm, 'Service', { choices: [['', 'Add a manual service'], ...allServices], optional: true });
    const serviceId = field(serviceForm, 'Manual service ID', { optional: true });
    const serviceName = field(serviceForm, 'Service name');
    const ci = field(serviceForm, 'ServiceNow CI', { choices: ciChoices, optional: true });
    service.addEventListener('change', () => {
      serviceId.parentElement.hidden = Boolean(service.value);
      const saved = map.services.find(item => item.id === service.value);
      serviceName.value = saved?.name ?? '';
      ci.value = saved?.ci?.id ?? '';
    });
    perform(serviceForm, 'Save service', () => edit('service', service.value || 'manual:' + serviceId.value.trim(),
      { name: serviceName.value, ci: ci.value === 'unlink' ? '' : ci.value || null }));

    if (allServices.length) {
      const windowsEditor = node(corrections, 'details', '', 'trust-draft');
      node(windowsEditor, 'summary', 'Enroll Windows certificate stores');
      const windowsForm = node(windowsEditor, 'form', '', 'trust-form');
      const host = field(windowsForm, 'Windows DNS hostname');
      const service = field(windowsForm, 'Service deployed on the host', { choices: allServices, value: allServices[0][0] });
      const age = field(windowsForm, 'Maximum store evidence age in hours', { type: 'number', value: 24 });
      age.min = '1';
      age.max = '168';
      perform(windowsForm, 'Save Windows store enrollment', () => edit('windows-store', '', {
        host: host.value.trim(), service: service.value, maxAgeSeconds: Number(age.value) * 3600,
      }));
      const workflowEditor = node(corrections, 'details', '', 'trust-draft');
      node(workflowEditor, 'summary', 'Add or rename a workflow');
      const workflowForm = node(workflowEditor, 'form', '', 'trust-form');
      const workflow = field(workflowForm, 'Workflow ID');
      const name = field(workflowForm, 'Workflow name');
      const entry = field(workflowForm, 'Entry service', { choices: allServices, value: allServices[0][0] });
      perform(workflowForm, 'Save workflow', () => edit('workflow', workflow.value.trim(), { name: name.value, entry: entry.value }));

      const certEditor = node(corrections, 'details', '', 'trust-draft');
      node(certEditor, 'summary', 'Correct a service certificate link');
      const certForm = node(certEditor, 'form', '', 'trust-form');
      const fingerprint = field(certForm, 'Certificate SHA-256 fingerprint');
      fingerprint.pattern = '[a-fA-F0-9:]{64,95}';
      const certificateService = field(certForm, 'Service', { choices: allServices, value: allServices[0][0] });
      const hide = field(certForm, 'Hide this automatic service link', { type: 'checkbox' });
      perform(certForm, 'Save certificate link', () => edit('certificate', '', { fingerprint: fingerprint.value.replaceAll(':', '').toLowerCase(),
        service: certificateService.value, hidden: hide.checked }));
    }
    if (workflows.length && allServices.length > 1) {
      const pathEditor = node(corrections, 'details', '', 'trust-draft');
      node(pathEditor, 'summary', 'Add or hide a dependency');
      const pathForm = node(pathEditor, 'form', '', 'trust-form');
      const workflow = field(pathForm, 'Workflow', { choices: workflows, value: workflows[0][0] });
      const from = field(pathForm, 'From service', { choices: allServices, value: allServices[0][0] });
      const to = field(pathForm, 'To service', { choices: allServices, value: allServices[1][0] });
      const hide = field(pathForm, 'Hide this dependency in the discovery review', { type: 'checkbox' });
      perform(pathForm, 'Save dependency', () => edit('path', '',
        { workflow: workflow.value, from: from.value, to: to.value, hidden: hide.checked }));
    }
    if (workflows.length) {
      const resolverEditor = node(corrections, 'details', '', 'trust-draft');
      node(resolverEditor, 'summary', 'Set a workflow DNS policy');
      const resolverForm = node(resolverEditor, 'form', '', 'trust-form');
      const workflow = field(resolverForm, 'DNS workflow', { choices: workflows, value: workflows[0][0] });
      const path = field(resolverForm, 'DNS path', { choices: [] });
      const name = field(resolverForm, 'Workflow hostname');
      const zone = field(resolverForm, 'DNS zone');
      const type = field(resolverForm, 'Record type', { choices: [['A', 'A · IPv4'], ['AAAA', 'AAAA · IPv6']], value: 'A' });
      const expected = field(resolverForm, 'Expected addresses', { optional: true, hint: 'Use a comma-separated exact set or leave blank to require any usable answer.' });
      const resolver = field(resolverForm, 'Trusted DNS-over-HTTPS URL', { type: 'url', optional: true, hint: 'Leave blank to use the observer’s system resolver.' });
      const dnssec = field(resolverForm, 'Require DNSSEC validation from the trusted resolver', { type: 'checkbox' });
      const zoneOptions = node(resolverForm, 'details', '', 'trust-draft');
      node(zoneOptions, 'summary', 'Zone records and policy');
      const collectZone = field(zoneOptions, 'Check zone records using the trusted resolver', { type: 'checkbox' });
      const nameservers = field(zoneOptions, 'Expected nameservers', { optional: true, hint: 'Enter an exact comma-separated set, or leave blank to observe the set.' });
      const compareCaa = field(zoneOptions, 'Compare CAA records to an exact set', { type: 'checkbox' });
      const caa = field(zoneOptions, 'Expected CAA records', { type: 'textarea', optional: true,
        hint: 'Enter one record per line as flags, tag, and value. A blank set expects zero CAA records at the zone apex.' });
      const requireDs = field(zoneOptions, 'Require authenticated DNSSEC delegation', { type: 'checkbox' });
      const proveDnskey = field(zoneOptions, 'Verify DNSKEY signatures against published DS records', { type: 'checkbox',
        hint: 'Requires authenticated delegation. Also verifies direct A and AAAA signatures when the resolver returns them. Supports ECDSA P-256 and P-384.' });
      const collectEffective = field(zoneOptions, 'Check effective CAA for the workflow hostname', { type: 'checkbox' });
      const compareEffective = field(zoneOptions, 'Compare effective CAA to an exact set', { type: 'checkbox' });
      const effectiveCaa = field(zoneOptions, 'Expected effective CAA records', { type: 'textarea', optional: true,
        hint: 'Enter flags, tag, and value on each line. An empty set expects no effective CAA records.' });
      const updateZoneInputs = () => {
        nameservers.disabled = compareCaa.disabled = requireDs.disabled = !collectZone.checked;
        proveDnskey.disabled = !collectZone.checked || !dnssec.checked || !requireDs.checked;
        caa.disabled = !collectZone.checked || !compareCaa.checked;
        compareEffective.disabled = !collectEffective.checked;
        effectiveCaa.disabled = !collectEffective.checked || !compareEffective.checked;
      };
      collectZone.addEventListener('change', updateZoneInputs);
      dnssec.addEventListener('change', updateZoneInputs);
      requireDs.addEventListener('change', updateZoneInputs);
      compareCaa.addEventListener('change', updateZoneInputs);
      collectEffective.addEventListener('change', updateZoneInputs);
      compareEffective.addEventListener('change', updateZoneInputs);
      function loadPolicy() {
        const saved = dnsPolicies.find(item => item.value.workflow === workflow.value && item.value.path === path.value)?.value.config;
        name.value = saved?.name ?? '';
        zone.value = saved?.zone ?? '';
        type.value = saved?.recordType ?? 'A';
        expected.value = saved?.expectedAddresses.join(', ') ?? '';
        resolver.value = saved?.resolverUrl ?? '';
        dnssec.checked = Boolean(saved?.requireDnssec);
        collectZone.checked = Boolean(saved?.zoneChecks);
        nameservers.value = saved?.zoneChecks?.expectedNameservers.join(', ') ?? '';
        compareCaa.checked = Array.isArray(saved?.zoneChecks?.expectedCaa);
        caa.value = saved?.zoneChecks?.expectedCaa?.join('\n') ?? '';
        requireDs.checked = Boolean(saved?.zoneChecks?.requireDs);
        proveDnskey.checked = Boolean(saved?.zoneChecks?.proveDnskey);
        collectEffective.checked = Boolean(saved?.effectiveCaa);
        compareEffective.checked = Array.isArray(saved?.effectiveCaa?.expected);
        effectiveCaa.value = saved?.effectiveCaa?.expected?.join('\n') ?? '';
        updateZoneInputs();
      }
      function loadPaths() {
        path.replaceChildren();
        const selectedWorkflow = map.workflows.find(item => item.id === workflow.value);
        for (const edge of selectedWorkflow?.edges ?? []) node(path, 'option', edge.from.name + ' → ' + edge.to.name).value = edge.id;
        loadPolicy();
      }
      workflow.addEventListener('change', loadPaths);
      path.addEventListener('change', loadPolicy);
      loadPaths();
      perform(resolverForm, 'Save DNS policy', () => edit('dns', '', { workflow: workflow.value, path: path.value, config: {
        name: name.value.trim(), zone: zone.value.trim(), recordType: type.value, resolverUrl: resolver.value.trim(),
        requireDnssec: dnssec.checked, expectedAddresses: split(expected.value),
        ...(collectZone.checked && { zoneChecks: { expectedNameservers: split(nameservers.value),
          expectedCaa: compareCaa.checked ? caa.value.split(/\r?\n/).map(line => line.trimStart()).filter(line => line.trim()) : null,
          requireDs: requireDs.checked, ...(!proveDnskey.disabled && proveDnskey.checked && { proveDnskey: true }) } }),
        ...(collectEffective.checked && { effectiveCaa: { expected: compareEffective.checked ?
          effectiveCaa.value.split(/\r?\n/).map(line => line.trimStart()).filter(line => line.trim()) : null } }),
      } }));
    }
    if (map.corrections.length) {
      const history = node(corrections, 'details', '', 'trust-draft');
      node(history, 'summary', 'Reset a saved correction');
      for (const correction of map.corrections) {
        const form = node(history, 'form', '', 'trust-form');
        node(form, 'p', correction.kind + ' · ' + (correction.value.name ?? correction.value.fingerprint ?? correction.value.config?.name ??
          [labels.get(correction.value.from), labels.get(correction.value.to)].filter(Boolean).join(' → ')), 'meta');
        perform(form, 'Reset correction', () => edit(correction.kind, correction.id, null));
      }
    }
  }

  function renderManagedKeys(parent, view, target) {
    const editable = Boolean(target.integrations);
    const vaultEditable = editable && view.storageReady;
    const cloudEditable = editable && view.awsRoles?.length;
    function actionEditor(container, source, access) {
      const details = node(container, 'details', '', 'trust-draft');
      node(details, 'summary', access?.active ? 'Edit key action access' : 'Enroll key action access');
      const form = node(details, 'form', '', 'trust-form');
      const token = field(form, 'Separate Vault action token', { type: 'password', optional: Boolean(access?.active),
        hint: 'Scope the token to rotate or update verification policy for this named signing key.' });
      const rotate = field(form, 'Allow signing-key rotation', { type: 'checkbox', value: access?.rotate });
      const retire = field(form, 'Allow retirement of the oldest enabled signing version', { type: 'checkbox', value: access?.retire });
      const binding = { source: source.id, sourceRevision: source.revision, revision: access?.revision ?? null };
      perform(form, 'Save managed key action access', async () => {
        await api('managed-key-access', { ...binding, token: token.value, configuration: { rotate: rotate.checked, retire: retire.checked } });
        await render();
      });
      if (access) perform(node(details, 'form', '', 'trust-form'), 'Remove key action access', async () => {
        await api('managed-key-access', { ...binding, token: '', configuration: null });
        await render();
      });
    }

    function kmsActionEditor(container, source, access) {
      if (!access?.roles?.length && !access?.revision) return;
      const details = node(container, 'details', '', 'trust-draft');
      node(details, 'summary', access.active ? 'Edit KMS action access' : 'Enroll KMS action access');
      const binding = { source: source.id, sourceRevision: source.revision, revision: access.revision };
      if (access.roles?.length) {
        const form = node(details, 'form', '', 'trust-form');
        const role = field(form, 'AWS action role', { choices: access.roles.map(arn => [arn, arn]),
          value: access.roles.includes(access.roleArn) ? access.roleArn : access.roles[0] });
        const cutover = field(form, 'Allow approved alias cutovers', { type: 'checkbox', value: access.cutover });
        const disable = field(form, 'Allow approved predecessor retirement', { type: 'checkbox', value: access.disable });
        perform(form, 'Save KMS action access', async () => {
          await api('managed-key-access', { ...binding, token: '', configuration: { roleArn: role.value, cutover: cutover.checked, disable: disable.checked } });
          await render();
        });
      }
      if (access.revision) perform(node(details, 'form', '', 'trust-form'), 'Remove KMS action access', async () => {
        await api('managed-key-access', { ...binding, token: '', configuration: null });
        await render();
      });
    }

    function requestAction(container, source, access) {
      const current = source.observation;
      const aws = source.kind === 'aws-kms';
      if (target.keyActions !== 'operator' || !access?.active || !['current', ...(aws ? ['partial'] : [])].includes(source.coverage) || !current?.publicSigning) return;
      if (aws ? current.keyState !== 'Enabled' || !source.reference.startsWith('alias/') :
        current.supportsEncryption || current.exportable || current.imported || current.autoRotate !== 0) return;
      const choices = aws ? [...(access.cutover ? [['cutover', 'Switch the KMS alias']] : []),
        ...(access.disable ? [['disable', 'Retire the predecessor key']] : [])] :
        [...(access.rotate ? [['rotate', 'Rotate signing key']] : []),
          ...(access.retire && current.minVerify < current.latest ? [['retire', 'Retire signing version ' + current.minVerify]] : [])];
      if (!choices.length) return;
      const details = node(container, 'details', '', 'trust-draft');
      node(details, 'summary', 'Request a managed key change');
      const form = node(details, 'form', '', 'trust-form');
      const action = field(form, 'Key action', { choices, value: choices[0][0] });
      const successor = aws ? field(form, 'Successor KMS key ARN', { optional: true }) : null;
      if (successor) {
        const showSuccessor = () => {
          successor.closest('label').style.display = action.value === 'cutover' ? '' : 'none';
          successor.required = action.value === 'cutover';
        };
        action.addEventListener('change', showSuccessor);
        showSuccessor();
      }
      const reason = field(form, 'Key change reason', { type: 'textarea' });
      reason.minLength = 10;
      reason.maxLength = 1200;
      perform(form, 'Request key approval', async () => {
        await api('managed-key-action?operation=propose', { source: source.id, action: action.value, reason: reason.value.trim(),
          ...(action.value === 'cutover' && { successor: successor.value.trim() }) });
        await render();
      });
    }

    function actionReviews() {
      if (!view.actions?.length) return;
      const block = section(parent, 'Managed key requests');
      for (const record of view.actions) {
        const { proposal } = record;
        const aws = ['cutover', 'disable'].includes(proposal.action);
        const provider = aws ? 'AWS KMS' : 'Vault';
        const captions = { pending: 'Awaiting approval', approved: 'Approved', cancelled: 'Withdrawn', dispatching: 'Sent to ' + provider,
          uncertain: 'Waiting for ' + provider + ' read-back', 'provider-observed': provider + ' state observed', 'provider-rejected': provider + ' denied the write' };
        const query = 'managed-key-action?id=' + proposal.id;
        const item = node(block, 'details', '', 'trust-draft');
        const title = { rotate: 'Rotation', cutover: 'Alias cutover', disable: 'KMS retirement', retire: 'Retirement' }[proposal.action];
        node(item, 'summary', [title, proposal.source, captions[record.status] ?? words(record.status)].join(' · '));
        node(item, 'p', proposal.reason);
        node(item, 'p', 'Requested by ' + proposal.operator + (record.approval ? ' · Approved by ' + record.approval.actor : ''), 'meta');
        if (aws) {
          node(item, 'p', proposal.before.alias, 'meta trust-fingerprint');
          node(item, 'p', 'Predecessor ' + proposal.before.previous.version, 'meta trust-fingerprint');
          if (proposal.before.previous.fingerprint) node(item, 'code', proposal.before.previous.fingerprint, 'trust-fingerprint');
          node(item, 'p', 'Successor ' + proposal.before.successor.version, 'meta trust-fingerprint');
          if (proposal.before.successor.fingerprint) node(item, 'code', proposal.before.successor.fingerprint, 'trust-fingerprint');
        } else {
          node(item, 'p', proposal.action === 'rotate' ? 'Current version ' + proposal.before.latest :
            'Retire version ' + proposal.before.previous.version + ' · Successor version ' + proposal.before.successor.version, 'meta');
          node(item, 'code', proposal.before.previous.fingerprint, 'trust-fingerprint');
        }
        const paths = node(item, 'ul', '', 'trust-paths');
        for (const path of proposal.impact) node(paths, 'li', [path.workflow, path.vantage, path.owner].filter(Boolean).join(' · '), 'trust-path');
        const open = ['pending', 'approved'].includes(record.status);
        if (open && target.keyActions === 'approver') {
          const download = node(item, 'button', 'Download key approval request', 'plain');
          download.type = 'button';
          download.addEventListener('click', () => downloadTrustRecord('key-approval-' + proposal.id.slice(0, 12), proposal));
          const form = node(item, 'form', '', 'trust-form');
          const signed = field(form, 'Signed key approval', { type: 'file' });
          signed.accept = '.json,application/json';
          perform(form, 'Submit key approval', async () => {
            if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
            await api(query + '&operation=approve', JSON.parse(await signed.files[0].text()));
            await render();
          });
        }
        if (target.keyActions === 'operator' && proposal.operator === target.principal) {
          const buttons = [...(open ? [['cancel', 'Withdraw key request']] : []),
            ...(record.status === 'approved' ? [['execute', 'Execute approved key change']] : []),
            ...(['uncertain', 'dispatching'].includes(record.status) ? [['reconcile', 'Check ' + provider + ' status']] : [])];
          for (const [operation, label] of buttons) perform(node(item, 'form', '', 'trust-form'), label, async () => {
            await api(query + '&operation=' + operation, {});
            await render();
          });
        }
        if (record.result) {
          if (aws) {
            node(item, 'p', 'Alias now resolves to ' + record.result.active.version, 'meta trust-fingerprint');
            if (record.result.retired) node(item, 'p', 'KMS reports the predecessor disabled.', 'meta');
          } else node(item, 'p', 'Active version ' + record.result.latest + ' · Verification floor ' + record.result.minVerify, 'meta');
          node(item, 'p', record.acknowledged ? provider + ' acknowledged the write.' :
            provider + ' returned the expected state. The write response remains unconfirmed.', 'meta');
          if (record.requestId) node(item, 'p', 'AWS request ID ' + record.requestId, 'meta trust-fingerprint');
          const checks = node(item, 'details', '', 'trust-draft');
          node(checks, 'summary', 'Key client evidence');
          const status = node(checks, 'p', '', 'meta');
          status.setAttribute('role', 'status');
          checks.addEventListener('toggle', async () => {
            if (!checks.open) return;
            status.textContent = 'Checking current evidence…';
            try {
              const report = await api(query);
              status.textContent = report.client === 'verified' ? 'Affected verifier paths verified' : 'Awaiting fresh evidence from affected verifiers';
            } catch (error) { status.textContent = error.message; }
          });
        }
        perform(node(item, 'form', '', 'trust-form'), 'Download signed key action report', async () => {
          const report = await api(query);
          downloadTrustRecord('managed-key-action-' + proposal.id.slice(0, 12), report.evidence);
        }, { pending: 'Reading evidence…', success: '' });
      }
    }

    function commonFields(form, source) {
      const id = field(form, 'Connection ID', { value: source?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(source);
      const label = field(form, 'Connection name', { value: source?.label });
      return { id, label };
    }

    function scheduleAndBindings(form, source) {
      const interval = field(form, 'Refresh interval in minutes', { type: 'number', value: source?.intervalMinutes ?? 5 });
      interval.min = '1';
      interval.max = '1440';
      const choices = node(form, 'details', '', 'trust-draft');
      node(choices, 'summary', 'Link verifier paths manually');
      const bindingKey = item => item.workflow + '/' + item.path;
      const saved = new Set((source?.bindings ?? []).map(bindingKey));
      const paths = view.paths.map(({ workflow, path, name, from, to }) => {
        const binding = { workflow, path };
        return { binding, control: field(choices, name + ' · ' + from + ' → ' + to,
          { type: 'checkbox', value: saved.has(bindingKey(binding)) }) };
      });
      if (!paths.length) node(choices, 'p', 'Enroll a signed webhook, federation, or artifact verifier on a required workflow path.');
      const orphaned = (source?.bindings ?? []).filter(binding => !paths.some(path => bindingKey(path.binding) === bindingKey(binding)));
      if (orphaned.length) node(choices, 'p', 'Saving removes links to verifier paths that are no longer enrolled.', 'meta');
      return () => ({ intervalMinutes: interval.valueAsNumber, bindings: paths.filter(item => item.control.checked).map(item => item.binding) });
    }

    function vaultEditor(container, source) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const { id, label } = commonFields(form, source);
      const origin = field(form, 'Vault HTTPS origin', { type: 'url', value: source?.origin });
      const namespace = field(form, 'Vault namespace', { value: source?.namespace, optional: true });
      const scope = field(form, 'Transit mount', { value: source?.scope ?? 'transit' });
      const name = field(form, 'Transit key name', { value: source?.name });
      const token = field(form, 'Vault Transit inventory token', { type: 'password', optional: Boolean(source),
        hint: 'Grant read access to this named key’s metadata. Leave blank when keeping the current token and key.' });
      const settings = scheduleAndBindings(form, source);
      perform(form, 'Save managed key connection', async () => {
        await api('managed-keys', { id: id.value.trim(), revision: source?.revision ?? null, token: token.value,
          configuration: { label: label.value.trim(), origin: origin.value.trim(), namespace: namespace.value.trim(),
            scope: scope.value.trim(), name: name.value.trim(), ...settings() } });
        await render();
      });
    }

    function kmsEditor(container, source) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const { id, label } = commonFields(form, source);
      const role = field(form, 'AWS inventory role', { choices: view.awsRoles.map(arn => [arn, arn]),
        value: view.awsRoles.includes(source?.roleArn) ? source.roleArn : view.awsRoles[0] });
      const region = field(form, 'AWS Region', { value: source?.region });
      const ref = field(form, 'KMS alias or key ARN', { value: source?.reference });
      const find = node(form, 'details', '', 'trust-draft');
      node(find, 'summary', 'Discover aliases');
      const aliasPrefix = field(find, 'Alias prefix', { value: 'alias/' });
      const lookup = node(find, 'button', 'Find KMS aliases', 'plain');
      lookup.type = 'button';
      const status = node(find, 'p', '', 'meta');
      status.setAttribute('role', 'status');
      const selection = node(find, 'div');
      const clearDiscovery = () => { selection.replaceChildren(); status.textContent = ''; };
      role.addEventListener('change', clearDiscovery);
      region.addEventListener('input', clearDiscovery);
      aliasPrefix.addEventListener('input', clearDiscovery);
      lookup.addEventListener('click', async () => {
        const input = { roleArn: role.value, region: region.value.trim(), prefix: aliasPrefix.value.trim() };
        lookup.disabled = true;
        clearDiscovery();
        status.textContent = 'Reading aliases…';
        try {
          const found = await api('managed-key-discovery', input);
          if (role.value !== input.roleArn || region.value.trim() !== input.region || aliasPrefix.value.trim() !== input.prefix) return;
          status.textContent = (found.aliases.length ? found.aliases.length + (found.aliases.length === 1 ? ' alias found' : ' aliases found') :
            'No matching customer aliases') + (found.partial ? ' · Partial coverage' : '');
          if (!found.aliases.length) return;
          const discovered = field(selection, 'Discovered alias', { value: found.aliases[0].name,
            choices: found.aliases.map(item => [item.name, item.name + ' · …' + item.keyArn.slice(-12)]) });
          const choose = node(selection, 'button', 'Use selected alias', 'plain');
          choose.type = 'button';
          choose.addEventListener('click', () => { ref.value = discovered.value; ref.focus(); });
        } catch (error) { status.textContent = error.message; }
        finally { lookup.disabled = false; }
      });
      const settings = scheduleAndBindings(form, source);
      perform(form, 'Save KMS key connection', async () => {
        await api('managed-keys', { id: id.value.trim(), revision: source?.revision ?? null, token: '',
          configuration: { kind: 'aws-kms', label: label.value.trim(), roleArn: role.value, region: region.value.trim(),
            reference: ref.value.trim(), ...settings() } });
        await render();
      });
    }
    if (!view.sources.length) node(parent, 'p', 'No managed keys are enrolled for this target.');
    for (const source of view.sources) {
      const block = section(parent, source.label);
      const access = view.actionAccess?.[source.id];
      const aws = source.kind === 'aws-kms';
      node(block, 'p', [aws ? 'AWS KMS' : 'Vault Transit', source.coverage, source.observation && 'Observed ' + new Date(source.observation.observedAt).toLocaleString()]
        .filter(Boolean).join(' · '), 'meta');
      if (source.error) node(block, 'p', source.error, 'meta');
      if (source.observation) {
        const snapshot = source.observation;
        node(block, 'p', snapshot.algorithm + ' · ' + (aws ?
          (source.coverage === 'stale' ? 'Last observed state ' : '') + snapshot.keyState : 'Latest version ' + snapshot.latest));
        if (aws) {
          node(block, 'p', source.reference + ' · ' + source.region, 'meta trust-fingerprint');
          if (snapshot.usage) node(block, 'p', { SIGN_VERIFY: 'Signing and verification', ENCRYPT_DECRYPT: 'Encryption and decryption',
            GENERATE_VERIFY_MAC: 'MAC generation and verification', KEY_AGREEMENT: 'Key agreement', ENCAPSULATE_DECAPSULATE: 'Key encapsulation' }[snapshot.usage] ??
            snapshot.usage, 'meta');
        }
        else node(block, 'p', (snapshot.supportsSigning ? 'Vault verification floor' : 'Vault decryption floor') + ' · version ' + snapshot.minVerify, 'meta');
        if (snapshot.exportable) node(block, 'p', 'Vault reports that key export is enabled.', 'meta');
        const versions = node(block, 'details', '', 'trust-draft');
        node(versions, 'summary', aws ? 'Observed key identities' : 'Observed key versions');
        for (const { version, fingerprint, retained, providerState, stateCoverage } of snapshot.versions) {
          const key = aws ? 'KMS key …' + version.slice(-12) + ' · ' +
            (stateCoverage === 'current' && ['current', 'partial'].includes(source.coverage) ? providerState : 'Provider state unverified') : 'Version ' + version;
          node(versions, 'p', key + (retained ? ' · Previously observed public key' : '') +
            (!aws && version < snapshot.minVerify ? ' · Below Vault verification or decryption floor' : ''), 'meta');
          if (fingerprint) node(versions, 'code', fingerprint, 'trust-fingerprint');
        }
      }
      if (source.matches.length) {
        const paths = node(block, 'ul', '', 'trust-paths');
        for (const item of source.matches) {
          const path = node(paths, 'li', '', 'trust-path');
          node(path, 'strong', item.name + ' · ' + item.from + ' → ' + item.to);
          const match = item.versions ? 'Public key matches multiple provider keys' :
            aws ? 'KMS key …' + item.version?.slice(-12) : 'version ' + item.version;
          node(path, 'div', [item.owner?.name ?? 'Owner unresolved', item.vantage,
            item.basis === 'signed-verifier' ? 'Signed verifier · ' + match + ' · ' + words(item.client) :
              'Manually linked · client evidence unverified'].filter(Boolean).join(' · '), 'meta');
        }
      } else node(block, 'p', 'No signed verifier matches or manual workflow links.', 'meta');
      requestAction(block, source, access);
      if (aws ? editable : vaultEditable) {
        perform(node(block, 'form', '', 'trust-form'), 'Refresh key inventory', async () => {
          await api('refresh-key', { id: source.id });
          await render();
        });
        if (!aws || cloudEditable) {
          const edit = node(block, 'details', '', 'trust-draft');
          node(edit, 'summary', aws ? 'Edit KMS key connection' : 'Edit managed key connection');
          if (aws) kmsEditor(edit, source);
          else vaultEditor(edit, source);
        }
        if (aws) kmsActionEditor(block, source, access);
        else actionEditor(block, source, access);
        const disconnect = node(block, 'details', '', 'trust-draft');
        node(disconnect, 'summary', 'Remove this connection');
        perform(node(disconnect, 'form', '', 'trust-form'), 'Remove managed key connection', async () => {
          await api('managed-keys', { id: source.id, revision: source.revision, configuration: null, token: '' });
          await render();
        });
      }
    }
    if (vaultEditable) {
      const add = node(parent, 'details', '', 'trust-draft');
      node(add, 'summary', 'Add Vault Transit key');
      add.open = !view.sources.length;
      vaultEditor(add);
    }
    if (cloudEditable) {
      const add = node(parent, 'details', '', 'trust-draft');
      node(add, 'summary', 'Add AWS KMS key');
      add.open = !view.sources.length && !vaultEditable;
      kmsEditor(add, null);
    }
    actionReviews();
  }

  function renderDnsProviders(parent, view, target) {
    const editable = target.integrations && view.storageReady;
    const providerName = kind => ({ route53: 'Route 53', 'azure-dns': 'Azure DNS', 'windows-dns': 'Windows DNS', cloudflare: 'Cloudflare' }[kind] ?? 'Cloudflare');
    const recordText = row => row.type === 'DS' ?
      [row.content.keyTag, row.content.algorithm, row.content.digestType, row.content.digest].join(' ') : row.content;
    const ttlText = (ttl, provider) => ttl === 1 && (!provider || provider === 'cloudflare') ? 'Auto TTL' : ttl + ' s';
    function windowsEditor(container, source) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'Windows DNS connection ID', { value: source?.id });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(source);
      const label = field(form, 'Windows DNS connection name', { value: source?.label });
      const domain = field(form, 'Active Directory DNS domain', { value: source?.windows.domain });
      const server = field(form, 'Windows DNS server hostname', { value: source?.windows.server });
      const signer = field(form, 'Windows DNS collector signing key', { value: source?.windows.signer,
        choices: [['', 'Choose an enrolled evidence key'], ...(view.windowsDnsSigners ?? []).map(key => [key, key.slice(0, 12) + '…' + key.slice(-8)])] });
      signer.title = signer.value;
      signer.addEventListener('change', () => { signer.title = signer.value; });
      const interval = field(form, 'Expected collection interval in minutes', { type: 'number', value: source?.intervalMinutes ?? 5 });
      interval.min = '1';
      interval.max = '1440';
      const auto = field(form, 'Discover AD-integrated zones in this domain', { type: 'checkbox', value: source?.windows.autoDiscover ?? true });
      const selected = new Map((source?.manual ?? []).map(({ name, scope }) => [name + '|' + (scope ?? ''), { name, scope }]));
      const list = node(form, 'ul', '', 'trust-paths');
      const status = node(form, 'p', '', 'meta');
      status.setAttribute('role', 'status');
      function show() {
        list.replaceChildren();
        for (const [key, zone] of selected) {
          const item = node(list, 'li', '', 'trust-path');
          const row = node(item, 'div', '', 'trust-heading');
          const title = zone.name + (zone.scope ? ' · ' + zone.scope : '');
          node(row, 'span', title, 'meta');
          const remove = node(row, 'button', 'Remove ' + title, 'plain');
          remove.type = 'button';
          remove.addEventListener('click', () => { selected.delete(key); show(); });
        }
      }
      function add(name, scope) {
        const key = name + '|' + (scope ?? '');
        if (!name || selected.size >= 16 && !selected.has(key)) {
          status.textContent = name ? 'Select up to sixteen zone scopes.' : 'Enter the DNS zone name.';
          return;
        }
        selected.set(key, { name, scope });
        status.textContent = name + (scope ? ' · ' + scope : '') + ' added.';
        show();
      }
      show();
      const manual = node(form, 'details', '', 'trust-draft');
      node(manual, 'summary', 'Enter a Windows DNS zone manually');
      const zoneName = field(manual, 'Windows DNS zone name', { optional: true });
      const zoneScope = field(manual, 'Windows DNS zone scope', { optional: true, hint: 'Leave blank for the default scope.' });
      const append = node(manual, 'button', 'Add Windows DNS scope', 'plain');
      append.type = 'button';
      append.addEventListener('click', () => add(zoneName.value.trim().toLowerCase(), zoneScope.value.trim().toLowerCase() || null));
      const discovered = source?.zones.filter(zone => !source.manual?.some(row => row.id === zone.id)) ?? [];
      if (discovered.length) {
        const choice = field(manual, 'Discovered Windows DNS scope', { choices: discovered.map(zone =>
          [zone.id, zone.name + ' · ' + (zone.scope ?? 'Default scope')]) });
        const select = node(manual, 'button', 'Keep selected Windows DNS scope', 'plain');
        select.type = 'button';
        select.addEventListener('click', () => {
          const zone = discovered.find(row => row.id === choice.value);
          if (zone) add(zone.name, zone.scope);
        });
      }
      perform(form, 'Save Windows DNS connection', async () => {
        await api('dns-providers', { id: id.value.trim(), revision: source?.revision ?? null, token: '',
          configuration: { kind: 'windows-dns', label: label.value.trim(), intervalMinutes: interval.valueAsNumber,
            windows: { domain: domain.value.trim().toLowerCase(), server: server.value.trim().toLowerCase(),
              signer: signer.value, autoDiscover: auto.checked }, zones: [...selected.values()] } });
        await render();
      });
    }

    function editor(container, source, kind = source?.kind ?? 'cloudflare') {
      const route = kind === 'route53';
      const azure = kind === 'azure-dns';
      const scoped = route || azure;
      const provider = providerName(kind);
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'DNS connection ID', { value: source?.id ?? '' });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(source);
      const name = field(form, 'DNS connection name', { value: source?.label });
      const account = scoped ? null : field(form, 'Cloudflare account ID', { value: source?.accountId });
      const tenant = azure ? field(form, 'Azure DNS tenant ID', { value: source?.azure?.tenantId }) : null;
      const application = azure ? field(form, 'Azure DNS application ID', { value: source?.azure?.clientId }) : null;
      const subscription = azure ? field(form, 'Azure DNS subscription ID', { value: source?.azure?.subscriptionId }) : null;
      const azureSettings = () => ({ tenantId: tenant.value.trim(), clientId: application.value.trim(), subscriptionId: subscription.value.trim() });
      if (account) account.pattern = '[a-f0-9]{32}';
      const role = route ? field(form, 'Route 53 inventory role', { value: source?.readRole,
        choices: [['', 'Choose an approved role'], ...(view.route53Roles ?? []).map(arn => [arn, arn])] }) : null;
      const interval = field(form, 'DNS refresh interval in minutes', { type: 'number', value: source?.intervalMinutes ?? 5 });
      interval.min = '1';
      interval.max = '1440';
      const token = route ? null : field(form, azure ? 'Azure DNS application secret' : 'Cloudflare DNS read token',
        { type: 'password', optional: Boolean(source), hint: azure ? 'Use an Entra application with DNS read access.' : 'Use Zone Read and DNS Read on the selected zones.' });
      const edge = !scoped && field(form, 'Collect Cloudflare edge certificates', { type: 'checkbox', optional: true,
        hint: 'Add SSL and Certificates Read on the enrolled zones. Provider state and signed client evidence appear separately.' });
      if (edge) edge.checked = Boolean(source?.edgeCertificates);
      const chosen = new Map((source?.zones ?? []).map(zone =>
        [zone.id, { id: zone.id, name: zone.name, ...(scoped && { visibility: zone.visibility }) }]));
      const selected = node(form, 'div');
      const selectedStatus = node(form, 'p', '', 'meta');
      selectedStatus.setAttribute('role', 'status');
      function showSelected() {
        selected.replaceChildren();
        for (const zone of chosen.values()) {
          const row = node(selected, 'div', '', 'trust-heading');
          node(row, 'span', [zone.name, zone.visibility, ...(scoped ? [zone.id] : [])].filter(Boolean).join(' · '));
          const remove = node(row, 'button', 'Remove ' + zone.name, 'plain');
          remove.type = 'button';
          remove.addEventListener('click', () => { chosen.delete(zone.id); showSelected(); });
        }
        selectedStatus.textContent = chosen.size ? chosen.size + (chosen.size === 1 ? ' zone selected' : ' zones selected') : 'Select at least one zone.';
      }
      const addZone = zone => {
        if (chosen.size >= 16 && !chosen.has(zone.id)) {
          selectedStatus.textContent = 'Select up to sixteen zones per connection.';
          return;
        }
        chosen.set(zone.id, zone);
        showSelected();
      };
      showSelected();
      const discover = node(form, 'details', '', 'trust-draft');
      node(discover, 'summary', 'Find ' + provider + ' zones');
      const lookup = node(discover, 'button', 'Discover DNS zones', 'plain');
      lookup.type = 'button';
      const lookupStatus = node(discover, 'p', '', 'meta');
      lookupStatus.setAttribute('role', 'status');
      const results = node(discover, 'div');
      const resetDiscovery = () => { results.replaceChildren(); lookupStatus.textContent = ''; };
      account?.addEventListener('input', resetDiscovery);
      for (const field of [tenant, application, subscription]) field?.addEventListener('input', resetDiscovery);
      token?.addEventListener('input', resetDiscovery);
      role?.addEventListener('change', resetDiscovery);
      lookup.addEventListener('click', async () => {
        const draft = { id: id.value.trim(), revision: source?.revision ?? null,
          ...(route ? { kind, readRole: role.value } : azure ? { kind, azure: azureSettings(), token: token.value.trim() } :
            { accountId: account.value.trim(), token: token.value.trim() }) };
        lookup.disabled = true;
        resetDiscovery();
        lookupStatus.textContent = 'Reading account zones…';
        try {
          const data = await api('dns-provider-discovery', draft);
          if (route ? draft.readRole !== role.value : draft.token !== token.value.trim() ||
            (azure ? JSON.stringify(draft.azure) !== JSON.stringify(azureSettings()) : draft.accountId !== account.value.trim())) return;
          lookupStatus.textContent = (data.zones.length ? data.zones.length + (data.zones.length === 1 ? ' zone found' : ' zones found') :
            'No zones found') + (data.partial ? ' · Partial coverage' : '');
          if (!data.zones.length) return;
          const choice = field(results, 'Discovered DNS zone', { value: data.zones[0].id,
            choices: data.zones.map(zone => [zone.id, [zone.name, zone.visibility, ...(scoped ? [zone.id] : [])].filter(Boolean).join(' · ')]) });
          const add = node(results, 'button', 'Add selected DNS zone', 'plain');
          add.type = 'button';
          add.addEventListener('click', () => {
            const zone = data.zones.find(item => item.id === choice.value);
            if (zone) addZone({ id: zone.id, name: zone.name, ...(scoped && { visibility: zone.visibility }) });
          });
        } catch (error) { lookupStatus.textContent = error.message; }
        finally { lookup.disabled = false; }
      });
      const manual = node(form, 'details', '', 'trust-draft');
      node(manual, 'summary', 'Enter a zone manually');
      const manualName = field(manual, provider + ' zone name', { optional: true });
      const manualId = field(manual, provider + ' zone ID', { optional: true });
      const visibility = scoped ? field(manual, provider + ' zone visibility', { choices: [['public', 'Public'], ['private', 'Private']], value: 'public' }) : null;
      const addManual = node(manual, 'button', 'Add manual DNS zone', 'plain');
      addManual.type = 'button';
      addManual.addEventListener('click', () => {
        const name = manualName.value.trim();
        const id = azure ? manualId.value.trim().toLowerCase() : manualId.value.trim();
        if (!name || !(route ? /^Z[A-Z0-9]{1,31}$/ : azure ? /^\/subscriptions\// : /^[a-f0-9]{32}$/).test(id)) {
          selectedStatus.textContent = route ? 'Enter a zone name and its Route 53 hosted zone ID.' : azure ?
            'Enter a zone name and its full Azure resource ID.' : 'Enter the zone name and its 32-character Cloudflare ID.';
          return;
        }
        addZone({ name, id, ...(scoped && { visibility: visibility.value }) });
        manualName.value = '';
        manualId.value = '';
      });
      perform(form, 'Save DNS provider connection', async () => {
        if (!chosen.size) throw new Error('Select at least one DNS zone.');
        await api('dns-providers', { id: id.value.trim(), revision: source?.revision ?? null, token: token?.value.trim() ?? '',
          configuration: { label: name.value.trim(), intervalMinutes: interval.valueAsNumber, zones: [...chosen.values()],
            ...(route ? { kind, readRole: role.value } : azure ? { kind, azure: azureSettings() } : {
              accountId: account.value.trim(), ...(edge.checked && { edgeCertificates: true }),
            }) } });
        await render();
      });
    }

    function changeRequests(container) {
      const records = view.actions ?? [];
      if (!records.length) return;
      const group = section(container, 'DNS change requests');
      for (const record of records) {
        const { proposal, status } = record;
        const provider = providerName(proposal.provider);
        const windows = proposal.provider === 'windows-dns';
        const statuses = { pending: 'Awaiting approval', approved: 'Approved', dispatching: 'Sending to ' + provider,
          uncertain: provider + ' result unconfirmed', 'provider-observed': 'Observed in ' + provider,
          'provider-rejected': provider + ' rejected the change', cancelled: 'Withdrawn' };
        const query = 'dns-action?id=' + encodeURIComponent(proposal.id);
        const detail = node(group, 'details', '', 'trust-draft');
        node(detail, 'summary', [proposal.name, proposal.retirement ? 'DNSSEC predecessor retirement' : proposal.type, statuses[status]].join(' · '));
        if (proposal.provider === 'azure-dns') node(detail, 'p', ['Azure DNS', proposal.visibility, proposal.source, proposal.zone].join(' · '),
          'meta trust-fingerprint');
        if (windows) node(detail, 'p', [proposal.windows.server, proposal.zoneName, proposal.windows.scope ?? 'Default scope'].join(' · '), 'meta');
        if (proposal.retirement) node(detail, 'p', 'Cache waiting period ended ' +
          new Date(proposal.retirement.checkpoint.readyAt).toLocaleString() + ' · Successor signing verified for approval', 'meta');
        if (proposal.algorithmChange) {
          const { timing, readyAt } = proposal.algorithmChange;
          node(detail, 'p', 'New child signatures published ' + new Date(timing.signaturesAt).toLocaleString() +
            ' · New DNSKEYs published ' + new Date(timing.keysAt).toLocaleString(), 'meta');
          node(detail, 'p', 'Approval opens ' + new Date(readyAt).toLocaleString() +
            ' · Fresh signatures from each algorithm are required at every enrolled location', 'meta');
        }
        if (record.result && proposal.retirement?.publication.proposal.algorithmChange) {
          const previousTtl = Math.max(...proposal.before.map(row => proposal.provider === 'cloudflare' && row.ttl === 1 ? 300 : row.ttl));
          const wait = previousTtl + proposal.retirement.checkpoint.timing.propagationSeconds;
          node(detail, 'p', 'Keep the old child signing material until fresh successor checks pass after ' +
            new Date(Date.parse(record.result.at) + wait * 1000).toLocaleString() + '.', 'meta');
        }
        for (const [label, rows] of [['Before', proposal.before], ['After', proposal.after]]) {
          const values = proposal.operation === 'record-set' ? rows.map(row => recordText(row) + ' (' + ttlText(row.ttl, proposal.provider) + ')') :
            rows.map(recordText);
          node(detail, 'p', label + ' · ' + (values.length ? values.join(' | ') : 'No records'), 'meta trust-fingerprint');
        }
        const impact = node(detail, 'ul', '', 'trust-paths');
        for (const path of proposal.impact) node(impact, 'li', [path.workflow, path.owner, path.vantage].filter(Boolean).join(' · '), 'trust-path');
        const pending = ['pending', 'approved'].includes(status);
        if (pending && target.dnsActions === 'approver') {
          const download = node(detail, 'button', 'Download DNS approval request', 'plain');
          download.type = 'button';
          download.addEventListener('click', () => downloadTrustRecord('dns-approval-' + proposal.id.slice(0, 12), proposal));
          const form = node(detail, 'form', '', 'trust-form');
          const signed = field(form, 'Signed DNS approval', { type: 'file' });
          signed.accept = '.json,application/json';
          perform(form, 'Submit DNS approval', async () => {
            if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
            await api(query + '&operation=approve', JSON.parse(await signed.files[0].text()));
            await render();
          });
        }
        if (target.dnsActions === 'operator' && proposal.operator === target.principal) {
          const action = (operation, label) => perform(node(detail, 'form', '', 'trust-form'), label, async () => {
            await api(query + '&operation=' + operation, {});
            await render();
          });
          if (status === 'approved' && !windows) action('execute', 'Execute approved DNS change');
          if (pending) action('cancel', 'Withdraw DNS request');
          if (['dispatching', 'uncertain'].includes(status) && !windows) action('reconcile', 'Check ' + provider + ' result');
          if (windows && ['approved', 'dispatching', 'uncertain'].includes(status)) {
            node(detail, 'p', status === 'approved' ? 'Run the approved change on the enrolled Windows server.' :
              'Use read-only inspection on the enrolled server to reconcile the change.', 'meta');
            node(detail, 'code', 'node src/trust-windows-dns-runner.mjs ' + (status === 'approved' ? 'apply' : 'inspect') +
              ' windows-dns-runner.json ' + proposal.id, 'trust-fingerprint');
            perform(node(detail, 'form', '', 'trust-form'), 'Download Windows DNS runner settings', () => {
              downloadTrustRecord('windows-dns-runner', { coordinatorOrigin: location.origin, tokenEnv: 'TRUSTSPAN_WINDOWS_DNS_TOKEN',
                verificationFile: 'verification.json', signingKeyFile: 'windows-dns-runner-key.pem', stateDirectory: 'windows-dns-action-state',
                server: proposal.windows.server });
            }, { success: '' });
          }
        }
        if (record.result) {
          node(detail, 'p', 'Provider read-back · ' + new Date(record.result.at).toLocaleString(), 'meta');
          if (record.acknowledged === false) node(detail, 'p', provider + '’s write response was unavailable.', 'meta');
          if (record.providerReceipt) node(detail, 'p', 'Route 53 submission receipt · ' + record.providerReceipt.status + ' · ' + record.providerReceipt.id, 'meta');
          const proof = node(detail, 'p', '', 'meta');
          proof.setAttribute('role', 'status');
          detail.addEventListener('toggle', async () => {
            if (!detail.open) return;
            proof.textContent = 'Checking signed client evidence…';
            try {
              const report = await api(query);
              proof.textContent = report.client === 'verified' ? 'Affected client paths verified' : 'Awaiting fresh signed client evidence';
            } catch (error) {
              proof.textContent = error.message;
            }
          });
        }
        if (target.dnsActions === 'operator' && record.result && proposal.type === 'DS' && proposal.delegation && !proposal.retirement && proposal.before.length) {
          const panel = node(detail, 'details', '', 'trust-draft');
          node(panel, 'summary', 'Retire predecessor DS records');
          if (record.retirementWindow?.operator === target.principal) {
            node(panel, 'p', 'Request approval after ' + new Date(record.retirementWindow.readyAt).toLocaleString() +
              ' and after each affected location submits a fresh successor check.', 'meta');
            perform(node(panel, 'form', '', 'trust-form'), 'Request DS retirement approval', async () => {
              await api(query + '&operation=request-retirement', {});
              await render();
            });
          }
          const form = node(panel, 'form', '', 'trust-settings-form');
          const candidateRows = proposal.before.map(row => [recordText(row), field(form, 'Retire DS ' + recordText(row), { type: 'checkbox' })]);
          const ttl = field(form, 'Prior DNSKEY TTL in seconds', { type: 'number', hint: 'Use the child zone’s prior DNSKEY TTL or a documented upper bound.' });
          const propagation = field(form, 'DNS propagation allowance in seconds', { type: 'number',
            hint: 'Use the combined propagation allowance for the parent and child providers.' });
          for (const input of [ttl, propagation]) {
            input.min = '0';
            input.max = '2147483647';
          }
          perform(form, 'Start DS retirement waiting period', async () => {
            const predecessors = candidateRows.filter(([, choice]) => choice.checked).map(([value]) => value);
            await api(query + '&operation=prepare-retirement', { predecessors, priorDnskeyTtl: ttl.valueAsNumber,
              propagationSeconds: propagation.valueAsNumber });
            await render();
          });
        }
        perform(node(detail, 'form', '', 'trust-form'), 'Download signed DNS change report', async () => {
          const { evidence } = await api(query);
          downloadTrustRecord('dns-change-' + proposal.id.slice(0, 12), evidence);
        }, { pending: 'Reading evidence…', success: '' });
      }
    }

    function writeAccess(container, source, zone) {
      const windows = source.kind === 'windows-dns';
      const route = source.kind === 'route53';
      const azure = source.kind === 'azure-dns';
      if (!target.integrations || !route && !windows && !editable) return;
      const access = view.actionAccess?.[zone.id];
      const details = node(container, 'details', '', 'trust-draft');
      node(details, 'summary', 'DNS write access · ' + (access?.active ? 'Enabled' : 'Disabled'));
      const form = node(details, 'form', '', 'trust-settings-form');
      const clientId = azure ? field(form, 'Azure DNS action application ID', { value: access?.clientId }) : null;
      const secret = route ? field(form, 'Route 53 action role', { value: access?.roleArn,
        choices: [['', 'Choose a role approved for this zone'], ...(access?.roles ?? []).map(arn => [arn, arn])] }) :
        windows ? field(form, 'Windows DNS runner key SHA-256', { value: access?.runnerSigner,
          hint: 'Use a separate signer enrolled for this target.' }) : field(form, azure ? 'Azure DNS action application secret' : 'Cloudflare DNS write token', { type: 'password',
          hint: azure ? 'Use a separate application in the same tenant with write access to this zone.' : 'Use a separate DNS Write token restricted to this zone.' });
      const credential = route ? 'roleArn' : azure ? 'application' : windows ? 'runnerSigner' : 'token';
      const configure = async value => {
        await api('dns-write-access', { source: source.id, zone: zone.id, revision: access?.revision ?? null, [credential]: value });
        await render();
      };
      perform(form, 'Save DNS write access', () => configure(azure ?
        { clientId: clientId.value.trim(), secret: secret.value.trim() } : secret.value.trim()));
      if (access?.revision) perform(node(details, 'form', '', 'trust-form'), 'Remove DNS write access', () => configure(null));
    }

    function recordList(container, zone, source) {
      const log = node(container, 'details', '', 'trust-draft');
      node(log, 'summary', 'Provider records · ' + zone.observation.recordsCount);
      const contents = node(log, 'div');
      log.addEventListener('toggle', async () => {
        if (!log.open || log.dataset.loaded) return;
        log.dataset.loaded = 'true';
        contents.replaceChildren();
        const status = node(contents, 'p', 'Loading provider records…', 'meta');
        status.setAttribute('role', 'status');
        try {
          const { records } = await api('dns-providers?zone=' + encodeURIComponent(zone.id));
          status.textContent = records.length ? '' : 'No supported records in this snapshot.';
          const list = node(contents, 'ul', '', 'trust-paths');
          for (const record of records) {
            const value = record.proxied ? 'Proxied' : record.privateRouting ? 'Private routing' : recordText(record);
            const row = node(list, 'li', '', 'trust-path');
            const ttl = record.alias ? providerName(source.kind) + ' alias' : ttlText(record.ttl, source.kind);
            node(row, 'span', [record.name, record.type, value, ttl, record.routing === 'policy' ? 'Routing policy' : null, record.managed ? 'Provider-managed' : null]
              .filter(Boolean).join(' · '), 'meta trust-fingerprint');
            if (!['azure-dns', 'windows-dns'].includes(source.kind) && target.dnsActions === 'operator' && view.actionAccess?.[zone.id]?.active && !record.proxied && !record.privateRouting && !record.alias && record.routing !== 'policy' &&
                ['A', 'AAAA', 'CAA'].includes(record.type) && !record.name.startsWith('*.') && !record.name.includes('_')) {
              const edit = node(row, 'details', '', 'trust-draft');
              node(edit, 'summary', 'Request value replacement');
              const form = node(edit, 'form', '', 'trust-settings-form');
              const replacement = field(form, 'Replacement ' + record.type + ' value', { value: record.content });
              perform(form, 'Request DNS change', async () => {
                await api('dns-action?operation=propose', { source: source.id, zone: zone.id, record: record.id,
                  value: record.type === 'CAA' ? replacement.value : replacement.value.trim() });
                await render();
              });
            }
          }
        } catch (error) {
          status.textContent = error.message;
          delete log.dataset.loaded;
        }
      });
    }

    function recordSetEditor(parent, source, zone) {
      if (target.dnsActions !== 'operator' || !view.actionAccess?.[zone.id]?.active ||
        zone.observation?.recordsComplete !== true || zone.coverage === 'stale') return;
      const panel = node(parent, 'details', '', 'trust-draft');
      node(panel, 'summary', 'Request record-set change');
      const form = node(panel, 'form', '', 'trust-settings-form');
      const name = field(form, 'Record-set DNS name', { value: zone.name });
      const azure = source.kind === 'azure-dns';
      const windows = source.kind === 'windows-dns';
      const types = windows || azure && zone.visibility === 'private' ? ['A', 'AAAA'] : ['A', 'AAAA', 'CAA'];
      const type = field(form, 'Record-set type', { choices: types.map(value => [value, value]), value: 'A' });
      const desired = field(form, windows ? 'Replacement DNS address' : 'Desired DNS values, one per line', { type: 'textarea', optional: !windows,
        hint: windows ? 'Choose a name with one static Windows DNS address.' : 'Include every value you want to keep.' });
      const remove = windows ? null : field(form, 'Remove the entire record set', { type: 'checkbox', optional: true });
      const ttl = field(form, 'Record-set TTL in seconds', { type: 'number', value: 300, optional: true,
        hint: azure || windows || source.kind === 'route53' ? 'This TTL applies to the whole set.' : 'Enter 1 for Auto TTL or a value from 60 to 86,400 seconds.' });
      ttl.min = azure || windows || source.kind === 'route53' ? '0' : '1';
      ttl.max = azure || windows || source.kind === 'route53' ? '2147483647' : '86400';
      const read = node(form, 'button', 'Load current record set', 'plain');
      read.type = 'button';
      const loaded = node(form, 'p', '', 'meta');
      loaded.setAttribute('role', 'status');
      read.addEventListener('click', async () => {
        read.disabled = true;
        const owner = name.value.trim().toLowerCase().replace(/\.$/, '');
        const family = type.value;
        try {
          const { records } = await api('dns-providers?zone=' + encodeURIComponent(zone.id));
          if (owner !== name.value.trim().toLowerCase().replace(/\.$/, '') || family !== type.value) return;
          const rows = records.filter(row => row.name === owner && row.type === family);
          if (windows && (rows.length !== 1 || rows[0].static !== true)) throw new Error('Choose a name with one static Windows DNS address.');
          if (rows.some(row => row.managed)) throw new Error('Choose a record set that the provider does not manage automatically.');
          if (rows.some(row => row.alias || row.proxied || row.privateRouting || row.routing === 'policy')) throw new Error('Use a simple unproxied DNS record set.');
          desired.value = rows.map(recordText).sort().join('\n');
          if (remove) remove.checked = false;
          if (rows.length) ttl.value = rows[0].ttl;
          loaded.textContent = rows.length + (rows.length === 1 ? ' current value loaded' : ' current values loaded');
        } catch (error) { loaded.textContent = error.message; }
        finally { read.disabled = false; }
      });
      perform(form, 'Request record-set approval', async () => {
        const values = desired.value.split(/\r?\n/).filter(value => value.trim()).map(value => type.value === 'CAA' ? value.trimStart() : value.trim());
        if (windows && values.length !== 1) throw new Error('Enter one replacement address.');
        if (remove?.checked && values.length) throw new Error('Clear the DNS values to request removal of the whole record set.');
        if (!remove?.checked && !values.length) throw new Error('Enter the desired values or select Remove the entire record set.');
        await api('dns-action?operation=propose', { operation: 'record-set', source: source.id, zone: zone.id,
          name: name.value.trim(), type: type.value, values, ttl: values.length ? ttl.valueAsNumber : null, child: null });
        await render();
      });
      const children = zone.visibility === 'private' ? [] : view.sources.flatMap(entry => entry.zones.filter(child =>
        child.visibility !== 'private' && child.name.endsWith('.' + zone.name) && child.observation?.dnssec?.status === 'active' &&
        child.coverage !== 'stale').map(child => ({ entry, child })));
      if (!children.length) return;
      const dsPanel = node(parent, 'details', '', 'trust-draft');
      node(dsPanel, 'summary', 'Publish child DNSSEC records');
      const dsForm = node(dsPanel, 'form', '', 'trust-settings-form');
      const child = field(dsForm, 'Signed child zone', { choices: [['', 'Choose a child zone'], ...children.map(({ entry, child }) => {
        const ambiguous = children.some(other => other.child !== child && other.child.name === child.name && other.entry.label === entry.label);
        return [entry.id + '|' + child.id, [child.name, entry.id !== source.id && entry.label, ambiguous && child.id].filter(Boolean).join(' · ')];
      })] });
      const dsTtl = field(dsForm, 'DNSSEC DS TTL in seconds', { type: 'number', value: 300,
        hint: 'If the parent has existing DS records, use their current TTL.' });
      dsTtl.min = ttl.min;
      dsTtl.max = ttl.max;
      const staging = node(dsForm, 'details', '', 'trust-draft');
      node(staging, 'summary', 'Changing the DNSSEC algorithm');
      const changing = field(staging, 'Add a new DNSSEC signing algorithm', { type: 'checkbox' });
      const signatures = field(staging, 'Child zone signatures published at', { type: 'datetime-local', optional: true });
      const keys = field(staging, 'New child DNSKEYs published at', { type: 'datetime-local', optional: true });
      const priorRecordTtl = field(staging, 'Prior maximum signed record TTL in seconds', { type: 'number', optional: true,
        hint: 'Use an upper bound across the signed child zone.' });
      const priorDnskeyTtl = field(staging, 'Prior DNSKEY TTL in seconds', { type: 'number', optional: true });
      const propagation = field(staging, 'Propagation allowance in seconds', { type: 'number', optional: true });
      for (const input of [priorRecordTtl, priorDnskeyTtl, propagation]) {
        input.min = '0';
        input.max = '2147483647';
      }
      perform(dsForm, 'Request DNSSEC publication approval', async () => {
        const [childSource, childId] = child.value.split('|');
        const selected = view.sources.find(entry => entry.id === childSource)?.zones.find(entry => entry.id === childId);
        if (!selected) throw new Error('Choose an enrolled child zone.');
        let algorithmTiming;
        if (changing.checked) {
          if (![signatures, keys, priorRecordTtl, priorDnskeyTtl, propagation].every(input => input.value)) {
            throw new Error('Enter both publication times and all DNS cache timing values.');
          }
          algorithmTiming = { signaturesAt: new Date(signatures.value).toISOString(), keysAt: new Date(keys.value).toISOString(),
            priorRecordTtl: priorRecordTtl.valueAsNumber, priorDnskeyTtl: priorDnskeyTtl.valueAsNumber, propagationSeconds: propagation.valueAsNumber };
        }
        await api('dns-action?operation=propose', { operation: 'record-set', source: source.id, zone: zone.id,
          name: selected.name, type: 'DS', values: null, ttl: dsTtl.valueAsNumber, child: { source: childSource, zone: childId },
          ...(algorithmTiming && { algorithmTiming }) });
        await render();
      });
    }

    function edgeInventory(container, zone) {
      const { coverage, count, custom } = zone.edgeTls;
      const details = node(container, 'details', '', 'trust-draft');
      node(details, 'summary', 'Cloudflare edge certificates · ' + words(coverage));
      if (custom?.coverage === 'unavailable') {
        const plan = custom.plan === 'free' ? 'Free' : 'Pro';
        node(details, 'p', 'Custom certificates require Business or Enterprise. This zone is on the ' + plan + ' plan.', 'meta');
      } else if (custom) {
        node(details, 'p', 'Custom certificate inventory · ' + words(custom.coverage), 'meta');
      }
      if (coverage === 'unverified' && !custom?.count) {
        node(details, 'p', 'Refresh the connection and check SSL and Certificates Read for this zone.', 'meta');
        return;
      }
      const contents = node(details, 'div');
      details.addEventListener('toggle', async () => {
        if (!details.open || details.dataset.loaded) return;
        details.dataset.loaded = 'true';
        contents.replaceChildren();
        const status = node(contents, 'p', 'Loading certificate packs…', 'meta');
        status.setAttribute('role', 'status');
        try {
          const { edgePacks, customEdgeCertificates } = await api('dns-providers?zone=' + encodeURIComponent(zone.id));
          status.textContent = count ? 'Cloudflare reports these packs. The signed client checks below show the certificate actually served.' :
            coverage === 'unverified' ? 'Managed certificate pack inventory is unverified.' : 'No managed certificate packs were returned for the zone.';
          const rows = node(contents, 'ul', '', 'trust-paths');
          for (const pack of edgePacks ?? []) {
            const row = node(rows, 'li', '', 'trust-path');
            node(row, 'strong', [pack.type, pack.status, pack.authority].filter(Boolean).map(words).join(' · '));
            node(row, 'p', pack.hosts.join(', '), 'meta');
            for (const cert of pack.certificates) node(row, 'p', [
              cert.hosts.join(', '), cert.issuer, cert.status && words(cert.status),
              cert.expiresAt && 'Expires ' + new Date(cert.expiresAt).toLocaleDateString(),
            ].filter(Boolean).join(' · '), 'meta');
          }
          for (const cert of customEdgeCertificates ?? []) {
            const row = node(rows, 'li', '', 'trust-path');
            node(row, 'strong', ['Uploaded custom certificate', cert.status && words(cert.status), cert.issuer].filter(Boolean).join(' · '));
            node(row, 'p', cert.hosts.join(', '), 'meta');
            node(row, 'p', [cert.signature, cert.priority !== null && 'Priority ' + cert.priority,
              cert.expiresAt && 'Expires ' + new Date(cert.expiresAt).toLocaleDateString()].filter(Boolean).join(' · '), 'meta');
          }
        } catch (error) {
          status.textContent = error.message;
          delete details.dataset.loaded;
        }
      });
    }

    for (const source of view.sources) {
      const block = section(parent, source.label);
      const provider = providerName(source.kind);
      const windows = source.kind === 'windows-dns';
      if (windows) {
        const collected = source.collection;
        node(block, 'p', [provider, source.windows.server, collected ?
          'Last inventory ' + new Date(collected.observedAt).toLocaleString() + ' · ' + words(collected.state) :
          'Awaiting signed inventory'].join(' · '), 'meta');
        if (target.integrations) {
          const download = node(block, 'button', 'Download Windows DNS collector configuration', 'plain');
          download.addEventListener('click', () => downloadTrustRecord('windows-dns-' + source.id, {
            source: source.id, revision: source.revision, targetSha256: view.targetSha256, ...source.windows,
            zones: (source.manual ?? []).map(({ name, scope }) => ({ name, scope })), signingKeyFile: 'windows-dns-key.pem',
            coordinator: { origin: location.origin, target: target.id, tokenEnv: 'TRUSTSPAN_WINDOWS_DNS_TOKEN' },
          }));
        }
        if (collected) perform(node(block, 'form', '', 'trust-form'), 'Download signed Windows DNS inventory', async () => {
          const { evidence } = await api('windows-dns-report?source=' + encodeURIComponent(source.id));
          downloadTrustRecord('windows-dns-inventory-' + source.id, evidence);
        }, { pending: 'Reading evidence…', success: '' });
      } else node(block, 'p', source.refreshing ? 'Refreshing ' + provider + ' inventory' : provider, 'meta');
      for (const zone of source.zones) {
        const detail = node(block, 'details', '', 'trust-draft');
        node(detail, 'summary', [zone.name, windows ? zone.scope ?? 'Default scope' : zone.visibility,
          words(zone.coverage), zone.observation?.status].filter(Boolean).join(' · '));
        if (zone.error) node(detail, 'p', zone.error, 'meta');
        if (zone.observation) {
          const provider = zone.observation;
          node(detail, 'p', 'Provider observed ' + new Date(provider.observedAt).toLocaleString() +
            ' · DNSSEC ' + (provider.dnssec?.status ?? 'unverified'), 'meta');
          if (provider.nameservers.length) node(detail, 'p', 'Provider nameservers · ' + provider.nameservers.join(', '), 'meta');
          recordList(detail, zone, source);
        }
        if (zone.edgeTls) edgeInventory(detail, zone);
        writeAccess(detail, source, zone);
        recordSetEditor(detail, source, zone);
        if (!zone.paths.length) node(detail, 'p', 'No monitored workflow DNS policy links this zone.', 'meta');
        for (const path of zone.paths) {
          const story = node(detail, 'div', '', 'trust-path');
          node(story, 'strong', [path.name, path.hostname, path.vantage, path.owner?.name].filter(Boolean).join(' · '));
          if (zone.edgeTls) node(story, 'p', path.clientTls ?
            'Signed client TLS · ' + words(path.clientTls.status) + ' · SHA-256 ' + path.clientTls.fingerprint :
            'Awaiting fresh signed client TLS evidence', 'meta trust-fingerprint');
          if (!path.resolver) node(story, 'p', 'Awaiting fresh signed resolver evidence', 'meta');
          else {
            const relationName = { address: 'Addresses', nameservers: 'Nameservers', caa: 'Apex CAA', delegation: 'DNSSEC delegation' };
            node(story, 'p', 'Signed resolver · ' + words(path.resolver.status), 'meta');
            node(story, 'p', Object.entries(path.relations).map(([key, value]) => relationName[key] + ' ' +
              (value === 'proxied' ? 'proxied' : value === 'alias' ? 'uses a provider alias' : words(value))).join(' · '), 'meta');
            if (path.resolver.effectiveCaa) {
              const audit = path.resolver.effectiveCaa;
              const selected = audit.steps.at(-1);
              node(story, 'p', ['Effective CAA', words(audit.status), selected.owner, selected.records.join(' | ')].filter(Boolean).join(' · '), 'meta');
            }
            if (path.resolver.zoneAudit?.dnskey) {
              const signers = path.resolver.zoneAudit.dnskey.signers;
              if (!signers.length) node(story, 'p', 'DNSKEY signing proof unverified', 'meta');
              else for (const { keyTag, digest } of signers) node(story, 'p', 'Verified DNSKEY signer · Key tag ' + keyTag + ' · DS digest ' + digest, 'meta');
            }
            if (path.resolver.zoneAudit?.answerSignatures) {
              const { algorithms } = path.resolver.zoneAudit.answerSignatures;
              node(story, 'p', algorithms.length ? 'Verified address record signing algorithms · ' + algorithms.join(', ') :
                'Address record signing proof unavailable', 'meta');
            }
          }
        }
      }
      if (editable || target.integrations && (source.kind === 'route53' || windows)) {
        if (!windows) perform(node(block, 'form', '', 'trust-form'), 'Refresh DNS inventory', async () => {
          await api('dns-provider-refresh', { id: source.id });
          await render();
        });
        const detail = node(block, 'details', '', 'trust-draft');
        node(detail, 'summary', 'Edit DNS provider connection');
        if (windows) windowsEditor(detail, source);
        else editor(detail, source);
        const removal = node(block, 'details', '', 'trust-draft');
        node(removal, 'summary', 'Remove DNS provider connection');
        perform(node(removal, 'form', '', 'trust-form'), 'Confirm DNS connection removal', async () => {
          await api('dns-providers', { id: source.id, revision: source.revision, configuration: null, token: '' });
          await render();
        });
      }
    }
    changeRequests(parent);
    if (target.topology && view.policies?.length && view.sources.length) {
      const block = section(parent, 'Workflow DNS zone associations');
      for (const policy of view.policies) {
        const possible = view.sources.flatMap(source => source.zones.filter(zone => zone.name === policy.zone).map(zone =>
          ({ source, zone, id: source.id + '|' + zone.id })));
        if (!possible.length && !policy.association) continue;
        const details = node(block, 'details', '', 'trust-draft');
        node(details, 'summary', policy.name + ' · ' + policy.hostname);
        const form = node(details, 'form', '', 'trust-settings-form');
        const current = policy.association ? policy.association.source + '|' + policy.association.zone : '';
        const choices = [['', 'Automatic for a single public match'], ...possible.map(({ source, zone, id }) =>
          [id, [source.label, zone.name, zone.visibility, source.kind === 'windows-dns' ? zone.scope ?? 'Default scope' : zone.id].filter(Boolean).join(' · ')])];
        if (current && !possible.some(row => row.id === current)) choices.push([current, 'Previously associated zone is unavailable']);
        const selected = field(form, 'Provider zone for ' + policy.hostname, { choices, value: current, optional: true });
        perform(form, 'Save workflow DNS zone', async () => {
          const [source, zone] = selected.value.split('|');
          await api('dns-provider-association', { workflow: policy.workflow, path: policy.path, association: source ? { source, zone } : null });
          await render();
        });
      }
    }
    if (!view.sources.length) node(parent, 'p', 'No DNS providers are enrolled for this target.');
    if (editable) {
      const detail = node(parent, 'details', '', 'trust-draft');
      node(detail, 'summary', 'Add Cloudflare DNS connection');
      detail.open = view.sources.length === 0;
      editor(detail);
      const azure = node(parent, 'details', '', 'trust-draft');
      node(azure, 'summary', 'Add Azure DNS connection');
      editor(azure, null, 'azure-dns');
    }
    if (target.integrations && view.route53Roles?.length) {
      const detail = node(parent, 'details', '', 'trust-draft');
      node(detail, 'summary', 'Add Route 53 DNS connection');
      editor(detail, null, 'route53');
    }
    if (target.integrations && view.windowsDnsSigners?.length) {
      const detail = node(parent, 'details', '', 'trust-draft');
      node(detail, 'summary', 'Add Windows DNS connection');
      windowsEditor(detail);
    }
  }

  function renderWindowsFleet(parent, view, target) {
    const deployment = section(parent, 'Find a Windows certificate');
    const search = node(deployment, 'form', '', 'trust-settings-form');
    const fingerprint = field(search, 'Certificate SHA-256 fingerprint');
    fingerprint.pattern = '[a-fA-F0-9:]{64,95}';
    const output = node(deployment, 'div');
    const names = new Map(view.services.map(service => [service.id, service]));
    const labels = { found: 'Present', absent: 'Absent', unverified: 'Unverified', match: 'Selected certificate',
      'other-certificate': 'Different certificate' };
    async function showReport(digest, offset = 0) {
      const report = await api('windows-fleet-report?fingerprint=' + encodeURIComponent(digest) + '&offset=' + offset);
      output.replaceChildren();
      node(output, 'p', report.findings.length ? 'Hosts ' + (offset + 1) + '–' + (offset + report.findings.length) + ' of ' + report.hostCount :
        'No host enrollments on this page', 'meta');
      for (const [page, label] of [[report.previous, 'Previous fleet results'], [report.next, 'Next fleet results']]) {
        if (page === null || page === undefined) continue;
        perform(node(output, 'form', '', 'trust-form'), label, () => showReport(digest, page), { pending: 'Reading fleet evidence…', success: '' });
      }
      const download = node(output, 'button', 'Download signed Windows fleet report', 'plain');
      download.type = 'button';
      download.addEventListener('click', () => downloadTrustRecord('windows-fleet-' + digest.slice(0, 12), report.evidence));
      for (const row of report.findings) {
        const details = node(output, 'details', '', 'trust-draft');
        const localMatch = row.listeners.some(item => item.local === 'match' && item.state === 'observed');
        const mismatch = row.listeners.some(item => item.configured === 'other-certificate' && item.local === 'match' && item.state === 'observed');
        node(details, 'summary', [row.host, row.owner?.name, localMatch ? 'Serves selected certificate' : words(row.coverage)].filter(Boolean).join(' · '));
        details.open = localMatch;
        if (mismatch) node(details, 'p', 'A listener is configured for a different certificate while local TLS still presents the selected one.');
        if (row.observedAt) node(details, 'p', 'Collected ' + new Date(row.observedAt).toLocaleString(), 'meta');
        for (const store of row.stores) node(details, 'p', store.name + ' store · ' + labels[store.certificate] + ' · ' + words(store.state), 'meta');
        for (const binding of row.listeners) {
          const item = node(details, 'div', '', 'trust-path');
          node(item, 'strong', [binding.site, binding.hostname || binding.ip, 'Port ' + binding.port].join(' · '));
          node(item, 'p', [binding.listener === 'ldaps' ? '' : 'Configured · ' + labels[binding.configured], 'Local TLS · ' + labels[binding.local],
            binding.enabled === false ? 'Listener disabled' : '', binding.probeAddress ? 'Probed ' + binding.probeAddress : '',
            words(binding.state)].filter(Boolean).join(' · '), 'meta');
        }
      }
    }
    perform(search, 'Find certificate in fleet', () => showReport(fingerprint.value.replaceAll(':', '').toLowerCase()),
      { pending: 'Reading fleet evidence…', success: '' });

    const directories = section(parent, 'Active Directory discovery');
    const finder = node(directories, 'form', '', 'trust-settings-form');
    const hostname = field(finder, 'Search all Windows hostnames', { optional: true,
      hint: 'Enter any part of a hostname. Leave blank to browse all enrolled scopes.' });
    hostname.maxLength = 253;
    const sourceFilter = field(finder, 'Directory scope', { choices: [['', 'All directory scopes'], ...view.sources.map(item => [item.id, item.id])] });
    sourceFilter.required = false;
    const panels = new Map();
    const searchResults = node(directories, 'div');
    const searchDirectory = async (offset = 0) => {
      const params = new URLSearchParams({ search: hostname.value.trim().toLowerCase(), source: sourceFilter.value, offset: String(offset) });
      const page = await api('windows-fleet-search?' + params);
      if (!searchResults.isConnected) return;
      searchResults.replaceChildren();
      const resultCount = page.results.length;
      node(searchResults, 'p', resultCount ? 'Showing hosts ' + (offset + 1) + '–' + (offset + resultCount) : 'No hosts match the search.', 'meta');
      for (const item of page.results) {
        const row = node(searchResults, 'div', '', 'trust-path');
        const choose = node(row, 'button', item.host, 'plain');
        choose.type = 'button';
        choose.addEventListener('click', () => panels.get(item.source)?.(item.host));
        node(row, 'p', [item.source, words(item.state), item.enrolled.length ? 'Enrolled' : ''].filter(Boolean).join(' · '), 'meta');
      }
      const controls = node(searchResults, 'div', '', 'trust-heading');
      const go = (name, position) => {
        const form = node(controls, 'form', '', 'trust-form');
        perform(form, name, () => searchDirectory(position), { pending: 'Searching…', success: '' });
      };
      if (offset) go('Previous search results', offset - 25);
      if (page.next !== null) go('Next search results', page.next);
    };
    if (view.sources.some(source => (source.hostCount ?? source.hosts?.length) > 0)) {
      perform(finder, 'Search Windows hosts', () => searchDirectory(), { pending: 'Searching…', success: '' });
    } else finder.hidden = true;
    const services = [['', 'Choose a service'], ...view.services.map(row => [row.id, row.name + (row.owner ? ' · ' + row.owner.name : '')])];
    const keys = [['', 'Choose an enrolled signing key'], ...(view.keys ?? []).map(key => [key, key])];
    const collector = (source, tokenEnv = 'TRUSTSPAN_COLLECTOR_TOKEN') => ({ ...source, signingKeyFile: 'observer.pem',
      targetSha256: view.targetSha256, coordinator: { origin: window.location.origin, target: target.id, tokenEnv } });
    function directoryEditor(container, source) {
      const form = node(container, 'form', '', 'trust-settings-form');
      const id = field(form, 'Directory scope ID', { value: source?.id });
      id.pattern = '[a-z][a-z0-9-]{0,62}';
      id.readOnly = Boolean(source);
      const domain = field(form, 'Active Directory DNS domain', { value: source?.domain });
      const searchBase = field(form, 'Directory search base', { value: source?.searchBase, hint: 'For example OU=Web,DC=corp,DC=example.' });
      const signer = field(form, 'Directory signing key', { choices: keys, value: source?.signer });
      const age = field(form, 'Maximum directory evidence age in hours', { type: 'number', value: (source?.maxAgeSeconds ?? 86400) / 3600 });
      age.min = '1';
      age.max = '168';
      const save = async configuration => {
        await api('windows-fleet', { id: id.value.trim(), revision: source?.revision ?? null, configuration });
        await render();
      };
      perform(form, 'Save Windows directory scope', () => save({ domain: domain.value.trim().toLowerCase(), searchBase: searchBase.value.trim(),
        signer: signer.value, maxAgeSeconds: age.valueAsNumber * 3600 }));
      if (source) perform(node(container, 'form', '', 'trust-form'), 'Remove directory scope', () => save(null));
    }

    for (const source of view.sources) {
      const panel = node(directories, 'details', '', 'trust-draft');
      node(panel, 'summary', [source.id, source.domain, words(source.state)].join(' · '));
      node(panel, 'p', source.searchBase, 'meta');
      const hostCount = source.hostCount ?? source.hosts?.length ?? 0;
      node(panel, 'p', source.observedAt ? hostCount + ' computer accounts · ' + new Date(source.observedAt).toLocaleString() :
        'Awaiting signed directory collection', 'meta');
      if (target.integrations) {
        const config = node(panel, 'details', '', 'trust-draft');
        node(config, 'summary', 'Directory collector configuration');
        node(config, 'pre', JSON.stringify(collector({ source: source.id, revision: source.revision, domain: source.domain,
          searchBase: source.searchBase }), null, 2), 'trust-collector-config');
        const edit = node(panel, 'details', '', 'trust-draft');
        node(edit, 'summary', 'Edit Windows directory scope');
        directoryEditor(edit, source);
      }
      if (!hostCount) continue;
      const review = node(panel, 'details', '', 'trust-draft');
      node(review, 'summary', 'Review discovered hosts');
      const filter = field(review, 'Filter Windows hostnames', { optional: true });
      const entries = node(review, 'div');
      const pages = node(review, 'div', '', 'trust-heading');
      const previous = node(pages, 'button', 'Previous hosts', 'plain');
      const pagination = node(pages, 'span', '', 'meta');
      pagination.setAttribute('role', 'status');
      const next = node(pages, 'button', 'Next hosts', 'plain');
      previous.type = next.type = 'button';
      previous.disabled = next.disabled = true;
      const canEnroll = target.topology && ['current', 'partial'].includes(source.state);
      const form = canEnroll ? node(review, 'form', '', 'trust-form') : null;
      const count = canEnroll ? node(form, 'p', '0 hosts selected', 'meta') : null;
      count?.setAttribute('role', 'status');
      const selected = new Map();
      let offset = 0;
      let nextOffset = null;
      let requestId = 0;
      async function showHosts() {
        const current = ++requestId;
        const search = filter.value.trim().toLowerCase();
        pagination.textContent = 'Loading hosts…';
        previous.disabled = next.disabled = true;
        try {
          const page = await api('windows-fleet-search?' + new URLSearchParams({ search, source: source.id, offset: String(offset) }));
          if (current !== requestId || !entries.isConnected) return;
          entries.replaceChildren();
          pagination.textContent = page.results.length ? (offset + 1) + '–' + (offset + page.results.length) : 'No matches';
          previous.disabled = offset === 0;
          nextOffset = page.next;
          next.disabled = nextOffset === null;
          for (const row of page.results) paintHost(row);
        } catch (error) {
          if (current !== requestId || !entries.isConnected) return;
          entries.replaceChildren();
          pagination.textContent = error.message;
        }
      }
      function paintHost(row) {
        const card = node(entries, 'details', '', 'trust-draft');
        node(card, 'summary', row.host + (row.enrolled.length ? ' · Enrolled' : ''));
        for (const candidate of row.candidates) node(card, 'p', (names.get(candidate.service)?.name ?? candidate.service) +
          ' · ' + candidate.basis.join(', '), 'meta');
        if (!canEnroll || row.enrolled.length || !['current', 'partial'].includes(row.state)) return;
        const prior = selected.get(row.host);
        const service = field(card, 'Service for ' + row.host, { choices: services,
          value: prior?.service ?? (row.candidates.length === 1 ? row.candidates[0].service : '') });
        const key = field(card, 'Signing key for ' + row.host, { choices: keys, value: prior?.signer });
        const choose = node(card, 'button', prior ? 'Remove from enrollment' : 'Select host for enrollment', 'plain');
        choose.type = 'button';
        const message = node(card, 'p', '', 'meta');
        message.setAttribute('role', 'status');
        const sync = () => {
          choose.textContent = selected.has(row.host) ? 'Remove from enrollment' : 'Select host for enrollment';
          count.textContent = selected.size + ' hosts selected';
        };
        choose.addEventListener('click', () => {
          message.textContent = '';
          if (selected.has(row.host)) selected.delete(row.host);
          else if (!service.value || !key.value) { message.textContent = 'Select a service and signing key.'; return; }
          else if (selected.size >= 50) { message.textContent = 'Enroll up to 50 hosts at a time.'; return; }
          else selected.set(row.host, { host: row.host, service: service.value, signer: key.value, maxAgeSeconds: source.maxAgeSeconds });
          sync();
        });
        for (const control of [service, key]) control.addEventListener('change', () => { selected.delete(row.host); sync(); });
      }
      let filterTimer;
      filter.addEventListener('input', () => {
        offset = 0;
        requestId++;
        clearTimeout(filterTimer);
        filterTimer = setTimeout(showHosts, 180);
      });
      previous.addEventListener('click', () => { offset -= 25; void showHosts(); });
      next.addEventListener('click', () => { if (nextOffset !== null) { offset = nextOffset; void showHosts(); } });
      review.addEventListener('toggle', () => { if (review.open) void showHosts(); });
      panels.set(source.id, host => {
        panel.open = true;
        filter.value = host;
        offset = 0;
        if (review.open) void showHosts();
        else review.open = true;
        filter.focus();
      });
      if (form) perform(form, 'Enroll selected Windows hosts', async () => {
        if (!selected.size) throw new Error('Select at least one host.');
        await api('windows-fleet-enroll', { source: source.id, revision: source.revision, observedAt: source.observedAt,
          topologyRevision: view.revision, hosts: [...selected.values()] });
        await render();
      });
    }
    if (!view.sources.length) node(directories, 'p', 'No Active Directory scopes enrolled.', 'meta');
    if (target.integrations) {
      const configure = node(directories, 'details', '', 'trust-draft');
      node(configure, 'summary', 'Add Windows directory scope');
      directoryEditor(configure);
    }

    if (!view.enrolled.length) return;
    const enrolled = section(parent, 'Enrolled Windows hosts');
    for (const row of view.enrolled) {
      const service = names.get(row.service);
      const details = node(enrolled, 'details', '', 'trust-draft');
      node(details, 'summary', [row.host, service?.name ?? row.service, service?.owner?.name].filter(Boolean).join(' · '));
      node(details, 'p', row.observedAt ? 'Last collected ' + new Date(row.observedAt).toLocaleString() : 'Awaiting signed collection', 'meta');
      if (row.iis) node(details, 'p', 'IIS coverage · ' + words(row.iis.state) + ' · ' + row.iis.count + ' bindings', 'meta');
      if (row.winrm) node(details, 'p', 'WinRM HTTPS coverage · ' + words(row.winrm.state) + ' · ' + row.winrm.count + ' listeners', 'meta');
      if (row.ldaps) node(details, 'p', 'AD DS TLS coverage · ' + words(row.ldaps.state), 'meta');
      const config = node(details, 'details', '', 'trust-draft');
      node(config, 'summary', 'Host collector configuration');
      node(config, 'p', 'On a domain controller, add -ProbeAdDs when running the Windows store collector for LDAPS, Global Catalog, and NTDS Personal store evidence.', 'meta');
      node(config, 'pre', JSON.stringify(collector({ enrollment: row.id, revision: row.revision },
        row.signer ? 'TRUSTSPAN_COLLECTOR_TOKEN' : 'TRUSTSPAN_OPERATOR_TOKEN'), null, 2), 'trust-collector-config');
      if (!target.topology) continue;
      const form = node(details, 'form', '', 'trust-settings-form');
      const host = field(form, 'Windows host name', { value: row.host });
      const serviceField = field(form, 'Windows host service', { choices: services, value: row.service });
      const signer = field(form, 'Pinned host signing key', { choices: keys, value: row.signer, optional: !row.signer });
      perform(form, 'Save Windows host correction', async () => {
        await api('topology', { revision: view.revision, kind: 'windows-store', id: row.id, value: {
          host: host.value.trim(), service: serviceField.value, signer: signer.value || null, maxAgeSeconds: row.maxAgeSeconds,
        } });
        await render();
      });
    }
  }

  function renderIisDeployments(parent, view, target) {
    const history = section(parent, 'Windows certificate changes');
    const statuses = { pending: 'Awaiting approval', approved: 'Approved', queued: 'Ready for Windows runner',
      dispatching: 'Claimed by Windows runner', uncertain: 'IIS result unconfirmed', held: 'Held before write',
      configured: 'IIS binding confirmed', drifted: 'IIS binding changed after confirmation', cancelled: 'Withdrawn' };
    if (!view.deployments.length) node(history, 'p', 'No Windows certificate changes recorded.', 'meta');
    for (const record of view.deployments) {
      const { proposal } = record;
      const { host, binding } = proposal;
      const listener = ({ ldaps: 'AD DS', winrm: 'WinRM' })[binding.listener] ?? 'IIS';
      const panel = node(history, 'details', '', 'trust-draft');
      const directoryStatus = binding.listener === 'ldaps' && ({ configured: 'NTDS store confirmed', drifted: 'NTDS store changed after confirmation' })[record.status];
      node(panel, 'summary', [binding.hostname, proposal.action === 'deploy' ? 'Deployment' : 'Rollback',
        directoryStatus || statuses[record.status].replace('IIS', listener)].join(' · '));
      node(panel, 'p', proposal.reason);
      const ports = binding.listener === 'ldaps' ? [...new Set(proposal.impact.map(item => item.endpoint.port))].sort((a, b) => a - b) : [binding.port];
      node(panel, 'p', [host.hostname, binding.site, (ports.length === 1 ? 'Port ' : 'Ports ') + ports.join(', ')].join(' · '), 'meta');
      node(panel, 'p', 'Before · ' + proposal.before, 'meta trust-fingerprint');
      node(panel, 'p', 'After · ' + proposal.after, 'meta trust-fingerprint');
      node(panel, 'p', 'Requested by ' + proposal.operator + (record.approval ? ' · Approved by ' + record.approval.actor : ''), 'meta');
      const impact = node(panel, 'ul', '', 'trust-paths');
      for (const item of proposal.impact) node(impact, 'li', [item.workflow, item.owner, item.vantage].filter(Boolean).join(' · '), 'trust-path');
      const query = 'iis-deployment?id=' + encodeURIComponent(proposal.id);
      if (record.readback) {
        const state = record.readback;
        node(panel, 'p', ['Machine store · ' + (state.installed ? 'Approved leaf installed' : 'Approved leaf unverified'),
          (binding.listener === 'ldaps' ? 'NTDS Personal store' : listener + ' binding') +
          ' · ' + (state.configured ? 'Approved leaf configured' : 'Approved leaf unverified'),
          'Local TLS · ' + (state.local === 'verified' ? 'Approved leaf served' : 'Approved leaf unverified')].join(' · '), 'meta');
        if (state.servedFingerprint && state.local !== 'verified') node(panel, 'p', 'Observed local TLS fingerprint · ' +
          state.servedFingerprint, 'meta trust-fingerprint');
        if (state.observedAt) node(panel, 'p', 'Host read-back · ' + new Date(state.observedAt).toLocaleString(), 'meta');
      }
      if (record.status === 'configured') {
        const proof = node(panel, 'p', '', 'meta');
        proof.setAttribute('role', 'status');
        panel.addEventListener('toggle', async () => {
          if (!panel.open) return;
          proof.textContent = 'Checking signed client evidence…';
          try {
            const result = await api(query);
            proof.textContent = result.client === 'verified' ? 'Affected client workflows verified' : 'Awaiting fresh signed client evidence';
          } catch (error) {
            proof.textContent = error.message;
          }
        });
      }
      const pending = ['pending', 'approved'].includes(record.status);
      if (pending && target.issuerActions === 'approver') {
        const download = node(panel, 'button', 'Download ' + listener + ' approval request', 'plain');
        download.type = 'button';
        download.addEventListener('click', () => downloadTrustRecord('iis-approval-' + proposal.id.slice(0, 12), proposal));
        const form = node(panel, 'form', '', 'trust-form');
        const signed = field(form, 'Signed ' + listener + ' approval', { type: 'file' });
        signed.accept = '.json,application/json';
        perform(form, 'Submit ' + listener + ' approval', async () => {
          if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
          await api(query + '&operation=approve', JSON.parse(await signed.files[0].text()));
          await render();
        });
      }
      if (target.issuerActions === 'operator') {
        if (proposal.operator === target.principal) {
          const control = (operation, label) => perform(node(panel, 'form', '', 'trust-form'), label, async () => {
            await api(query + '&operation=' + operation, {});
            await render();
          });
          if (record.status === 'approved') control('queue', 'Queue approved ' + listener + ' change');
          if (pending || record.status === 'queued') control('cancel', 'Withdraw ' + listener + ' request');
        }
        if (['queued', 'dispatching', 'uncertain', 'configured'].includes(record.status)) {
          const runner = node(panel, 'details', '', 'trust-draft');
          node(runner, 'summary', 'Windows ' + listener + ' runner configuration');
          const operation = record.status === 'queued' ? 'apply' : 'inspect';
          node(runner, 'p', 'Run on ' + host.hostname + ' with the pinned host signing key.', 'meta');
          node(runner, 'pre', JSON.stringify({ coordinatorOrigin: window.location.origin, tokenEnv: 'TRUSTSPAN_COLLECTOR_TOKEN',
            verificationFile: 'verification.json', signingKeyFile: 'observer.pem', stateDirectory: 'iis-deployment-state', hostname: host.hostname },
          null, 2), 'trust-collector-config');
          node(runner, 'pre', 'node src/trust-iis-runner.mjs ' + operation + ' runner.json ' + proposal.id, 'trust-collector-config');
        }
        if (record.status === 'configured' && proposal.action === 'deploy') {
          const rollback = node(panel, 'details', '', 'trust-draft');
          node(rollback, 'summary', 'Request ' + listener + ' rollback');
          const form = node(rollback, 'form', '', 'trust-settings-form');
          const reason = field(form, listener + ' rollback reason', { type: 'textarea' });
          perform(form, 'Request rollback approval', async () => {
            await api('iis-deployment?operation=propose', { host: host.id, binding: proposal.bindingId, issuance: proposal.issuanceId,
              rollbackOf: proposal.id, reason: reason.value });
            await render();
          });
        }
      }
      perform(node(panel, 'form', '', 'trust-form'), 'Download signed ' + listener + ' deployment report', async () => {
        const { evidence } = await api(query);
        downloadTrustRecord('iis-deployment-' + proposal.id.slice(0, 12), evidence);
      }, { pending: 'Reading evidence…', success: '' });
    }
    if (target.issuerActions !== 'operator') return;
    const create = section(parent, 'Deploy an issued AD CS replacement');
    const hosts = view.hosts.filter(host => ['current', 'partial'].includes(host.coverage) && host.bindings.length);
    if (!hosts.length || !view.renewals.length) {
      node(create, 'p', 'Collect signed Windows listener evidence and complete an approved AD CS renewal to start a deployment.', 'meta');
      return;
    }
    const form = node(create, 'form', '', 'trust-settings-form');
    const selectedHost = field(form, 'Windows deployment host', { choices: [['', 'Choose a host'], ...hosts.map(row => [row.id, row.host])] });
    const selectedBinding = field(form, 'Windows TLS listener', { choices: [['', 'Choose a listener']] });
    const selectedRenewal = field(form, 'Issued AD CS replacement', { choices: [['', 'Choose a replacement']] });
    const reason = field(form, 'Windows deployment reason', { type: 'textarea' });
    let listeners = [];
    function replaceChoices(select, placeholder, rows) {
      select.replaceChildren();
      node(select, 'option', placeholder).value = '';
      for (const [id, label] of rows) node(select, 'option', label).value = id;
    }
    function refreshRenewals() {
      const binding = listeners.find(row => row.id === selectedBinding.value);
      request.textContent = 'Request ' + (({ ldaps: 'AD DS', winrm: 'WinRM' })[binding?.listener] ?? 'IIS') + ' deployment approval';
      const renewals = binding && binding.configured === binding.local ? view.renewals.filter(row =>
        row.before === binding.configured && row.dns.includes(binding.hostname)) : [];
      replaceChoices(selectedRenewal, 'Choose a replacement', renewals.map(row => [row.id, row.name + ' · ' + row.after.slice(0, 12)]));
    }
    selectedHost.addEventListener('change', () => {
      listeners = hosts.find(row => row.id === selectedHost.value)?.bindings ?? [];
      replaceChoices(selectedBinding, 'Choose a listener', listeners.map(row => [row.id, [row.site, row.hostname, row.port].join(' · ')]));
      refreshRenewals();
    });
    selectedBinding.addEventListener('change', refreshRenewals);
    const request = perform(form, 'Request deployment approval', async () => {
      await api('iis-deployment?operation=propose', { host: selectedHost.value, binding: selectedBinding.value,
        issuance: selectedRenewal.value, rollbackOf: null, reason: reason.value });
      await render();
    });
  }

  async function render({ openRenewal } = {}) {
    const current = ++generation;
    const selected = targets.find(target => target.id === select.value);
    root.replaceChildren();
    status.textContent = '';
    menu.replaceChildren();
    if (!selected) return;
    const previous = menu.dataset.view || 'topology';
    const options = [['topology', 'Service and certificate map'], ['graph', 'Directed trust graph'], ['impact', 'Workflow impact'],
      ['issuers', 'Issuer lifecycle'], ['managed-keys', 'Managed keys'], ['dns-providers', 'DNS providers'], ['windows-fleet', 'Windows fleet'],
      ['iis-deployments', 'Windows certificate deployment'],
      ['cbom', 'Cryptographic inventory'], ['transitions', 'Cryptographic transitions'], ['risk-advisories', 'Risk recommendations']];
    if (selected.integrations) options.push(['integrations', 'Integrations']);
    if (selected.access) options.push(['access', 'Access controls']);
    for (const [id, label] of options) node(menu, 'option', label).value = id;
    menu.value = options.some(([id]) => id === previous) ? previous : options[0][0];
    menu.dataset.view = menu.value;
    status.textContent = 'Loading…';
    try {
      const data = await api(menu.value === 'windows-fleet' ? 'windows-fleet?summary=1' : menu.value);
      if (current !== generation) return;
      if (menu.value === 'integrations') renderIntegrations(root, data);
      else if (menu.value === 'access') renderAccess(root, data);
      else if (menu.value === 'issuers') renderIssuers(root, data, selected,
        openRenewal?.target === selected.id ? openRenewal.lineage : undefined);
      else if (menu.value === 'managed-keys') renderManagedKeys(root, data, selected);
      else if (menu.value === 'dns-providers') renderDnsProviders(root, data, selected);
      else if (menu.value === 'windows-fleet') renderWindowsFleet(root, data, selected);
      else if (menu.value === 'iis-deployments') renderIisDeployments(root, data, selected);
      else if (menu.value === 'impact') renderImpact(root, data, current);
      else if (menu.value === 'graph') renderGraph(root, data, selected, current);
      else if (menu.value === 'cbom') renderCbom(root, data);
      else if (menu.value === 'transitions') renderTransitions(root, data, current);
      else if (menu.value === 'risk-advisories') renderRiskAdvisories(root, data, current);
      else renderTopology(root, data, selected);
      status.textContent = '';
    } catch (error) {
      if (current === generation) status.textContent = error.message;
    }
  }

  select.addEventListener('change', () => void render());
  menu.addEventListener('change', () => {
    menu.dataset.view = menu.value;
    void render();
  });
  return {
    update(sessionTargets) {
      const previous = select.value;
      targets = sessionTargets;
      select.replaceChildren();
      for (const target of targets) node(select, 'option', target.id).value = target.id;
      if (targets.some(item => item.id === previous)) select.value = previous;
    },
    render,
    clear() {
      generation++;
      targets = [];
      select.replaceChildren();
      root.replaceChildren();
      status.textContent = '';
    },
  };
}
