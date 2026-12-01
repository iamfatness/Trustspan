import { demoState, setProgress } from './workspace-data.mjs';

const keyPin = 'MCowBQYDK2VwAyEApZBdM53CMuVDstENHKA8akU0V3jbS5rmC7OP+i5T2ts=';
const scenario = 'synthetic-checkout-recovery';
const decoder = new TextDecoder();
const bytes = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));

async function verifyFixture() {
  const response = await fetch('/demo/checkout-evidence.json');
  if (!response.ok) throw new Error('Evidence unavailable');
  const report = await response.json();
  if (report.schemaVersion !== 1 || report.scenario !== scenario || report.data !== 'synthetic' ||
      report.algorithm !== 'Ed25519' || report.publicKeySpkiBase64 !== keyPin || report.observations.length !== 5) {
    throw new Error('Unexpected demo evidence');
  }
  const key = await crypto.subtle.importKey('spki', bytes(keyPin), 'Ed25519', false, ['verify']);
  const [failure, dnsBefore, east, dnsAfter, west] = await Promise.all(report.observations.map(async observation => {
    const payload = bytes(observation.payload);
    if (!await crypto.subtle.verify('Ed25519', key, bytes(observation.signature), payload)) {
      throw new Error('Invalid evidence signature');
    }
    const result = JSON.parse(decoder.decode(payload));
    if (result.incident !== scenario || !Number.isFinite(Date.parse(result.observedAt))) {
      throw new Error('Unexpected incident observation');
    }
    return result;
  }));
  const recoveredAt = result => Date.parse(result.observedAt);
  if (failure.kind !== 'checkout' || failure.location !== 'east' || failure.trust !== 'rejected' || failure.operation !== 'blocked' ||
      failure.credential !== 'revoked-checkout' || east.location !== 'east' || west.location !== 'west' ||
      east.replacedAt !== west.replacedAt || ![east, west].every(result => result.kind === 'checkout' &&
        recoveredAt(failure) < Date.parse(result.replacedAt) && Date.parse(result.replacedAt) < recoveredAt(result) &&
        result.credential === 'approved-replacement' && result.trust === 'accepted' &&
        result.operation === 'payment-authorized' && result.retiredCredential === 'rejected')) {
    throw new Error('Evidence does not prove checkout recovery');
  }
  if (![dnsBefore, dnsAfter].every(row => row.kind === 'dns' && row.location === 'west' &&
      row.hostname === 'checkout.example' && row.recordType === 'A' && row.expectedAddress === '203.0.113.42') ||
      dnsBefore.observedAddress !== '198.51.100.18' || dnsAfter.observedAddress !== dnsAfter.expectedAddress ||
      west.resolvedAddress !== dnsAfter.observedAddress ||
      !(recoveredAt(failure) < recoveredAt(dnsBefore) && recoveredAt(dnsBefore) < Date.parse(dnsAfter.changeAt) &&
        Date.parse(dnsAfter.changeAt) < recoveredAt(dnsAfter) && recoveredAt(dnsAfter) < recoveredAt(west))) {
    throw new Error('Evidence does not prove DNS recovery');
  }
  return { dnsBefore, dnsAfter };
}

const element = id => document.getElementById(id);
const action = element('demo-action');
const check = element('check-recovery');
const reset = element('reset-demo');
const message = element('demo-message');
const steps = [
  { action: 'Apply approved replacement', next: 'Apply the approved replacement in the simulation, then verify checkout from East.',
    blocked: 'Apply the replacement and collect fresh checkout and DNS evidence.' },
  { action: 'Run East checkout check', next: 'Check whether East can authorize payment with the replacement.',
    blocked: 'East and West still need fresh checkout results. West DNS is mismatched.' },
  { action: 'Apply approved DNS correction', next: 'East recovered. West DNS still sends checkout to the retired endpoint.',
    blocked: 'West still resolves checkout to the retired endpoint.' },
  { action: 'Run West DNS check', next: 'Check whether the West resolver now returns the intended address.',
    blocked: 'West needs a fresh DNS result and a passing checkout check.' },
  { action: 'Run West checkout check', next: 'West DNS matches. Prove that a customer can authorize payment using that address.',
    blocked: 'West still needs a passing checkout check. A correct DNS answer does not verify payment.' },
  { action: '', next: 'Share the signed fixture report or reset the demo to replay the incident.' },
];
const savedStep = demoState().checkout;
let step = Number.isInteger(savedStep) && savedStep >= 0 && savedStep < steps.length ? savedStep : 0;

function status(id, text, tone) {
  const target = element(id);
  target.textContent = text;
  target.dataset.tone = tone;
}

try {
  const { dnsBefore, dnsAfter } = await verifyFixture();
  function render(feedback) {
    const eastVerified = step >= 2;
    const dnsVerified = step >= 4;
    const recovered = step === 5;
    const count = Number(eastVerified) + Number(dnsVerified) + Number(recovered);
    status('incident-state', recovered ? 'Recovery verified' : step ? 'Verification pending' : 'Trust broken',
      recovered ? 'verified' : step ? 'pending' : 'blocked');
    status('progress', count + ' of 3 verified', recovered ? 'verified' : 'pending');
    element('impact').textContent = recovered ? 'Customers can authorize payment at both locations.' :
      eastVerified ? 'East can authorize payments. West checkout is still unverified.' : 'Customers cannot authorize payment.';
    element('next-action').textContent = steps[step].next;

    status('east-state', eastVerified ? 'Verified' : step ? 'Pending' : 'Failed', eastVerified ? 'verified' : step ? 'pending' : 'blocked');
    status('dns-state', dnsVerified ? 'Verified' : step >= 3 ? 'Pending' : 'Mismatch',
      dnsVerified ? 'verified' : step >= 3 ? 'pending' : 'blocked');
    status('west-state', recovered ? 'Verified' : 'Missing', recovered ? 'verified' : 'pending');
    const passed = 'Replacement accepted, payment authorized, revoked credential rejected.';
    element('east-detail').textContent = eastVerified ? passed : step ? 'Waiting for a post-change checkout result.' : 'Payment authorization failed.';
    const dns = dnsVerified ? dnsAfter : dnsBefore;
    const answer = dns.recordType + ' record for ' + dns.hostname + ' returned ' + dns.observedAddress;
    element('dns-detail').textContent = dnsVerified ? answer + ' matches the intended address.' :
      (step >= 3 ? 'Last signed answer ' : 'Signed answer ') + answer + '. Expected ' + dns.expectedAddress + '.';
    element('west-detail').textContent = recovered ? passed :
      dnsVerified ? 'Waiting for a payment check at the verified DNS address.' : 'Waiting for West DNS and a fresh signed payment result.';
    action.hidden = recovered;
    if (!recovered) action.textContent = steps[step].action;
    element('demo-report').hidden = !recovered;
    message.textContent = feedback;
  }

  for (const control of [action, check, reset]) control.disabled = false;
  render(step ? 'Resumed your checkout walkthrough.' : 'Check recovery to see why the incident is still open.');
  action.addEventListener('click', () => {
    step++;
    setProgress('checkout', step);
    render([
      '',
      'Replacement applied in the simulation. Checkout still needs fresh evidence.',
      'East passed. West remains blocked by a DNS mismatch.',
      'DNS correction applied in the simulation. The last signed answer still shows the retired endpoint.',
      'West DNS now matches. Payment authorization still needs verification.',
      'Recovery verified. West resolved the correct address and both locations authorized payment with the replacement.',
    ][step]);
    if (step === 5) check.focus();
  });
  check.addEventListener('click', () => {
    message.textContent = step === 5 ? 'Recovery verified. The DNS and checkout checks all passed.' :
      'Recovery blocked. ' + steps[step].blocked;
  });
  reset.addEventListener('click', () => {
    step = 0;
    setProgress('checkout', 0);
    render('Demo reset. Checkout is blocked again.');
    action.focus();
  });
} catch {
  message.textContent = 'The signed demo evidence could not be verified. Reload the page in a current browser to try again.';
}
