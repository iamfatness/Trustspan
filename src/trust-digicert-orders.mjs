import assert from 'node:assert/strict';
import { isIP } from 'node:net';
import { requireShape, sha256 } from './release-state.mjs';
import { digiCertRequest, digiId } from './trust-issuers.mjs';
import { digiMarker, readDigiOrder } from './trust-digicert-actions.mjs';

export const initialDigiKind = 'digicert-initial';
const product = 'ssl_plus';
const pending = ['needs_approval', 'pending', 'pending_validation', 'pending_issuance'];
const rejected = ['rejected', 'canceled', 'cancelled'];

export function digiInitialPolicy(policy) {
  requireShape(policy, ['domainId', 'organizationId', 'hostname', 'validityDays', 'budgetReference']);
  assert.match(policy.domainId, digiId);
  assert.match(policy.organizationId, digiId);
  assert.match(policy.hostname, /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/);
  assert.ok(!isIP(policy.hostname));
  assert.ok(Number.isSafeInteger(policy.validityDays) && policy.validityDays >= 30 && policy.validityDays <= 199);
  assert.match(policy.budgetReference, /^[a-zA-Z0-9][a-zA-Z0-9._/-]{3,79}$/, 'Enter the approved purchase reference');
  return policy;
}

export async function checkDigiInitialEnrollment(provider, token, policy, fetcher) {
  const domain = await digiCertRequest(provider, token, '/domain/' + policy.domainId + '?include_validation=true', fetcher);
  assert.ok(String(domain.id) === policy.domainId && domain.name === policy.hostname && domain.is_active === true &&
    String(domain.organization?.id) === policy.organizationId && String(domain.container?.id) === provider.scope &&
    domain.container?.is_active === true, 'The exact CertCentral domain, organization or division is outside scope');
  assert.ok(domain.validations?.some(item => item.type === 'ov' && item.status === 'active'),
    'CertCentral must report active OV validation for the exact domain');
  const organization = await digiCertRequest(provider, token, '/organization/' + policy.organizationId + '/validation', fetcher);
  assert.ok(organization.validations?.some(item => item.type === 'ov' && item.status === 'active' && Date.parse(item.validated_until) > Date.now()),
    'CertCentral must report active OV validation for the organization');
}

export async function sendDigiInitial(provider, token, proposal, csr, fetcher) {
  const policy = proposal.digiInitial;
  const response = await digiCertRequest(provider, token, '/order/certificate/' + product, fetcher, {
    body: { certificate: { common_name: policy.hostname, csr: csr.replace(/[\r\n]+/g, ''),
      signature_hash: 'sha256', cert_validity: { days: policy.validityDays } },
    organization: { id: Number(policy.organizationId) }, container: { id: Number(proposal.division) },
    order_validity: { years: 1 }, payment_method: 'balance', skip_approval: false,
    alternative_order_id: proposal.id, comments: digiMarker(proposal) },
  });
  const orderId = String(response?.id ?? '');
  assert.match(orderId, digiId, 'CertCentral did not return an order identity');
  return orderId;
}

export function assertInitialOrderScope(order, proposal) {
  assert.equal(order.reference, proposal.id, 'CertCentral alternative order ID changed');
  assert.equal(order.organization, proposal.digiInitial.organizationId);
  assert.equal(order.division, proposal.division);
  assert.equal(order.product, product);
  assert.equal(order.hostname, proposal.digiInitial.hostname);
  assert.equal(order.isRenewal, false);
  assert.ok(order.orderYears === 1 || (order.status !== 'issued' && order.orderYears === null), 'Unexpected CertCentral order term');
  assert.ok(order.paymentMethod === 'balance' || order.status !== 'issued' && order.paymentMethod === null);
  assert.match(order.id, digiId);
  assert.ok(Number.isFinite(Date.parse(order.createdAt)));
  assert.ok([...pending, ...rejected, 'issued'].includes(order.status), 'Check this CertCentral order status manually');
  if (order.status === 'issued') {
    assert.match(order.certificateId, digiId);
    assert.match(order.leafSha256, sha256);
  }
}

export async function readDigiInitial(provider, token, proposal, sentOrder, fetcher) {
  const lookup = await digiCertRequest(provider, token, '/order/alternate/' + proposal.id + '?limit=2', fetcher);
  assert.ok(Array.isArray(lookup.orders) && Number(lookup.page?.total) === lookup.orders.length && lookup.orders.length <= 1,
    'CertCentral must return exactly one order for reconciliation');
  if (!lookup.orders.length) return null;
  const orderId = String(lookup.orders[0].order_id);
  assert.match(orderId, digiId);
  if (sentOrder) assert.equal(orderId, sentOrder, 'The recovered order differs from the signing response');
  const order = await readDigiOrder(provider, token, orderId, fetcher);
  const requestedNames = new Set([order.certificate?.common_name, ...(order.certificate?.dns_names ?? [])].map(name => String(name).toLowerCase()));
  assert.deepEqual([...requestedNames], [proposal.digiInitial.hostname], 'The CertCentral order hostname changed');
  const record = { id: orderId, reference: order.alternative_order_id, hostname: order.certificate.common_name.toLowerCase(),
    division: String(order.container.id), organization: String(order.organization?.id), product: order.product.name_id,
    isRenewal: order.is_renewal, orderYears: order.order_validity?.years ?? order.validity_years ?? null,
    paymentMethod: order.payment_method ?? null, status: order.status,
    createdAt: new Date(order.date_created).toISOString(), certificateId: order.status === 'issued' ? String(order.certificate.id) : null,
    leafSha256: order.status === 'issued' ? String(order.certificate.thumbprint_sha256 ?? '').replaceAll(':', '').toLowerCase() : null };
  // Order info versions may only provide a SHA-1 thumbprint. Verify the serial and use the downloaded leaf's SHA-256.
  const providerSerial = order.status === 'issued' ? String(order.certificate.serial_number ?? '') : null;
  return { record, providerSerial, rejected: rejected.includes(order.status) };
}
