import assert from 'node:assert/strict';

export const azureGuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export async function azureJson(fetcher, url, options) {
  const response = await fetcher(url, { ...options, redirect: 'error' });
  if (!response.ok) {
    const error = new Error('Azure returned HTTP ' + response.status);
    error.status = response.status;
    throw error;
  }
  const parts = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    assert.ok(size <= 4 * 1024 * 1024, 'Azure response is too large');
    parts.push(chunk);
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}

export async function azureBearer({ tenantId, clientId }, secret, scope, fetcher) {
  assert.match(tenantId, azureGuid, 'Enter the Microsoft Entra tenant ID');
  assert.match(clientId, azureGuid, 'Enter the Microsoft Entra application ID');
  const response = await azureJson(fetcher, new URL('/' + tenantId + '/oauth2/v2.0/token', 'https://login.microsoftonline.com'), {
    method: 'POST', signal: AbortSignal.timeout(15_000),
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: secret, scope }),
  });
  assert.ok(typeof response?.token_type === 'string' && response.token_type.toLowerCase() === 'bearer' &&
    typeof response.access_token === 'string' && /^[a-z0-9._~+/=-]{1,16384}$/i.test(response.access_token),
  'Microsoft Entra did not issue a bearer token');
  return response.access_token;
}
