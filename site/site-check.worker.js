const escapeHtml = value => String(value).replace(/[&<>"']/g, char => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[char]));

function checkHostname(value) {
  const input = value.trim();
  if (!input.length || input.length > 500 || /[\s\\@]/u.test(input)) return null;
  try {
    const url = new URL(/^https?:\/\//i.test(input) ? input : 'https://' + input);
    const host = url.hostname.replace(/\.$/, '');
    if (!['http:', 'https:'].includes(url.protocol) || url.port || url.username || url.password ||
        host.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i.test(host) ||
        /\.(?:arpa|example|home|internal|invalid|lan|local|localhost|onion|test)$/i.test(host)) return null;
    return host;
  } catch {
    return null;
  }
}

// Name the problem with a rejected address so the visitor can correct it.
function hostnameProblem(value) {
  const input = value.trim();
  if (!input) return 'Enter a hostname, such as example.com.';
  if (input.length > 500) return 'That address is too long. Enter just the hostname, such as example.com.';
  if (/@/.test(input)) return 'Remove the user name before “@”. Enter just the hostname, such as example.com.';
  let url;
  try { url = new URL(/^https?:\/\//i.test(input) ? input : 'https://' + input); } catch { url = null; }
  if (url?.port) return 'Remove the port number (:' + url.port + '). Site check uses the standard HTTPS port.';
  const host = url?.hostname.replace(/\.$/, '') ?? '';
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith('[')) return 'Enter a hostname, not an IP address.';
  const reserved = host.match(/\.(arpa|example|home|internal|invalid|lan|local|localhost|onion|test)$/i)?.[1];
  if (reserved) return '“.' + reserved.toLowerCase() + '” is reserved for private or test networks. Enter a public hostname.';
  return 'That is not a public hostname. Use letters, digits, hyphens and dots, such as shop.example.com.';
}

async function lookupPublicJson(url, timeout = 5500, authorization) {
  const response = await fetch(url.href, {
    redirect: 'manual', signal: AbortSignal.timeout(timeout),
    headers: { Accept: 'application/json', ...(authorization && { Authorization: authorization }) },
  });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new Error('Public lookup unavailable');
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let received = 0;
  let text = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(text + decoder.decode());
      received += value.byteLength;
      if (received > 262144) throw new Error('Public response too large');
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel();
  }
}

async function publicAddress(host, family) {
  const url = new URL('https://dns.google/resolve');
  url.search = new URLSearchParams({ name: host, type: family });
  const answer = await lookupPublicJson(url);
  if (answer.Status === 3) return { records: [], missing: true };
  if (answer.Status !== 0 || answer.TC || (answer.Answer && !Array.isArray(answer.Answer))) throw new Error('DNS lookup unavailable');
  const type = family === 'A' ? 1 : 28;
  return { records: [...new Set((answer.Answer ?? []).filter(item => item?.type === type &&
    typeof item.data === 'string' && /^[0-9a-f:.]{2,45}$/i.test(item.data)).map(item => item.data))].slice(0, 12) };
}

async function publicCertificates(host) {
  const url = new URL('https://crt.sh/');
  url.search = new URLSearchParams({ q: host, output: 'json' });
  const entries = await lookupPublicJson(url, 9500);
  if (!Array.isArray(entries)) throw new Error('Transparency lookup unavailable');
  const matches = new Map();
  for (const entry of entries) {
    const names = typeof entry?.name_value === 'string' ? entry.name_value.toLowerCase().split('\n') : [];
    if (typeof entry?.not_after !== 'string') continue;
    const expires = Date.parse(entry.not_after.replace(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(\.\d+)?$/, '$1$2Z'));
    if (!names.includes(host) || !(expires > Date.now()) || typeof entry.issuer_name !== 'string' ||
        typeof entry.serial_number !== 'string' || !Number.isSafeInteger(entry.id) || entry.id <= 0) continue;
    const issuer = entry.issuer_name.match(/(?:^|,\s*)CN=([^,]+)/)?.[1] ?? entry.issuer_name;
    matches.set(entry.issuer_name + '\n' + entry.serial_number.toLowerCase(), { issuer, expires, id: entry.id });
  }
  return [...matches.values()].sort((a, b) => b.expires - a.expires).slice(0, 5);
}

function dnsFinding(result, label) {
  if (result.status === 'rejected') return '<dt>' + label + '</dt><dd>Lookup unavailable</dd>';
  const { records, missing } = result.value;
  const description = records.length ? records.map(escapeHtml).join(', ') : missing ? 'Hostname not found' : 'No address records found';
  return '<dt>' + label + '</dt><dd>' + description + '</dd>';
}

async function nativePqCheck(host, env) {
  const origin = env?.TRUSTSPAN_PQ_PROBE_ORIGIN;
  const token = env?.TRUSTSPAN_PQ_PROBE_TOKEN;
  if (!origin || !token) return null;
  const url = new URL(origin);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Invalid probe origin');
  }
  url.pathname = '/v1/post-quantum';
  url.searchParams.set('host', host);
  const result = await lookupPublicJson(url, 11500, 'Bearer ' + token);
  const validAttempt = (attempt, group) => attempt?.state === 'observed' ?
    attempt.group === group : ['refused', 'unknown'].includes(attempt?.state);
  if (result?.schema !== 'trustspan-public-pq-1' || result.host !== host || result.port !== 443 ||
      !validAttempt(result.hybrid, 'X25519MLKEM768') || !validAttempt(result.classical, 'X25519') ||
      typeof result.observedAt !== 'string' || !Number.isFinite(Date.parse(result.observedAt))) {
    throw new Error('Invalid native probe result');
  }
  return result;
}

function postQuantumFinding(host, native) {
  const header = '<h3>Post-quantum TLS</h3>';
  if (native.status === 'fulfilled' && native.value) {
    const { hybrid, classical, observedAt } = native.value;
    const describe = (attempt, expected) => attempt.state === 'observed' ? escapeHtml(expected) + ' negotiated' :
      attempt.state === 'refused' ? 'Handshake refused' : 'Inconclusive';
    return header + '<dl><dt>Hybrid TLS 1.3</dt><dd>' + describe(hybrid, 'X25519MLKEM768') +
      '</dd><dt>Classical TLS 1.3</dt><dd>' + describe(classical, 'X25519') +
      '</dd></dl><p>Measured by Trustspan on the public TLS endpoint at ' + escapeHtml(observedAt) +
      '. A CDN may terminate TLS before traffic reaches the origin.</p>';
  }
  const notice = native.status === 'rejected' ? '<p>The native Trustspan check is unavailable for this hostname.</p>' : '';
  return header + notice + '<p>In Cloudflare Radar, enter <strong>' + escapeHtml(host) +
    '</strong> under Website support and select Test. Radar measures the public TLS key exchange on port 443.</p>' +
    '<p class="report-actions"><a href="https://radar.cloudflare.com/post-quantum" target="_blank" rel="noopener noreferrer">Open the post-quantum TLS test in Radar</a></p>';
}

async function siteCheckReport(raw, env) {
  const host = checkHostname(raw);
  if (!host) return {
    host: raw.trim().slice(0, 500), code: 400, problem: hostnameProblem(raw),
    body: '<section class="site-check-results"><h2 id="results-title">Enter a public website address</h2><p>Use a hostname such as example.com or paste an HTTP or HTTPS link. Enter a domain name without a custom port.</p></section>',
  };
  const [ipv4, ipv6, certificates, native] = await Promise.allSettled([
    publicAddress(host, 'A'), publicAddress(host, 'AAAA'), publicCertificates(host), nativePqCheck(host, env),
  ]);
  let certificateList = '<p>The transparency lookup is unavailable right now. Try again or open the source below.</p>';
  if (certificates.status === 'fulfilled') {
    certificateList = certificates.value.length ? '<ul>' + certificates.value.map(({ issuer, expires, id }) =>
      // crt.sh reports a placeholder when the log entry has no issuer name; it is not an issuer.
      (/^issuer not found$/i.test(issuer.trim()) ?
        '<li><span class="muted">Issuer not recorded in the log</span> · <a href="https://crt.sh/?id=' + id + '">View log entry</a>' :
        '<li><a href="https://crt.sh/?id=' + id + '">' + escapeHtml(issuer.slice(0, 240)) + '</a>') +
      ' · Valid through ' + new Date(expires).toISOString().slice(0, 10) + ' UTC</li>').join('') + '</ul>' :
      '<p>No unexpired exact-host matches were returned. Coverage can vary for wildcard and recently logged certificates.</p>';
  }
  return {
    host, code: 200,
    body: '<section class="site-check-results" aria-labelledby="results-title"><h2 id="results-title">Results for ' +
      escapeHtml(host) + '</h2><p class="hero-note">Checked ' + new Date().toISOString().slice(0, 16).replace('T', ' ') +
      ' UTC</p>' +
      '<h3>Public DNS</h3><dl>' + dnsFinding(ipv4, 'IPv4') + dnsFinding(ipv6, 'IPv6') +
      '</dl><p>Source: <a href="https://developers.google.com/speed/public-dns">Google Public DNS</a></p>' +
      '<h3>Certificates reported in public logs</h3>' + certificateList + '<p>Source: <a href="https://crt.sh/?q=' +
      escapeHtml(encodeURIComponent(host)) + '">crt.sh</a>. Up to five unexpired exact-host matches.</p>' +
      postQuantumFinding(host, native) +
      '<h3>Which workflows depend on these certificates?</h3><p>Public logs show what was issued, not who relies on it. ' +
      'Trustspan maps each certificate and key to the customer workflows and owners that depend on it.</p>' +
      '<p class="report-actions"><a href="/demo/dashboard/#impact-lookup">Try a rotation impact lookup</a></p></section>',
  };
}

function siteCheckResponse(content, raw, headers, env) {
  return siteCheckReport(raw, env).then(({ host, code, body, problem }) => new Response(
    content.replace('__SITE_CHECK_HOST__', () => escapeHtml(host))
      .replace('__SITE_CHECK_INVALID__', () => problem ? 'aria-invalid="true" aria-describedby="site-host-error"' : '')
      .replace('__SITE_CHECK_ERROR__', () => problem ? '<p class="field-error" id="site-host-error">' + escapeHtml(problem) + '</p>' : '')
      .replace('__SITE_CHECK_RESULTS__', () => body),
    { status: code, headers },
  ));
}
