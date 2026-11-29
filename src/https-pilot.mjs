import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import { parseArgs } from 'node:util';
import { httpsSummary, saveReport } from './profile-report.mjs';

const target = 'https://trustspan-https.iamfatness.us/';
const fixtureSha256 = '33b712ce56ddcfa39753527a82ed87907d751525535da89a49733276924d29f9';
const requiredGroup = 'X25519MLKEM768';
const paths = parseArgs({ options: {
  output: { type: 'string', default: 'artifacts/https-pilot.json' },
  summary: { type: 'string', default: 'artifacts/https-pilot.md' },
  'browser-evidence': { type: 'string' },
} }).values;

async function chromium(url) {
  const { chromium: engine } = await import('playwright');
  const browser = await engine.launch();
  try {
    const page = await browser.newPage();
    const session = await page.context().newCDPSession(page);
    let transport;
    session.on('Network.responseReceived', ({ response, type }) => {
      if (type === 'Document' && response.url === url) transport = response;
    });
    await session.send('Network.enable');
    const response = await page.goto(url, { timeout: 15000, waitUntil: 'domcontentloaded' });
    const d = transport?.securityDetails;
    return {
      client: 'Chromium ' + browser.version(), probe: new URL(url).searchParams.get('probe'),
      observedAt: new Date().toISOString(), httpStatus: response.status(),
      httpProtocol: transport?.protocol ?? null, tlsProtocol: d?.protocol ?? null,
      keyExchangeGroup: d?.keyExchangeGroup || null,
      certificate: d ? { subject: d.subjectName, issuer: d.issuer, sans: d.sanList,
        verified: transport.securityState === 'secure' } : null,
      fixture: await response.json().catch(() => null),
      source: 'Chromium DevTools Network.responseReceived',
    };
  } finally {
    await browser.close();
  }
}

function classical(url) {
  return new Promise((resolve, reject) => {
    let security = {};
    const request = https.get(url, {
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519',
      agent: false, signal: AbortSignal.timeout(12000),
    }, async response => {
      try {
        let body = '';
        for await (const chunk of response.setEncoding('utf8')) {
          body += chunk;
          if (body.length > 8192) throw new Error('Probe response exceeds 8 KiB');
        }
        let fixture = null;
        try { fixture = JSON.parse(body); } catch { /* HTTP status remains evidence. */ }
        resolve({ ...security, httpStatus: response.statusCode, httpProtocol: 'HTTP/' + response.httpVersion, fixture });
      } catch (error) { reject(error); }
    });
    request.on('socket', socket => socket.once('secureConnect', () => {
      const cert = socket.getPeerX509Certificate();
      security = {
        tlsProtocol: socket.getProtocol(), keyExchangeGroup: socket.getEphemeralKeyInfo()?.name ?? null,
        certificate: { subject: cert.subject, issuer: cert.issuer, sans: cert.subjectAltName,
          fingerprint256: cert.fingerprint256, verified: socket.authorized },
      };
    }));
    request.once('error', error => {
      if (security.certificate) resolve({ ...security, httpStatus: null, error: error.code ?? error.message });
      else reject(error);
    });
  });
}

function evidence(result, client, probe) {
  const { fixture, ...raw } = result;
  const correlated = fixture?.probe === probe && fixture?.fixture === 'trustspan-https-probe-v1';
  const group = raw.keyExchangeGroup ?? null;
  const cert = raw.certificate ?? null;
  const policy = raw.certificateRejected || cert?.verified === false || (group && group !== requiredGroup)
    ? 'fail' : group === requiredGroup && cert?.verified ? 'pass' : 'unknown';
  return {
    client: raw.client ?? client, probe, observedAt: raw.observedAt ?? new Date().toISOString(),
    edge: {
      httpStatus: raw.httpStatus ?? null, httpProtocol: raw.httpProtocol ?? null,
      tlsProtocol: raw.tlsProtocol ?? null, edgeReportedTlsVersion: correlated ? fixture.edgeTlsVersion : null,
      keyExchangeGroup: group, certificate: cert, verdict: policy,
      source: raw.source ?? null,
      note: raw.error ?? (policy === 'fail' && group ? 'Negotiated a group outside the hybrid policy.' : null),
    },
    origin: {
      hostname: 'raw.githubusercontent.com',
      httpStatus: correlated ? fixture.origin?.httpStatus ?? null : null,
      fixtureSha256: correlated ? fixture.origin?.fixtureSha256 ?? null : null,
      fixtureVerified: Boolean(correlated && fixture.origin?.httpStatus === 200 &&
        fixture.origin?.hostname === 'raw.githubusercontent.com' && fixture.origin.fixtureSha256 === fixtureSha256),
      keyExchangeGroup: null, certificate: null, verdict: 'unknown',
    },
  };
}

function failure(error) {
  const code = error.code ?? '';
  return { error: code || error.message,
    certificateRejected: /CERT|UNABLE_TO_VERIFY|SELF_SIGNED/.test(code) ||
      /net::ERR_CERT_/.test(error.message),
  };
}

const browserProbe = randomUUID();
const classicalProbe = randomUUID();
const withProbe = probe => target + '?probe=' + probe;
const browserResult = paths['browser-evidence']
  ? JSON.parse(readFileSync(paths['browser-evidence'], 'utf8'))
  : await chromium(withProbe(browserProbe)).catch(failure);
const classicalResult = await classical(withProbe(classicalProbe)).catch(failure);
const report = {
  schemaVersion: 1, profile: 'website-https', recordedAt: new Date().toISOString(), target,
  policy: { requiredGroup, verifiedPeerIdentity: true },
  cases: [
    evidence(browserResult, 'Chromium', browserResult.probe ?? browserProbe),
    evidence({ source: 'Node TLS getEphemeralKeyInfo, configured X25519 only', ...classicalResult },
      'Node ' + process.version + ' / OpenSSL ' + process.versions.openssl + ' (X25519 only)', classicalProbe),
  ],
};
saveReport(report, httpsSummary(report), paths);
