import { writeEvidence } from './evidence.mjs';

export function saveReport(report, markdown, paths) {
  const json = JSON.stringify(report, null, 2) + '\n';
  writeEvidence(paths.output, json);
  writeEvidence(paths.summary, markdown.trimEnd() + '\n');
  process.stdout.write(json);
}

export function httpsSummary(report) {
  const cell = value => String(value ?? 'unknown').replace(/[|\r\n]/g, ' ');
  return [
    '# Trustspan website HTTPS evidence',
    '',
    'Observed ' + report.recordedAt + ' · report schema ' + report.schemaVersion,
    '',
    'Target: ' + report.target,
    '',
    'Policy: X25519MLKEM768 and verified peer identity on each hop. The request outcome is reported separately.',
    '',
    '| Client | Hop | Group | Peer identity | HTTP | Policy verdict |',
    '| --- | --- | --- | --- | --- | --- |',
    ...report.cases.flatMap(result => [[result.edge, 'Client to Cloudflare'], [result.origin, 'Cloudflare to GitHub Raw']].map(([hop, name]) =>
      '| ' + [result.client, name, hop.keyExchangeGroup, hop.certificate?.subject,
        hop.httpStatus, hop.verdict].map(cell).join(' | ') + ' |')),
    '',
    ...report.cases.flatMap(result => [result.edge, result.origin].filter(hop => hop.note)
      .map(hop => '- ' + result.client + ': ' + hop.note)),
    '',
    'An upstream response and matching fixture fingerprint demonstrate application delivery. ' +
      'The origin TLS key exchange and certificate are unknown because the Worker fetch API does not expose them.',
  ].join('\n');
}

export function retrySummary(report) {
  return [
    '# Trustspan interrupted upload evidence',
    '',
    'Observed ' + report.recordedAt + ' · report schema ' + report.schemaVersion,
    '',
    'Verdict: **' + report.verdict + '**',
    '',
    ...(report.error ? [report.error] : [
      '- Sender: ' + report.sender,
      '- Receiver: ' + report.receiver,
      '- Authenticated TLS key exchange: ' + report.keyExchangeGroup,
      '- Bytes received before the disconnect: ' + report.interrupted.receivedBytes,
      '- HTTP status when looking for an object after the disconnect: ' + report.interrupted.readbackStatus,
      '- HTTP status of the complete retry: ' + report.retry.httpStatus,
      '- Verified bytes on retrieval: ' + report.retry.verifiedBytes,
      '- SHA-256: ' + report.retry.sha256,
    ]),
  ].join('\n');
}
