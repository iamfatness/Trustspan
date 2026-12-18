import { appendFileSync, readFileSync } from 'node:fs';
import { createServer, request } from 'node:https';

const tls = { cert: readFileSync('/tls/tls.crt'), key: readFileSync('/tls/tls.key') };
const ca = readFileSync('/ca/ca.pem');
const artifact = '/artifact/checkout.bin';

createServer(tls, (incoming, outgoing) => {
  const order = incoming.headers['x-trustspan-operation'];
  if (incoming.url !== '/checkout' || typeof order !== 'string' || !/^[a-f0-9]{64}$/.test(order)) {
    return outgoing.writeHead(400).end();
  }
  appendFileSync('/ledger/orders', order + '\n');
  outgoing.end(readFileSync(artifact));
}).listen(9443);

createServer(tls, (incoming, outgoing) => {
  const upstream = request('https://localhost:9443/checkout', {
    ca, headers: { 'x-trustspan-operation': incoming.headers['x-trustspan-operation'] ?? '' },
    signal: AbortSignal.timeout(5000),
  }, result => {
    outgoing.writeHead(result.statusCode);
    result.pipe(outgoing);
  });
  upstream.on('error', () => outgoing.writeHead(502).end());
  upstream.end();
}).listen(8443);
