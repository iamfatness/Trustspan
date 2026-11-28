import { readFileSync } from 'node:fs';
import tls from 'node:tls';
import { openSslVerifier } from './openssl.mjs';
import { freshnessPolicy } from './payment-policy.mjs';
import { GROUP, handlePayment } from './tls.mjs';

const [workspace, cert, key, root, ledger, policy, total] = process.argv.slice(2);
const verifier = openSslVerifier(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', workspace, root);
let received = 0;
const server = tls.createServer({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP,
  cert: readFileSync(cert), key: readFileSync(key) }, async socket => {
  try {
    const [crl, ...allowedSigners] = readFileSync(policy, 'utf8').trimEnd().split('\n');
    if (!allowedSigners.length) throw new Error('Traffic policy is missing its signer set');
    await handlePayment(socket, verifier, { allowedSigners, ledger, crl, receivedAtMs: freshnessPolicy.fixtureReceivedAtMs });
    if (++received === Number(total)) server.close();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
    socket.destroy();
    server.close();
  }
});
server.listen(0, '127.0.0.1', () => console.log(`READY ${server.address().port} ${process.pid}`));
