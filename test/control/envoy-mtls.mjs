import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const image = 'envoyproxy/envoy@sha256:459f2a6404c340fe6afccd69d85527012d47f3c036765493e6f8f3113fa384de';
const type = name => 'type.googleapis.com/envoy.extensions.' + name;
const listenerLog = {
  name: 'envoy.access_loggers.stdout',
  typed_config: { '@type': type('access_loggers.stream.v3.StdoutAccessLog'), log_format: { json_format: {
    id: '%CONNECTION_ID%', at: '%START_TIME%', tlsVersion: '%DOWNSTREAM_TLS_VERSION%',
    transportFailure: '%DOWNSTREAM_TRANSPORT_FAILURE_REASON%', peerFingerprint: '%DOWNSTREAM_PEER_FINGERPRINT_256%',
    verifiedIssuerFingerprint: '%DOWNSTREAM_PEER_ISSUER_FINGERPRINT_256%',
  } } },
};
const certificateFile = name => ({ filename: '/fixture/' + name + '.pem' });
const listener = {
  name: 'fixture-mtls', address: { socket_address: { address: '0.0.0.0', port_value: 8443 } }, access_log: [listenerLog],
  filter_chains: [{
    transport_socket: { name: 'envoy.transport_sockets.tls',
      typed_config: { '@type': type('transport_sockets.tls.v3.DownstreamTlsContext'), require_client_certificate: true,
        common_tls_context: { tls_certificates: [{ certificate_chain: certificateFile('server'), private_key: certificateFile('server-key') }],
          validation_context: { trusted_ca: certificateFile('root') } } } },
    filters: [{ name: 'envoy.filters.network.http_connection_manager',
      typed_config: { '@type': type('filters.network.http_connection_manager.v3.HttpConnectionManager'), stat_prefix: 'checkout',
        route_config: { name: 'direct', virtual_hosts: [{ name: 'fixture', domains: ['*'],
          routes: [{ match: { prefix: '/' }, direct_response: { status: 200, body: { inline_string: 'checkout accepted' } } }] }] },
        http_filters: [{ name: 'envoy.filters.http.router', typed_config: { '@type': type('filters.http.router.v3.Router') } }] } }],
  }],
};

export async function runEnvoyMtls() {
  const directory = mkdtempSync(join(tmpdir(), 'trustspan-envoy-mtls-'));
  const openssl = process.env.TRUSTSPAN_OPENSSL ?? 'openssl';
  const run = (command, args) => execFileSync(command, args, { encoding: 'utf8', cwd: directory, timeout: 90_000 }).trim();
  const signed = (name, extension) => {
    run(openssl, ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + name,
      '-keyout', name + '-key.pem', '-out', name + '.csr']);
    writeFileSync(join(directory, name + '.ext'), extension + '\n');
    run(openssl, ['x509', '-req', '-days', '2', '-in', name + '.csr', '-CA', 'root.pem', '-CAkey', 'root-key.pem',
      '-CAcreateserial', '-extfile', name + '.ext', '-out', name + '.pem']);
  };
  const read = name => readFileSync(join(directory, name + '.pem'));
  const digest = name => new X509Certificate(read(name)).fingerprint256.replaceAll(':', '').toLowerCase();
  let container;
  try {
    run(openssl, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
      '-subj', '/CN=Trustspan fixture root', '-keyout', 'root-key.pem', '-out', 'root.pem']);
    signed('server', 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1');
    signed('checkout-client', 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth');
    run(openssl, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
      '-subj', '/CN=Untrusted fixture client', '-keyout', 'untrusted-key.pem', '-out', 'untrusted.pem']);
    writeFileSync(join(directory, 'envoy.json'), JSON.stringify({ static_resources: { listeners: [listener] } }));
    container = run('docker', ['run', '-d', '--entrypoint', '/usr/local/bin/envoy', '-p', '127.0.0.1::8443',
      '--mount', 'type=bind,source=' + directory + ',target=/fixture,readonly', image, '-c', '/fixture/envoy.json',
      '--log-level', 'warning', '--concurrency', '1', '--file-flush-interval-msec', '100']);
    const port = Number(run('docker', ['port', container, '8443/tcp']).split(':').at(-1));
    const checkout = options => new Promise((resolve, reject) => {
      const connection = request({ hostname: '127.0.0.1', port, ca: read('root'), agent: false, timeout: 3000, ...options }, response => {
        response.setEncoding('utf8');
        let body = '';
        response.on('data', chunk => { body += chunk; });
        response.on('end', () => resolve({ status: response.statusCode, body }));
      });
      connection.on('timeout', () => connection.destroy(new Error('Envoy fixture request timed out')));
      connection.on('error', reject);
      connection.end();
    });
    let accepted;
    for (let attempt = 0; attempt < 30; attempt++) {
      try {
        accepted = await checkout({ key: read('checkout-client-key'), cert: read('checkout-client') });
        break;
      } catch (error) {
        if (!['ECONNREFUSED', 'ECONNRESET'].includes(error.code) || attempt === 29) throw error;
        if (run('docker', ['inspect', '--format', '{{.State.Running}}', container]) !== 'true') throw error;
        await delay(200);
      }
    }
    assert.deepEqual(accepted, { status: 200, body: 'checkout accepted' });
    await assert.rejects(checkout({}), /certificate required|handshake failure/i);
    await assert.rejects(checkout({ key: read('untrusted-key'), cert: read('untrusted') }), /unknown ca|certificate unknown/i);
    let rows;
    for (let attempt = 0; attempt < 30; attempt++) {
      const log = spawnSync('docker', ['logs', container], { encoding: 'utf8', timeout: 5000 });
      assert.equal(log.status, 0, log.stderr);
      rows = log.stdout.split(/\r?\n/).filter(line => line.startsWith('{')).map(line => JSON.parse(line));
      if (rows.some(row => row.verifiedIssuerFingerprint === digest('root')) &&
        rows.some(row => row.transportFailure && row.transportFailure !== '-')) break;
      await delay(200);
    }
    const observed = rows.find(row => row.verifiedIssuerFingerprint === digest('root'));
    assert.equal(observed?.peerFingerprint, digest('checkout-client'));
    const rejected = rows.find(row => row.transportFailure && row.transportFailure !== '-');
    assert.ok(rejected && !/^[a-f0-9]{64}$/i.test(rejected.verifiedIssuerFingerprint ?? '-'), JSON.stringify(rows));
    return { version: '1.40.0', image, accepted: observed, rejected };
  } catch (error) {
    if (container) {
      const log = spawnSync('docker', ['logs', '--tail', '10', container], { encoding: 'utf8', timeout: 5000 });
      process.stderr.write((log.stderr ?? '').slice(-3000));
    }
    throw error;
  } finally {
    try {
      if (container) run('docker', ['rm', '-f', container]);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }
}
