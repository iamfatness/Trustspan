#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
const base = ['--module', process.env.TRUSTSPAN_PKCS11_MODULE];
const selected = [...base, '--token-label', 'test-token'];
const login = [...selected, '--id', '01', '--login', '--pin', 'env:TRUSTSPAN_PKCS11_PIN'];
if (args.includes('--list-token-slots')) {
  assert.deepEqual(args, [...base, '--list-token-slots']);
  console.log('Available slots:\nSlot 0 (0x0): lab\n  hardware version   : 0.0\n  firmware version   : 0.1\n' +
    '  uri                : pkcs11:model=Fixture;serial=TEST01;token=test-token');
  process.exit(0);
}
if (args.includes('--list-mechanisms')) {
  assert.deepEqual(args, [...selected, '--list-mechanisms']);
  console.log('Supported mechanisms:\n  ML-DSA, sign, verify');
  process.exit(0);
}
if (args.includes('--list-objects')) {
  assert.deepEqual(args, [...login.slice(0, 6), '--type', 'privkey', ...login.slice(6), '--list-objects']);
  assert.equal(process.env.TRUSTSPAN_PKCS11_PIN, 'synthetic-test-pin');
  const access = process.env.TRUSTSPAN_TEST_TOKEN_EXTRACTABLE ? 'sensitive, extractable, local' :
    'sensitive, always sensitive, never extractable, local';
  console.log('Private Key Object; ML-DSA-65\n  ID:         01\n  Usage:      sign\n  Access:     ' + access +
    '\n  uri:        pkcs11:model=Fixture;serial=TEST01;token=test-token;id=%01;type=private');
  process.exit(0);
}
const input = args[args.indexOf('--input-file') + 1];
const output = args[args.indexOf('--output-file') + 1];
assert.deepEqual(args, [...login,
  '--sign', '--mechanism', 'ML-DSA', '--input-file', input, '--output-file', output]);
assert.equal(process.env.TRUSTSPAN_PKCS11_PIN, 'synthetic-test-pin');
const result = spawnSync('openssl', ['pkeyutl', '-sign', '-rawin', '-inkey',
  process.env.TRUSTSPAN_TEST_TOKEN_KEY, '-in', input, '-out', output], { stdio: 'inherit' });
assert.ifError(result.error);
process.exitCode = result.status ?? 1;
