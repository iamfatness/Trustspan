#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
const input = args[args.indexOf('--input-file') + 1];
const output = args[args.indexOf('--output-file') + 1];
assert.deepEqual(args, ['--module', process.env.TRUSTSPAN_PKCS11_MODULE,
  '--token-label', 'test-token', '--id', '01', '--login', '--pin', 'env:TRUSTSPAN_PKCS11_PIN',
  '--sign', '--mechanism', 'ML-DSA', '--input-file', input, '--output-file', output]);
assert.equal(process.env.TRUSTSPAN_PKCS11_PIN, 'synthetic-test-pin');
const result = spawnSync('openssl', ['pkeyutl', '-sign', '-rawin', '-inkey',
  process.env.TRUSTSPAN_TEST_TOKEN_KEY, '-in', input, '-out', output], { stdio: 'inherit' });
assert.ifError(result.error);
process.exitCode = result.status ?? 1;
