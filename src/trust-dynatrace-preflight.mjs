import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { preflightDynatrace } from './trust-discovery.mjs';

try {
  const [file, ...extra] = process.argv.slice(2);
  assert.ok(file && !extra.length, 'Usage: node src/trust-dynatrace-preflight.mjs dynatrace-preflight.json');
  let config;
  try {
    config = JSON.parse(readFileSync(file, 'utf8'));
    assert.ok(config && typeof config === 'object' && !Array.isArray(config));
  } catch {
    throw new Error('Could not read a Dynatrace preflight JSON object');
  }
  console.log(JSON.stringify(await preflightDynatrace(config)));
} catch (error) {
  console.error(error.message.split('\n')[0]);
  process.exitCode = 2;
}
