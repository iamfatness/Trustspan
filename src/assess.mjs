import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { writeEvidence } from './evidence.mjs';
import { assessHttps } from './https-assessment.mjs';

const { values } = parseArgs({ options: { config: { type: 'string' }, output: { type: 'string' } } });
assert.ok(values.config, 'Usage: node src/assess.mjs --config endpoints.json [--output assessment.json]');
const config = pathToFileURL(resolve(values.config));
const { endpoints } = JSON.parse(readFileSync(config, 'utf8'));
const report = await assessHttps(endpoints, config);
const json = JSON.stringify(report, null, 2) + '\n';
writeEvidence(values.output, json);
process.stdout.write(json);
if (report.verdict !== 'pass') process.exitCode = 1;
