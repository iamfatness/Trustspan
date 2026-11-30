import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { inventory } from './certificate-inventory.mjs';
import { writeEvidence } from './evidence.mjs';

try {
  const { values } = parseArgs({ options: {
    config: { type: 'string' }, output: { type: 'string' }, previous: { type: 'string' },
  } });
  if (!values.config) throw new Error('Usage: node src/inventory.mjs --config enrollment.json [--previous before.json] [--output report.json]');
  const config = pathToFileURL(resolve(values.config));
  const previous = values.previous ? JSON.parse(readFileSync(values.previous, 'utf8')) : undefined;
  const report = await inventory(JSON.parse(readFileSync(config, 'utf8')), config, { previous });
  const output = JSON.stringify(report, null, 2) + '\n';
  writeEvidence(values.output, output);
  process.stdout.write(output);
} catch (error) {
  console.error(error.message.split('\n')[0]);
  process.exitCode = 3;
}
