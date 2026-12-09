import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let validate;

export function assertCycloneDxSchema(bom) {
  if (!validate) {
    const Ajv = require('ajv');
    const addFormats = require('ajv-formats');
    const addInternationalFormats = require('ajv-formats-draft2019');
    const read = name => JSON.parse(readFileSync(new URL('./cyclonedx-1.6/' + name, import.meta.url), 'utf8'));
    const ajv = new Ajv({ strict: false });
    addFormats(ajv);
    addInternationalFormats(ajv, { formats: ['idn-email', 'iri-reference'] });
    ajv.addSchema([read('spdx.schema.json'), read('jsf-0.82.schema.json')]);
    validate = ajv.compile(read('bom-1.6.schema.json'));
  }
  if (!validate(bom)) {
    const { instancePath, message } = validate.errors[0];
    assert.fail('Invalid CycloneDX 1.6 CBOM at ' + (instancePath || '/') + ' ' + message);
  }
}
