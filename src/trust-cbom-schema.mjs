import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import addInternationalFormats from 'ajv-formats-draft2019';

let validate;

export function assertCycloneDxSchema(bom) {
  if (!validate) {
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
