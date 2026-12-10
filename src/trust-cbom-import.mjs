import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { assertCycloneDxSchema } from './trust-cbom-schema.mjs';

const maxImports = 8;
const maxSelection = 24;
const compare = (left, right) => left.localeCompare(right);
const assetKey = ({ kind, digest }) => kind + ':' + digest;
const importKey = ({ path, bomSha256 }) => path + ':' + bomSha256;

export function validateCbomDeclarations(declarations, paths) {
  assert.ok(Array.isArray(declarations) && declarations.length <= maxImports, 'Import up to eight CycloneDX declarations per workflow');
  for (const entry of declarations) {
    requireShape(entry, ['path', 'bomSha256', 'assets']);
    assert.ok(paths.has(entry.path), 'CycloneDX declaration is outside required workflow paths');
    assert.match(entry.bomSha256, sha256, 'Invalid CycloneDX source digest');
    assert.ok(Array.isArray(entry.assets) && entry.assets.length > 0 && entry.assets.length <= maxSelection,
      'Select one to twenty-four CycloneDX components per import');
    for (const asset of entry.assets) {
      requireShape(asset, ['kind', 'digest']);
      assert.ok(['certificate', 'public-key'].includes(asset.kind), 'Select an X.509 certificate or public key');
      assert.match(asset.digest, sha256, 'Invalid CycloneDX asset digest');
    }
    const keys = entry.assets.map(assetKey);
    assert.deepEqual(keys, [...new Set(keys)].sort(compare), 'CycloneDX asset declarations must be ordered and unique');
  }
  const keys = declarations.map(importKey);
  assert.deepEqual(keys, [...new Set(keys)].sort(compare), 'CycloneDX declarations must be ordered and unique per path and source');
  return declarations;
}

export function importCbomDeclarations(imports, paths) {
  assert.ok(Array.isArray(imports) && imports.length <= maxImports, 'Import up to eight CycloneDX declarations per workflow');
  const declarations = imports.map(entry => {
    requireShape(entry, ['path', 'bom', 'componentRefs']);
    assert.ok(paths.has(entry.path), 'CycloneDX declaration is outside required workflow paths');
    assert.ok(entry.bom?.bomFormat === 'CycloneDX' && entry.bom.specVersion === '1.6', 'Supply a CycloneDX 1.6 JSON inventory');
    assertCycloneDxSchema(entry.bom);
    const refs = entry.componentRefs;
    assert.ok(Array.isArray(refs) && refs.length > 0 && refs.length <= maxSelection &&
      refs.every(ref => typeof ref === 'string' && ref.length > 0 && ref.length <= 512) && refs.length === new Set(refs).size,
    'Select one to twenty-four distinct CycloneDX component references');
    const chosen = new Set(refs);
    const resolved = new Map();
    const pending = [...(entry.bom.components ?? [])];
    if (entry.bom.metadata?.component) pending.push(entry.bom.metadata.component);
    while (pending.length) {
      const component = pending.pop();
      for (const child of component.components ?? []) pending.push(child);
      const ref = component['bom-ref'];
      if (!chosen.has(ref)) continue;
      assert.ok(!resolved.has(ref), 'Selected CycloneDX component reference is ambiguous');
      assert.equal(component.type, 'cryptographic-asset', 'Select a cryptographic asset');
      const crypto = component.cryptoProperties;
      const certificate = crypto?.assetType === 'certificate' &&
        /^(?:x\.509|x509)$/i.test(crypto.certificateProperties?.certificateFormat ?? '');
      const publicKey = crypto?.assetType === 'related-crypto-material' && crypto.relatedCryptoMaterialProperties?.type === 'public-key';
      assert.ok(certificate || publicKey, 'Select an X.509 certificate or public key');
      const fingerprints = [...new Set((component.hashes ?? []).filter(h => h.alg === 'SHA-256').map(h => h.content.toLowerCase()))];
      assert.ok(fingerprints.length === 1 && sha256.test(fingerprints[0]), 'A selected asset requires one unambiguous SHA-256 digest');
      resolved.set(ref, { kind: certificate ? 'certificate' : 'public-key', digest: fingerprints[0] });
    }
    assert.equal(resolved.size, refs.length, 'A selected CycloneDX component reference is missing');
    const assets = new Map([...resolved.values()].map(asset => [assetKey(asset), asset]));
    return { path: entry.path, bomSha256: hash(entry.bom), assets: [...assets].sort(([left], [right]) => compare(left, right)).map(([, asset]) => asset) };
  });
  return validateCbomDeclarations(declarations.sort((left, right) => compare(importKey(left), importKey(right))), paths);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [mode, filename, ...extra] = process.argv.slice(2);
    assert.ok(mode === '--check' && filename && !extra.length, 'Usage: node src/trust-cbom-import.mjs --check workflow-confirmation.json');
    const bytes = readFileSync(filename);
    assert.ok(bytes.length <= 512 * 1024, 'Request exceeds the evidence limit');
    const { requiredPaths, cbomImports } = JSON.parse(bytes);
    assert.ok(Array.isArray(requiredPaths) && requiredPaths.length && requiredPaths.every(path => sha256.test(path)),
      'Supply the required workflow paths');
    console.log(JSON.stringify(importCbomDeclarations(cbomImports, new Set(requiredPaths))));
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
