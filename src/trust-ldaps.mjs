import assert from 'node:assert/strict';
import { windowsHostname } from './trust-windows-store.mjs';

export const ldapsOperation = 'ldaps-root-dse';
export const maxLdapsResponse = 32768;

export function ldapsEndpoint(value) {
  assert.equal(typeof value, 'string', 'Enter an LDAPS URL');
  const url = new URL(value);
  const hostname = url.hostname.toLowerCase();
  const port = Number(url.port || 636);
  assert.ok(url.protocol === 'ldaps:' && !url.username && !url.password && !url.search && !url.hash &&
    ['', '/'].includes(url.pathname) && windowsHostname.test(hostname) && hostname.includes('.') &&
    Number.isInteger(port) && port >= 1 && port <= 65535, 'Use an LDAPS URL for the exact domain controller name and port');
  return { hostname, port, operation: ldapsOperation };
}

export function validateLdapsEndpoint(endpoint) {
  const { hostname, port } = endpoint;
  assert.deepEqual(endpoint, ldapsEndpoint('ldaps://' + hostname + ':' + port), 'Use the exact enrolled LDAPS endpoint');
}

function field(tag, value) {
  const body = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return Buffer.concat([Buffer.from([tag, body.length]), body]);
}

// LDAPv3 base-object search of the root DSE for two public AD DS metadata fields.
export const rootDseRequest = field(0x30, Buffer.concat([
  field(0x02, [1]),
  field(0x63, Buffer.concat([
    field(0x04, []), field(0x0a, [0]), field(0x0a, [0]),
    field(0x02, [1]), field(0x02, [5]), field(0x01, [0]),
    field(0x87, 'objectClass'),
    field(0x30, Buffer.concat([field(0x04, 'dnsHostName'), field(0x04, 'defaultNamingContext')])),
  ])),
]));

function read(buffer) {
  if (buffer.length < 2) return null;
  const { 0: tag, 1: header } = buffer;
  const long = header > 127;
  const width = long ? header & 127 : 0;
  assert.ok((!long || width === 1 || width === 2) && (tag & 31) !== 31, 'Unsupported LDAP field');
  const start = 2 + width;
  if (buffer.length < start) return null;
  const size = long ? buffer.readUIntBE(2, width) : header;
  assert.ok(size <= maxLdapsResponse, 'LDAP field exceeds the response limit');
  const end = start + size;
  if (buffer.length < end) return null;
  return { tag, body: buffer.subarray(start, end), rest: buffer.subarray(end) };
}

function required(buffer, tag) {
  const item = read(buffer);
  assert.ok(item?.tag === tag, 'Unexpected LDAP field');
  return item;
}

function rootEntry(buffer, hostname) {
  const name = required(buffer, 0x04);
  assert.equal(name.body.length, 0, 'Unexpected LDAP entry name');
  const attributes = required(name.rest, 0x30);
  assert.equal(attributes.rest.length, 0);
  const values = new Map();
  for (let rest = attributes.body; rest.length;) {
    const attribute = required(rest, 0x30);
    const name = required(attribute.body, 0x04);
    const type = name.body.toString('latin1').toLowerCase();
    const set = required(name.rest, 0x31);
    assert.equal(set.rest.length, 0);
    const value = required(set.body, 0x04);
    assert.ok(!value.rest.length && !values.has(type), 'Ambiguous root DSE attribute');
    values.set(type, value.body);
    rest = attribute.rest;
  }
  const server = values.get('dnshostname')?.toString('latin1').toLowerCase();
  const domain = values.get('defaultnamingcontext');
  return server === hostname && Boolean(domain?.length && !domain.includes(0));
}

export function rootDseResponse(hostname) {
  let pending = Buffer.alloc(0);
  let received = 0;
  let entry = null;
  return chunk => {
    received += chunk.length;
    assert.ok(received <= maxLdapsResponse, 'LDAP response exceeds the response limit');
    pending = Buffer.concat([pending, chunk]);
    for (let message; (message = read(pending));) {
      assert.equal(message.tag, 0x30);
      const id = required(message.body, 0x02);
      assert.deepEqual(id.body, Buffer.from([1]), 'LDAP response is for another request');
      const result = read(id.rest);
      assert.ok(result && !result.rest.length, 'Unexpected LDAP message fields');
      pending = message.rest;
      if (result.tag === 0x64) {
        assert.equal(entry, null, 'Duplicate root DSE entry');
        entry = rootEntry(result.body, hostname);
      } else {
        assert.equal(result.tag, 0x65, 'Unexpected response to the LDAPS root DSE search');
        const code = required(result.body, 0x0a);
        const matchedName = required(code.rest, 0x04);
        const diagnostic = required(matchedName.rest, 0x04);
        assert.ok(code.body.length === 1 && !matchedName.body.length && !diagnostic.rest.length && !pending.length,
          'Unexpected LDAP search result');
        return code.body[0] === 0 && entry === true;
      }
    }
    return null;
  };
}
