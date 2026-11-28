import { createHash } from 'node:crypto';
import { closeSync, fsyncSync, openSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SaxesParser } from 'saxes';

export const freshnessPolicyPath = fileURLToPath(new URL('../fixtures/freshness.properties', import.meta.url));

function parseUtcSecond(value) {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(value ?? '')) return NaN;
  const time = Date.parse(value);
  if (!Number.isFinite(time) || new Date(time).toISOString().replace('.000Z', 'Z') !== value) return NaN;
  return time;
}

function loadFreshnessPolicy() {
  const entries = readFileSync(freshnessPolicyPath, 'utf8').trim().split(/\r?\n/);
  const { version, fixtureReceivedAt, maxAgeSeconds, maxFutureSkewSeconds } =
    Object.fromEntries(entries.map(line => line.split('=')));
  const seconds = value => {
    if (!/^[0-9]+$/.test(value ?? '') || Number(value) > 2_147_483_647) {
      throw new Error('Invalid payment freshness interval');
    }
    return Number(value);
  };
  const fixtureReceivedAtMs = parseUtcSecond(fixtureReceivedAt);
  if (!version?.trim() || !Number.isFinite(fixtureReceivedAtMs)) throw new Error('Invalid payment freshness policy');
  return Object.freeze({ version, fixtureReceivedAt, fixtureReceivedAtMs,
    maxAgeSeconds: seconds(maxAgeSeconds), maxFutureSkewSeconds: seconds(maxFutureSkewSeconds) });
}

export const freshnessPolicy = loadFreshnessPolicy();

const envelopeNamespace = 'urn:trustspan:lab:payment:0';
const headerNamespace = 'urn:iso:std:iso:20022:tech:xsd:head.001.001.02';
const bodyNamespace = 'urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08';
const namespaced = (namespace, names) => names.map(name => `{${namespace}}${name}`);
const header = names => [...namespaced(envelopeNamespace, ['Payment']), ...namespaced(headerNamespace, ['AppHdr', ...names])];
const body = names => [...namespaced(envelopeNamespace, ['Payment']), ...namespaced(bodyNamespace, ['Document', ...names])];
const paths = {
  sender: header(['Fr', 'FIId', 'FinInstnId', 'Othr', 'Id']),
  recipient: header(['To', 'FIId', 'FinInstnId', 'Othr', 'Id']),
  id: header(['BizMsgIdr']),
  flow: header(['MsgDefIdr']),
  createdAt: header(['CreDt']),
  bodyId: body(['FIToFICstmrCdtTrf', 'GrpHdr', 'MsgId']),
};
const fieldsByPath = new Map(Object.entries(paths).map(([field, elements]) => [elements.join('/'), field]));
const relevantPaths = new Set(Object.values(paths).flatMap(elements =>
  elements.map((_, index) => elements.slice(0, index + 1).join('/'))));

function paymentIdentity(payload) {
  const fields = {};
  const visited = new Set();
  const elements = [];
  let active = null;
  const parser = new SaxesParser({ xmlns: true });
  parser.on('doctype', () => { throw new Error('DTD is forbidden'); });
  parser.on('opentag', tag => {
    if (active !== null) throw new Error('Nested identity value');
    elements.push(`{${tag.uri}}${tag.local}`);
    const path = elements.join('/');
    if (relevantPaths.has(path)) {
      if (visited.has(path)) throw new Error('Ambiguous payment envelope');
      visited.add(path);
    }
    active = fieldsByPath.get(path) ?? null;
    if (active !== null) fields[active] = '';
  });
  const addText = value => { if (active !== null) fields[active] += value; };
  parser.on('text', addText);
  parser.on('cdata', addText);
  parser.on('closetag', () => { active = null; elements.pop(); });
  parser.write(new TextDecoder('utf-8', { fatal: true }).decode(payload)).close();
  return fields;
}

export function paymentDecision(payload, ledger, receivedAtMs) {
  let fields;
  try {
    fields = paymentIdentity(payload);
  } catch {
    return 2;
  }
  if (fields.sender !== 'LAB-BANK-A' || fields.recipient !== 'LAB-BANK-B'
      || fields.flow !== 'pacs.008.001.08' || !/^[A-Z0-9-]{1,35}$/.test(fields.id ?? '')
      || fields.id !== fields.bodyId) return 2;
  const createdAtMs = parseUtcSecond(fields.createdAt);
  if (!Number.isFinite(createdAtMs)) return 2;
  const ageSeconds = (Math.floor(receivedAtMs / 1000) * 1000 - createdAtMs) / 1000;
  if (ageSeconds > freshnessPolicy.maxAgeSeconds || ageSeconds < -freshnessPolicy.maxFutureSkewSeconds) return 4;
  if (!ledger) return 0;
  const messageKey = [fields.sender, fields.recipient, fields.flow, fields.id].join('\n');
  const marker = join(ledger, createHash('sha256').update(messageKey).digest('hex'));
  let fd;
  try {
    fd = openSync(marker, 'wx', 0o600);
  } catch (error) {
    if (error.code === 'EEXIST') return 3;
    throw error;
  }
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  return 0;
}
