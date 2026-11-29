import { readFileSync, writeFileSync } from 'node:fs';

const assets = Object.fromEntries(Object.entries({
  '/': ['index.html', 'utf8'],
  '/style.css': ['style.css', 'utf8'],
  '/site.js': ['site.js', 'utf8'],
  '/mark.svg': ['mark.svg', 'utf8'],
  '/bridge.png': ['bridge.png', 'base64'],
}).map(([route, [name, encoding]]) => [route, readFileSync(new URL(name, import.meta.url), encoding)]));
const template = readFileSync(new URL('worker.template.js', import.meta.url), 'utf8');
if (!process.argv[2]) throw new Error('Usage: node site/build-worker.mjs <output.mjs>');
writeFileSync(process.argv[2], template.replace('__TRUSTSPAN_ASSETS__', () => JSON.stringify(assets)));
