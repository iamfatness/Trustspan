import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { extname } from 'node:path';
import { gzipSync } from 'node:zlib';
import { transitionReadinessFixture } from './transition-readiness.mjs';
import { manualReloadRehearsal } from './manual-reload-rehearsal.mjs';
import { cyclonedxImportRehearsal } from './cyclonedx-import-rehearsal.mjs';
import { vaultRenewalRehearsal } from './vault-renewal-rehearsal.mjs';
import { plannedRolloutRehearsal } from './planned-rollout-rehearsal.mjs';
import { portfolioRehearsal } from './portfolio-rehearsal.mjs';
import { algorithmMigrationReplay, impactLookupReplay } from './demo/impact-lookup-replay.mjs';

const files = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/site-check/': ['site-check.html', 'text/html; charset=utf-8'],
  '/platform/': ['platform/index.html', 'text/html; charset=utf-8'],
  '/rsa-readiness/': ['rsa-readiness/index.html', 'text/html; charset=utf-8'],
  '/demo/': ['demo/index.html', 'text/html; charset=utf-8'],
  '/demo/dashboard/': ['demo/dashboard/index.html', 'text/html; charset=utf-8'],
  '/demo/workspace.css': ['demo/workspace.css', 'text/css; charset=utf-8'],
  '/demo/workspace.mjs': ['demo/workspace.mjs', 'text/javascript; charset=utf-8'],
  '/demo/integration-data.mjs': ['demo/integration-data.mjs', 'text/javascript; charset=utf-8'],
  '/demo/dynatrace-connector.mjs': ['demo/dynatrace-connector.mjs', 'text/javascript; charset=utf-8'],
  '/demo/workspace-data.mjs': ['demo/workspace-data.mjs', 'text/javascript; charset=utf-8'],
  '/demo/rotation-walkthroughs.mjs': ['demo/rotation-walkthroughs.mjs', 'text/javascript; charset=utf-8'],
  '/demo/partner-review.mjs': ['demo/partner-review.mjs', 'text/javascript; charset=utf-8'],
  '/demo/cirg/': ['demo/cirg/index.html', 'text/html; charset=utf-8'],
  '/demo/cirg.mjs': ['demo/cirg.mjs', 'text/javascript; charset=utf-8'],
  '/demo/cirg-report.json': ['demo/cirg-report.json', 'application/json; charset=utf-8'],
  '/demo/console.css': ['../console/style.css', 'text/css; charset=utf-8'],
  '/demo/console/console.js': ['../console/app.js', 'text/javascript; charset=utf-8'],
  '/demo/console/trust-settings.js': ['../console/trust-settings.js', 'text/javascript; charset=utf-8'],
  '/demo/console/cbom-import.js': ['../console/cbom-import.js', 'text/javascript; charset=utf-8'],
  '/demo/console/replay.mjs': ['demo/console-replay/replay.mjs', 'text/javascript; charset=utf-8'],
  '/demo/console/replay.css': ['demo/console-replay/replay.css', 'text/css; charset=utf-8'],
  '/demo/console/recording.json': ['demo/console-replay/recording.json', 'application/json; charset=utf-8'],
  '/console-brand/trustspan-logo-dark.svg': ['../console/brand/trustspan-logo-dark.svg', 'image/svg+xml'],
  '/console-brand/mark.svg': ['../console/brand/mark.svg', 'image/svg+xml'],
  '/console-brand/space-grotesk-latin.woff2': ['../console/brand/space-grotesk-latin.woff2', 'font/woff2', true],
  '/console-brand/dm-sans-latin.woff2': ['../console/brand/dm-sans-latin.woff2', 'font/woff2', true],
  '/demo/checkout.css': ['demo/checkout.css', 'text/css; charset=utf-8'],
  '/demo/checkout.mjs': ['demo/checkout.mjs', 'text/javascript; charset=utf-8'],
  '/demo/impact-lookup-evidence.json': ['demo/impact-lookup-evidence.json', 'application/json; charset=utf-8'],
  '/demo/algorithm-migration-evidence.json': ['demo/algorithm-migration-evidence.json', 'application/json; charset=utf-8'],
  '/demo/checkout-evidence.json': ['demo/checkout-evidence.json', 'application/json; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/fonts/space-grotesk-latin.woff2': ['fonts/space-grotesk-latin.woff2', 'font/woff2', true],
  '/fonts/dm-sans-latin.woff2': ['fonts/dm-sans-latin.woff2', 'font/woff2', true],
  '/fonts/licenses.txt': ['fonts/licenses.txt', 'text/plain; charset=utf-8'],
  '/mark.svg': ['mark.svg', 'image/svg+xml'],
  '/trustspan-logo-dark.svg': ['trustspan-logo-dark.svg', 'image/svg+xml'],
  '/trustspan-logo-light.svg': ['trustspan-logo-light.svg', 'image/svg+xml'],
  '/evidence/': ['evidence/index.html', 'text/html; charset=utf-8'],
  '/evidence/cutover-demo.en.vtt': ['evidence/cutover-demo.en.vtt', 'text/vtt; charset=utf-8'],
  '/evidence/https-pilot-v1.json': ['evidence/https-pilot-v1.json', 'application/json; charset=utf-8'],
  '/evidence/trust-operations-checkout.json': ['evidence/trust-operations-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/envoy-mtls-impact.json': ['evidence/envoy-mtls-impact.json', 'application/json; charset=utf-8'],
  '/evidence/process-consumer.json': ['evidence/process-consumer.json', 'application/json; charset=utf-8'],
  '/evidence/partner-consumer-impact.json': ['evidence/partner-consumer-impact.json', 'application/json; charset=utf-8'],
  '/evidence/ca-bundle-impact.json': ['evidence/ca-bundle-impact.json', 'application/json; charset=utf-8'],
  '/evidence/partner-order-outage.json': ['evidence/partner-order-outage.json', 'application/json; charset=utf-8'],
  '/evidence/partner-order-review.json': ['evidence/partner-order-review.json', 'application/json; charset=utf-8'],
  '/evidence/negotiated-transition.json': ['evidence/negotiated-transition.json', 'application/json; charset=utf-8'],
  '/evidence/tls-transition-order-readiness.json': ['evidence/tls-transition-order-readiness.json', 'application/json; charset=utf-8'],
  '/evidence/monitoring-archive-restore.json': ['evidence/monitoring-archive-restore.json', 'application/json; charset=utf-8'],
  '/evidence/graph-source-refresh.json': ['evidence/graph-source-refresh.json', 'application/json; charset=utf-8'],
  '/evidence/process-reload-drill.json': ['evidence/process-reload-drill.json', 'application/json; charset=utf-8'],
  '/evidence/staging-manual-pin.json': ['evidence/staging-manual-pin.json', 'application/json; charset=utf-8'],
  '/evidence/staging-cyclonedx-import.json': ['evidence/staging-cyclonedx-import.json', 'application/json; charset=utf-8'],
  '/evidence/coordinator-upgrade.json': ['evidence/coordinator-upgrade.json', 'application/json; charset=utf-8'],
  '/evidence/federated-verifier-refresh.json': ['evidence/federated-verifier-refresh.json', 'application/json; charset=utf-8'],
  '/evidence/digicert-lifecycle.json': ['evidence/digicert-lifecycle.json', 'application/json; charset=utf-8'],
  '/evidence/digicert-initial-order.json': ['evidence/digicert-initial-order.json', 'application/json; charset=utf-8'],
  '/evidence/nginx-deployment.json': ['evidence/nginx-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/apache-deployment.json': ['evidence/apache-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/bigip-deployment.json': ['evidence/bigip-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/azure-app-gateway-deployment.json': ['evidence/azure-app-gateway-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/azure-apim-deployment.json': ['evidence/azure-apim-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/cloudflare-edge-deployment.json': ['evidence/cloudflare-edge-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/scheduled-renewal.json': ['evidence/scheduled-renewal.json', 'application/json; charset=utf-8'],
  '/evidence/staging-vault-renewal.json': ['evidence/staging-vault-renewal.json', 'application/json; charset=utf-8'],
  '/evidence/vault-initial-issuance.json': ['evidence/vault-initial-issuance.json', 'application/json; charset=utf-8'],
  '/evidence/delegated-agent-action.json': ['evidence/delegated-agent-action.json', 'application/json; charset=utf-8'],
  '/evidence/emergency-rotation.json': ['evidence/emergency-rotation.json', 'application/json; charset=utf-8'],
  '/evidence/planned-rollout-review.json': ['evidence/planned-rollout-review.json', 'application/json; charset=utf-8'],
  '/evidence/workflow-portfolio-review.json': ['evidence/workflow-portfolio-review.json', 'application/json; charset=utf-8'],
  '/evidence/artifact-recovery.json': ['evidence/artifact-recovery.json', 'application/json; charset=utf-8'],
  '/evidence/windows-fleet-checkout.json': ['evidence/windows-fleet-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/windows-dns-checkout.json': ['evidence/windows-dns-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/windows-dns-change.json': ['evidence/windows-dns-change.json', 'application/json; charset=utf-8'],
  '/evidence/windows-winrm-checkout.json': ['evidence/windows-winrm-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/windows-winrm-deployment.json': ['evidence/windows-winrm-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/windows-ldaps-checkout.json': ['evidence/windows-ldaps-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/windows-ldaps-workflow.json': ['evidence/windows-ldaps-workflow.json', 'application/json; charset=utf-8'],
  '/evidence/windows-adds-deployment.json': ['evidence/windows-adds-deployment.json', 'application/json; charset=utf-8'],
  '/evidence/ssh-workflow.json': ['evidence/ssh-workflow.json', 'application/json; charset=utf-8'],
  '/evidence/ssh-host-ca.json': ['evidence/ssh-host-ca.json', 'application/json; charset=utf-8'],
  '/evidence/route53-checkout.json': ['evidence/route53-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/azure-dns-checkout.json': ['evidence/azure-dns-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/azure-dnssec-retirement.json': ['evidence/azure-dnssec-retirement.json', 'application/json; charset=utf-8'],
  '/evidence/dnssec-algorithm-change.json': ['evidence/dnssec-algorithm-change.json', 'application/json; charset=utf-8'],
  '/evidence/federated-access-checkout.json': ['evidence/federated-access-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/azure-key-vault-retirement.json': ['evidence/azure-key-vault-retirement.json', 'application/json; charset=utf-8'],
  '/evidence/azure-key-vault-renewal.json': ['evidence/azure-key-vault-renewal.json', 'application/json; charset=utf-8'],
  '/evidence/azure-key-vault-external-ca.json': ['evidence/azure-key-vault-external-ca.json', 'application/json; charset=utf-8'],
  '/evidence/dnssec-retirement.json': ['evidence/dnssec-retirement.json', 'application/json; charset=utf-8'],
  '/evidence/acm-renewal.json': ['evidence/acm-renewal.json', 'application/json; charset=utf-8'],
  '/evidence/aws-private-ca-revocation.json': ['evidence/aws-private-ca-revocation.json', 'application/json; charset=utf-8'],
  '/evidence/public-acm-revocation.json': ['evidence/public-acm-revocation.json', 'application/json; charset=utf-8'],
  '/evidence/acme-retirement.json': ['evidence/acme-retirement.json', 'application/json; charset=utf-8'],
  '/evidence/google-ca-checkout.json': ['evidence/google-ca-checkout.json', 'application/json; charset=utf-8'],
  '/evidence/google-ca-retirement.json': ['evidence/google-ca-retirement.json', 'application/json; charset=utf-8'],
  '/evidence/google-ca-issuance.json': ['evidence/google-ca-issuance.json', 'application/json; charset=utf-8'],
  '/evidence/certificate-transparency.json': ['evidence/certificate-transparency.json', 'application/json; charset=utf-8'],
  '/evidence/data-retry-v1.json': ['evidence/data-retry-v1.json', 'application/json; charset=utf-8'],
  '/evidence/v0.2-baseline.json': ['evidence/v0.2-baseline.json', 'application/json; charset=utf-8'],
  '/evidence/v0.2-regression.json': ['evidence/v0.2-regression.json', 'application/json; charset=utf-8'],
  '/bridge.webp': ['bridge.webp', 'image/webp', true],
  '/product-dashboard.webp': ['product-dashboard.webp', 'image/webp', true],
  '/product-dashboard-720.webp': ['product-dashboard-720.webp', 'image/webp', true],
  '/shots/incident.webp': ['shots/incident.webp', 'image/webp', true],
  '/shots/incident-720.webp': ['shots/incident-720.webp', 'image/webp', true],
  '/shots/impact.webp': ['shots/impact.webp', 'image/webp', true],
  '/shots/impact-720.webp': ['shots/impact-720.webp', 'image/webp', true],
  '/shots/dynatrace.webp': ['shots/dynatrace.webp', 'image/webp', true],
  '/shots/dynatrace-720.webp': ['shots/dynatrace-720.webp', 'image/webp', true],
};

// Evidence from releases before 2.0 RC 26, kept on the site after those releases were retired.
const archiveTypes = { '.json': 'application/json; charset=utf-8', '.zip': 'application/zip', '.mp4': 'video/mp4', '.png': 'image/png' };
for (const tag of readdirSync(new URL('evidence/archive/', import.meta.url))) {
  for (const name of readdirSync(new URL(`evidence/archive/${tag}/`, import.meta.url))) {
    const extension = extname(name);
    const mime = archiveTypes[extension] ?? 'text/plain; charset=utf-8';
    files[`/evidence/archive/${tag}/${name}`] = [`evidence/archive/${tag}/${name}`, mime, extension in archiveTypes && extension !== '.json'];
  }
}

const assets = Object.fromEntries(Object.entries(files).map(([route, [name, mime, binary = false]]) => {
  const source = readFileSync(new URL(name, import.meta.url));
  if (mime.startsWith('application/json')) {
    return [route, { mime, encoding: 'gzip', content: gzipSync(source).toString('base64') }];
  }
  return [route, { mime, encoding: binary ? 'base64' : 'utf8', content: source.toString(binary ? 'base64' : 'utf8') }];
}));
for (const [route, evidenceRoute, replay] of [
  ['/demo/transition-readiness.json', '/evidence/tls-transition-order-readiness.json', transitionReadinessFixture],
  ['/demo/manual-reload.json', '/evidence/staging-manual-pin.json', manualReloadRehearsal],
  ['/demo/cyclonedx-import.json', '/evidence/staging-cyclonedx-import.json', cyclonedxImportRehearsal],
  ['/demo/vault-renewal.json', '/evidence/staging-vault-renewal.json', vaultRenewalRehearsal],
  ['/demo/planned-rollout.json', '/evidence/planned-rollout-review.json', plannedRolloutRehearsal],
  ['/demo/workflow-portfolio.json', '/evidence/workflow-portfolio-review.json', portfolioRehearsal],
  ['/demo/impact-lookup.json', '/demo/impact-lookup-evidence.json', impactLookupReplay],
  ['/demo/algorithm-migration.json', '/demo/algorithm-migration-evidence.json', algorithmMigrationReplay],
]) {
  const evidence = readFileSync(new URL(files[evidenceRoute][0], import.meta.url), 'utf8');
  const summary = replay(JSON.parse(evidence));
  assets[route] = {
    mime: 'application/json; charset=utf-8', encoding: 'gzip', content: gzipSync(JSON.stringify(summary)).toString('base64'),
  };
}
// The console replay serves the product's own index.html. Only its script and stylesheet addresses
// change, and the replay notice is appended. Each substitution must match exactly once.
let consolePage = readFileSync(new URL('../console/index.html', import.meta.url), 'utf8');
for (const [from, to] of [
  ['<link rel="stylesheet" href="/console.css">',
    '<link rel="stylesheet" href="/demo/console.css?v=platform-shell">\n  <link rel="stylesheet" href="/demo/console/replay.css?v=platform-shell">'],
  ['<script type="module" src="/console.js"></script>', '<script type="module" src="/demo/console/replay.mjs"></script>'],
  ['<title>Trust Observability · Trustspan</title>', '<title>Trust Observability · Trustspan (replay)</title>'],
  ['</body>', readFileSync(new URL('demo/console-replay/banner.html', import.meta.url), 'utf8') + '</body>'],
]) {
  if (consolePage.split(from).length !== 2) throw new Error('Console replay: expected one ' + from + ' in console/index.html');
  consolePage = consolePage.replace(from, () => to);
}
assets['/demo/console/'] = { mime: 'text/html; charset=utf-8', encoding: 'utf8', content: consolePage };
const template = readFileSync(new URL('worker.template.js', import.meta.url), 'utf8');
if (!process.argv[2]) throw new Error('Usage: node site/build-worker.mjs <output.mjs>');
const siteCheck = readFileSync(new URL('site-check.worker.js', import.meta.url), 'utf8');
writeFileSync(process.argv[2], template.replace('__TRUSTSPAN_SITE_CHECK__', () => siteCheck)
  .replace('__TRUSTSPAN_ASSETS__', () => JSON.stringify(assets)));
