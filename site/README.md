# Trustspan public website

The site uses semantic HTML, responsive CSS, and SVG brand assets. Native disclosures work without JavaScript and respect reduced motion. Space Grotesk and DM Sans use local Latin WOFF2 subsets with [their license notices](fonts/licenses.txt). The bridge photograph is AI-generated editorial artwork. The [brand guide](../docs/brand.md) links to the standalone mark and the wordmark variants.

The design and release checks follow the [AI-Skills UI Quality workflow](https://github.com/iamfatness/AI-Skills/blob/main/skills/ui-quality/SKILL.md). The Worker serves a script-free Content Security Policy. The evidence page allows only the GitHub asset origins it uses for the existing cutover demo.

Build the self-contained Cloudflare Worker with Node 24:

```sh
npm ci --ignore-scripts
node site/build-worker.mjs trustspan-site.mjs
node test/release-site.mjs trustspan-site.mjs
```

The Worker service is `trustspan-site` and the production custom domain is `trustspan.app`. The `trustspan.iamfatness.us` custom domain redirects old links to the same path and query on the production site.

## Public demo evaluation

The public demo gives a new visitor two featured tasks, checkout recovery and certificate rollout. The walkthrough catalog groups the remaining scenarios by incident, issuance and renewal, or deployment. The operational goal is to show who owns a failure, why a change stays held, and what signed evidence proves the workflow recovered.

The previous dashboard showed 15 walkthrough links before the estate summary. The revised first screen offers two featured links and a disclosure for the other 13. In Chrome at 1,440 × 900, the work queue moved from about 955 to 679 pixels from the top of the document. At 390 × 900 it moved from about 1,677 to 1,353 pixels. The responsive navigation keeps all seven workspace destinations available.

| Task | Browser and fixture checks |
| --- | --- |
| Find a walkthrough on a fresh visit | Entered from the public homepage, opened the catalog with the keyboard, and followed the scheduled renewal link. Checked widths of 320, 390, 768 and 1,440 pixels for horizontal overflow. |
| Recover checkout | Completed three required checks, opened the signed evidence affordance, saw recovery carry over to the dashboard, and reset the workspace. |
| Verify a certificate change | Followed NGINX through the order lookup failure and verified rollback. Confirmed that export stayed unavailable while held, distinguished the synthetic export from signed fixture evidence, then reloaded and reset the scenario. |
| Check lifecycle and connector depth | Replayed the issuer, renewal, Apache, BIG-IP, Cloudflare and Azure fixture walkthroughs at desktop, tablet and phone widths. Followed the Cloudflare inventory record directly and verified its displayed upload status. |
| Recover from navigation errors | Exercised the keyboard skip link inside a walkthrough without changing its route. A bad incident filter returned to All work, and an unknown walkthrough displayed a recovery message on the dashboard. |

These are scripted browser checks using synthetic demo data and signed fixtures. First-time investor and operator sessions are still needed to measure discovery time and comprehension. Reduced-motion emulation and keyboard interaction were exercised in Chrome. Screen-reader and physical phone testing remain open.

The evaluation path on the platform page links the browser simulations, RC 25 demo and staging install. In the local Worker preview, Chrome followed the homepage entry at 320, 390, 768 and 1,440 pixels without horizontal overflow. At phone width it opened checkout from the keyboard, verified that two passing checks left recovery pending, then reached the signed report and feedback link after the third check. The certificate walkthrough held on the failed order lookup and exposed its simulation report after verified rollback. The section reuses the platform capability list and existing navigation styles.

### First-time certificate lifecycle walkthrough

A fresh browser previously entered the featured certificate walkthrough at deployment approval. The separate Vault walkthrough used a different workflow and ended at a report. The new path starts at a discovery finding and follows orders.example.test from the expiring ORDER-41 leaf through issuance and NGINX activation of ORDER-42. A successful TLS handshake and a failed West order lookup hold the rollout. The final step verifies both client locations after the independently approved rollback. The expiry finding remains open on ORDER-41.

A scripted Chrome check started on the public homepage and followed all eight actions at 320, 390, 768 and 1,440 pixels. It checked stage changes, keyboard operation, hold and restore states, progress after reload, the simulation download, both signed component fixture links, and reset. The walkthrough preserves one synthetic narrative. The signed Vault and NGINX fixtures cover their respective components separately. First-time investor comprehension remains unmeasured.

### Replay the CycloneDX staging walkthrough

The evidence index links to **Imported checkout trust material** in the Trust Coverage view. It shows one required checkout path and observer at four checkpoints from a synthetic workflow in Trustspan-owned Kubernetes staging. Each checkpoint shows the selected declared assets alongside signed HTTPS observations. The server key stays Unknown when the probe omits its fingerprint, and the same replacement key appears under two different certificates.

The Worker build verifies both signed documents at each checkpoint using the pinned staging coordinator key. It also checks that the original CycloneDX selection matches what signed workflow health records. To replay the download offline from this checkout, run this from the repository root after installing the locked dependencies.

```sh
node --input-type=module -e "import { readFileSync } from 'node:fs'; import { cyclonedxImportRehearsal as replay } from './site/cyclonedx-import-rehearsal.mjs'; console.log(JSON.stringify(replay(JSON.parse(readFileSync('site/evidence/staging-cyclonedx-import.json'))), null, 2));"
```

Chrome exercised all four checkpoints, keyboard navigation, the signed download, and retry after an injected HTTP 503 in the local build. The layout was checked at widths of 320, 390, 768, and 1,440 pixels. This walkthrough uses owned staging evidence for a synthetic checkout. [Trust Observability acceptance and replay](../docs/agenda.md#acceptance-and-replay)

### Operator console replay

`/demo/console/` serves the product console from `console/` without changes. The build rewrites only the console's stylesheet and script addresses in its `index.html` and appends a replay notice. `site/demo/console-replay/replay.mjs` loads first and answers `/api/v1` requests from `recording.json`. Other requests use the network as usual. Requests that were not recorded return an error, which the console displays.

The recording comes from the real coordinator started by `fixtures/enterprise-operator-demo.mjs`. Chrome drove the console through a recording proxy while it opened the three related incidents, acknowledged checkout and added a mitigation note. After the fixture restored authorization, Chrome reviewed the verified recoveries and downloaded the signed incident exports. Each exchange records the step it was observed in and the coordinator response time over loopback. During replay, each response is delayed by its recorded time plus a modeled 120 ms round trip and transfer time, between 150 ms and 3 s. Each operator POST moves to the next recorded step. **Simulate fix: restore authorization** stands in for the demo's terminal `recover` command. A visitor's mitigation note appears in the timeline. The signed exports keep the recorded note. To re-record after console or coordinator changes, run this command with Chrome installed.

```sh
TRUSTSPAN_PLAYWRIGHT=/path/to/playwright/index.mjs node site/demo/console-replay/record.mjs
```
