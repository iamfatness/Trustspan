import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [inputDir, outputDir] = process.argv.slice(2);
if (!inputDir || !outputDir) throw new Error('Usage: node site/render-cutover-demo.mjs <reports> <output>');
const output = resolve(outputDir);
const stage = 'trust-chain.cutover-b.';
const scenes = [
  { folder: 'baseline', title: '1. Known-good baseline', explanation: 'Both TLS connections verify. The origin delivers the expected fixture.' },
  { folder: 'stale-origin-trust', title: '2. Stale upstream trust', explanation: 'The client still reaches the proxy. The proxy rejects the origin certificate chain.' },
  { folder: 'approved-origin-trust', title: '3. Approved recovery', explanation: 'The same origin leaf passes after the proxy applies the approved bundle.' },
  { folder: 'missing-upstream-evidence', title: '4. Missing upstream evidence', explanation: 'The payload arrives, but missing evidence blocks promotion.' },
];
const verdicts = { pass: 'PASS', fail: 'FAIL', unknown: 'UNKNOWN' };
const labels = {
  verified: 'Verified', delivered: 'Bytes and SHA-256 verified', 'untrusted-chain': 'Untrusted chain',
  'gateway-error': 'Gateway error · no verified receipt',
};
const colors = { pass: '0xa3edd2', fail: '0xffb3a8', unknown: '0xf6d583' };
const scratch = mkdtempSync(join(tmpdir(), 'trustspan-demo-'));
const font = process.platform === 'win32' ? 'consola.ttf' : 'DejaVuSans.ttf';
const fontPath = process.platform === 'win32'
  ? join(process.env.WINDIR ?? 'C:/Windows', 'Fonts', font)
  : '/usr/share/fonts/truetype/dejavu/' + font;

function ffmpeg(args) {
  const result = spawnSync('ffmpeg', ['-nostdin', '-hide_banner', '-loglevel', 'error', '-y', ...args],
    { cwd: scratch, encoding: 'utf8' });
  if (result.status !== 0) throw new Error(result.stderr || result.error?.message || 'ffmpeg failed');
}

function draw(name, value, x, y, size, color = '0xe8f2ff') {
  writeFileSync(join(scratch, name + '.txt'), value);
  return 'drawtext=fontfile=' + font + ':textfile=' + name + '.txt:expansion=none:x=' + x + ':y=' + y +
    ':fontsize=' + size + ':fontcolor=' + color;
}

try {
  copyFileSync(fontPath, join(scratch, font));
  const segments = [];
  for (const [index, scene] of scenes.entries()) {
    const result = JSON.parse(readFileSync(join(inputDir, scene.folder, 'release-check.json'), 'utf8'));
    const observed = suffix => result.rules.find(rule => rule.id === stage + suffix)?.observed;
    const upstream = observed('proxy-to-origin');
    const revision = observed('trust-revision');
    const workload = observed('workload');
    const verdict = verdicts[result.verdict];
    const source = result.sourceCommit;
    if (!verdict || !source || !observed('client-to-proxy') || !workload) throw new Error('Missing demo evidence');
    const receipt = workload.outcome === 'delivered' ? workload.bytes + ' bytes · SHA-256 verified' : labels[workload.outcome];
    const filters = [
      'drawbox=x=50:y=52:w=1180:h=620:color=0x17263b:t=fill',
      'drawbox=x=50:y=52:w=1180:h=5:color=0x57d9d0:t=fill',
      draw('brand', 'Trustspan v0.3  /  Reference evidence', 92, 90, 24, '0x96dedc'),
      draw('stage', scene.title, 92, 144, 44),
      draw('verdict', 'RELEASE CHECK  ' + verdict, 92, 210, 25, colors[result.verdict]),
      'drawbox=x=92:y=263:w=1096:h=1:color=0x45627d:t=fill',
      draw('labels', 'Client to proxy\nProxy to origin\nWorkload', 92, 295, 29) + ':line_spacing=32',
      draw('values', [
        labels[observed('client-to-proxy').outcome],
        upstream ? labels[upstream.outcome] + ' · ' + revision : 'Unknown · verifier evidence withheld',
        receipt,
      ].join('\n'), 446, 295, 29, '0xc9e7f8') + ':line_spacing=32',
      draw('explanation', scene.explanation, 92, 531, 22),
      draw('source', 'Source ' + source.slice(0, 12) + '   |   trustspan.iamfatness.us/evidence/', 92, 607, 18, '0xa9c2d5'),
    ];
    const image = 'scene-' + index + '.png';
    const segment = 'scene-' + index + '.mp4';
    ffmpeg(['-f', 'lavfi', '-i', 'color=c=0x0b1321:s=1280x720', '-vf', filters.join(','),
      '-frames:v', '1', '-threads', '1', image]);
    ffmpeg(['-loop', '1', '-framerate', '24', '-i', image, '-t', '18', '-c:v', 'libx264', '-threads', '2',
      '-preset', 'veryfast', '-pix_fmt', 'yuv420p', segment]);
    segments.push("file '" + segment + "'");
    if (scene.folder === 'stale-origin-trust') copyFileSync(join(scratch, image), join(output, 'trustspan-cutover-preview.png'));
  }
  writeFileSync(join(scratch, 'scenes.txt'), segments.join('\n') + '\n');
  ffmpeg(['-f', 'concat', '-safe', '1', '-i', 'scenes.txt', '-c', 'copy', '-movflags', '+faststart',
    join(output, 'trustspan-cutover-demo.mp4')]);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
