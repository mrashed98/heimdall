// Renders the animated diagrams in public/diagrams/ from the scenes below.
//
//   node scripts/diagrams.mjs            # every scene
//   node scripts/diagrams.mjs ci-gate    # one scene, by name
//
// Each scene is boxes, arrows and a story: a list of steps, each lighting a
// chain of arrows with a moving dot and a caption. Frames are drawn as SVG,
// rasterised with sharp and joined into a GIF with ffmpeg (needed on PATH).
// The scenes are data: when the architecture changes, edit the scene and
// rerun this script.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'public', 'diagrams');
const FPS = 12;
const STEP_FRAMES = 26; // one story step
const FINAL_FRAMES = 36; // the closing frame with every arrow lit

// The site's dark palette (src/styles/custom.css).
const C = {
  bg: '#0b1013',
  panel: '#11181c',
  box: '#172228',
  line: '#2c3c45',
  dim: '#5b6a72',
  text: '#ece6d8',
  sub: '#98a6ad',
  gold: '#d6a24e',
  goldHigh: '#f2cd85',
  sky: '#74aac0',
  ember: '#f2872f',
  pass: '#6cc08b',
  fail: '#e06c5f',
};
const FONT = "'Helvetica Neue', Helvetica, Arial, sans-serif";

// ---------------------------------------------------------------- scenes

// A box: [x, y, w, h], a title, an optional second line, an optional kind
// (group: a dashed container drawn behind; store: Postgres; out: a result).
const architecture = {
  name: 'architecture',
  width: 1200,
  height: 630,
  title: 'How Heimdall works',
  boxes: {
    pod: { r: [310, 140, 580, 290], t: 'Heimdall', s: 'one Rust binary · one pod · 1 GB / 1 CPU cap', kind: 'group' },
    cluster: { r: [30, 160, 240, 70], t: 'Your cluster or Docker host', s: 'pods · Helm · ArgoCD · nodes' },
    ci: { r: [30, 255, 240, 70], t: 'CI pipeline', s: 'syft SBOM → heimdall gate' },
    cron: { r: [30, 350, 240, 70], t: 'Image SBOM CronJob', s: 'syft, its own limits' },
    you: { r: [30, 445, 240, 70], t: 'You', s: 'web console · CLI · HTTP API' },
    adv: { r: [330, 50, 260, 60], t: 'Advisory feeds', s: 'OSV · NVD · Kubernetes CVEs · EPSS' },
    rel: { r: [610, 50, 260, 60], t: 'Release sources', s: 'GitHub · endoflife.date · registries' },
    sight: { r: [335, 190, 155, 74], t: 'Sight', s: 'reads what runs' },
    watchers: { r: [525, 190, 155, 74], t: 'Feeds · Watchers', s: 'scheduled loops' },
    metrics: { r: [715, 190, 155, 74], t: '/metrics · OTLP', s: 'JSON logs on stdout' },
    bifrost: { r: [335, 320, 155, 74], t: 'Bifröst', s: 'HTTP API + console' },
    matcher: { r: [525, 320, 155, 74], t: 'Matcher', s: 'inventory × advisories' },
    gjall: { r: [715, 320, 155, 74], t: 'Gjallarhorn', s: 'paced alert queue' },
    pg: { r: [335, 465, 535, 60], t: 'Postgres', s: 'the only state: inventory, advisories, findings, alert queue', kind: 'store' },
    channels: { r: [930, 310, 240, 94], t: 'Alert channels', s: 'Teams · Slack · Discord · email', s2: 'PagerDuty · Jira · webhooks …' },
    prom: { r: [930, 190, 240, 74], t: 'Prometheus / OTel', s: 'your monitoring' },
  },
  // An arrow: a list of points.
  edges: {
    clusterSight: [[270, 195], [300, 195], [300, 227], [335, 227]],
    ciBif: [[270, 290], [305, 290], [305, 340], [335, 340]],
    cronBif: [[270, 385], [335, 385]],
    youBif: [[270, 480], [305, 480], [305, 372], [335, 372]],
    sightPg: [[490, 227], [507, 227], [507, 465]],
    bifPg: [[412, 394], [412, 465]],
    advWatch: [[470, 110], [470, 160], [580, 160], [580, 190]],
    relWatch: [[740, 110], [740, 160], [625, 160], [625, 190]],
    watchMatch: [[602, 264], [602, 320]],
    pgMatch: [[580, 465], [580, 394]],
    matchPg: [[625, 394], [625, 465]],
    matchGj: [[680, 357], [715, 357]],
    gjChan: [[870, 357], [930, 357]],
    metProm: [[870, 227], [930, 227]],
  },
  steps: [
    { edges: ['clusterSight', 'sightPg'], c: 'Sight reads what runs in your cluster (read-only) and stores it as inventory.' },
    { edges: ['ciBif', 'bifPg'], c: 'CI uploads an SBOM through Bifröst; the default branch becomes inventory too.' },
    { edges: ['cronBif', 'bifPg'], c: 'A CronJob makes SBOMs for images that have none, so their packages count.' },
    { edges: ['advWatch', 'watchMatch'], also: ['relWatch'], c: 'Scheduled loops refresh OSV, NVD and Kubernetes CVEs; Watchers poll release sources.' },
    { edges: ['pgMatch', 'matchPg'], c: 'The matcher joins inventory with advisories and opens or resolves findings.' },
    { edges: ['matchGj', 'gjChan'], c: 'Gjallarhorn alerts once on each channel that covers the realm and severity.' },
    { edges: ['youBif'], c: 'You triage findings and file oaths in the console, CLI or API.' },
    { edges: ['metProm'], c: 'Heimdall serves Prometheus metrics on /metrics and exports traces over OTLP.' },
  ],
  final: 'Everything runs in one process; Postgres is the only state.',
};

const gate = {
  name: 'ci-gate',
  width: 1200,
  height: 480,
  title: 'The CI gate (Hofund)',
  boxes: {
    push: { r: [30, 130, 170, 74], t: 'git push', s: 'your repository' },
    build: { r: [240, 130, 170, 74], t: 'Build', s: 'image or source' },
    sbom: { r: [450, 130, 170, 74], t: 'syft', s: 'CycloneDX SBOM' },
    gate: { r: [660, 130, 190, 74], t: 'heimdall gate', s: '--fail-on high' },
    server: { r: [660, 270, 190, 110], t: 'Heimdall server', s: 'OSV, else GitHub', s2: 'advisories · oaths' },
    pass: { r: [900, 90, 270, 74], t: 'exit 0 · pass', s: 'nothing at or above --fail-on', kind: 'pass' },
    fail: { r: [900, 190, 270, 74], t: 'exit 1 · fail', s: 'a vulnerability or a bad license', kind: 'fail' },
    unver: { r: [900, 290, 270, 74], t: 'exit 2 · unverified', s: 'no answer or an error, never a pass', kind: 'warn' },
    inv: { r: [450, 290, 170, 74], t: 'Inventory', s: 'default branch only', kind: 'store' },
  },
  edges: {
    a: [[200, 167], [240, 167]],
    b: [[410, 167], [450, 167]],
    c: [[620, 167], [660, 167]],
    up: [[730, 204], [730, 270]],
    down: [[780, 270], [780, 204]],
    toInv: [[660, 327], [620, 327]],
    toPass: [[850, 150], [875, 150], [875, 127], [900, 127]],
    toFail: [[850, 180], [875, 180], [875, 227], [900, 227]],
    toUnver: [[850, 195], [865, 195], [865, 327], [900, 327]],
  },
  steps: [
    { edges: ['a', 'b'], c: 'Your pipeline builds, then syft lists every component in a CycloneDX SBOM.' },
    { edges: ['c', 'up'], c: 'heimdall gate sends the SBOM to the server, which answers within 60 seconds.' },
    { edges: ['toInv'], c: 'On the default branch the SBOM also becomes the service’s inventory.' },
    { edges: ['down', 'toPass'], c: 'Exit 0: nothing at or above --fail-on, outside an active oath.' },
    { edges: ['down', 'toFail'], c: 'Exit 1: a vulnerability at or above --fail-on, or a license your policy rejects.' },
    { edges: ['down', 'toUnver'], c: 'Exit 2: some components could not be checked, or an error. It never passes silently.' },
  ],
  final: 'heimdall scan gives the same verdict with no server at all.',
};

const matching = {
  name: 'matching',
  width: 1200,
  height: 560,
  title: 'From component to alert',
  boxes: {
    comp: { r: [30, 200, 200, 90], t: 'A component', s: 'purl + version', s2: 'pkg:npm/lodash@4.17.11' },
    osv: { r: [290, 110, 200, 74], t: 'OSV', s: 'batch query by purl' },
    nvd: { r: [290, 300, 200, 74], t: 'NVD', s: 'CPE match, local' },
    merge: { r: [550, 200, 200, 90], t: 'One advisory', s: 'same CVE counted once', s2: 'higher severity wins' },
    oath: { r: [550, 380, 200, 74], t: 'Oath?', s: 'snoozed or ignored' },
    finding: { r: [810, 200, 170, 90], t: 'Finding', s: 'opened once, kept', s2: 'up to date, resolved' },
    alert: { r: [1020, 200, 150, 90], t: 'Alert', s: 'one card,', s2: 'sent once' },
  },
  edges: {
    toOsv: [[230, 230], [260, 230], [260, 147], [290, 147]],
    toNvd: [[230, 260], [260, 260], [260, 337], [290, 337]],
    osvM: [[490, 147], [520, 147], [520, 230], [550, 230]],
    nvdM: [[490, 337], [520, 337], [520, 260], [550, 260]],
    mF: [[750, 245], [810, 245]],
    oathF: [[750, 417], [895, 417], [895, 290]],
    fA: [[980, 245], [1020, 245]],
  },
  steps: [
    { edges: ['toOsv', 'toNvd'], c: 'Every component is checked against OSV and NVD; neither is mirrored.' },
    { edges: ['osvM', 'nvdM'], c: 'Records for the same CVE (GHSA-, GO-, NVD) collapse into one advisory.' },
    { edges: ['mF'], c: 'The match becomes a finding with a stable key and a fix suggestion.' },
    { edges: ['oathF'], c: 'An oath snoozes or ignores it, with a reason, under any of its ids.' },
    { edges: ['fA'], c: 'New findings alert once. A finding resolves when the component goes away.' },
  ],
  final: 'EPSS scores sit beside each finding, so you can fix the likeliest exploit first.',
};

const SCENES = [architecture, gate, matching];

// ---------------------------------------------------------------- drawing

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const ease = (p) => (p < 0.5 ? 2 * p * p : 1 - (-2 * p + 2) ** 2 / 2);

function length(pts) {
  let n = 0;
  for (let i = 1; i < pts.length; i++) n += Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
  return n;
}

// The part of a polyline from its start to fraction p, and the point there.
function partial(pts, p) {
  let left = length(pts) * p;
  const out = [pts[0]];
  for (let i = 1; i < pts.length; i++) {
    const [ax, ay] = pts[i - 1];
    const [bx, by] = pts[i];
    const seg = Math.hypot(bx - ax, by - ay);
    if (left <= seg) {
      const f = seg ? left / seg : 0;
      const end = [ax + (bx - ax) * f, ay + (by - ay) * f];
      out.push(end);
      return { pts: out, at: end };
    }
    left -= seg;
    out.push(pts[i]);
  }
  return { pts: out, at: pts[pts.length - 1] };
}

const poly = (pts) => pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');

function boxColor(kind, lit) {
  const tone = { pass: C.pass, fail: C.fail, warn: C.gold, store: C.sky }[kind];
  if (lit) return tone ?? C.gold;
  return tone ? tone + '88' : C.line;
}

function drawBox(b, lit) {
  const [x, y, w, h] = b.r;
  if (b.kind === 'group') {
    return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="18" fill="${C.panel}" stroke="${C.gold}55" stroke-width="1.5" stroke-dasharray="6 6"/>
<text x="${x + 18}" y="${y + 30}" font-size="19" font-weight="700" fill="${C.gold}" letter-spacing="2">${esc(b.t.toUpperCase())}</text>
<text x="${x + w - 18}" y="${y + h - 14}" font-size="13" fill="${C.sub}" text-anchor="end">${esc(b.s)}</text>`;
  }
  const stroke = boxColor(b.kind, lit);
  const glow = lit ? `<rect x="${x - 4}" y="${y - 4}" width="${w + 8}" height="${h + 8}" rx="16" fill="none" stroke="${stroke}" stroke-opacity=".25" stroke-width="6"/>` : '';
  const lines = [b.s, b.s2].filter(Boolean);
  const top = y + h / 2 - (lines.length * 18) / 2 + 4;
  const sub = lines
    .map((s, i) => `<text x="${x + w / 2}" y="${top + 18 + i * 18}" font-size="13.5" fill="${C.sub}" text-anchor="middle">${esc(s)}</text>`)
    .join('');
  return `${glow}<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="12" fill="${C.box}" stroke="${stroke}" stroke-width="${lit ? 2.5 : 1.5}"/>
<text x="${x + w / 2}" y="${top}" font-size="17" font-weight="700" fill="${lit ? C.text : '#cfc8b8'}" text-anchor="middle">${esc(b.t)}</text>${sub}`;
}

// Which boxes an arrow touches: those its ends sit on or next to.
function touches(scene, pts) {
  const near = ([px, py], [x, y, w, h]) => px >= x - 6 && px <= x + w + 6 && py >= y - 6 && py <= y + h + 6;
  const ends = [pts[0], pts[pts.length - 1]];
  return Object.entries(scene.boxes)
    .filter(([, b]) => b.kind !== 'group' && ends.some((e) => near(e, b.r)))
    .map(([k]) => k);
}

// One frame. `step` is the story index (or -1 for the final frame), `p` the
// progress through it (0..1).
function frame(scene, step, p) {
  const lit = new Set();
  const drawn = {}; // edge id -> fraction drawn (1 = whole)
  let dot = null;
  let caption;
  if (step < 0) {
    for (const k of Object.keys(scene.edges)) drawn[k] = 1;
    for (const k of Object.keys(scene.boxes)) lit.add(k);
    caption = scene.final;
  } else {
    const s = scene.steps[step];
    caption = s.c;
    // The chain is drawn in the first 75% of the step, one arrow after another.
    const t = Math.min(1, p / 0.75) * s.edges.length;
    s.edges.forEach((id, i) => {
      const f = ease(Math.max(0, Math.min(1, t - i)));
      if (t > i) {
        drawn[id] = f;
        const part = partial(scene.edges[id], f);
        if (f < 1) dot = part.at;
        const ends = touches(scene, scene.edges[id]);
        for (const b of f >= 1 ? ends : ends.slice(0, 1)) lit.add(b);
      }
    });
    for (const id of s.also ?? []) {
      drawn[id] = ease(Math.min(1, t / s.edges.length));
      for (const b of touches(scene, scene.edges[id])) lit.add(b);
    }
    if (!dot && t >= s.edges.length) {
      // Hold: the last arrow stays lit, its end box pulses.
      const last = scene.edges[s.edges[s.edges.length - 1]];
      dot = last[last.length - 1];
    }
  }

  const { width: W, height: H } = scene;
  const parts = [];
  parts.push(`<rect width="${W}" height="${H}" fill="${C.bg}"/>`);
  // Title and the Bifröst line.
  parts.push(`<text x="30" y="34" font-size="15" font-weight="700" fill="${C.gold}" letter-spacing="3">${esc(scene.title.toUpperCase())}</text>`);
  parts.push(`<defs><linearGradient id="bif" x1="0" x2="1"><stop offset="0" stop-color="${C.sky}"/><stop offset=".5" stop-color="${C.gold}"/><stop offset="1" stop-color="${C.ember}"/></linearGradient>
<marker id="ah" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${C.dim}"/></marker>
<marker id="ahl" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${C.gold}"/></marker></defs>`);
  parts.push(`<rect x="0" y="${H - 4}" width="${W}" height="4" fill="url(#bif)"/>`);

  // Group containers first, then arrows, then boxes on top.
  for (const b of Object.values(scene.boxes)) if (b.kind === 'group') parts.push(drawBox(b, false));
  for (const [id, pts] of Object.entries(scene.edges)) {
    parts.push(`<polyline points="${poly(pts)}" fill="none" stroke="${C.line}" stroke-width="2" marker-end="url(#ah)"/>`);
  }
  for (const [id, f] of Object.entries(drawn)) {
    const part = partial(scene.edges[id], f);
    const end = f >= 1 ? ' marker-end="url(#ahl)"' : '';
    parts.push(`<polyline points="${poly(part.pts)}" fill="none" stroke="${C.gold}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"${end}/>`);
  }
  for (const [k, b] of Object.entries(scene.boxes)) if (b.kind !== 'group') parts.push(drawBox(b, lit.has(k)));
  if (dot) {
    const pulse = 7 + 3 * Math.sin(p * Math.PI * 6);
    parts.push(`<circle cx="${dot[0]}" cy="${dot[1]}" r="${pulse + 7}" fill="${C.goldHigh}" fill-opacity=".18"/>`);
    parts.push(`<circle cx="${dot[0]}" cy="${dot[1]}" r="${pulse}" fill="${C.goldHigh}"/>`);
  }

  // Caption bar with the step counter.
  const n = scene.steps.length;
  const label = step < 0 ? '' : `${step + 1} / ${n}`;
  parts.push(`<rect x="30" y="${H - 66}" width="${W - 60}" height="44" rx="10" fill="${C.panel}" stroke="${C.line}"/>`);
  parts.push(`<text x="50" y="${H - 38}" font-size="17" fill="${C.text}">${esc(caption)}</text>`);
  parts.push(`<text x="${W - 50}" y="${H - 38}" font-size="14" fill="${C.sub}" text-anchor="end">${label}</text>`);
  for (let i = 0; i < n; i++) {
    const on = step < 0 || i <= step;
    parts.push(`<rect x="${W - 30 - (n - i) * 26}" y="22" width="20" height="5" rx="2.5" fill="${on ? C.gold : C.line}"/>`);
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" font-family="${FONT}">${parts.join('\n')}</svg>`;
}

// ---------------------------------------------------------------- output

async function render(scene) {
  const dir = mkdtempSync(join(tmpdir(), `heimdall-${scene.name}-`));
  try {
    let i = 0;
    const write = (svg) => sharp(Buffer.from(svg)).png().toFile(join(dir, `f${String(i++).padStart(4, '0')}.png`));
    for (let s = 0; s < scene.steps.length; s++) {
      for (let f = 0; f < STEP_FRAMES; f++) await write(frame(scene, s, f / (STEP_FRAMES - 1)));
    }
    for (let f = 0; f < FINAL_FRAMES; f++) await write(frame(scene, -1, 0));
    // A poster (the closing frame) for places that cannot show a GIF.
    await sharp(Buffer.from(frame(scene, -1, 0))).png().toFile(join(OUT, `${scene.name}.png`));
    const gif = join(OUT, `${scene.name}.gif`);
    execFileSync('ffmpeg', [
      '-loglevel', 'error', '-y', '-framerate', String(FPS), '-i', join(dir, 'f%04d.png'),
      '-vf', 'split[a][b];[a]palettegen=max_colors=64:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle',
      '-loop', '0', gif,
    ]);
    console.log(`${gif} (${i} frames)`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

mkdirSync(OUT, { recursive: true });
const only = process.argv[2];
const chosen = only ? SCENES.filter((s) => s.name === only) : SCENES;
if (!chosen.length) {
  console.error(`no scene named ${only}; scenes: ${SCENES.map((s) => s.name).join(', ')}`);
  process.exit(1);
}
for (const scene of chosen) await render(scene);
