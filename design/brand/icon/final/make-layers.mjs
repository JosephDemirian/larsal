// Writes the Larsal app icon (Icon Composer format) from one geometry:
//   AppIcon.icon/icon.json, AppIcon.icon/Assets/shell.svg, AppIcon.icon/Assets/pearl.svg
// The mark: a coiled shell cut into chambers, with the pearl at its heart (design/brand/IDEA.md).
// macOS draws the rounded tile, glass, shadow and the dark, tinted and clear looks; we draw flat layers only.
// Run: node design/brand/icon/final/make-layers.mjs
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, 'AppIcon.icon');
mkdirSync(join(out, 'Assets'), { recursive: true });

const TAU = Math.PI * 2;
const G = {
  a: 36, b: 0.18,           // log spiral r = a * e^(b t)
  from: 1.4 * Math.PI,      // first chamber starts here (inner bits sit under the pearl)
  to: 4 * Math.PI,          // the lip
  step: Math.PI / 2.6,      // one chamber per 69 degrees: 7 chambers
  bulge: 0.35,              // how far each chamber wall curves forward (radians)
  turn: -24,                // tilt of the whole shell (degrees)
  box: 580,                 // shell size on the 1024 canvas (about 57 percent)
  gap: 16,                  // gap between chambers, px on the canvas
  pearl: 64,                // pearl radius, px on the canvas
  pearlGap: 18,             // clear ring between pearl and shell, px
  inner: '#5cb5c7',         // chamber colour at the centre
  outer: '#e8f8fb',         // chamber colour at the lip
  tile: '#1b6c80',          // Larsal teal, the background fill
  tileDark: '#0c3540',      // the background in dark mode: deep teal, not black
  pearlFill: '#ffffff',
};

const r = (t) => G.a * Math.exp(G.b * t);
const rot = ([x, y], deg) => { const a = deg * Math.PI / 180; return [x * Math.cos(a) - y * Math.sin(a), x * Math.sin(a) + y * Math.cos(a)]; };
const P = (t, rr) => rot([rr * Math.cos(t), -rr * Math.sin(t)], G.turn);

// Fit the outer turn into the box, centred on the canvas.
const outline = []; for (let t = G.to - TAU; t <= G.to; t += 0.01) outline.push(P(t, r(t)));
const xs = outline.map((p) => p[0]), ys = outline.map((p) => p[1]);
const s = G.box / Math.max(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys));
const cx = 512 - s * (Math.max(...xs) + Math.min(...xs)) / 2, cy = 512 - s * (Math.max(...ys) + Math.min(...ys)) / 2;
const px = ([x, y]) => [cx + s * x, cy + s * y];
const d = (pts) => 'M' + pts.map((p) => px(p).map((v) => v.toFixed(2)).join(' ')).join('L') + 'Z';
const half = G.gap / 2 / s; // half the gap, in spiral units

// One chamber: outer curve, forward wall, inner curve, back wall; every edge pulled in by half the gap.
function chamber(t1, t2) {
  const m = Math.max(24, Math.ceil((t2 - t1) / 0.01)), pts = [];
  const rad = (t, u) => (r(t) - half) + ((r(t - TAU) + half) - (r(t) - half)) * u;
  const wall = (t, u, sign) => { const rr = rad(t, u); return P(t + G.bulge * Math.sin(Math.PI * u) + sign * half / rr, rr); };
  for (let j = 0; j <= m; j++) { const t = t1 + (t2 - t1) * j / m; pts.push(P(t, r(t) - half)); }
  for (let j = 0; j <= 20; j++) pts.push(wall(t2, j / 20, -1));
  for (let j = m; j >= 0; j--) { const t = t1 + (t2 - t1) * j / m; pts.push(P(t, r(t - TAU) + half)); }
  for (let j = 20; j >= 0; j--) pts.push(wall(t1, j / 20, +1));
  return pts;
}

const mix = (a, b, f) => '#' + [0, 2, 4].map((i) => Math.round(parseInt(a.slice(1 + i, 3 + i), 16) * (1 - f) + parseInt(b.slice(1 + i, 3 + i), 16) * f).toString(16).padStart(2, '0')).join('');
const n = Math.ceil((G.to - G.from) / G.step - 1e-9);
const [pcx, pcy] = px([0, 0]);
const svg = (body) => `<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">\n${body}\n</svg>\n`;

// The pearl sits at the spiral's centre. Any chamber point inside the pearl's clear ring is pushed out onto
// that ring, so the shell leaves a clean round seat and no shapes overlap. Chambers wholly inside are dropped.
const seat = (G.pearl + G.pearlGap) / s;
const clamp = ([x, y]) => { const m = Math.hypot(x, y); return m < seat ? [x * seat / m, y * seat / m] : [x, y]; };
const chambers = [];
for (let i = 0; i < n; i++) {
  const t1 = G.from + i * G.step, t2 = Math.min(t1 + G.step, G.to);
  if (r(t2) - half <= seat) continue;
  chambers.push(`  <path fill="${mix(G.inner, G.outer, i / (n - 1))}" d="${d(chamber(t1, t2).map(clamp))}"/>`);
}
writeFileSync(join(out, 'Assets', 'shell.svg'), svg(chambers.join('\n')));
writeFileSync(join(out, 'Assets', 'pearl.svg'), svg(`  <circle cx="${pcx.toFixed(2)}" cy="${pcy.toFixed(2)}" r="${G.pearl}" fill="${G.pearlFill}"/>`));

const srgb = (hex) => 'srgb:' + [0, 2, 4].map((i) => (parseInt(hex.slice(1 + i, 3 + i), 16) / 255).toFixed(5)).join(',') + ',1.00000';
writeFileSync(join(out, 'icon.json'), JSON.stringify({
  'fill-specializations': [
    { value: { 'automatic-gradient': srgb(G.tile) } },
    { appearance: 'dark', value: { 'automatic-gradient': srgb(G.tileDark) } },
  ],
  groups: [
    { layers: [{ glass: true, 'image-name': 'pearl.svg', name: 'pearl',
        // the pearl stays white in every look (dark mode would otherwise recolour a white layer)
        'fill-specializations': [{ value: { solid: srgb(G.pearlFill) } }, { appearance: 'dark', value: { solid: srgb(G.pearlFill) } }] }],
      shadow: { kind: 'neutral', opacity: 0.5 }, translucency: { enabled: false, value: 0.5 } },
    { layers: [{ glass: true, 'image-name': 'shell.svg', name: 'shell' }], shadow: { kind: 'neutral', opacity: 0.5 }, translucency: { enabled: false, value: 0.5 } },
  ],
  'supported-platforms': { squares: ['macOS'] },
}, null, 2) + '\n');
console.log(`wrote ${n} chambers, pearl at ${pcx.toFixed(1)},${pcy.toFixed(1)}, scale ${s.toFixed(3)}`);
