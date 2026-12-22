// Version numbers: comparing them, and deciding whether a version is inside a CVE's published ranges.
// Used by the "Am I affected?" page in the browser and by the build (affected.js) and its tests in Node.
//
// Ranges for one product look like
//   { p: "Fortinet FortiOS", a: [[from, to, inclusive, changes?]], s: [[from, to, inclusive]], d: 1 }
// a = affected ranges, s = safe ranges, d = "affected unless listed as safe" (how the Linux kernel reports).
// An empty "from" means "every older version"; "to" can end in * ("6.1.*", or just "*").

const parts = v => (String(v).toLowerCase().replace(/\bupdate\s*/g, 'u').replace(/^v(?=\d)/, '').match(/\d+|[a-z]+|\*/g) || []).map(x => (/^\d/.test(x) ? +x : x));
const PRE = /^(alpha|beta|b|rc|pre|preview|dev|snapshot|m)$/;

// -1, 0 or 1. 8.0 U3m > 8.0 U3 > 8.0; 10.2.9-h1 > 10.2.9; 2.0-rc1 < 2.0; 6.1.* is above every 6.1.x.
export function cmp(a, b) {
  const x = parts(a), y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i], q = y[i];
    if (p === q) continue;
    if (p === '*') return 1;
    if (q === '*') return -1;
    if (p === undefined) { if (q === 0) continue; return PRE.test(q) ? 1 : -1; }
    if (q === undefined) { if (p === 0) continue; return PRE.test(p) ? -1 : 1; }
    if (typeof p === typeof q) return p < q ? -1 : 1;
    // A number against letters: 1.2.3 vs 1.2rc3 (pre-release is older), 12.4(5) vs 12.4T (letters are a later train).
    if (typeof p === 'number') return PRE.test(q) ? 1 : p === 0 ? -1 : 1;
    return PRE.test(p) ? -1 : q === 0 ? 1 : -1;
  }
  return 0;
}
const nums = v => parts(v).filter(x => typeof x === 'number');
const sameBranch = (a, b, n) => { const x = nums(a), y = nums(b); for (let i = 0; i < n; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return false; return true; };
const HOTFIX = /-h\d+$/i;
const baseOf = v => String(v).replace(HOTFIX, '');
const above = (v, from) => !from || cmp(v, from) >= 0;
const below = (v, to, inc) => to === '*' || (inc ? cmp(v, to) <= 0 : cmp(v, to) < 0);

export const isVersion = v => /\d/.test(String(v || ''));

// → { r: 'yes' | 'no' | 'unknown', fix: 'version' | '', after: 'last affected version' | '' }
export function check(prod, v) {
  const a = prod.a || [], s = prod.s || [];
  if (!a.length && !s.length) return { r: 'unknown' };
  const inSafe = s.some(([f, t, inc]) => above(v, f) && below(v, t, inc));
  if (inSafe) return { r: 'no' };
  if (prod.d && s.length) {
    // Affected unless listed as safe. Suggest the first fixed release of this version's own line, else the next one up.
    const ups = s.map(x => x[0]).filter(f => f && cmp(f, v) > 0).sort(cmp);
    return { r: 'yes', fix: ups.find(f => sameBranch(f, v, 2)) || ups[0] || '' };
  }
  const windows = /\bwindows\b/i.test(prod.p || '') && nums(v)[0] === 10;
  // Several "everything before X" ranges are one per product line: only the line of this version counts.
  const open = a.filter(x => !x[0] && x[1] !== '*');
  const lines = open.length > 1 ? open : [];
  let sawLine = false;
  for (const [from, to, inc, changes] of a) {
    if (windows && to !== '*' && !sameBranch(v, to, 3)) continue;
    if (lines.length && !from && to !== '*') {
      const own = lines.filter(x => sameBranch(x[1], v, 2)), major = lines.filter(x => sameBranch(x[1], v, 1));
      const mine = own.length ? own : major;
      if (mine.length) { sawLine = true; if (!mine.some(x => x[1] === to)) continue; }
      else if (cmp(v, lines.map(x => x[1]).sort(cmp)[0]) > 0) continue;
    }
    if (!above(v, from) || !below(v, to, inc)) continue;
    if (from && to === '*' && !sameBranch(v, from, 2)) continue;      // "17.1.0 to *" is the 17.1 line
    const ch = (changes || []).filter(isVersion);
    if (ch.some(c => cmp(v, c) >= 0 && (!HOTFIX.test(c) || baseOf(c) === baseOf(v)))) continue;
    const next = ch.filter(c => cmp(c, v) > 0 && baseOf(c) === baseOf(v)).sort(cmp)[0];
    const fix = next || (!inc && to !== '*' ? to : '');
    // "Affected up to and including X": a listed safe version above it is the fix.
    const safe = fix ? '' : s.map(x => x[0]).filter(f => f && cmp(f, v) > 0).sort(cmp)[0] || '';
    return { r: 'yes', fix: fix || safe, after: inc && !fix && !safe && to !== '*' && from !== to ? to : '' };
  }
  if (a.some(([from, to]) => from && to !== '*' && sameBranch(from, v, 2) && cmp(v, to) >= 0)) sawLine = true;   // past the end of its own line
  if (lines.length && !sawLine) {
    const top = lines.map(x => x[1]).sort(cmp).at(-1);
    if (cmp(v, top) < 0) return { r: 'unknown' };
  }
  return { r: 'no' };
}
