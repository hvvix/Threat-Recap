// Data for the "Am I affected?" page: every CVE in CISA's Known Exploited Vulnerabilities catalog with the
// affected version ranges from its official CVE record, written to public/data/affected.json.
import { cmp, isVersion } from './public/versions.js';

export const RANGE_V = 1;          // raise to have every record read again after changing rangesFrom()
const MAX_PRODUCTS = 60, MAX_EXACT = 400;

const NA = /^(n\/?a|unknown|unspecified|none|-)?$/i;
const COMMIT = /^[0-9a-f]{12,64}$/i;
const start = v => (NA.test(String(v ?? '').trim()) || /^[*0]$/.test(String(v).trim()) ? '' : String(v).trim());
// "14.1-73.37 FIPS" and "23.9.7 " → the version itself; text without a version, commit IDs and rpm epochs → ''.
const bare = v => {
  const s = String(v ?? '').trim();
  if (s === '*') return s;
  if (COMMIT.test(s) || /^\d+:/.test(s) || /^https?:/i.test(s)) return '';
  const m = s.replace(/\\/g, '').match(/^v?\d[\w.()*:-]*(?:\s*(?:U|Update|Patch|HF|SP)\s*\d+\w*)?|^r\d[\w.]*/i);
  return m ? m[0].replace(/[.,:]$/, '').replace(/\.x\*?$/i, '.*') : '';
};

// Version fields that are sentences: ">= 1.2, < 1.5", "before 6.0.48", "10.2.1.9-57sv and earlier versions",
// "Apache Flink 1.11.0 to 1.11.2".
function fromText(text) {
  const s = String(text).replace(/\\/g, '');
  const V = '(v?\\d[\\w.()-]*)';
  const ops = [...s.matchAll(new RegExp(`(>=|<=|=<|<|>|≤|≥)\\s*${V}`, 'g'))];
  if (ops.length) {
    const out = []; let from = '';
    for (const [, op, v] of ops) {
      if (/>|≥/.test(op)) from = v;
      else { out.push([from, v, /=|≤/.test(op) ? 1 : 0]); from = ''; }
    }
    if (from) out.push([from, '*', 1]);
    return out;
  }
  let m = s.match(new RegExp(`\\b(?:before|prior to|earlier than|below)\\s+(?:version\\s+)?${V}`, 'i'));
  if (m) return [['', m[1], 0]];
  m = s.match(new RegExp(`${V}(?:\\s*\\([^)]*\\))?(?:\\s+(?:HF|Hotfix|Build)\\s*\\d+)?,?\\s+(?:and|or)\\s+(?:all\\s+)?(?:earlier|older|below|prior|previous|lower)`, 'i'));
  if (m) return [['', m[1], 1]];
  m = s.match(new RegExp(`${V}\\s+(?:to|through|-|–)\\s+(?:\\w+\\s+)?${V}$`, 'i'));
  if (m) return [[m[1], m[2], 1]];
  return [];
}

function productRanges(list, nameOf) {
  const by = new Map();
  for (const x of list || []) {
    const name = nameOf(x.vendor, x.product); if (!name) continue;
    const e = by.get(name) || { p: name, a: [], s: [], d: 0 };
    if (x.defaultStatus === 'affected') e.d = 1;
    const exactSafe = [];
    for (const v of x.versions || []) {
      if (v.versionType === 'git' || !['affected', 'unaffected'].includes(v.status)) continue;
      const out = v.status === 'affected' ? e.a : e.s;
      const end = v.lessThan ?? v.lessThanOrEqual;
      if (end != null) {
        // Citrix-style { version: "14.1", lessThan: "8.50", versionType: "patch" } is build 14.1-8.50.
        const join = v.versionType === 'patch' && start(v.version) && isVersion(v.version) && !String(end).startsWith(v.version) && !/^[*r]/.test(String(end));
        const all = String(end).split(/,\s*|\s+AND\s+/i);        // "2.0.50727.9077 AND 4.7.4152.0": one per line
        for (const one of all) {
          const to = /^[a-z][\w-]*\*$/i.test(one) ? '*' : bare(join ? `${v.version}-${one}` : one); if (!to) continue;
          let from = start(bare(v.version) || '');
          // Chrome writes "124.0.6367.201 less than 124.0.6367.201" for "everything before it".
          if (all.length > 1 || (from && to !== '*' && cmp(from, to) >= (v.lessThan != null ? 0 : 1))) from = '';
          // Changes that switch between fixed and affected again (Log4j: fixed in 2.12.2, affected from 2.13.0,
          // fixed in 2.15.0) are separate ranges.
          if (v.status === 'affected' && (v.changes || []).some(c => c.status === 'affected')) {
            let open = from || '0';
            for (const c of v.changes) { const at = bare(c.at); if (!at) continue; if (c.status === 'affected') open ??= at; else if (open != null) { out.push([start(open), at, 0]); open = null; } }
            if (open != null && to !== '*') out.push([start(open), to, v.lessThan != null ? 0 : 1]);
            continue;
          }
          const ch = (v.changes || []).filter(c => c.status === 'unaffected').map(c => bare(c.at)).filter(Boolean);
          out.push([from, to, v.lessThan != null && !/\*$/.test(to) ? 0 : 1, ...(ch.length && v.status === 'affected' ? [ch] : [])]);
        }
        continue;
      }
      const s = String(v.version ?? '').trim();
      const text = /[<>≤≥]|\b(before|prior|earlier|older|below|previous|lower|through|to)\b/i.test(s) ? fromText(s) : [];
      if (text.length) { out.push(...text); continue; }
      const one = /^\D*$/.test(s) && s !== '*' ? '' : bare(s);
      if (!one) continue;
      if (one === '*') { out.push(['', '*', 1]); continue; }
      if (v.status === 'unaffected') exactSafe.push(one);
      else if (e.a.length < MAX_EXACT) e.a.push(/\*$/.test(one) ? [one.replace(/\.?\*$/, ''), one, 1] : [one, one, 1]);
    }
    // One named fixed release: it and everything newer is safe. Several: one per product line.
    for (const f of exactSafe) e.s.push([f, exactSafe.length === 1 ? '*' : f.split('.').slice(0, 2).join('.').replace(/[^\d.].*$/, '') + '.*', 1]);
    by.set(name, e);
  }
  const uniq = l => [...new Map(l.map(r => [JSON.stringify(r), r])).values()];
  return [...by.values()].map(e => ({ p: e.p, a: uniq(e.a), ...(e.s.length ? { s: uniq(e.s) } : {}), ...(e.d ? { d: 1 } : {}) })).filter(e => e.a.length || e.s?.length).slice(0, MAX_PRODUCTS);
}

// Affected version ranges from a CVE record (cveawg.mitre.org format). The vendor's own list comes first;
// CISA's additions (the "adp" container) are used when the vendor gave no usable versions.
export function rangesFrom(record, nameOf) {
  const tidy = s => String(s || '').replace(/_/g, ' ');
  const cna = productRanges(record.containers?.cna?.affected, nameOf);
  if (cna.length) return cna;
  for (const c of record.containers?.adp || []) {
    const r = productRanges(c.affected, (v, p) => nameOf(tidy(v), tidy(p)));
    if (r.length) return r;
  }
  return [];
}

// The same from NVD's product list (CPE configurations), for older CVEs whose own record has no usable versions.
export function rangesFromNvd(cve, nameOf) {
  const by = new Map();
  for (const m of (cve.configurations || []).flatMap(c => c.nodes || []).flatMap(n => n.cpeMatch || [])) {
    if (!m.vulnerable) continue;
    const f = m.criteria.split(/(?<!\\):/).map(x => x.replace(/\\(.)/g, '$1'));
    const name = nameOf(f[3].replace(/_/g, ' '), f[4].replace(/_/g, ' ')); if (!name) continue;
    const e = by.get(name) || { p: name, a: [] }; by.set(name, e);
    const from = m.versionStartIncluding || m.versionStartExcluding || '', to = m.versionEndExcluding || m.versionEndIncluding;
    if (to || from) { e.a.push([start(from), to || '*', m.versionEndExcluding ? 0 : 1]); continue; }
    if (f[5] === '*') { e.a.push(['', '*', 1]); continue; }
    const up = f[6] === '*' || f[6] === '-' ? '' : /^update_?\d+\w*$/.test(f[6]) ? f[6].replace(/^update_?/, ' U') : null;
    if (f[5] === '-' || up == null || !isVersion(f[5]) || e.a.length >= MAX_EXACT) continue;
    e.a.push([f[5] + up, f[5] + up, 1]);
  }
  return [...by.values()].filter(e => e.a.length).map(e => ({ p: e.p, a: [...new Map(e.a.map(r => [r.join('|'), r])).values()] })).slice(0, MAX_PRODUCTS);
}

// Long lists of single versions ([v, v, 1]) are stored as plain version strings (x); the page unpacks them.
const pack = r => { const one = (r.a || []).filter(a => a[0] === a[1] && a[2] && !a[3]), rest = (r.a || []).filter(a => !one.includes(a)); return one.length < 3 ? r : { ...r, a: rest, x: one.map(a => a[0]) }; };

export function buildAffected({ kevList, cveAll, info = {}, fix = {} }) {
  const items = kevList.map(k => {
    const c = cveAll[k.id] || {}, adv = (fix[k.id]?.a || k.adv || []).filter(u => !/cisa\.gov/.test(u))[0];
    return { id: k.id, v: k.v, p: k.p, n: String(k.n || '').replace(/ Vulnerability$/i, ''), d: k.d, ...(k.rw ? { rw: 1 } : {}), ...((info[k.id]?.s ?? c.sc?.s) != null ? { s: info[k.id]?.s ?? c.sc.s } : {}), ...(adv ? { u: adv } : {}), ...(c.rg?.length ? { r: c.rg.map(pack) } : {}) };
  });
  return { generated: Date.now(), total: items.length, withRanges: items.filter(i => i.r).length, items };
}
