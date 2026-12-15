// "Breaking" ticker: a short, ranked list of what is hot right now, for the scrolling bar at the
// bottom of the site. Reads the data files build.js has just written (news, CVEs, breaches) and
// writes public/data/ticker.json. Nothing is hardcoded: the lead topic is whatever name suddenly
// shows up in many headlines (e.g. "IIS" during NemesIIS), plus new CISA KEV entries, new public
// exploits, widely covered exploitation and big breaches.
// Run on its own with `node ticker.js` to rebuild only the ticker from the current data.
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DAY = 864e5, HOUR = 36e5;
const HOT_DAYS = 4;          // a topic is "hot" if it spikes in this window…
const TOPIC_DAYS = 7;        // …and its stories are taken from this window
const MAX_ITEMS = 22;

// Words that spike for reasons that are not a topic (dates, roundups, generic security words).
const STOP = new Set(`the a an and or of to in on for with by from at as is are was were be been its it this that these those new
how why what who when where after before over under into amid via vs not no more most than
week weekly review roundup recap daily news update updates report reports day days month year today
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday
hackers hacker attack attacks attacked attackers exploit exploits exploited exploiting exploitation flaw flaws bug bugs
vulnerability vulnerabilities critical security cyber cybersecurity patch patches patched fix fixes fixed
zero-day zero-days 0-day data breach breaches breached ransomware malware threat threats actors actor group groups
least most nearly almost about around some many several dozens hundreds thousands other another first last top big biggest largest major latest
says said warns warn urges emergency servers server users user customers million billion thousand under target targets targeted
remote code execution rce flaw-in hit hits hitting high severity release releases released issue issues out ships rushes
us u.s uk eu government gov federal agency agencies state states
missing improper authorization authentication unauthenticated bypass injection overflow buffer cross-site scripting xss sql csrf ssrf
allows allow allowing could can via privilege escalation denial service disclosure information arbitrary file upload path traversal`.split(/\s+/));

const kindOf = (title, tags = []) => {
  const t = title || '';
  if (/\b(proof[- ]of[- ]concept|PoC|exploit code|exploit (is )?(now )?(public|released|available))\b/i.test(t)) return 'poc';
  if (/\b(exploit(ed|ing|ation)?|in the wild|zero[- ]day|0-day|under (active )?attack|attackers? (hit|target|use|abuse)|actively)\b/i.test(t)) return 'exploit';
  if (/\b(patch(es|ed)?|fix(es|ed)?|out-of-band|hotfix|update[sd]? to)\b/i.test(t)) return 'patch';
  if (tags.includes('breach')) return 'breach';
  if (tags.includes('ransomware')) return 'ransom';
  if (tags.includes('zeroday')) return 'exploit';
  return 'news';
};

// Distinct headlines (main + every other outlet's) with their date and outlet.
function headlines(stories) {
  const out = [];
  for (const s of stories) {
    out.push({ t: s.t, d: s.d, o: s.s, s });
    for (const r of s.r || []) out.push({ t: r[1], d: r[3] || s.d, o: r[0], s });
  }
  return out;
}

const tokens = t => (String(t).match(/[A-Za-z][A-Za-z0-9.+_-]*[A-Za-z0-9]|[A-Z]/g) || []).map(w => w.replace(/[.]+$/, ''));
// A name in capitals (IIS, SAP, GPT) also counts inside longer names (NemesIIS, IIS2Bleed).
const caps = w => /^[A-Z0-9]{2,6}$/.test(w) && /[A-Z]{2}/.test(w);
const matcher = term => caps(term)
  ? new RegExp(`(^|[^A-Z])${term}(?![A-Z])|${term}(?=[0-9a-z])|(?<=[a-z])${term}`)   // case-sensitive inside words
  : new RegExp(`\\b${term.replace(/[.+]/g, '\\$&')}\\b`, 'i');

export function findTopics(stories, now) {
  // Vendor bulletins (s.b: APPLE-SA-…, Chromium CVE-… lines) are not news coverage.
  const all = headlines(stories.filter(s => !s.so && !s.b));
  const hotFrom = now - HOT_DAYS * DAY;
  const recent = all.filter(h => h.d >= hotFrom && h.d <= now + HOUR);
  const older = all.filter(h => h.d < hotFrom);
  const spanOld = Math.max(7, (hotFrom - Math.min(...older.map(h => h.d), hotFrom)) / DAY);

  // Candidate words from recent headlines.
  const cand = new Map(), form = {};
  for (const h of recent) for (const w of new Set(tokens(h.t))) {
    const k = caps(w) ? w : w.toLowerCase();
    if (k.length < 3 || STOP.has(k.toLowerCase()) || /^\d/.test(k) || /^CVE/i.test(k)) continue;
    if (!caps(w) && !/^[A-Z]/.test(w)) continue;        // names start with a capital
    cand.set(k, (cand.get(k) || 0) + 1);
    (form[k] ||= {})[w] = (form[k][w] || 0) + 1;
  }
  // Ordinary English words in Title Case headlines ("At Least 17 States") are not names: skip a word
  // that the sentence-case outlets mostly write in lower case.
  const lower = {}, upper = {};
  for (const h of all) tokens(h.t).forEach((w, i) => {
    if (i === 0 || caps(w)) return;
    const k = w.toLowerCase();
    if (/^[a-z]/.test(w)) lower[k] = (lower[k] || 0) + 1; else upper[k] = (upper[k] || 0) + 1;
  });
  for (const k of [...cand.keys()]) if (!caps(k) && (lower[k.toLowerCase()] || 0) >= 0.5 * (upper[k.toLowerCase()] || 1)) cand.delete(k);
  const surface = k => Object.entries(form[k] || { [k]: 1 }).sort((a, b) => b[1] - a[1])[0][0];
  const scored = [];
  for (const [term, n0] of cand) {
    if (n0 < 3 && !caps(term)) continue;
    const re = matcher(term);
    const hits = recent.filter(h => re.test(h.t));
    const outlets = new Set(hits.map(h => h.o)).size;
    if (hits.length < 5 || outlets < 3) continue;
    // One story syndicated by many outlets (e.g. a takedown of Akira's hosting) is not a running topic:
    // it needs at least 3 separate stories.
    if (new Set(hits.map(h => h.s.id)).size < 3) continue;
    const base = older.filter(h => re.test(h.t)).length;
    const expected = base / spanOld * HOT_DAYS;
    const spike = hits.length / (expected + 1);
    if (spike < 4) continue;    // a vendor in a busy Patch Tuesday week is not breaking news
    scored.push({ term, re, n: hits.length, outlets, spike, score: hits.length * Math.log2(1 + spike), set: new Set(hits.map(h => h.s.id)) });
  }
  scored.sort((a, b) => b.score - a.score);
  // Merge terms that are really one story (NemesIIS / IIS / ASP.NET…): mostly the same stories.
  const topics = [];
  for (const t of scored) {
    const same = topics.find(x => { let k = 0; for (const id of t.set) if (x.set.has(id)) k++; return k >= 0.5 * Math.min(t.set.size, x.set.size); });
    if (same) { same.alias.push(surface(t.term)); for (const id of t.set) same.set.add(id); continue; }
    if (topics.length < 2) topics.push({ ...t, alias: [] });
  }
  // Display name: "Microsoft IIS" when the word before it is nearly always the same name.
  for (const t of topics) {
    const prev = {};
    for (const h of recent) {
      const ws = tokens(h.t); const i = ws.findIndex(w => t.re.test(w));
      if (i > 0 && /^[A-Z]/.test(ws[i - 1]) && !STOP.has(ws[i - 1].toLowerCase())) prev[ws[i - 1]] = (prev[ws[i - 1]] || 0) + 1;
    }
    const [p, c] = Object.entries(prev).sort((a, b) => b[1] - a[1])[0] || [];
    t.name = p && c >= 0.4 * t.n && caps(t.term) ? `${p} ${t.term}` : surface(t.term);
  }
  return topics;
}

export function buildTickerData({ stories, cves, breaches, now = Date.now() }) {
  const news = stories.filter(s => !s.so);
  const kev = cves.kev || [], info = cves.info || {}, poc = cves.poc || {};
  const recentBy = Object.fromEntries((cves.recent || []).map(r => [r.id, r]));
  const kevBy = Object.fromEntries(kev.map(k => [k.id, k]));
  const sev = id => info[id]?.s ?? recentBy[id]?.s;
  const prod = id => kevBy[id] ? `${kevBy[id].v} ${kevBy[id].p}`.replace(/^(\S+) \1\b/, '$1') : info[id]?.vp || '';
  const mentions = {};
  for (const s of news) if (now - s.d < 14 * DAY) for (const c of s.cv) mentions[c] = (mentions[c] || 0) + 1 + s.r.length;

  const items = [], seenStory = new Set(), seenKey = new Set();
  const add = (it, score) => {
    const key = `${it.k}:${it.cve || it.sid || it.t}`;
    if (seenKey.has(key) || (it.sid && seenStory.has(it.sid))) return;
    seenKey.add(key); if (it.sid) seenStory.add(it.sid);
    items.push({ ...it, _s: score });
  };
  const fromStory = (s, score, topic) => add({ k: kindOf(s.t, s.tg), t: s.t, d: s.d, sid: s.id, u: s.u, src: s.s, n: s.r.length + 1, ...(topic ? { tp: topic } : {}) }, score);

  // 1. Hot topics and everything around them: the stories, their CVEs in KEV, public exploits.
  const topics = findTopics(stories, now).map(t => {
    // A story belongs to the topic when its own headline names it, or most of its outlets' headlines do
    // (big merged roundups like Patch Tuesday mention everything once).
    const ts = news.filter(s => {
      if (now - s.d > TOPIC_DAYS * DAY || s.b) return false;
      // Only security news about the topic (not "Apple delays Watch features").
      if (kindOf(s.t, s.tg) === 'news' && !s.tg.some(g => ['vuln', 'zeroday', 'breach', 'ransomware', 'malware', 'apt', 'supply'].includes(g))) return false;
      const hs = [s.t, ...s.r.map(r => r[1])];
      return t.re.test(s.t) || hs.filter(h => t.re.test(h)).length >= Math.max(2, hs.length / 2);
    });
    const cvc = {};
    for (const s of ts) for (const c of s.cv) cvc[c] = (cvc[c] || 0) + 1;
    const withCve = ts.filter(s => s.cv.length).length;
    const tcves = Object.keys(cvc).filter(c => cvc[c] >= Math.max(kevBy[c] ? 1 : 2, withCve * 0.2)).sort((a, b) => (kevBy[b] ? 1 : 0) - (kevBy[a] ? 1 : 0) || cvc[b] - cvc[a]).slice(0, 6);
    return { ...t, stories: ts, cves: tcves };
  });
  topics.forEach((t, ti) => {
    const base = 1000 - ti * 100;
    // Newest first, but the most important kinds float up a little.
    const w = { exploit: 6, poc: 5, breach: 5, patch: 3, ransom: 4, news: 1 };
    const ranked = t.stories.map(s => ({ s, sc: (s.d - now) / (12 * HOUR) + w[kindOf(s.t, s.tg)] + Math.log2(1 + s.r.length) * 2 }))
      .sort((a, b) => b.sc - a.sc).slice(0, 8);
    for (const { s, sc } of ranked) fromStory(s, base + sc, t.name);
    for (const c of t.cves) {
      const k = kevBy[c];
      if (k && now - Date.parse(k.d) < 30 * DAY) add({ k: 'kev', cve: c, t: `${c} (${prod(c)}) confirmed exploited in attacks, on CISA's KEV list since ${k.d}${k.rw ? '; ransomware gangs use it' : ''}`, d: Date.parse(k.d + 'T12:00:00Z'), tp: t.name }, base + 5);
      const p = poc[c];
      if (p?.n) add({ k: 'poc', cve: c, t: `${p.n} public exploit${p.n === 1 ? '' : 's'} for ${c}${sev(c) != null ? ` (CVSS ${sev(c)})` : ''} on GitHub${p.top?.[0] ? `, top: ${p.top[0].n}` : ''}`, d: p.top?.[0]?.c || p.first, u: p.top?.[0]?.u, tp: t.name }, base + 4);
    }
  });

  // 2. New CISA KEV entries (last 3 days).
  for (const k of kev) {
    const d = Date.parse(k.d + 'T12:00:00Z');
    if (now - d > 3 * DAY) continue;
    add({ k: 'kev', cve: k.id, t: `CISA adds ${k.id} (${prod(k.id)}) to its exploited list: ${k.n.replace(/ Vulnerability$/i, '')}${k.rw ? '. Used by ransomware' : ''}`, d }, 500 + (3 * DAY - (now - d)) / HOUR / 6 + (k.rw ? 4 : 0));
  }
  // 3. Public exploits that appeared in the last 3 days for serious or talked-about CVEs.
  for (const [id, p] of Object.entries(poc)) {
    const first = p.first, s = sev(id);
    if (!first || now - first > 3 * DAY) continue;
    if (!(kevBy[id] || mentions[id] >= 2 || (s >= 9 && prod(id)))) continue;
    add({ k: 'poc', cve: id, t: `Exploit code published for ${id}${prod(id) ? ` (${prod(id)})` : ''}${s != null ? `, CVSS ${s}` : ''}`, d: first, u: p.top?.[0]?.u }, 400 + (s || 0) + (kevBy[id] ? 10 : 0) + Math.min(10, mentions[id] || 0));
  }
  // 4. Exploitation, breaches and big stories from the last 2 days.
  for (const s of news) {
    if (now - s.d > 2 * DAY || s.b) continue;
    const k = kindOf(s.t, s.tg), outlets = s.r.length + 1;
    const exploited = s.tg.includes('zeroday') || s.cv.some(c => kevBy[c]);
    const bigBreach = s.tg.includes('breach') && (s.rc >= 100000 || outlets >= 2);
    if (!(exploited || bigBreach || outlets >= 3 || (s.tg.includes('ransomware') && outlets >= 2))) continue;
    fromStory(s, 300 + outlets * 4 + (exploited ? 8 : 0) + (s.rc ? Math.log10(s.rc) : 0) + (s.d - now) / (6 * HOUR) + (k === 'news' ? 0 : 2));
  }
  // 5. Large breaches newly in Have I Been Pwned.
  for (const h of breaches?.hibp || []) {
    if (!h.ad || now - h.ad > 3 * DAY || h.c < 100000) continue;
    add({ k: 'breach', t: `${h.n}: ${h.c.toLocaleString('en-US')} accounts added to Have I Been Pwned${h.dc?.includes('Passwords') ? ', passwords included' : ''}`, d: h.ad, u: `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(h.n)}` }, 300 + Math.log10(h.c));
  }

  items.sort((a, b) => b._s - a._s);
  // The lead topic gets most of the bar, the second a few slots, and the rest of the news always some.
  const caps = [10, 5], used = {}, per = { kev: 4, poc: 3 }, seen = {};
  const rest = items.filter(i => !i.tp && (seen[i.k] = (seen[i.k] || 0) + 1) <= (per[i.k] ?? 99));
  const fromTopics = items.filter(i => i.tp && (used[i.tp] = (used[i.tp] || 0) + 1) <= (caps[topics.findIndex(t => t.name === i.tp)] ?? 0));
  const out = [...fromTopics, ...rest].slice(0, MAX_ITEMS).map(({ _s, ...it }) => it);
  // A topic only leads the bar if it actually fills part of it.
  const shown = topics.filter(t => out.filter(i => i.tp === t.name).length >= 3);
  for (const i of out) if (i.tp && !shown.some(t => t.name === i.tp)) delete i.tp;
  return {
    generated: now,
    topics: shown.map(t => ({ name: t.name, alias: t.alias, n: t.n, outlets: t.outlets, cves: t.cves })),
    items: out,
  };
}

export async function buildTicker({ root, log = console.log, now = Date.now() }) {
  const out = path.join(root, 'public', 'data');
  const read = async f => { try { return JSON.parse(await fs.readFile(path.join(out, f), 'utf8')); } catch { return null; } };
  const [news, old, cves, breaches] = await Promise.all(['news.json', 'news-old.json', 'cves.json', 'breaches.json'].map(read));
  if (!news) { log('Ticker: no news.json, skipped'); return null; }
  // news.json already holds every story; news-old.json is only a fallback for split-only builds.
  const stories = news.stories?.length ? news.stories : [...(old?.stories || [])];
  const t = buildTickerData({ stories, cves: cves || {}, breaches, now: news.generated || now });
  await fs.writeFile(path.join(out, 'ticker.json'), JSON.stringify(t));
  log(`Ticker: ${t.items.length} items${t.topics.length ? `, hot: ${t.topics.map(x => x.name).join(', ')}` : ''}`);
  return t;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  buildTicker({ root: path.dirname(fileURLToPath(import.meta.url)) }).then(t => { if (process.argv.includes('-v')) console.log(JSON.stringify(t, null, 1)); });
}
