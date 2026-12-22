#!/usr/bin/env node
// Sends Web Push alerts after a build. Subscribers pick topics in Settings → Notifications:
//   kev      newly exploited CVEs (CISA KEV)
//   zeroday  zero-days covered by several outlets
//   stack    stories about the subscriber's own vendors
//   breach   breaches of 1 million+ records
//   exploit  public exploit code for a critical (CVSS 9+) or actively exploited CVE
//   cve      a CVE the subscriber follows: exploitation reported, added to CISA KEV, or public exploit code
//   country  ransomware claims and Hackmanac alerts naming a victim in the subscriber's country
//   major    stories covered by 5+ outlets
//   morning  one summary a day, 7-11 AM in the subscriber's time zone
//   latest   one summary of each update's new stories (not at night)
// Every subscriber also gets one message a year, on December 31, when the summary of the year is ready.
// Subscriptions come from the push Worker (push/worker.js). What was already sent is remembered in
// cache/push-state.json, so each item is pushed once.
//
//   PUSH_API            https://threat-recap-push.<you>.workers.dev
//   PUSH_ADMIN_TOKEN    the Worker's ADMIN_TOKEN
//   VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY   from `npx web-push generate-vapid-keys`
//   SITE_URL            optional, for links (defaults to https://threatrecap.com/)
//   node push.js --test sends a test message to every subscriber

import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { healthLine } from './health.js';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const STATE = path.join(ROOT, 'cache', 'push-state.json');
const DAY = 864e5;
const PER_RUN = 4;                         // most alerts one subscriber gets from one update
const { PUSH_API, PUSH_ADMIN_TOKEN, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY } = process.env;
// The owner's devices (OWNER_PUSH_ID, comma-separated ID prefixes) also get a site health line in the morning recap.
const OWNERS = (process.env.OWNER_PUSH_ID || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const isOwner = s => OWNERS.some(o => s.id.startsWith(o));
const SITE = (process.env.SITE_URL || 'https://threatrecap.com/').replace(/\/?$/, '/');
const log = (...a) => console.log('[push]', ...a);
const readJSON = async (f, d) => { try { return JSON.parse(await fs.readFile(f, 'utf8')); } catch { return d; } };
const auth = { authorization: `Bearer ${PUSH_ADMIN_TOKEN}` };
const cut = (s, n) => (s.length > n ? s.slice(0, n - 1).replace(/\s+\S*$/, '') + '…' : s);
const fmtCount = n => n >= 1e9 ? `${+(n / 1e9).toFixed(1)}B` : `${+(n / 1e6).toFixed(1)}M`;

if (!PUSH_API || !PUSH_ADMIN_TOKEN || !VAPID_PUBLIC_KEY || !VAPID_PRIVATE_KEY) { log('not configured; skipping'); process.exit(0); }
const webpush = (await import('web-push')).default;
webpush.setVapidDetails('https://github.com/hvvix/Threat-Recap', VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);

async function subscribers() {
  const r = await fetch(`${PUSH_API}/subscriptions`, { headers: auth });
  if (!r.ok) throw new Error(`could not read subscriptions: HTTP ${r.status}`);
  return r.json();
}
// Returns false when the subscription is gone (it's then removed from the Worker).
async function send(s, msg, urgency = 'normal', hours = 6) {
  try { await webpush.sendNotification(s.sub, JSON.stringify(msg), { TTL: hours * 3600, urgency }); return true; }
  catch (e) {
    if (e.statusCode === 404 || e.statusCode === 410) { await fetch(`${PUSH_API}/subscriptions/${s.id}`, { method: 'DELETE', headers: auth }); return false; }
    log(`send failed (${e.statusCode || e.message})`); return true;
  }
}


const news = await readJSON(path.join(ROOT, 'public', 'data', 'news.json'), { stories: [] });
const cves = await readJSON(path.join(ROOT, 'public', 'data', 'cves.json'), { kev: [], info: {}, poc: {}, kevIndex: {} });
const rw = await readJSON(path.join(ROOT, 'public', 'data', 'ransomware.json'), { recent: [] });
const live = news.stories.filter(s => !s.b && !s.so);
const recent = live.filter(s => Date.now() - s.d < DAY);

// What exists right now, per topic (ids are what get remembered).
const now = {
  kev: (cves.kev || []).map(k => k.id),
  stories: recent.map(s => s.id),
  pocs: Object.entries(cves.poc || {}).filter(([id, p]) => p.n && ((cves.info?.[id]?.s ?? 0) >= 9 || cves.kevIndex?.[id])).map(([id]) => id),
  major: live.filter(s => Date.now() - s.d < 2 * DAY && s.r.length + 1 >= 5).map(s => s.id),
  // For followed CVEs: every CVE with public exploit code, and every one reported as exploited in the news.
  allPocs: Object.entries(cves.poc || {}).filter(([, p]) => p.n || p.edb).map(([id]) => id),
  attacked: [...new Set(live.filter(s => Date.now() - s.d < 3 * DAY && s.tg.includes('zeroday') && (s.cv || []).length <= 3 && /exploit|attack|in the wild|zero-?day|0-?day/i.test(s.t)).flatMap(s => s.cv))],
  claims: (rw.recent || []).filter(v => Date.now() - v.d < DAY).map(v => `${v.g}|${v.t}`),
};
const state = await readJSON(STATE, null);
const health = healthLine(await readJSON(path.join(ROOT, 'cache', 'health.json'), null));
const withHealth = (s, m) => (isOwner(s) && health ? { ...m, body: `${m.body}\n${health}` } : m);
// First run, or a topic added since the last run: remember what exists without sending, so nobody
// gets a burst of old alerts.
const known = {};
for (const k of Object.keys(now)) known[k] = state?.[k] ? new Set(state[k]) : null;
if (!state) log('first run: recording current items; nothing sent');

const isNew = (k, id) => known[k] && !known[k].has(id);
const newKev = (cves.kev || []).filter(k => isNew('kev', k.id));
const fresh = recent.filter(s => isNew('stories', s.id));
const zeroDays = fresh.filter(s => s.tg.includes('zeroday') && s.r.length >= 1).sort((a, b) => b.r.length - a.r.length);
const bigBreaches = fresh.filter(s => s.tg.includes('breach') && s.rc >= 1e6).sort((a, b) => b.rc - a.rc);
const newPocs = now.pocs.filter(id => isNew('pocs', id)).sort((a, b) => (cves.info?.[b]?.s ?? 0) - (cves.info?.[a]?.s ?? 0));
const majors = live.filter(s => now.major.includes(s.id) && isNew('major', s.id)).sort((a, b) => b.r.length - a.r.length);
const newClaims = (rw.recent || []).filter(v => Date.now() - v.d < DAY && isNew('claims', `${v.g}|${v.t}`));

// Country names in Hackmanac titles ("Victim (Saudi Arabia): …") → ISO codes.
const names = (() => {
  const m = { uae: 'AE', usa: 'US', us: 'US', uk: 'GB', 'south korea': 'KR', russia: 'RU', turkey: 'TR', 'türkiye': 'TR', taiwan: 'TW', vietnam: 'VN', 'czech republic': 'CZ' };
  const dn = new Intl.DisplayNames(['en'], { type: 'region' }), A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  for (const a of A) for (const b of A) { try { const n = dn.of(a + b); if (n && n !== a + b) m[n.toLowerCase()] = a + b; } catch {} }
  return m;
})();
const countryOf = s => { const m = s.t.match(/\(([^)]{2,40})\)/); return m ? names[m[1].toLowerCase().trim()] : null; };
const countryName = c => { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(c); } catch { return c; } };
const newAlerts = fresh.filter(s => s.s === 'Hackmanac Alerts' && !/^Hack Tuesday/i.test(s.t));

// Messages that are the same for everyone who picked the topic.
const shared = {};
if (newKev.length) shared.kev = { m: {
  title: newKev.length === 1 ? `Newly exploited: ${newKev[0].v} ${newKev[0].p}` : `${newKev.length} newly exploited vulnerabilities`,
  body: newKev.slice(0, 3).map(k => `${k.id} · ${k.v} ${k.p}`).join('\n') + (newKev.some(k => k.rw) ? '\nUsed in ransomware campaigns' : ''),
  url: `${SITE}?tab=cves#${newKev[0].id}`, tag: `kev-${newKev[0].id}` }, urgency: 'high' };
if (zeroDays.length) shared.zeroday = { m: {
  title: `Zero-day: ${cut(zeroDays[0].t, 90)}`,
  body: `${zeroDays[0].s} and ${zeroDays[0].r.length} other outlet${zeroDays[0].r.length > 1 ? 's' : ''}${zeroDays.length > 1 ? ` · +${zeroDays.length - 1} more` : ''}`,
  url: zeroDays[0].u, tag: `zd-${zeroDays[0].id}` }, urgency: 'high' };
if (newPocs.length) { const id = newPocs[0], i = cves.info?.[id] || {}, k = (cves.kev || []).find(x => x.id === id);
  shared.exploit = { m: {
    title: `Exploit released: ${id}${i.s != null ? ` (CVSS ${i.s})` : ''}`,
    body: `${k ? `${k.v} ${k.p} · actively exploited` : cut(i.t || i.vp || 'Public proof-of-concept code is now available', 90)}${newPocs.length > 1 ? `\n+${newPocs.length - 1} more` : ''}`,
    url: `${SITE}?tab=cves#${id}`, tag: `poc-${id}` }, urgency: 'high' }; }
if (bigBreaches.length) shared.breach = { m: {
  title: `Breach: ${fmtCount(bigBreaches[0].rc)} ${bigBreaches[0].ru || 'records'}`,
  body: `${cut(bigBreaches[0].t, 110)}${bigBreaches.length > 1 ? `\n+${bigBreaches.length - 1} more large breach${bigBreaches.length > 2 ? 'es' : ''}` : ''}`,
  url: bigBreaches[0].u, tag: `breach-${bigBreaches[0].id}` } };
if (majors.length) shared.major = { m: {
  title: `Major story (${majors[0].r.length + 1} outlets)`,
  body: cut(majors[0].t, 130), url: majors[0].u, tag: `major-${majors[0].id}` } };

// Messages that depend on the subscriber's vendors or country.
function stackMsg(vendors) {
  const v = new Set(vendors.map(x => x.toLowerCase()));
  const mine = fresh.filter(s => s.ve.some(x => v.has(x.toLowerCase()))).sort((a, b) => b.r.length - a.r.length);
  if (!mine.length) return null;
  const who = mine[0].ve.find(x => v.has(x.toLowerCase()));
  return { title: `Your stack · ${who}: ${cut(mine[0].t, 80)}`, body: mine.length > 1 ? `+${mine.length - 1} more stor${mine.length > 2 ? 'ies' : 'y'} about your vendors` : mine[0].s, url: mine[0].u, tag: `stack-${mine[0].id}` };
}
function countryMsg(c) {
  const claims = newClaims.filter(v => v.c === c), alerts = newAlerts.filter(s => countryOf(s) === c);
  const n = claims.length + alerts.length; if (!n) return null;
  const first = alerts[0] ? { what: cut(alerts[0].t.replace(/\s*\([^)]*\)/, ''), 100), url: alerts[0].u } : { what: `${claims[0].g} claims ${claims[0].t}`, url: `${SITE}?tab=ransomware` };
  return { title: `Attack${n > 1 ? 's' : ''} in ${countryName(c)}${n > 1 ? ` (${n})` : ''}`, body: `${first.what}${n > 1 ? `\n+${n - 1} more` : ''}${claims.length && !alerts.length ? '\nClaimed by the attackers; unverified' : ''}`, url: first.url, tag: `country-${c}-${Date.now()}` };
}

// A followed CVE: one message per CVE, with the most serious news first.
const nowPocs = new Set(now.allPocs), nowAttacked = new Set(now.attacked);
function followMsgs(ids) {
  return ids.map(id => {
    const i = cves.info?.[id] || {}, k = newKev.find(x => x.id === id), p = cves.poc?.[id];
    const story = nowAttacked.has(id) && isNew('attacked', id) && !cves.kevIndex?.[id] ? live.filter(s => s.cv?.includes(id) && s.tg.includes('zeroday')).sort((a, b) => b.r.length - a.r.length)[0] : null;
    // Exploit code that was already public when the CVE was followed is not news.
    const poc = nowPocs.has(id) && isNew('allPocs', id) && (!p?.first || Date.now() - p.first < 14 * DAY);
    if (!k && !story && !poc) return null;
    const what = k ? 'is being exploited (added to CISA KEV)' : story ? 'is reported as exploited' : 'has public exploit code';
    const lines = [cut(i.t || (k ? `${k.v} ${k.p}` : i.vp) || '', 100), story ? cut(`${story.s}: ${story.t}`, 110) : '', (k || story) && poc ? 'Public exploit code is available too.' : ''].filter(Boolean);
    return { rank: k ? 0 : story ? 1 : 2, m: { title: `${id} ${what}`, body: lines.join('\n') || 'You follow this CVE.', url: `${SITE}?tab=cves#${id}`, tag: k ? `kev-${id}` : `follow-${id}-${story ? 'exploited' : 'poc'}` }, urgency: 'high', id };
  }).filter(Boolean).sort((a, b) => a.rank - b.rank);
}

// Morning recap: once a day per subscriber, at the first update between 7 and 11 AM in their time zone
// (updates run about every 30 minutes; morningSent keeps it to one a day). Same numbers as the site's Daily brief.
const morningSent = { ...(state?.morning || {}) };
function localTime(tz) {
  try {
    const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: 'numeric', hourCycle: 'h23' }).formatToParts(new Date()).map(x => [x.type, x.value]));
    return { date: `${p.year}-${p.month}-${p.day}`, hour: +p.hour, label: new Intl.DateTimeFormat('en-GB', { timeZone: tz, weekday: 'short', day: 'numeric', month: 'short' }).format(new Date()) };
  } catch { return null; }
}
const morningMsg = (() => {
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const kev24 = (cves.kev || []).filter(k => Date.now() - Date.parse(k.d + 'T23:59:59Z') < DAY).length;
  const zd24 = recent.filter(s => s.tg.includes('zeroday')).length;
  const big24 = recent.filter(s => s.tg.includes('breach') && s.rc >= 1e6).length;
  const claims24 = (rw.recent || []).filter(v => Date.now() - v.d < DAY).length;
  const top = recent.slice().sort((a, b) => b.r.length - a.r.length || b.d - a.d)[0];
  const parts = [plural(recent.length, 'story', 'stories'), zd24 && plural(zd24, 'zero-day'), kev24 && plural(kev24, 'newly exploited CVE'), big24 && plural(big24, 'big breach', 'big breaches'), claims24 && plural(claims24, 'ransomware claim')].filter(Boolean);
  return label => ({ title: `☀️ Morning recap · ${label}`, body: `Last 24 h: ${parts.join(' · ')}${top ? `\nTop: ${cut(top.t, 100)}` : ''}`, url: SITE, tag: 'morning' });
})();

// Summary of the year: one message per subscriber, whatever they picked, on December 31 between noon and 9 PM in
// their time zone (or in the first two days of January if no update ran then). yearSent is written to disk before each
// message goes out, so a run that stops halfway can miss someone but never sends twice.
const yearSent = Object.fromEntries(Object.entries(state?.year || {}).map(([y, ids]) => [y, new Set(ids)]));
function yearDue(s) {
  const t = localTime(s.tz || 'UTC'); if (!t || t.hour < 12 || t.hour >= 21) return 0;
  const [y, m, d] = t.date.split('-').map(Number), year = m === 12 && d === 31 ? y : m === 1 && d <= 2 ? y - 1 : 0;
  return year && existsSync(path.join(ROOT, 'public', String(year), 'index.html')) && !yearSent[year]?.has(s.id) ? year : 0;
}
const yearMsg = y => ({ title: `${y} in cybersecurity`, body: 'The summary of the year is here: the biggest stories, exploited CVEs, breaches and ransomware.', url: `${SITE}${y}/`, tag: `year-${y}` });
const yearState = () => Object.fromEntries(Object.entries(yearSent).map(([y, ids]) => [y, [...ids]]));

// Headlines of this update's new stories: most covered first, then newest.
const latestMsg = fresh.length ? (() => {
  const top = fresh.slice().sort((a, b) => b.r.length - a.r.length || b.d - a.d).slice(0, 3);
  return { title: `📰 ${fresh.length} new stor${fresh.length === 1 ? 'y' : 'ies'}`, body: top.map(s => `• ${cut(s.t, 80)}`).join('\n') + (fresh.length > 3 ? `\n+${fresh.length - 3} more` : ''), url: SITE, tag: 'latest' };
})() : null;

// `node push.js --test`: a test message to every subscriber, plus a sample of each summary they've turned on
// (built from the last 24 hours), so it also shows which options are saved. Nothing is remembered.
if (process.argv.includes('--test')) {
  const all = await subscribers();
  const top = recent.slice().sort((a, b) => b.r.length - a.r.length || b.d - a.d).slice(0, 3);
  const latestSample = top.length ? { title: `📰 Sample: ${recent.length} stories in the last 24 h`, body: top.map(x => `• ${cut(x.t, 80)}`).join('\n'), url: SITE, tag: 'test-latest' } : null;
  let ok = 0, gone = 0, samples = 0;
  for (const s of all) {
    if (!(await send(s, { title: 'Push alerts are working ✅', body: `This is a test from Threat Recap. Your alerts: ${s.topics.join(', ') || 'none'}.\nDevice ID: ${s.id.slice(0, 12)}`, url: SITE, tag: 'test' }))) { gone++; continue; }
    ok++;
    if (s.topics.includes('latest') && latestSample && await send(s, latestSample)) samples++;
    const t = s.topics.includes('morning') && localTime(s.tz || 'UTC');
    if (t && await send(s, withHealth(s, { ...morningMsg(t.label), title: `☀️ Sample morning recap · ${t.label}`, tag: 'test-morning' }))) samples++;
  }
  log(`test push: ${all.length} subscribers, delivered ${ok} tests + ${samples} samples, removed ${gone} expired`);
  process.exit(0);
}

const subs = await subscribers();
let sent = 0, removed = 0, mornings = 0, latests = 0, years = 0;
for (const s of subs) {
  const year = yearDue(s);
  // Without a record of earlier runs (first run, or the cache was lost) nothing is sent: this could be a repeat.
  if (!state) { if (year) (yearSent[year] ||= new Set()).add(s.id); continue; }
  const mine = s.topics.includes('cve') && s.cves?.length ? followMsgs(s.cves) : [], told = new Set(mine.map(x => x.id));
  const out = [...mine];
  // The general KEV and exploit alerts are left out when they would only repeat a followed CVE.
  const repeat = { kev: newKev.every(k => told.has(k.id)), exploit: newPocs.every(id => told.has(id)) };
  for (const t of ['kev', 'zeroday', 'exploit', 'breach', 'major']) if (s.topics.includes(t) && shared[t] && !repeat[t]) out.push(shared[t]);
  if (s.topics.includes('stack') && s.vendors?.length) { const m = stackMsg(s.vendors); if (m) out.push({ m }); }
  if (s.topics.includes('country') && s.country) { const m = countryMsg(s.country); if (m) out.push({ m }); }
  let alive = true;
  for (const { m, urgency } of out.slice(0, Math.max(PER_RUN, Math.min(mine.length, 10)))) {
    if (process.env.PUSH_DEBUG) log(`  -> ${s.id.slice(0, 8)}: ${m.title}`);          // titles only, for diagnosing
    if (!(await send(s, m, urgency))) { removed++; alive = false; break; }
    sent++;
  }
  if (year && alive) {
    (yearSent[year] ||= new Set()).add(s.id);
    await fs.writeFile(STATE, JSON.stringify({ ...state, year: yearState() }));
    if (process.env.PUSH_DEBUG) log(`  -> ${s.id.slice(0, 8)}: ${yearMsg(year).title}`);
    if (await send(s, yearMsg(year), 'normal', 48)) years++; else { removed++; alive = false; }
  }
  // The morning recap doesn't count towards the per-update limit.
  const t = s.topics.includes('morning') && alive && localTime(s.tz || 'UTC');
  if (t && t.hour >= 7 && t.hour < 11 && morningSent[s.id] !== t.date) {
    const m = withHealth(s, morningMsg(t.label));
    if (process.env.PUSH_DEBUG) log(`  -> ${s.id.slice(0, 8)}: ${m.title}`);
    if (await send(s, m)) { morningSent[s.id] = t.date; mornings++; } else removed++;
  }
  // Latest news: one summary of this update's new stories, not between 11 PM and 7 AM local time
  // (the morning recap covers the night). Sent last; doesn't count towards the per-update limit.
  const lt = s.topics.includes('latest') && alive && latestMsg && localTime(s.tz || 'UTC');
  if (lt && lt.hour >= 7 && lt.hour < 23) {
    if (process.env.PUSH_DEBUG) log(`  -> ${s.id.slice(0, 8)}: ${latestMsg.title}`);
    if (await send(s, latestMsg)) latests++; else removed++;
  }
}
// Only keep morning dates for current subscribers.
const morning = Object.fromEntries(subs.filter(s => morningSent[s.id]).map(s => [s.id, morningSent[s.id]]));

// The next build looks up followed CVEs even if they are not in the news (IDs only, nothing about who follows them).
if (state) await fs.writeFile(path.join(ROOT, 'cache', 'followed-cves.json'), JSON.stringify([...new Set(subs.flatMap(s => s.cves || []))].sort()));
// Reports of exploitation leave the 3-day window but must not count as new again later.
now.attacked = [...new Set([...now.attacked, ...(state?.attacked || [])])].slice(0, 5000);

// Remember what was seen (recent items only, so the file stays small).
await fs.mkdir(path.dirname(STATE), { recursive: true });
await fs.writeFile(STATE, JSON.stringify({ ...now, morning: subs.length ? morning : morningSent, year: yearState(), at: Date.now() }));
log(`${subs.length} subscribers · new: ${newKev.length} KEV, ${zeroDays.length} zero-day, ${newPocs.length} exploits, ${bigBreaches.length} big breaches, ${majors.length} major, ${newClaims.length} claims, ${fresh.length} stories · sent ${sent} alerts + ${mornings} morning recaps + ${latests} latest-news summaries + ${years} year summaries, removed ${removed}`);
