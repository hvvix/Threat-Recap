// Static pages & feeds generated on every build:
//   public/actors/…, public/vendors/…, public/groups/…  profile pages (good for search engines)
//   public/timelines/…, public/<year>/…, public/compare/…, public/affected/  attack timelines, yearly reports, comparisons, version checker
//   public/feeds/*.xml                                   RSS feeds people can subscribe to
//   public/sitemap.xml, public/robots.txt
import fs from 'node:fs/promises';
import path from 'node:path';
import { ACTOR_INFO, ACTORS, slug } from './actors.js';
import { TIMELINES } from './actor-timelines.js';
import { VENDORS, TAG_LABELS } from './taxonomy.js';
import { CATEGORIES, PRODUCTS } from './topics.js';
import { TACTICS } from './attack.js';
import { collectTimelines, writeTimelines } from './timelines.js';
import { archiveYears, writeYear } from './year.js';
import { writeCompare } from './compare.js';
import { existsSync } from 'node:fs';

const DAY = 864e5;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fmt = t => new Date(t).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
const day = t => new Date(t).toISOString().slice(0, 10);
const regionNames = (() => { try { return new Intl.DisplayNames(['en'], { type: 'region' }); } catch { return null; } })();
const country = c => { try { return c ? regionNames?.of(c) || c : ''; } catch { return c; } };

let reviewYear = 0;   // newest year with a year-in-review page, for the menu
let pubDir = '';
function page({ title, desc, body, depth = 1, siteUrl = '', pathName = '', up = '../'.repeat(depth), type = 'website', image = '', scripts = [] }) {
  const og = image && existsSync(path.join(pubDir, image)) ? image : 'og.png';
  const canonical = siteUrl ? `${siteUrl.replace(/\/$/, '')}/${pathName}` : '';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark"><title>${esc(title)} · Threat Recap</title><meta name="description" content="${esc(desc)}">
${canonical ? `<link rel="canonical" href="${esc(canonical)}"><meta property="og:url" content="${esc(canonical)}"><meta property="og:image" content="${esc(siteUrl.replace(/\/$/, ''))}/${og}">` : ''}
<meta property="og:title" content="${esc(title)} · Threat Recap"><meta property="og:description" content="${esc(desc)}"><meta property="og:type" content="${type}"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${up}icon.svg" type="image/svg+xml"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&family=Source+Serif+4:opsz,wght@8..60,600;8..60,700&display=swap"><link rel="stylesheet" href="${up}style.css">
<script>try{var t=localStorage.getItem('cih.theme');if(t)document.documentElement.dataset.theme=t}catch(e){}</script>${scripts.map(f => `<script type="module" src="${up}${f}"></script>`).join('')}</head>
<body><a class="skip" href="#main">Skip to content</a><header class="top"><div class="wrap top-row"><a class="brand" href="${up}"><img src="${up}icon.svg" alt=""><span>Threat Recap</span></a>
<nav class="crumbs"><a href="${up}">News</a> · <a href="${up}actors/">Actors</a> · <a href="${up}vendors/">Vendors</a> · <a href="${up}groups/">Ransomware</a> · <a href="${up}cve/">CVEs</a> · <a href="${up}products/">Products</a> · <a href="${up}countries/">Countries</a> · <a href="${up}timelines/">Timelines</a>${reviewYear ? ` · <a href="${up}${reviewYear}/">${reviewYear} review</a>` : ''} · <a href="${up}compare/">Compare</a> · <a href="${up}affected/">Am I affected?</a></nav></div></header>
<main class="wrap" id="main">${body}</main>
<footer><div class="wrap">Threat Recap — free cybersecurity news. Tags and actor names are keyword-based and can be wrong. Updated ${fmt(Date.now())}.</div></footer></body></html>`;
}
const storyLi = s => `<li><a href="${esc(s.u)}" rel="noopener">${esc(s.t)}</a> <span class="muted">— ${esc(s.s)}${s.r.length ? ` +${s.r.length} sources` : ''}, ${day(s.d)}</span></li>`;
const barsHtml = (entries, label = x => x, href = null) => { const max = Math.max(1, ...entries.map(e => e[1])); return `<div class="bars">${entries.map(([k, n]) => { const l = esc(label(k)), to = href?.(k), v = n.toLocaleString('en-US'); return `<div class="bar-row"><div class="lbl" title="${l}">${to ? `<a href="${esc(to)}">${l}</a>` : l}</div><div class="bar-track" title="${l}: ${v}"><div class="bar" style="width:${(n / max) * 88}%"></div><span class="bar-val">${v}</span></div></div>`; }).join('')}</div>`; };
// Upright bars for time series. Up to a year of months gets a label and value on every bar, longer series only at the ends.
const colsHtml = (bins, unit) => {
  const max = Math.max(1, ...bins.map(b => b[1])), few = bins.length <= 12, v = n => n.toLocaleString('en-US');
  return `<div class="cols${few ? ' few' : ''}" role="img" aria-label="${esc(`${unit}: ${few ? bins.map(([k, n]) => `${k} ${v(n)}`).join(', ') : `${v(bins.reduce((a, b) => a + b[1], 0))} from ${bins[0][0]} to ${bins.at(-1)[0]}, at most ${v(max)}`}`)}">${few ? '' : `<span class="ymax">${v(max)}</span>`}${bins.map(([k, n]) => `<div class="col" title="${esc(k)}: ${v(n)} ${esc(unit)}">${few ? `<b style="bottom:${(n / max) * 100}%"><span>${v(n)}</span><span class="sm">${n >= 1000 ? `${(n / 1000).toFixed(1)}k` : n}</span></b>` : ''}<i style="height:${(n / max) * 100}%${n ? '' : ';min-height:0'}"></i></div>`).join('')}</div>
<div class="cols-axis${few ? ' few' : ''}">${(few ? bins : [bins[0], bins.at(-1)]).map(([k]) => `<span>${esc(few ? k : k.replace(/^Week of /, ''))}</span>`).join('')}</div>`;
};
// A chart people can save or share (public/share.js draws the picture from data-chart).
const figure = ({ id, kind, title, note, rows, html, src }) => `<figure id="${id}" class="panel share-fig" data-chart="${esc(JSON.stringify({ title, note, kind, rows, src }))}"><h2>${esc(title)}</h2>${note ? `<p class="desc">${esc(note)}</p>` : ''}${html}<figcaption class="desc">Source: ${esc(src)}</figcaption></figure>`;
function weekly(stories, now) {
  const weeks = []; for (let w = 4; w >= 0; w--) { const end = now - w * 7 * DAY, start = end - 7 * DAY; weeks.push([`Week of ${day(start).slice(5)}`, stories.filter(s => s.d > start && s.d <= end).length]); }
  return weeks;
}
const count = arr => { const m = {}; for (const x of arr) m[x] = (m[x] || 0) + 1; return Object.entries(m).sort((a, b) => b[1] - a[1]); };
// Search and RSS links are for people; nofollow keeps crawlers from spending time on ?q= URLs and XML feeds.
const rssLink = (href, up) => `<a class="chip" href="${up}${href}" rel="nofollow">RSS feed</a>`;
const searchLink = (q, up) => `<a class="chip" href="${up}?q=${encodeURIComponent(q)}" rel="nofollow">Search on Threat Recap</a>`;
const MONTH = t => new Date(t).toISOString().slice(0, 7);
const monthsBack = (now, n = 12) => { const out = [], d = new Date(now); for (let i = n - 1; i >= 0; i--) out.push(new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1)).toISOString().slice(0, 7)); return out; };
const monthLabel = m => new Date(m + '-01T00:00:00Z').toLocaleString('en', { month: 'short', year: '2-digit', timeZone: 'UTC' });
const monthlyBars = (list, now) => { const m = {}; for (const s of list) { const k = MONTH(s.d); m[k] = (m[k] || 0) + 1; } return barsHtml(monthsBack(now).map(k => [k, m[k] || 0]), monthLabel); };
const histLi = s => `<li><a href="${esc(s.u)}" rel="noopener">${esc(s.t)}</a> <span class="muted">— ${esc(s.s)}, ${day(s.d)}</span></li>`;
const linkChips = (entries, href) => entries.length ? `<div class="chips">${entries.map(([n, c]) => `<a class="chip" href="${href(n)}">${esc(n)}${c ? ` <span class="muted">${c}</span>` : ''}</a>`).join('')}</div>` : '';

// "a pro-Russia hacktivist group", "a cybercrime group", "a threat actor attributed to China".
// Short label for page titles: "North Korea hacker group", "cybercrime group", "hacktivist group".
function actorTitleKind(origin = '') {
  const m = origin.match(/^(Hacktivist|Cybercrime)\b/i);
  if (m) return `${m[1].toLowerCase()} group`;
  return origin && !/unknown/i.test(origin) ? `${origin} hacker group` : 'threat actor';
}
function actorKind(origin = '') {
  const m = origin.match(/^(Hacktivist|Cybercrime)\s*(?:\((.+)\))?$/i);
  if (m) return `a ${m[2] && m[1].toLowerCase() === 'hacktivist' ? `${esc(m[2])} ` : ''}${m[1].toLowerCase()} group${m[2] && m[1].toLowerCase() === 'cybercrime' ? ` linked to ${esc(m[2])}` : ''}`;
  return origin ? `a threat actor attributed to ${esc(origin)}` : 'a tracked threat actor';
}

// Background on a group that does not depend on recent news: our own note, else MITRE ATT&CK's description,
// else the MISP threat-actor galaxy's, plus MISP's targets, attack types and references.
function actorAbout(a, attack, p) {
  const mitre = a.mitre && attack?.groups?.[a.mitre];
  const text = a.about || mitre?.d || p?.d || '';
  const src = a.about ? '' : mitre?.d ? 'MITRE ATT&amp;CK' : p?.d ? 'the MISP threat-actor galaxy' : '';
  const facts = [
    p?.sponsor ? ['Suspected sponsor', esc(p.sponsor)] : null,
    p?.types?.length ? ['Kinds of attack', p.types.map(esc).join(', ')] : null,
    p?.victims?.length ? ['Targeted countries', p.victims.map(esc).join(', ')] : null,
    p?.sectors?.length ? ['Targeted sectors', p.sectors.map(esc).join(', ')] : null,
    p?.motive ? ['Motive', esc(p.motive)] : null,
    p?.also?.length ? ['Other names', p.also.map(esc).join(', ')] : null,
  ].filter(Boolean);
  const refs = p?.refs || [];
  if (!text && !facts.length && !refs.length) return '';
  const pathOf = u => { let x = u.replace(/^https?:\/\/[^/]+/, ''); try { x = decodeURI(x); } catch {} return x.length > 80 ? x.slice(0, 79) + '…' : x; };
  const host = u => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return u; } };
  return `<div class="panel"><h2>About ${esc(a.name)}</h2>${text.split(/\n{2,}/).slice(0, 3).map(t => `<p>${esc(t)}</p>`).join('')}
${facts.length ? `<dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>` : ''}
${refs.length ? `<h3>Background reading</h3><ul class="rel">${refs.map(u => `<li><a href="${esc(u)}" rel="noopener nofollow">${esc(host(u))}</a> <span class="muted">${esc(pathOf(u))}</span></li>`).join('')}</ul>` : ''}
<p class="desc">${src ? `Description from ${src}. ` : ''}${p ? 'Targets and references from the <a href="https://github.com/MISP/misp-galaxy" rel="noopener">MISP threat-actor galaxy</a>. ' : ''}Background can be out of date; the news below is current.</p></div>`;
}

// The techniques MITRE ATT&CK documents for a group, in kill-chain order. Ones that also show up in this
// month's news about the group (keyword guesses) are highlighted.
function mitreTechniques(a, attack, att) {
  const g = a.mitre && attack?.groups?.[a.mitre]; if (!g?.t?.length) return '';
  const inNews = new Set(att.map(([t]) => t.split('.')[0]));
  const by = {}; for (const t of g.t) for (const p of t[2].length ? t[2] : ['other']) (by[p] ||= []).push(t);
  const order = [...TACTICS, ...Object.keys(by).filter(p => !TACTICS.some(([k]) => k === p)).map(p => [p, p.replace(/-/g, ' ')])];
  const rows = order.filter(([k]) => by[k]).map(([k, label]) => `<tr><th scope="row" class="nowrap" style="vertical-align:top">${esc(label)} <span class="muted">${by[k].length}</span></th><td><div class="chips">${by[k].map(([id, name]) =>
    `<a class="chip attack${inNews.has(id.split('.')[0]) ? ' hot' : ''}" href="https://attack.mitre.org/techniques/${id.replace('.', '/')}/" rel="noopener" title="${esc(id)}">${esc(name)}</a>`).join('')}</div></td></tr>`).join('');
  return `<div class="panel"><h2>Known techniques (MITRE ATT&amp;CK)</h2><p class="desc">${g.t.length} techniques that <a href="https://attack.mitre.org/groups/${esc(a.mitre)}/" rel="noopener">MITRE ATT&amp;CK</a> has documented for ${esc(g.name)} from public reporting.${inNews.size ? ' Highlighted: also seen in this month’s news about the group.' : ''}</p><div class="table-wrap"><table class="ttp"><tbody>${rows}</tbody></table></div></div>`;
}
// Malware and tools MITRE ATT&CK links to the group.
function mitreSoftware(a, attack) {
  const sw = a.mitre && attack?.groups?.[a.mitre]?.sw; if (!sw?.length) return '';
  const chips = kind => sw.filter(x => x[2] === kind).map(([id, name]) => `<a class="chip" href="https://attack.mitre.org/software/${esc(id)}/" rel="noopener">${esc(name)}</a>`).join('');
  const mw = chips('malware'), tl = chips('tool');
  return `<div class="panel"><h2>Malware and tools it uses</h2><p class="desc">${sw.length} pieces of software <a href="https://attack.mitre.org/groups/${esc(a.mitre)}/" rel="noopener">MITRE ATT&amp;CK</a> links to ${esc(a.name)} from public reporting.</p>
${mw ? `<h3>Malware</h3><div class="chips">${mw}</div>` : ''}${tl ? `<h3>Tools</h3><div class="chips">${tl}</div>` : ''}</div>`;
}

// Milestones: hand-picked advisories, charges and takedowns (actor-timelines.js) plus the campaigns
// MITRE ATT&CK documents for the group, newest first.
function actorMilestones(a, attack) {
  const g = a.mitre && attack?.groups?.[a.mitre];
  const rows = [
    ...(TIMELINES[a.name] || []).map(([d, text, u]) => ({ d, when: day(Date.parse(d + 'T12:00:00Z')), text: esc(text), src: `<a href="${esc(u)}" rel="noopener">${esc(hostOf(u))}</a>` })),
    ...(g?.c || []).map(c => ({ d: c.last || c.first || '', when: [c.first, c.last].filter(Boolean).map(monthLabelLong).filter((x, i, arr) => arr.indexOf(x) === i).join(' – '),
      text: `<strong>${esc(c.name)}</strong>${c.d ? `: ${esc(clipText(c.d.replace(new RegExp(`^${escRe(c.name)} (was|is) `), ''), 260))}` : ''}`, src: `<a href="https://attack.mitre.org/campaigns/${esc(c.id)}/" rel="noopener">MITRE ${esc(c.id)}</a>` })),
  ].filter(r => r.d).sort((x, y) => y.d.localeCompare(x.d));
  if (!rows.length) return '';
  return `<div class="panel"><h2>Known operations and milestones</h2><p class="desc">Major campaigns, government advisories, charges and takedowns, each with its source.</p>
<ul class="milestones">${rows.map(r => `<li><span class="when">${r.when}</span><span class="what">${r.text} <span class="muted">— ${r.src}</span></span></li>`).join('')}</ul></div>`;
}
const monthLabelLong = m => /^\d{4}-\d{2}$/.test(m) ? new Date(m + '-01T00:00:00Z').toLocaleString('en', { month: 'short', year: 'numeric', timeZone: 'UTC' }) : m;
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const hostOf = u => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return u; } };

// Indicators of compromise (hashes, IPs, domains, URLs) found in recent reports about the actor.
function actorIocs(list, iocs) {
  const rows = list.filter(s => iocs[s.id]).slice(0, 12);
  if (!rows.length) return '';
  const total = { h: 0, ip: 0, d: 0, u: 0 };
  for (const s of rows) for (const k of Object.keys(total)) total[k] += iocs[s.id][k]?.length || 0;
  const label = { h: 'file hashes', ip: 'IP addresses', d: 'domains', u: 'URLs' };
  const sum = o => Object.keys(label).filter(k => o[k]?.length ?? o[k]).map(k => `${o[k]?.length ?? o[k]} ${label[k]}`).join(', ');
  return `<div class="panel"><h2>Indicators of compromise in recent reports</h2><p class="desc">${sum(total)} published in ${rows.length} ${rows.length === 1 ? 'report' : 'reports'} from the last 30 days. Open a report for the full list.</p>
<ul class="rel">${rows.map(s => `<li><a href="${esc(iocs[s.id].src || s.u)}" rel="noopener">${esc(s.t)}</a> <span class="muted">— ${sum(iocs[s.id])}</span></li>`).join('')}</ul></div>`;
}
const readJSON = async (f, d) => { try { return JSON.parse(await fs.readFile(f, 'utf8')); } catch { return d; } };
const urlKey = u => String(u).replace(/^https?:\/\/(www\.)?/i, '').replace(/[?#].*$/, '').replace(/\/$/, '').toLowerCase();
// One key for the spellings ransomware.live uses for the same group: "incransom" / "Inc Ransom",
// "thegentlemen" / "The Gentlemen", "vexy" / "Vexy Ransomware", "osiris" / "osiris2026".
export const groupKey = g => {
  let k = String(g).toLowerCase().replace(/[^a-z0-9]/g, '');
  k = k.replace(/^the(?=[a-z0-9]{3})/, '');
  const cut = k.replace(/(ransomware|ransom|group|leaks?|team|blog|inc|20\d\d)$/, '');
  return cut.length >= 3 ? cut : k;
};
// Page name for a group: the spelling with spaces and capitals wins ("Inc Ransom" over "incransom"),
// and an all-lowercase name is capitalized ("everest" -> "Everest").
const SPELLING = Object.fromEntries('DragonForce LockBit5 LockBit3 LockBit MedusaLocker NightSpire SafePay RansomHouse RansomHub BlackCat BianLian'.split(' ').map(n => [n.toLowerCase(), n]));
export const groupDisplay = names => {
  const score = n => (/[\s-]/.test(n) ? 2 : 0) + (/[A-Z]/.test(n) ? 1 : 0) - (/\sransomware$/i.test(n) ? 4 : 0);
  const best = [...names].sort((a, b) => score(b) - score(a) || a.length - b.length)[0] || '';
  if (SPELLING[best.toLowerCase()]) return SPELLING[best.toLowerCase()];
  return best === best.toLowerCase() ? best.replace(/(^|[\s-])([a-z])/g, (m, p, c) => p + c.toUpperCase()) : best;
};
const redirectPage = (to, abs) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Moved</title><meta name="robots" content="noindex">${abs ? `<link rel="canonical" href="${esc(abs)}">` : ''}<meta http-equiv="refresh" content="0; url=${esc(to)}"></head><body><p>This page moved to <a href="${esc(to)}">${esc(to)}</a>.</p></body></html>`;
const clip155 = s => s.length > 155 ? s.slice(0, 154).replace(/\s+\S*$/, '') + '…' : s;

// All news in the archive (cache/archive, written by archive.js and backfill.js), newest first. The past 12
// months give profile pages useful history once a name drops out of the 30-day window; timelines and the
// yearly reports read further back.
async function loadArchive(root) {
  const dir = path.join(root, 'cache', 'archive'), seen = new Map();
  let files = []; try { files = await fs.readdir(dir); } catch { return []; }
  for (const f of files) {
    if (!/^(?:live-)?news-\d{4}-\d{2}\.json$/.test(f)) continue;
    for (const x of await readJSON(path.join(dir, f), [])) if (x?.u) seen.set(urlKey(x.u), { t: x.t, u: x.u, s: x.s, d: x.d, x: x.x || '', tg: x.tg || [], ac: x.ac || [], ve: x.ve || [], cv: [...new Set([...(x.cv || []), ...(`${x.t} ${x.x || ''}`.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).map(c => c.toUpperCase())])] });
  }
  // Actors added automatically (from MITRE ATT&CK and MISP) are newer than most archived items,
  // so look for them again in the archived headline and summary.
  const auto = new Set(ACTOR_INFO.filter(a => a.auto).map(a => a.name));
  const re = ACTORS.filter(([n]) => auto.has(n));
  for (const h of seen.values()) { const text = `${h.t} ${h.x}`; for (const [n, r] of re) if (!h.ac.includes(n) && r.test(text)) h.ac.push(n); delete h.x; }
  return [...seen.values()].sort((a, b) => b.d - a.d);
}

function rss({ title, link, desc, items }) {
  return `<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>${esc(title)}</title><link>${esc(link)}</link><description>${esc(desc)}</description><lastBuildDate>${new Date().toUTCString()}</lastBuildDate>
${items.slice(0, 60).map(i => `<item><title>${esc(i.title)}</title><link>${esc(i.link)}</link><guid isPermaLink="false">${esc(i.guid || i.link)}</guid><pubDate>${new Date(i.date).toUTCString()}</pubDate>${i.desc ? `<description>${esc(i.desc)}</description>` : ''}${(i.cats || []).map(c => `<category>${esc(c)}</category>`).join('')}</item>`).join('\n')}
</channel></rss>\n`;
}
const storyItem = s => ({ title: s.t, link: s.u, date: s.d, guid: s.id, desc: `${s.s}${s.r.length ? ` (+${s.r.length} more sources)` : ''}. ${s.x || ''}${s.ai ? ` Why it matters: ${s.ai}` : ''}`, cats: s.tg.map(t => TAG_LABELS[t] || t) });

// The home page as plain HTML: the daily brief, the latest headlines and newly exploited CVEs.
// Written into public/index.html at build time so crawlers see the news without running app.js.
const clipText = (s, n) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n).replace(/\s+\S*$/, '') + '…' : s; };
function homeSnapshot(main, kevList, now) {
  const since = now - DAY;
  const last24 = main.filter(s => s.d > since);
  const byCover = list => list.slice().sort((a, b) => b.r.length - a.r.length);
  const zd = byCover(last24.filter(s => s.tg.includes('zeroday'))), br = byCover(last24.filter(s => s.tg.includes('breach')));
  const top = byCover(last24)[0];
  const weekAgo = day(now - 7 * DAY), kevWeek = kevList.filter(k => k.d >= weekAgo);
  const kevDay = kevList.filter(k => Date.parse(k.d + 'T23:59:59Z') > since);
  const pl = (n, one, many) => `<strong>${n}</strong> ${n === 1 ? one : many}`;
  const a = s => `<a href="${esc(s.u)}" rel="noopener">${esc(s.t)}</a>`;
  const brief = [
    `<li>${pl(last24.length, 'story', 'stories')} in the last 24 hours.</li>`,
    kevDay.length ? `<li>${pl(kevDay.length, 'newly exploited vulnerability', 'newly exploited vulnerabilities')} added to CISA KEV: ${kevDay.slice(0, 3).map(k => esc(`${k.id} (${k.v} ${k.p})`)).join(', ')}.</li>` : `<li>No new entries in CISA's exploited-vulnerabilities list.</li>`,
    zd.length ? `<li>${pl(zd.length, 'zero-day / active-exploitation story', 'zero-day / active-exploitation stories')}, led by ${a(zd[0])}.</li>` : '',
    br.length ? `<li>${pl(br.length, 'breach report', 'breach reports')}, including ${a(br[0])}.</li>` : '',
    top ? `<li>Most covered (${top.r.length + 1} outlets): ${a(top)}.</li>` : '',
  ].filter(Boolean).join('');
  const news = main.slice(0, 40).map(s => `<li>${a(s)} <span class="muted">— ${esc(s.s)}${s.r.length ? ` +${s.r.length} sources` : ''}, ${day(s.d)}</span>${s.x ? `<br><span class="muted">${esc(clipText(s.x, 200))}</span>` : ''}</li>`).join('');
  const kev = kevWeek.slice(0, 15).map(k => `<li><a href="https://nvd.nist.gov/vuln/detail/${esc(k.id)}" rel="noopener">${esc(k.id)}</a> — ${esc(`${k.v} ${k.p}: ${k.n}`)} <span class="muted">(added ${esc(k.d)}${k.rw ? ', used in ransomware' : ''})</span></li>`).join('');
  return `<div class="page-head"><div><h1>Latest cybersecurity news</h1><p>Headlines, exploited CVEs, breaches and zero-days from 110+ sources. Updated ${fmt(now)}.</p></div></div>
<h2>Daily brief</h2><ul class="rel">${brief}</ul>
<h2>Latest headlines</h2><ul class="rel">${news}</ul>
${kev ? `<h2>Newly exploited vulnerabilities (CISA KEV, last 7 days)</h2><ul class="rel">${kev}</ul>` : ''}
<p class="muted">More: <a href="actors/">threat actors</a> · <a href="vendors/">vendors</a> · <a href="groups/">ransomware groups</a> · <a href="stories/">developing stories</a> · <a href="timelines/">attack timelines</a>${reviewYear ? ` · <a href="${reviewYear}/">${reviewYear} in review</a> · <a href="${reviewYear}/ransomware.html">${reviewYear} ransomware report</a>` : ''} · <a href="compare/">compare groups and products</a> · <a href="affected/">am I affected?</a> · <a href="digest.html">this week's digest</a> · <a href="api.html">RSS &amp; data API</a></p>`;
}

// "Patch first" for one vendor: its CVEs ranked by real-world risk, with the reasons shown.
// Candidates: the vendor's KEV entries from the last year, plus critical CVEs in its news that have
// public exploit code or a high chance of exploitation (EPSS), when the CVE's own product names this vendor
// (a story about the vendor can mention other vendors' CVEs).
function vendorPatchFirst({ re, list, kevList, info, epss, poc, now }) {
  const mentions = {}; for (const s of list) for (const c of s.cv) mentions[c] = (mentions[c] || 0) + 1;
  const cand = new Map();
  for (const k of kevList) if (re.test(`${k.v} ${k.p}`) && now - Date.parse(k.d) < 365 * DAY) cand.set(k.id, { id: k.id, p: k.p, kev: k.d, rw: k.rw, due: k.due });
  for (const c of Object.keys(mentions)) if (!cand.has(c) && re.test(info[c]?.vp || '') && (info[c]?.s ?? 0) >= 9 && (poc[c]?.n || (epss[c]?.[0] || 0) >= 0.1)) cand.set(c, { id: c, p: info[c]?.vp || '' });
  const score = x => (x.kev ? 5 : 0) + (x.rw ? 4 : 0) + (x.kev && now - Date.parse(x.kev) < 30 * DAY ? 2 : 0) + (epss[x.id]?.[0] || 0) * 4 + (poc[x.id]?.n ? 2 : 0) + Math.min(3, mentions[x.id] || 0) + ((info[x.id]?.s ?? 0) >= 9 ? 1 : 0);
  const rows = [...cand.values()].sort((a, b) => score(b) - score(a)).slice(0, 10);
  if (!rows.length) return '';
  const why = x => [
    x.kev ? `<span class="kev">KEV</span> exploited, listed ${esc(x.kev)}` : '',
    x.rw ? '<span class="sev CRITICAL">ransomware</span>' : '',
    epss[x.id] ? `EPSS ${(epss[x.id][0] * 100).toFixed(epss[x.id][0] < 0.1 ? 1 : 0)}%` : '',
    poc[x.id]?.n ? 'public exploit' : '',
    mentions[x.id] ? `${mentions[x.id]} ${mentions[x.id] > 1 ? 'stories' : 'story'}` : '',
  ].filter(Boolean).join(' · ');
  return `<div class="panel"><h2>Patch first</h2><p class="desc">What to fix first in these products, ranked by real-world risk: confirmed exploitation, use by ransomware, the chance of exploitation (EPSS), public exploit code and news coverage.</p>
<div class="table-wrap"><table><thead><tr><th>#</th><th>CVE</th><th>Product</th><th>Why</th><th>US federal deadline</th></tr></thead><tbody>
${rows.map((x, i) => `<tr><td class="num"><b>${i + 1}</b></td><td class="nowrap"><a href="../#${x.id}" class="linkbtn">${x.id}</a>${info[x.id]?.s != null ? ` <span class="sev ${info[x.id].v}">${info[x.id].s}</span>` : ''}</td><td>${esc(x.p || '—')}</td><td>${why(x)}</td><td class="nowrap">${esc(x.due || '—')}</td></tr>`).join('')}
</tbody></table></div></div>`;
}

export async function writeSite({ root, stories, kevList, info, epss = {}, poc = {}, det = {}, fix = {}, cveAll = {}, ransomware, incidents = [], attack = null, profiles = {}, iocs = {}, hibpAll = [], siteUrl = '' }) {
  const pub = path.join(root, 'public'); const now = Date.now();
  const base = siteUrl ? siteUrl.replace(/\/$/, '') + '/' : '';
  const urls = [''], lastmod = { '': now };
  const addUrl = (u, t) => { urls.push(u); if (t) lastmod[u] = t; };
  const write = async (rel, content) => { const f = path.join(pub, rel); await fs.mkdir(path.dirname(f), { recursive: true }); await fs.writeFile(f, content); };
  pubDir = pub;
  const years = await archiveYears(root, now); reviewYear = years[0] || 0;
  const archive = await loadArchive(root), history = archive.filter(x => x.d > now - 365 * DAY);
  const cut30 = now - 30 * DAY;
  // Pages that must outlive the 30-day window (ransomware groups, developing stories) are remembered here,
  // so an address that was once published keeps working instead of turning into a 404.
  const storeFile = path.join(root, 'cache', 'site-pages.json');
  const store = await readJSON(storeFile, {}); store.groups ||= {}; store.stories ||= {};
  const actorNames = new Set(ACTOR_INFO.map(a => a.name)), vendorNames = new Set(VENDORS.map(([n]) => n));
  for (const dir of ['actors', 'vendors', 'groups', 'feeds', 'stories', 'cve', 'products', 'countries', 'timelines', 'compare', 'affected', ...years.map(String)]) await fs.rm(path.join(pub, dir), { recursive: true, force: true });
  const main = stories.filter(s => !s.b && !s.so);
  const groupSlugs = {};   // groupKey -> page slug, filled in the ransomware section
  const cmpGroups = [], cmpProducts = [], cmpMonths = monthsBack(now);   // for the comparison pages

  // ---- feeds ----
  const feeds = [
    ['latest', 'Latest cybersecurity news', main],
    ['zeroday', 'Zero-days & actively exploited', stories.filter(s => s.tg.includes('zeroday') && !s.so)],
    ['breach', 'Data breaches', main.filter(s => s.tg.includes('breach'))],
    ['apt', 'APT & nation-state activity', stories.filter(s => s.tg.includes('apt') && !s.so)],
    ['ransomware', 'Ransomware news', main.filter(s => s.tg.includes('ransomware'))],
    ['research', 'Threat research', stories.filter(s => s.c === 'research')],
    ['advisories', 'Security advisories', stories.filter(s => s.c === 'advisory')],
    ['supply-chain', 'Supply chain attacks', main.filter(s => s.tg.includes('supply'))],
    ['top', 'Most covered stories (3+ outlets)', main.filter(s => s.r.length >= 2)],
  ];
  for (const [name, title, list] of feeds) await write(`feeds/${name}.xml`, rss({ title: `${title} · Threat Recap`, link: base || './', desc: title, items: list.map(storyItem) }));
  await write('feeds/kev.xml', rss({ title: 'CISA Known Exploited Vulnerabilities · Threat Recap', link: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', desc: 'Newest additions to the CISA KEV catalog',
    items: kevList.slice(0, 60).map(k => ({ title: `${k.id} — ${k.v} ${k.p}: ${k.n}`, link: `https://nvd.nist.gov/vuln/detail/${k.id}`, date: Date.parse(k.d + 'T12:00:00Z'), guid: 'kev-' + k.id, desc: `${k.x}${k.rw ? ' Known to be used in ransomware campaigns.' : ''} Federal due date ${k.due}.` })) }));

  // ---- actors ----
  const actorRows = [];
  for (const a of ACTOR_INFO) {
    const list = stories.filter(s => s.ac.includes(a.name) && !s.so);
    const inList = new Set(list.map(s => urlKey(s.u)));
    const earlier = history.filter(h => h.ac.includes(a.name) && !inList.has(urlKey(h.u)) && h.d < (list.at(-1)?.d ?? now));
    const year = [...list, ...earlier];
    const last = list[0]?.d ?? earlier[0]?.d;
    actorRows.push({ a, n: list.length, y: year.length, last });
    const sl = slug(a.name), up = '../';
    const cves = count(list.flatMap(s => s.cv)).slice(0, 15), mw = count(list.flatMap(s => s.mw || [])).slice(0, 10), att = count(list.flatMap(s => s.at)).slice(0, 8);
    const vendY = count(year.flatMap(s => s.ve).filter(v => vendorNames.has(v))).slice(0, 10);
    const peers = count(year.flatMap(s => s.ac).filter(x => x !== a.name && actorNames.has(x))).slice(0, 8);
    const norm = x => x.toLowerCase().replace(/[^a-z0-9]/g, '');
    const aka = a.aliases.filter(x => x !== a.name), akaDistinct = aka.filter(x => norm(x) !== norm(a.name));
    const head = list[0] || earlier[0];
    const desc = clip155(`${a.name}${akaDistinct.length ? ` (aka ${akaDistinct.slice(0, 2).join(', ')})` : ''}${a.origin ? `, ${a.origin}` : ''}: ${list.length} news ${list.length === 1 ? 'story' : 'stories'} in 30 days, ${year.length} in the past year.${head ? ` Latest: ${head.t}` : ''}`);
    await write(`feeds/actor-${sl}.xml`, rss({ title: `${a.name} · Threat Recap`, link: `${base}actors/${sl}.html`, desc: `News mentioning ${a.name}`, items: list.map(storyItem) }));
    await write(`actors/${sl}.html`, page({ siteUrl, pathName: `actors/${sl}.html`, title: `${a.name}${akaDistinct[0] ? ` (${akaDistinct[0]})` : ''}: ${actorTitleKind(a.origin)} — profile, news & TTPs`, desc, body: `
<p><a href="./">← All threat actors</a></p>
<div class="panel"><h1 style="margin:0 0 4px;font-size:26px">${esc(a.name)}</h1><p class="desc">${esc(a.origin)} · also known as ${aka.map(esc).join(', ') || '—'}</p>
<p>${esc(a.name)} is ${actorKind(a.origin)}${aka.length ? `, also tracked as ${aka.slice(0, 4).map(esc).join(', ')}` : ''}. Threat Recap found it in <strong>${list.length}</strong> news ${list.length === 1 ? 'story' : 'stories'} in the last 30 days and <strong>${year.length}</strong> in the past 12 months${last ? `, most recently on ${day(last)}` : ''}.${vendY.length ? ` Coverage most often involves ${vendY.slice(0, 3).map(([v]) => esc(v)).join(', ')}.` : ''}</p>
<div class="chips"><a class="chip" href="${a.mitre ? `https://attack.mitre.org/groups/${a.mitre}/` : 'https://attack.mitre.org/groups/'}" rel="noopener">MITRE ATT&amp;CK${a.mitre ? ` ${a.mitre}` : ''}</a><a class="chip" href="https://www.google.com/search?q=${encodeURIComponent(`"${a.name}" threat report`)}" rel="noopener nofollow">Search reports</a>${searchLink(`actor:"${a.name}"`, up)}${rssLink(`feeds/actor-${sl}.xml`, up)}</div></div>
${actorAbout(a, attack, profiles[a.name])}
<div class="brief"><div class="tile"><div class="k">Stories · 30d</div><div class="v">${list.length}</div></div><div class="tile"><div class="k">Stories · 12 months</div><div class="v">${year.length}</div></div><div class="tile"><div class="k">Last seen in the news</div><div class="v" style="font-size:18px">${last ? day(last) : '—'}</div></div></div>
<div class="grid-2"><div class="panel"><h2>Activity in the news (last 12 months)</h2>${monthlyBars(year, now)}</div>
${list.length ? `<div class="panel"><h2>Last 5 weeks</h2>${barsHtml(weekly(list, now))}</div>` : ''}
${cves.length ? `<div class="panel"><h2>CVEs mentioned alongside</h2><div class="chips">${cves.map(([c, n]) => `<a class="chip cve" href="${up}#${c}" rel="nofollow">${c}${info[c]?.s != null ? ` <span class="sev ${info[c].v}">${info[c].s}</span>` : ''}</a>`).join('')}</div></div>` : ''}
${vendY.length ? `<div class="panel"><h2>Vendors in these stories</h2>${linkChips(vendY, v => `${up}vendors/${slug(v)}.html`)}</div>` : ''}
${peers.length ? `<div class="panel"><h2>Often reported with</h2>${linkChips(peers, x => `${slug(x)}.html`)}</div>` : ''}
${mw.length ? `<div class="panel"><h2>Malware &amp; tools</h2>${barsHtml(mw)}</div>` : ''}
${att.length ? `<div class="panel"><h2>Likely ATT&amp;CK techniques</h2><div class="chips">${att.map(([t]) => `<a class="chip attack" href="https://attack.mitre.org/techniques/${t.replace('.', '/')}/" rel="noopener">${t}</a>`).join('')}</div><p class="desc">Keyword guesses from headlines, not confirmed attributions.</p></div>` : ''}</div>
${actorMilestones(a, attack)}
${mitreTechniques(a, attack, att)}
${mitreSoftware(a, attack)}
${actorIocs(list, iocs)}
<div class="panel"><h2>Timeline (last 30 days)</h2>${list.length ? `<ul class="rel">${list.map(storyLi).join('')}</ul>` : '<p class="muted">No stories in the last 30 days.</p>'}</div>
${earlier.length ? `<div class="panel"><h2>Earlier coverage</h2><ul class="rel">${earlier.slice(0, 40).map(histLi).join('')}</ul></div>` : ''}` }));
    addUrl(`actors/${sl}.html`, last);
  }
  actorRows.sort((x, y) => y.n - x.n || y.y - x.y || x.a.name.localeCompare(y.a.name));
  await write('actors/index.html', page({ siteUrl, pathName: 'actors/', title: 'Threat actor database: APT, ransomware & hacker groups list', desc: 'APT and cybercrime groups tracked by Threat Recap, with aliases and their latest activity in the news.', body: `
<h1 style="font-size:24px">Threat actors</h1><p class="desc">Ranked by stories in the last 30 days. Aliases from vendor naming schemes (Microsoft, CrowdStrike, Mandiant…) are merged.</p>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Actor</th><th>Origin</th><th>Also known as</th><th>Stories · 30d</th><th>12 months</th><th>Last seen</th></tr></thead><tbody>
${actorRows.map(({ a, n, y, last }) => `<tr><td><a href="${slug(a.name)}.html"><strong>${esc(a.name)}</strong></a></td><td class="nowrap">${esc(a.origin)}</td><td><div class="clamp">${a.aliases.filter(x => x !== a.name).slice(0, 5).map(esc).join(', ')}</div></td><td class="num">${n}</td><td class="num">${y}</td><td class="nowrap">${last ? day(last) : '<span class="muted">—</span>'}</td></tr>`).join('')}
</tbody></table></div></div>` }));
  addUrl('actors/', now);

  // ---- vendors ----
  const vendorRows = [];
  for (const [name, re] of VENDORS) {
    const list = main.filter(s => s.ve.includes(name)).concat(stories.filter(s => s.b && s.ve.includes(name))).sort((a, b) => b.d - a.d);
    const kevAll = kevList.filter(k => re.test(`${k.v} ${k.p}`)), kev = kevAll.slice(0, 25);
    const sl = slug(name), up = '../';
    const inList = new Set(list.map(s => urlKey(s.u)));
    const earlier = history.filter(h => h.ve.includes(name) && !inList.has(urlKey(h.u)) && h.d < cut30);
    const year = [...list.filter(s => !s.b), ...earlier];
    const last = list[0]?.d ?? earlier[0]?.d;
    const kev90 = kev.filter(k => now - Date.parse(k.d) < 90 * DAY).length;
    vendorRows.push({ name, n: list.filter(s => !s.b).length, y: year.length, kev: kev90, last });
    const cves = count(list.flatMap(s => s.cv)).slice(0, 20);
    const actorsY = count(year.flatMap(s => s.ac).filter(x => actorNames.has(x))).slice(0, 10);
    const head = list.find(s => !s.b) || earlier[0];
    const desc = clip155(`Latest ${name} vulnerabilities, cyber attacks and security news, updated every 4 hours. ${kevAll.length ? `${kevAll.length} actively exploited CVEs (CISA KEV), ` : ''}${list.filter(s => !s.b).length} news ${list.filter(s => !s.b).length === 1 ? 'story' : 'stories'} in 30 days, ${year.length} in the past year.${head ? ` Latest: ${head.t}` : ''}`);
    const patchFirst = vendorPatchFirst({ re, list, kevList, info, epss, poc, now });
    await write(`feeds/vendor-${sl}.xml`, rss({ title: `${name} security news · Threat Recap`, link: `${base}vendors/${sl}.html`, desc: `Security news, advisories and CVEs for ${name}`, items: list.map(storyItem) }));
    await write(`vendors/${sl}.html`, page({ siteUrl, pathName: `vendors/${sl}.html`, title: `${name} vulnerabilities & CVEs today: exploited bugs, attacks & security news`, desc, body: `
<p><a href="./">← All vendors</a></p>
<div class="panel"><h1 style="margin:0 0 4px;font-size:26px">${esc(name)}</h1><p class="desc">Security news, advisories and exploited vulnerabilities.</p>
<p>Threat Recap tracked <strong>${list.filter(s => !s.b).length}</strong> ${esc(name)} news ${list.filter(s => !s.b).length === 1 ? 'story' : 'stories'} and <strong>${list.filter(s => s.b).length}</strong> advisories in the last 30 days, and <strong>${year.length}</strong> stories in the past 12 months${last ? ` (latest ${day(last)})` : ''}. ${kev.length ? `CISA lists ${kevAll.length} ${esc(name)} vulnerabilities as exploited in the wild${kev90 ? `, ${kev90} added in the last 90 days` : ''}.` : `No ${esc(name)} vulnerabilities were found in the CISA exploited list.`}${actorsY.length ? ` Threat actors named alongside ${esc(name)}: ${actorsY.slice(0, 3).map(([x]) => esc(x)).join(', ')}.` : ''}</p>
<div class="chips">${searchLink(`vendor:"${name}"`, up)}${rssLink(`feeds/vendor-${sl}.xml`, up)}</div></div>
<div class="brief"><div class="tile"><div class="k">News stories · 30d</div><div class="v">${list.filter(s => !s.b).length}</div></div><div class="tile"><div class="k">Advisories · 30d</div><div class="v">${list.filter(s => s.b).length}</div></div><div class="tile"><div class="k">Added to KEV · 90d</div><div class="v">${kev90}</div></div></div>
${patchFirst}
<div class="grid-2"><div class="panel"><h2>News coverage (last 12 months)</h2>${monthlyBars(year, now)}</div>
${actorsY.length ? `<div class="panel"><h2>Threat actors in these stories</h2>${linkChips(actorsY, x => `${up}actors/${slug(x)}.html`)}</div>` : ''}</div>
${kev.length ? `<div class="panel"><h2>Actively exploited (CISA KEV)</h2><div class="table-wrap"><table><thead><tr><th>Added</th><th>CVE</th><th>Product</th><th>Vulnerability</th><th>Ransomware</th></tr></thead><tbody>${kev.map(k => `<tr><td class="nowrap">${k.d}</td><td><a href="${up}#${k.id}" class="linkbtn" rel="nofollow">${k.id}</a></td><td>${esc(k.p)}</td><td><div class="clamp">${esc(k.n)}</div></td><td>${k.rw ? '<span class="sev CRITICAL">Known</span>' : ''}</td></tr>`).join('')}</tbody></table></div></div>` : ''}
${cves.length ? `<div class="panel"><h2>CVEs in the news</h2><div class="chips">${cves.map(([c]) => `<a class="chip cve" href="${up}#${c}" rel="nofollow">${c}${info[c]?.s != null ? ` <span class="sev ${info[c].v}">${info[c].s}</span>` : ''}</a>`).join('')}</div></div>` : ''}
<div class="panel"><h2>Timeline (last 30 days)</h2>${list.length ? `<ul class="rel">${list.slice(0, 150).map(storyLi).join('')}</ul>` : '<p class="muted">No stories in the last 30 days.</p>'}</div>
${earlier.length ? `<div class="panel"><h2>Earlier coverage</h2><ul class="rel">${earlier.slice(0, 40).map(histLi).join('')}</ul></div>` : ''}` }));
    addUrl(`vendors/${sl}.html`, last);
  }
  vendorRows.sort((a, b) => b.n - a.n || b.y - a.y);
  await write('vendors/index.html', page({ siteUrl, pathName: 'vendors/', title: 'Vendors', desc: 'Security news, vulnerabilities and actively exploited CVEs by vendor.', body: `
<h1 style="font-size:24px">Vendors</h1><p class="desc">Ranked by news coverage in the last 30 days.</p>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Vendor</th><th>News · 30d</th><th>12 months</th><th>Added to KEV · 90d</th><th>Latest</th></tr></thead><tbody>
${vendorRows.map(v => `<tr><td><a href="${slug(v.name)}.html"><strong>${esc(v.name)}</strong></a></td><td class="num">${v.n}</td><td class="num">${v.y}</td><td class="num">${v.kev || '<span class="muted">0</span>'}</td><td class="nowrap">${v.last ? day(v.last) : '—'}</td></tr>`).join('')}
</tbody></table></div></div>` }));
  addUrl('vendors/', now);

  // ---- ransomware groups ----
  // Every group seen in the last two years keeps its page. Quiet groups (no claims in 30 days) get the same
  // page built from remembered data instead of disappearing, so links and search results don't hit a 404.
  if (ransomware) {
    const useYear = !!ransomware.year?.length;
    const src = useYear ? ransomware.year : (ransomware.all30 || []);
    // ransomware.live sometimes lists one group under two spellings ("incransom" / "inc ransom", "vexy" /
    // "vexy ransomware"), which used to give it two competing pages. Groups are keyed by groupKey, so the
    // spellings share one page; the other addresses get a redirect page.
    const fresh = {}; for (const v of src) (fresh[groupKey(v.g)] ||= []).push(v);
    const ytd = useYear ? new Set(monthsBack(now, new Date(now).getUTCMonth() + 1)) : new Set();
    // Older stores were keyed by slug: merge entries whose names share a key.
    const merged = {};
    for (const [k, e] of Object.entries(store.groups)) {
      const ck = groupKey(e.g), m = merged[ck];
      const names = [...new Set([...(e.names || []), e.g])], slugs = [...new Set([...(e.slugs || []), ...(e.names ? [] : [k])])];
      if (!m) { merged[ck] = { ...e, names, slugs, months: { ...(e.months || {}) } }; continue; }
      m.names = [...new Set([...m.names, ...names])]; m.slugs = [...new Set([...m.slugs, ...slugs])];
      for (const [mo, c] of Object.entries(e.months || {})) m.months[mo] = (m.months[mo] || 0) + c;
      m.vs = [...(m.vs || []), ...(e.vs || [])];
    }
    store.groups = merged;
    for (const e of Object.values(store.groups)) for (const m of Object.keys(e.months || {})) if (ytd.has(m)) delete e.months[m];
    for (const [ck, vs] of Object.entries(fresh)) {
      const e = store.groups[ck] ||= { g: vs[0].g, names: [], slugs: [], months: {}, vs: [] };
      e.names = [...new Set([...(e.names || []), ...vs.map(v => v.g)])]; e.months ||= {};
      if (useYear) for (const v of vs) { const m = MONTH(v.d); e.months[m] = (e.months[m] || 0) + 1; }
      e.vs = [...vs.map(v => ({ t: v.t, d: v.d, c: v.c || '', a: v.a && v.a !== 'Not Found' ? v.a : '' })), ...(e.vs || [])];
    }
    for (const e of Object.values(store.groups)) {
      const seen = new Set();
      e.vs = (e.vs || []).filter(v => { const k = `${v.t}|${day(v.d)}`; if (seen.has(k)) return false; seen.add(k); return true; })
        .sort((a, b) => b.d - a.d).slice(0, 60);
      e.last = e.vs[0]?.d;
      e.g = groupDisplay(e.names);
    }
    for (const [ck, e] of Object.entries(store.groups)) if (!e.last || now - e.last > 730 * DAY) delete store.groups[ck];
    for (const [ck, e] of Object.entries(store.groups)) groupSlugs[ck] = slug(e.g);

    const by30 = {}; for (const v of ransomware.all30 || []) (by30[groupKey(v.g)] ||= []).push(v);
    const last12 = new Set(monthsBack(now, 12));
    const rows = Object.entries(store.groups).map(([ck, e]) => {
      const vs30 = (by30[ck] || []).slice().sort((a, b) => b.d - a.d);
      const pool = fresh[ck]?.length ? fresh[ck] : e.vs;
      const n12 = Object.entries(e.months).reduce((n, [m, c]) => n + (last12.has(m) ? c : 0), 0) || pool.length;
      return { sl: groupSlugs[ck], ck, e, g: e.g, vs30, pool, n12 };
    });
    const active = rows.filter(r => r.vs30.length).sort((a, b) => b.vs30.length - a.vs30.length);
    const quiet = rows.filter(r => !r.vs30.length).sort((a, b) => b.e.last - a.e.last);
    const normName = x => String(x).toLowerCase().replace(/[^a-z0-9]/g, '');
    const sameName = (x, y) => { const a = normName(x), b = normName(y); return a === b || `the${a}` === b || a === `the${b}`; };
    const otherActive = sl => active.filter(r => r.sl !== sl).slice(0, 10).map(r => [r.g, r.vs30.length]);
    const rowSlug = Object.fromEntries(rows.map(r => [r.g, r.sl]));
    for (const r of [...active, ...quiet]) {
      const { sl, e, g, vs30, pool, n12 } = r, up = '../', isActive = vs30.length > 0;
      const actorPage = ACTOR_INFO.find(x => [x.name, ...x.aliases].some(n => sameName(n, g)));
      const nameRe = new RegExp(`(?<![\\w-])${g.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\d+$/, '\\d*')}(?![\\w-])`, 'i');
      // A name that is an ordinary word ("Syntax", "Play", "Interlock") only counts right next to "ransomware",
      // "gang", "group" and the like, so a story about a VS Code syntax theme is not listed as news about the group.
      // Other names still need a ransomware-type word somewhere in the story.
      const gRe = g.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\d+$/, '\\d*');
      const RCTX = '(?:ransomware|ransom|extortion|gang|group|crew|cartel|operators?|affiliates?|hackers?|leak site|data leak)';
      const wordName = /^[A-Za-z]+$/.test(g);
      const nearRe = new RegExp(`(?<![\\w-])${gRe}(?=[ -]${RCTX}\\b)|\\b(?:ransomware|extortion)(?: (?:group|gang|crew|operation|operators?))? ${gRe}(?![\\w-])`, 'i');
      const aboutGroup = t => wordName ? nearRe.test(t) : nameRe.test(t) && /ransom|extort|leak|breach|attack|hack|gang|group|victim|claim/i.test(t);
      const recentNews = g.length >= 4 ? main.filter(s => aboutGroup(`${s.t} ${s.x}`)) : [];
      const seenU = new Set(recentNews.map(s => urlKey(s.u)));
      const olderNews = g.length >= 4 ? history.filter(h => h.d < cut30 && !seenU.has(urlKey(h.u)) && aboutGroup(h.t)).slice(0, 20) : [];
      const daily = {}; for (const v of vs30) { const k = day(v.d); daily[k] = (daily[k] || 0) + 1; }
      const days = []; for (let i = 29; i >= 0; i--) { const k = day(now - i * DAY); days.push([k, daily[k] || 0]); }
      const max = Math.max(1, ...days.map(d => d[1]));
      const ctry = count(pool.map(v => v.c).filter(Boolean)), sect = count(pool.map(v => v.a).filter(a => a && a !== 'Not Found'));
      const months = monthsBack(now).map(m => [m, e.months[m] || 0]);
      const topC = ctry.slice(0, 3).map(([c]) => country(c));
      const desc = clip155(`${g} is a ransomware and data-extortion hacker group. ${vs30.length} claimed ${vs30.length === 1 ? 'victim' : 'victims'} in the last 30 days, ${n12} in the past year${topC.length ? `, mostly in ${topC.join(', ')}` : ''}. Latest claim ${day(e.last)}.`);
      await write(`groups/${sl}.html`, page({ siteUrl, pathName: `groups/${sl}.html`, title: `${g} ransomware gang: victims, leak site claims & news`, desc, body: `
<p><a href="./">← All ransomware groups</a></p>
<div class="note">Figures are unverified claims posted on the group's leak site (via ${esc(ransomware.source)}). Victim websites are not linked.</div>
${isActive ? '' : `<div class="note">No new claims from ${esc(g)} in the last 30 days. Its last claim was on ${day(e.last)}; the figures below cover the past year.</div>`}
<div class="panel"><h1 style="margin:0 0 4px;font-size:26px">${esc(g)}</h1>
<p>${esc(g)} ${isActive ? 'is an active ransomware or extortion group' : 'is a ransomware or extortion group that has gone quiet'}. It claimed <strong>${vs30.length}</strong> ${vs30.length === 1 ? 'victim' : 'victims'} on its leak site in the last 30 days and <strong>${n12}</strong> in the past 12 months${ctry.length ? `, most often in ${topC.map(esc).join(', ')}` : ''}${sect.length ? `, and in sectors such as ${sect.slice(0, 3).map(([a]) => esc(a)).join(', ')}` : ''}.</p>
<div class="chips"><a class="chip" href="https://www.ransomware.live/group/${encodeURIComponent(g)}" rel="noopener">ransomware.live profile</a>${actorPage ? `<a class="chip" href="${up}actors/${slug(actorPage.name)}.html">${esc(actorPage.name)} threat actor profile</a>` : ''}<a class="chip" href="https://www.google.com/search?q=${encodeURIComponent(`"${g}" ransomware analysis`)}" rel="noopener nofollow">Search analysis</a>${n12 >= 5 ? `<a class="chip" href="${up}compare/?kind=groups&amp;a=${encodeURIComponent(sl)}" rel="nofollow">Compare with another group</a>` : ''}</div></div>
<div class="brief"><div class="tile"><div class="k">Claims · 30d</div><div class="v">${vs30.length}</div></div><div class="tile"><div class="k">Claims · 12 months</div><div class="v">${n12}</div></div><div class="tile"><div class="k">Countries</div><div class="v">${ctry.length}</div></div><div class="tile"><div class="k">Latest claim</div><div class="v" style="font-size:18px">${day(e.last)}</div></div></div>
${isActive ? `<div class="panel"><h2>Claims per day</h2><div class="cols"><span class="ymax">${max}</span>${days.map(([d, n]) => `<div class="col" title="${d}: ${n}"><i style="height:${(n / max) * 100}%"></i></div>`).join('')}</div><div class="cols-axis"><span>${days[0][0]}</span><span>${days.at(-1)[0]}</span></div></div>` : ''}
<div class="panel"><h2>Claims per month</h2>${barsHtml(months, monthLabel)}</div>
<div class="grid-2"><div class="panel"><h2>Countries</h2>${ctry.length ? barsHtml(ctry.slice(0, 10), country) : '<p class="muted">Not reported.</p>'}</div><div class="panel"><h2>Sectors</h2>${sect.length ? barsHtml(sect.slice(0, 10)) : '<p class="muted">Not reported.</p>'}</div></div>
${recentNews.length ? `<div class="panel"><h2>In the news</h2><ul class="rel">${recentNews.map(storyLi).join('')}</ul></div>` : ''}
${olderNews.length ? `<div class="panel"><h2>Earlier coverage</h2><ul class="rel">${olderNews.map(histLi).join('')}</ul></div>` : ''}
<div class="panel"><h2>Latest claims</h2><div class="table-wrap"><table><thead><tr><th>Discovered</th><th>Victim (as claimed)</th><th>Country</th><th>Sector</th></tr></thead><tbody>${e.vs.slice(0, 60).map(v => `<tr><td class="nowrap">${day(v.d)}</td><td>${esc(v.t)}</td><td>${esc(country(v.c))}</td><td>${esc(v.a && v.a !== 'Not Found' ? v.a : '')}</td></tr>`).join('')}</tbody></table></div></div>
${otherActive(sl).length ? `<div class="panel"><h2>Other active groups</h2>${linkChips(otherActive(sl), x => `${rowSlug[x]}.html`)}</div>` : ''}` }));
      if (n12 >= 5) cmpGroups.push({ id: sl, n: g, d30: vs30.length, n12, m: months.map(x => x[1]), last: day(e.last), cT: ctry.length, cN: ctry.reduce((x, y) => x + y[1], 0), c: ctry.slice(0, 6).map(([c, k]) => [country(c), k]), aN: sect.reduce((x, y) => x + y[1], 0), a: sect.slice(0, 6) });
      addUrl(`groups/${sl}.html`, e.last);
      // Old addresses and other spellings of this group point to its one page.
      for (const old of new Set([...(e.slugs || []), ...e.names.map(slug)])) if (old && old !== sl && old !== 'index')
        await write(`groups/${old}.html`, redirectPage(`${sl}.html`, siteUrl ? `${base}groups/${sl}.html` : ''));
      e.slugs = [...new Set([...(e.slugs || []), sl])];
    }
    await write('groups/index.html', page({ siteUrl, pathName: 'groups/', title: 'Ransomware groups list: leak site claims & victims today', desc: `${active.length} active ransomware groups ranked by claimed victims in the last 30 days, plus ${quiet.length} quieter groups seen in the past two years.`, body: `
<h1 style="font-size:24px">Ransomware groups</h1><div class="note">Unverified claims from leak sites.</div>
<h2>Active in the last 30 days</h2>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Group</th><th>Claims · 30d</th><th>12 months</th><th>Top country</th><th>Latest claim</th></tr></thead><tbody>
${active.map(r => `<tr><td><a href="${r.sl}.html"><strong>${esc(r.g)}</strong></a></td><td class="num">${r.vs30.length}</td><td class="num">${r.n12}</td><td>${esc(country(count(r.vs30.map(v => v.c).filter(Boolean))[0]?.[0]))}</td><td class="nowrap">${day(r.vs30[0].d)}</td></tr>`).join('')}
</tbody></table></div></div>
${quiet.length ? `<h2>Quieter groups (no claims in 30 days)</h2>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Group</th><th>Claims · 12 months</th><th>Last claim</th></tr></thead><tbody>
${quiet.map(r => `<tr><td><a href="${r.sl}.html"><strong>${esc(r.g)}</strong></a></td><td class="num">${r.n12}</td><td class="nowrap">${day(r.e.last)}</td></tr>`).join('')}
</tbody></table></div></div>` : ''}` }));
    addUrl('groups/', now);
  }

  // ---- developing stories (timelines) ----
  // Stories stay published for a year after they stop developing, marked as ended, instead of becoming 404s.
  const KIND = { exploit: 'Exploitation', patch: 'Patch / fix', analysis: 'Analysis', news: 'News', advisory: 'Advisory', kev: 'CISA KEV', poc: 'Public exploit', cve: 'CVE published' };
  for (const inc of incidents) {
    const rel = stories.filter(s => inc.sids?.includes(s.id));
    const { sids, ...rest } = inc;
    store.stories[inc.id] = { ...rest, events: (inc.events || []).map(({ sid, ...ev }) => ev),
      ve: count(rel.flatMap(s => s.ve).filter(v => vendorNames.has(v))).slice(0, 6).map(x => x[0]),
      ac: count(rel.flatMap(s => s.ac).filter(a => actorNames.has(a))).slice(0, 6).map(x => x[0]) };
  }
  for (const [id, x] of Object.entries(store.stories)) if (!x.last || now - x.last > 365 * DAY) delete store.stories[id];
  const liveIds = new Set(incidents.map(i => i.id));
  const allStories = Object.values(store.stories).sort((a, b) => b.last - a.last);
  const liveStories = allStories.filter(x => liveIds.has(x.id)), endedStories = allStories.filter(x => !liveIds.has(x.id));
  for (const inc of allStories) {
    const up = '../', live = liveIds.has(inc.id);
    let lastDay = '';
    const rows = (inc.events || []).map(e => { const d = day(e.d); const head = d !== lastDay ? `<li class="tl-day">${new Date(e.d).toUTCString().slice(0, 16)}</li>` : ''; lastDay = d;
      return head + `<li class="tl-ev tl-${e.k}"><span class="tl-time">${new Date(e.d).toISOString().slice(11, 16)}</span><span class="tl-kind">${KIND[e.k] || e.k}</span><a href="${esc(e.u)}" rel="noopener">${esc(e.t)}</a>${e.s ? ` <span class="muted">— ${esc(e.s)}</span>` : ''}</li>`; }).join('');
    const kinds = count((inc.events || []).map(e => KIND[e.k] || e.k)).slice(0, 4).map(([k, n]) => `${n} ${k.toLowerCase()}`);
    const others = liveStories.filter(x => x.id !== inc.id).slice(0, 6);
    const ve = inc.ve || [], ac = inc.ac || [];
    // Search titles for CVE story lines lead with the CVE ID, which is what people type.
    const cveId = /^cve-cve-/.test(inc.id) ? inc.id.slice(4).toUpperCase() : '';
    const seoTitle = cveId && !inc.title.toUpperCase().includes(cveId) ? `${cveId}: ${inc.title}` : inc.title;
    await write(`stories/${inc.id}.html`, page({ siteUrl, pathName: `stories/${inc.id}.html`, title: cveId ? `${seoTitle} — exploit, PoC & patch news` : seoTitle, desc: clip155(`${seoTitle}: timeline of ${inc.n} reports from ${inc.outlets} outlets, ${day(inc.first)} to ${day(inc.last)}${ve.length ? `, covering ${ve.slice(0, 3).join(', ')}` : ''}.`), body: `
<p><a href="./">← All developing stories</a></p>
${live ? '' : `<div class="note">This story is no longer developing. The timeline ends on ${day(inc.last)}.</div>`}
<p class="hero-label">${live ? 'Developing story' : 'Story timeline'}</p><h1 style="font-size:34px;margin:0 0 8px">${esc(inc.title)}</h1>
<p class="lede">${inc.n} stories from ${inc.outlets} outlets · first report ${day(inc.first)} · latest ${day(inc.last)}${inc.cves?.length ? ` · ${inc.cves.map(c => `<a href="${up}#${c}">${c}</a>`).join(', ')}` : ''}</p>
<p>Threat Recap followed this ${live ? 'developing ' : ''}story across ${inc.outlets} outlets from ${day(inc.first)} to ${day(inc.last)}${kinds.length ? `: ${kinds.join(', ')} updates` : ''}. The timeline below lists each report in date order (times in UTC).</p>
${ve.length || ac.length ? `<div class="chips">${ve.map(v => `<a class="chip" href="${up}vendors/${slug(v)}.html">${esc(v)}</a>`).join('')}${ac.map(a => `<a class="chip" href="${up}actors/${slug(a)}.html">${esc(a)}</a>`).join('')}</div>` : ''}
<ol class="timeline">${rows}</ol>
${others.length ? `<div class="panel"><h2>Other developing stories</h2><ul class="rel">${others.map(x => `<li><a href="${x.id}.html">${esc(x.title)}</a> <span class="muted">— ${x.n} stories, latest ${day(x.last)}</span></li>`).join('')}</ul></div>` : ''}` }));
    addUrl(`stories/${inc.id}.html`, inc.last);
  }
  if (allStories.length) {
    const li = i => `<article class="cve-row"><div class="cr-main"><h3 class="cr-title"><a href="${i.id}.html">${esc(i.title)}</a></h3><p class="cr-sum">${i.n} stories · ${i.outlets} outlets · ${day(i.first)} → ${day(i.last)}</p></div></article>`;
    await write('stories/index.html', page({ siteUrl, pathName: 'stories/', title: 'Developing stories', desc: 'Timelines of the biggest ongoing security incidents and vulnerabilities.', body: `<h1 style="font-size:32px">Developing stories</h1><p class="lede">Ongoing incidents followed across outlets, with exploitation, patches and analysis in date order.</p>
<div class="cve-list">${liveStories.map(li).join('')}</div>
${endedStories.length ? `<h2>Earlier stories</h2><div class="cve-list">${endedStories.map(li).join('')}</div>` : ''}` }));
    addUrl('stories/', now);
  }

  // ---- CVE, product and country pages ----
  // People search for a bare CVE ID, "<product> vulnerability" and "cyber attack <country>", so each of
  // those gets a page built from data the build already has (NVD, CISA KEV, EPSS, PoCs, fixes, the news).
  const kevBy = Object.fromEntries(kevList.map(k => [k.id, k]));
  const newsByCve = {}, histByCve = {};
  for (const s of main) for (const id of new Set(s.cv || [])) (newsByCve[id] ||= []).push(s);
  for (const h of history) for (const id of h.cv || []) (histByCve[id] ||= []).push(h);
  const storyIds = new Set(allStories.map(x => x.id));
  const cveIds = [...new Set([...Object.keys(info), ...kevList.map(k => k.id), ...Object.keys(newsByCve), ...Object.keys(histByCve)])]
    .filter(id => /^CVE-\d{4}-\d{4,7}$/.test(id) && (info[id] || kevBy[id] || cveAll[id]));
  const cveData = id => {
    const i = info[id] || {}, c = cveAll[id] || {}, k = kevBy[id];
    const vp = k ? (k.p.toLowerCase().startsWith(k.v.toLowerCase()) ? k.p : `${k.v} ${k.p}`) : (i.vp || c.vp || '');
    return { id, k, vp, s: i.s ?? c.sc?.s, v: i.v ?? c.sc?.v, x: i.x || c.x || k?.x || '', t: k?.n || i.t || c.t || '', p: i.p || c.pub };
  };
  const cvePages = new Set(cveIds);
  const cveLink = (id, up) => cvePages.has(id) ? `${up}cve/${id}.html` : `https://nvd.nist.gov/vuln/detail/${id}`;
  const vendorOf = text => VENDORS.filter(([, re]) => re.test(text)).map(([n]) => n);
  const cveRows = [];
  for (const id of cveIds) {
    const d = cveData(id), up = '../', news = (newsByCve[id] || []).slice(0, 30);
    const seenU = new Set(news.map(s => urlKey(s.u)));
    const older = (histByCve[id] || []).filter(h => !seenU.has(urlKey(h.u))).slice(0, 20);
    const ep = epss[id], pc = poc[id], dt = det[id], fx = fix[id];
    const sev = d.v || (d.s >= 9 ? 'CRITICAL' : d.s >= 7 ? 'HIGH' : d.s >= 4 ? 'MEDIUM' : d.s ? 'LOW' : '');
    const what = d.t ? d.t.replace(/ Vulnerability$/i, '') : d.vp ? `${d.vp} vulnerability` : 'Vulnerability';
    const tags = [d.k ? 'exploited' : '', pc ? 'PoC' : '', 'patch & news'].filter(Boolean);
    const title = `${id}: ${what}${d.vp && !what.toLowerCase().includes(d.vp.toLowerCase().split(' ')[0]) ? ` (${d.vp})` : ''} — ${tags.join(', ')}`;
    const desc = clip155(`${id}${d.s ? ` (CVSS ${d.s}${sev ? ` ${sev.toLowerCase()}` : ''})` : ''}${d.vp ? ` in ${d.vp}` : ''}${d.k ? ', exploited in the wild (CISA KEV)' : ''}${pc ? ', public exploit code' : ''}. ${d.x}`);
    const vend = vendorOf(`${d.vp} ${d.t}`);
    const last = news[0]?.d ?? older[0]?.d ?? (d.k ? Date.parse(d.k.d + 'T12:00:00Z') : d.p);
    cveRows.push({ id, d, sev, n: news.length + older.length, last });
    await write(`cve/${id}.html`, page({ siteUrl, pathName: `cve/${id}.html`, title, desc, body: `
<p><a href="./">← All tracked CVEs</a></p>
<div class="panel"><h1 style="margin:0 0 4px;font-size:26px">${esc(id)}</h1><p class="desc">${esc(what)}${d.vp ? ` · ${esc(d.vp)}` : ''}</p>
<p>${esc(d.x || 'No description published yet.')}</p>
<div class="chips"><a class="chip" href="https://nvd.nist.gov/vuln/detail/${id}" rel="noopener">NVD</a><a class="chip" href="https://www.cve.org/CVERecord?id=${id}" rel="noopener">CVE.org</a>${d.k ? `<a class="chip" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${id}" rel="noopener">CISA KEV</a>` : ''}${storyIds.has(`cve-${id.toLowerCase()}`) ? `<a class="chip" href="${up}stories/cve-${id.toLowerCase()}.html">Developing story</a>` : ''}${vend.map(v => `<a class="chip" href="${up}vendors/${slug(v)}.html">${esc(v)} security news</a>`).join('')}<a class="chip" href="${up}?follow=${id}" rel="nofollow">Follow this CVE</a>${d.k && d.vp ? `<a class="chip" href="${up}affected/?product=${encodeURIComponent(d.vp)}" rel="nofollow">Is my version affected?</a>` : ''}${searchLink(id, up)}</div></div>
<div class="brief"><div class="tile"><div class="k">CVSS</div><div class="v">${d.s ?? '—'}${sev ? ` <span class="sev ${esc(sev)}">${esc(sev.toLowerCase())}</span>` : ''}</div></div><div class="tile"><div class="k">Exploited (CISA KEV)</div><div class="v" style="font-size:18px">${d.k ? `Yes, ${esc(d.k.d)}${d.k.rw ? ' · ransomware' : ''}` : 'Not listed'}</div></div><div class="tile"><div class="k">EPSS</div><div class="v">${ep ? `${(ep[0] * 100).toFixed(1)}%` : '—'}</div></div><div class="tile"><div class="k">Public exploits</div><div class="v">${pc?.n || 0}</div></div></div>
${d.k ? `<div class="note">CISA added ${esc(id)} to its Known Exploited Vulnerabilities catalog on ${esc(d.k.d)}${d.k.due ? `; US federal agencies had to fix it by ${esc(d.k.due)}` : ''}.${d.k.rw ? ' It is known to be used in ransomware campaigns.' : ''}</div>` : ''}
${fx?.p?.length || fx?.a?.length ? `<div class="panel"><h2>Fixed versions</h2><ul class="rel">${(fx.p || []).map(p => `<li><strong>${esc(p.p)}</strong>: ${p.f.map(esc).join(', ')}</li>`).join('')}${(fx.a || []).slice(0, 5).map(u => `<li><a href="${esc(u)}" rel="noopener nofollow">${esc(u.replace(/^https?:\/\//, '').slice(0, 90))}</a></li>`).join('')}</ul></div>` : ''}
${pc?.top?.length ? `<div class="panel"><h2>Public exploit code</h2><p class="desc">${pc.n} GitHub ${pc.n === 1 ? 'repository' : 'repositories'} mention ${esc(id)}${pc.first ? `, the first on ${day(pc.first)}` : ''}. Unreviewed: some are fake or malicious.</p><ul class="rel">${pc.top.slice(0, 5).map(r => `<li><a href="${esc(r.u)}" rel="noopener nofollow">${esc(r.n)}</a>${r.s ? ` <span class="muted">★ ${r.s}</span>` : ''}</li>`).join('')}</ul></div>` : ''}
${dt ? `<div class="panel"><h2>Detection</h2><ul class="rel">${[...(dt.n || []).map(x => `Nuclei template: ${x[0]}`), ...(dt.s || []).map(x => `Sigma rule: ${x[0]}`), ...(dt.m || []).map(x => `Metasploit module: ${x[0]}`)].slice(0, 8).map(t => `<li>${esc(t)}</li>`).join('')}</ul></div>` : ''}
${news.length ? `<div class="panel"><h2>In the news</h2><ul class="rel">${news.map(storyLi).join('')}</ul></div>` : ''}
${older.length ? `<div class="panel"><h2>Earlier coverage</h2><ul class="rel">${older.map(histLi).join('')}</ul></div>` : ''}` }));
    addUrl(`cve/${id}.html`, last);
  }
  cveRows.sort((a, b) => (b.last || 0) - (a.last || 0));
  const cveLi = r => `<tr><td class="nowrap"><a href="${r.id}.html"><strong>${r.id}</strong></a></td><td>${esc(r.d.vp)}</td><td class="num">${r.d.s ?? ''}</td><td>${r.d.k ? 'Yes' : ''}</td><td class="num">${r.n || ''}</td><td class="nowrap">${r.last ? day(r.last) : ''}</td></tr>`;
  const cveTable = rows => `<div class="panel"><div class="table-wrap"><table><thead><tr><th>CVE</th><th>Product</th><th>CVSS</th><th>Exploited</th><th>Stories</th><th>Latest</th></tr></thead><tbody>${rows.map(cveLi).join('')}</tbody></table></div></div>`;
  await write('cve/index.html', page({ siteUrl, pathName: 'cve/', title: 'CVE tracker: latest exploited vulnerabilities, PoCs & patches', desc: `${cveRows.length} CVEs tracked by Threat Recap: actively exploited (CISA KEV), public exploits, fixed versions and news coverage.`, body: `
<h1 style="font-size:24px">Tracked CVEs</h1><p class="desc">Every CVE in CISA's Known Exploited Vulnerabilities catalog, plus recent CVEs that made the news. Newest activity first.</p>
<h2>In the news</h2>${cveTable(cveRows.filter(r => r.n).slice(0, 200))}
<h2>Recently exploited (CISA KEV)</h2>${cveTable(cveRows.filter(r => r.d.k).sort((a, b) => b.d.k.d.localeCompare(a.d.k.d)).slice(0, 200))}
<p class="muted">Older CVEs have their own pages too; search for an ID on the <a href="../">home page</a>.</p>` }));
  addUrl('cve/', now);

  // Products: only those with something to show (news this year or exploited CVEs).
  const prodRows = [];
  for (const [name, kind, re] of PRODUCTS) {
    const list = main.filter(s => re.test(`${s.t} ${s.x || ''}`));
    const inList = new Set(list.map(s => urlKey(s.u)));
    const earlier = history.filter(h => h.d < cut30 && !inList.has(urlKey(h.u)) && re.test(h.t));
    const kevP = kevList.filter(k => re.test(`${k.v} ${k.p} ${k.n}`)).sort((a, b) => b.d.localeCompare(a.d));
    const recentC = Object.keys(info).filter(id => !kevBy[id] && re.test(`${info[id].vp || ''} ${info[id].t || ''}`)).sort((a, b) => (info[b].s || 0) - (info[a].s || 0)).slice(0, 20);
    if (list.length + earlier.length < 3 && !kevP.length) continue;
    const sl = slug(name), up = '../', year = [...list, ...earlier];
    const last = list[0]?.d ?? earlier[0]?.d;
    prodRows.push({ name, kind, sl, n: list.length, y: year.length, kev: kevP.length, last });
    const perMonth = count(year.map(x => MONTH(x.d))), yearAgo = day(now - 365 * DAY);
    cmpProducts.push({ id: sl, n: name, kind, s30: list.length, s12: year.length, m: cmpMonths.map(m => perMonth.find(x => x[0] === m)?.[1] || 0), kev: kevP.length, kevY: kevP.filter(k => k.d >= yearAgo).length, rw: kevP.filter(k => k.rw).length, k5: kevP.slice(0, 5).map(k => [k.id, k.n.replace(/ Vulnerability$/i, ''), k.d]) });
    const vend = vendorOf(name);
    const desc = clip155(`Latest ${name} vulnerabilities, CVEs and security news: ${kevP.length ? `${kevP.length} exploited CVEs (CISA KEV), ` : ''}${list.length} stories in 30 days, ${year.length} in the past year.${list[0] ? ` Latest: ${list[0].t}` : ''}`);
    const kevLi = k => `<li><a href="${cveLink(k.id, up)}"><strong>${esc(k.id)}</strong></a> — ${esc(k.n.replace(/ Vulnerability$/i, ''))} <span class="muted">(added ${esc(k.d)}${k.rw ? ', ransomware' : ''})</span></li>`;
    await write(`products/${sl}.html`, page({ siteUrl, pathName: `products/${sl}.html`, title: `${name} vulnerabilities & CVEs today: exploits, patches & security news`, desc, body: `
<p><a href="./">← All products</a></p>
<div class="panel"><h1 style="margin:0 0 4px;font-size:26px">${esc(name)} security</h1><p class="desc">${esc(kind)}</p>
<p>Threat Recap found ${esc(name)} in <strong>${list.length}</strong> news ${list.length === 1 ? 'story' : 'stories'} in the last 30 days and <strong>${year.length}</strong> in the past 12 months${last ? `, most recently on ${day(last)}` : ''}.${kevP.length ? ` CISA lists <strong>${kevP.length}</strong> ${esc(name)} ${kevP.length === 1 ? 'vulnerability' : 'vulnerabilities'} as exploited in the wild${kevP[0] ? `, the latest added on ${esc(kevP[0].d)}` : ''}.` : ''}</p>
<div class="chips">${vend.map(v => `<a class="chip" href="${up}vendors/${slug(v)}.html">${esc(v)} security news</a>`).join('')}${kevP.length ? `<a class="chip" href="${up}affected/?product=${encodeURIComponent(name)}" rel="nofollow">Is my version affected?</a>` : ''}<a class="chip" href="${up}compare/?kind=products&amp;a=${sl}" rel="nofollow">Compare with another product</a>${searchLink(name, up)}</div></div>
${list.length ? `<div class="panel"><h2>Latest news</h2><ul class="rel">${list.slice(0, 30).map(storyLi).join('')}</ul></div>` : ''}
${kevP.length ? `<div class="panel"><h2>Exploited vulnerabilities (CISA KEV)</h2><ul class="rel">${kevP.slice(0, 25).map(kevLi).join('')}</ul></div>` : ''}
${recentC.length ? `<div class="panel"><h2>Recent CVEs</h2><ul class="rel">${recentC.map(id => `<li><a href="${cveLink(id, up)}"><strong>${id}</strong></a>${info[id].s ? ` <span class="muted">CVSS ${info[id].s}</span>` : ''} — ${esc(clip155(String(info[id].x || '')))}</li>`).join('')}</ul></div>` : ''}
${year.length ? `<div class="panel"><h2>Coverage per month</h2>${monthlyBars(year, now)}</div>` : ''}
${earlier.length ? `<div class="panel"><h2>Earlier coverage</h2><ul class="rel">${earlier.slice(0, 20).map(histLi).join('')}</ul></div>` : ''}` }));
    addUrl(`products/${sl}.html`, last);
  }
  prodRows.sort((a, b) => b.n - a.n || b.y - a.y);
  await write('products/index.html', page({ siteUrl, pathName: 'products/', title: 'Product vulnerabilities: security news & exploited CVEs by product', desc: `Security news, exploited CVEs and patches for ${prodRows.length} products, from Chrome and Exchange to PAN-OS and ESXi.`, body: `
<h1 style="font-size:24px">Products</h1><p class="desc">Ranked by stories in the last 30 days.</p>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Product</th><th>Kind</th><th>Stories · 30d</th><th>12 months</th><th>Exploited CVEs</th></tr></thead><tbody>
${prodRows.map(r => `<tr><td><a href="${r.sl}.html"><strong>${esc(r.name)}</strong></a></td><td>${esc(r.kind)}</td><td class="num">${r.n}</td><td class="num">${r.y}</td><td class="num">${r.kev || ''}</td></tr>`).join('')}
</tbody></table></div></div>` }));
  addUrl('products/', now);

  // Countries: ransomware claims (leak sites) plus news that names the country.
  const COUNTRY_ALIASES = { US: ['United States', 'U\\.S\\.', 'US', 'American'], GB: ['United Kingdom', 'U\\.K\\.', 'UK', 'British', 'Britain'], KR: ['South Korea', 'Korean'], KP: ['North Korea', 'North Korean'], RU: ['Russia', 'Russian'], CN: ['China', 'Chinese'], IR: ['Iran', 'Iranian'], IL: ['Israel', 'Israeli'], UA: ['Ukraine', 'Ukrainian'], DE: ['Germany', 'German'], FR: ['France', 'French'], JP: ['Japan', 'Japanese'], IN: ['India', 'Indian'], AU: ['Australia', 'Australian'], CA: ['Canada', 'Canadian'], VN: ['Vietnam', 'Vietnamese'], TW: ['Taiwan', 'Taiwanese'], BR: ['Brazil', 'Brazilian'], IT: ['Italy', 'Italian'], ES: ['Spain', 'Spanish'] };
  const claims = ransomware ? (ransomware.year?.length ? ransomware.year : ransomware.all30 || []) : [];
  const byC = {}; for (const v of claims) if (v.c && /^[A-Z]{2}$/.test(v.c)) (byC[v.c] ||= []).push(v);
  const ctryRows = [], countrySlugs = {};
  for (const [cc, vs] of Object.entries(byC)) {
    const name = country(cc); if (!name || name === cc) continue;
    const names = COUNTRY_ALIASES[cc] || [name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')];
    const re = new RegExp(`\\b(?:${names.join('|')})\\b`, cc === 'US' || cc === 'GB' ? '' : 'i');
    const list = main.filter(s => re.test(s.t));
    const inList = new Set(list.map(s => urlKey(s.u)));
    const earlier = history.filter(h => h.d < cut30 && !inList.has(urlKey(h.u)) && re.test(h.t)).slice(0, 20);
    if (vs.length < 3 && list.length + earlier.length < 3) continue;
    vs.sort((a, b) => b.d - a.d);
    const vs30 = vs.filter(v => v.d > cut30), sl = slug(name.normalize('NFD').replace(/[\u0300-\u036f]/g, '')), up = '../';
    const groups = count(vs.map(v => v.g)).slice(0, 10).map(([g, n]) => [store.groups[groupKey(g)]?.g || g, n, groupSlugs[groupKey(g)]]);
    const sect = count(vs.map(v => v.a).filter(a => a && a !== 'Not Found')).slice(0, 10);
    countrySlugs[cc] = sl;
    ctryRows.push({ name, sl, n30: vs30.length, n: vs.length, news: list.length });
    const desc = clip155(`Cyber attacks in ${name}: ${vs30.length} ransomware victims claimed in the last 30 days, ${vs.length} in the past year${groups[0] ? `, most by ${groups[0][0]}` : ''}. Data breaches and hacking news.`);
    await write(`countries/${sl}.html`, page({ siteUrl, pathName: `countries/${sl}.html`, title: `Cyber attacks in ${name}: ransomware victims, data breaches & hacking news`, desc, body: `
<p><a href="./">← All countries</a></p>
<div class="note">Ransomware figures are unverified claims posted on leak sites (via ${esc(ransomware.source)}). Victim websites are not linked.</div>
<div class="panel"><h1 style="margin:0 0 4px;font-size:26px">Cyber attacks in ${esc(name)}</h1>
<p>Ransomware and extortion groups claimed <strong>${vs30.length}</strong> victims in ${esc(name)} in the last 30 days and <strong>${vs.length}</strong> in the past year${groups.length ? `. The most active groups were ${groups.slice(0, 3).map(([g]) => esc(g)).join(', ')}` : ''}${sect.length ? `, and the most hit sectors ${sect.slice(0, 3).map(([a]) => esc(a)).join(', ')}` : ''}.</p></div>
<div class="brief"><div class="tile"><div class="k">Claims · 30d</div><div class="v">${vs30.length}</div></div><div class="tile"><div class="k">Claims · 12 months</div><div class="v">${vs.length}</div></div><div class="tile"><div class="k">Groups</div><div class="v">${new Set(vs.map(v => groupKey(v.g))).size}</div></div><div class="tile"><div class="k">News · 30d</div><div class="v">${list.length}</div></div></div>
${list.length ? `<div class="panel"><h2>In the news</h2><ul class="rel">${list.slice(0, 30).map(storyLi).join('')}</ul></div>` : ''}
<div class="grid-2"><div class="panel"><h2>Most active groups</h2>${groups.length ? `<div class="chips">${groups.map(([g, n, gs]) => `<a class="chip" href="${up}groups/${gs || slug(g)}.html">${esc(g)} <span class="muted">${n}</span></a>`).join('')}</div>` : '<p class="muted">None.</p>'}</div><div class="panel"><h2>Sectors</h2>${sect.length ? barsHtml(sect) : '<p class="muted">Not reported.</p>'}</div></div>
<div class="panel"><h2>Claims per month</h2>${monthlyBars(vs, now)}</div>
${vs.length ? `<div class="panel"><h2>Latest claims</h2><div class="table-wrap"><table><thead><tr><th>Discovered</th><th>Victim (as claimed)</th><th>Group</th><th>Sector</th></tr></thead><tbody>${vs.slice(0, 40).map(v => `<tr><td class="nowrap">${day(v.d)}</td><td>${esc(v.t)}</td><td>${esc(store.groups[groupKey(v.g)]?.g || v.g)}</td><td>${esc(v.a && v.a !== 'Not Found' ? v.a : '')}</td></tr>`).join('')}</tbody></table></div></div>` : ''}
${earlier.length ? `<div class="panel"><h2>Earlier coverage</h2><ul class="rel">${earlier.map(histLi).join('')}</ul></div>` : ''}` }));
    addUrl(`countries/${sl}.html`, vs[0]?.d);
  }
  ctryRows.sort((a, b) => b.n30 - a.n30 || b.n - a.n);
  if (ctryRows.length) {
    await write('countries/index.html', page({ siteUrl, pathName: 'countries/', title: 'Cyber attacks by country: ransomware victims & hacking news', desc: `Ransomware claims and security news for ${ctryRows.length} countries, updated every 4 hours.`, body: `
<h1 style="font-size:24px">Cyber attacks by country</h1><div class="note">Unverified claims from leak sites.</div>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Country</th><th>Claims · 30d</th><th>12 months</th><th>News · 30d</th></tr></thead><tbody>
${ctryRows.map(r => `<tr><td><a href="${r.sl}.html"><strong>${esc(r.name)}</strong></a></td><td class="num">${r.n30}</td><td class="num">${r.n}</td><td class="num">${r.news}</td></tr>`).join('')}
</tbody></table></div></div>` }));
    addUrl('countries/', now);
  }

  // ---- attack timelines, yearly reports, comparisons, version checker ----
  const kit = { page, esc, write, addUrl, siteUrl, cveLink, clip155, info, kevBy, colsHtml, barsHtml, country, groupKey, groupSlugs, countrySlugs, slug, figure,
    groupName: (k, claims) => store.groups[k]?.g || groupDisplay([...new Set(claims.filter(v => groupKey(v.g) === k).map(v => v.g))]) };
  const topics = collectTimelines({ news: archive, kevBy, poc, cveAll, groupNames: Object.values(store.groups).flatMap(e => e.names || [e.g]), now });
  await writeTimelines({ topics, kit, now });
  for (const year of years) await writeYear({ root, year, news: archive, kevList, cveAll, hibpAll, topics, kit, now });
  await writeCompare({ groups: cmpGroups, products: cmpProducts, months: cmpMonths, store, kit, now });
  await write('affected/index.html', page({ siteUrl, pathName: 'affected/', scripts: ['affected.js'], title: 'Am I affected? Check a product version against exploited CVEs', desc: `Type a product and version to see which of ${kevList.length.toLocaleString('en-US')} known exploited vulnerabilities (CISA KEV) affect it, and which version fixes them.`, body: `
<h1>Am I affected?</h1><p class="lede">Type a product and its version. We compare it with all ${kevList.length.toLocaleString('en-US')} vulnerabilities on CISA’s exploited list and tell you which version fixes them.</p>
<form id="aff" class="panel tool-form"><label class="field">Product<input id="aff-p" list="aff-names" autocomplete="off" placeholder="FortiOS" maxlength="80"></label><datalist id="aff-names"></datalist><label class="field">Version<input id="aff-v" autocomplete="off" placeholder="7.4.3" maxlength="40" spellcheck="false"></label><button type="submit" class="primary">Check</button><p id="aff-msg" class="form-msg" role="alert"></p></form>
<div class="chips">${['FortiOS', 'PAN-OS', 'NetScaler', 'Ivanti Connect Secure', 'Exchange Server', 'vCenter Server', 'Confluence', 'Chrome'].map(n => `<button type="button" class="chip" data-try="${n}">${n}</button>`).join('')}</div>
<div id="aff-out" aria-live="polite"><noscript><p>This check runs in your browser and needs JavaScript.</p></noscript></div>
<div id="aff-saved" class="panel" hidden></div>
<div class="panel"><h2>What this checks</h2><p>Version ranges come from the official CVE records, and from NVD where a record has none. Some records are incomplete or wrong, so treat a “no” as a good sign, not proof, and confirm with the vendor. It covers only vulnerabilities that CISA lists as exploited. What you type stays in your browser.</p><p><a href="../cve/">All tracked CVEs</a> · <a href="../products/">Products</a></p></div>` }));
  addUrl('affected/', now);
  try { await fs.writeFile(storeFile, JSON.stringify(store)); } catch (e) { console.warn('site-pages store not saved:', e.message); }

  // ---- lookup lists for the app (settings, command palette) ----
  const groupList = ransomware ? Object.entries((ransomware.all30 || []).reduce((m, v) => ((m[v.g] = (m[v.g] || 0) + 1), m), {})).sort((a, b) => b[1] - a[1]).slice(0, 80) : [];
  await write('data/meta.json', JSON.stringify({
    vendors: VENDORS.map(([n]) => ({ n, sl: slug(n) })),
    actors: ACTOR_INFO.map(a => ({ n: a.name, sl: slug(a.name), o: a.origin, al: a.aliases.filter(x => x !== a.name).slice(0, 6) })),
    groups: groupList.map(([n, c]) => ({ n: groupSlugs[groupKey(n)] ? store.groups[groupKey(n)]?.g || n : n, sl: groupSlugs[groupKey(n)] || slug(n), c })),
    malware: [...new Set(stories.flatMap(s => s.mw || []))],
    categories: CATEGORIES.map(([c, l]) => ({ c, l })),
    products: PRODUCTS.map(([n, k]) => ({ n, k })),
    review: reviewYear || undefined,
    timelines: topics.map(t => ({ n: t.name, id: t.id })),
  }));

  // ---- SEO ----
  if (siteUrl) {
    await write('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${[...urls, 'digest.html', 'api.html'].map(u => `<url><loc>${esc(base + u)}</loc>${lastmod[u] ? `<lastmod>${new Date(lastmod[u]).toISOString().slice(0, 10)}</lastmod>` : ''}</url>`).join('\n')}\n</urlset>\n`);
    await write('robots.txt', `User-agent: *\nAllow: /\nSitemap: ${base}sitemap.xml\n`);
    // absolute share-preview URLs in the main page
    const idx = path.join(pub, 'index.html');
    const html = await fs.readFile(idx, 'utf8');
    await fs.writeFile(idx, html.replace(/(<meta property="og:image" content=")[^"]*(")/, `$1${base}og.png$2`).replace(/(<meta property="og:url" content=")[^"]*(")/, `$1${base}$2`).replace(/(<link rel="canonical" href=")[^"]*(")/, `$1${base}$2`)
      // Real headlines in the HTML for search engines and no-JS readers; app.js replaces #view when it starts.
      .replace(/<!--prerender-->[\s\S]*?<!--\/prerender-->/, () => `<!--prerender-->${homeSnapshot(main, kevList, now)}<!--/prerender-->`)
      // Structured data needs absolute addresses.
      .replace(/"url":"\.\/"/, () => `"url":${JSON.stringify(base)}`).replace(/"target":"\.\/\?q=/, () => `"target":${JSON.stringify(base + '?q=').slice(0, -1)}`));

    // Branded "page not found" (GitHub Pages serves 404.html for any missing address, at any depth,
    // so links are absolute). Ended developing stories and quiet ransomware groups land here.
    await write('404.html', page({ up: base, title: 'Page not found', desc: 'This page does not exist or has been removed.', body: `
<div class="page-head"><div><h1>Page not found</h1><p>This page doesn't exist or has been removed. Developing stories and ransomware group pages are taken down once they go quiet.</p></div></div>
<form action="${esc(base)}" method="get" role="search" style="margin:0 0 20px"><label class="sr" for="q404">Search Threat Recap</label><input id="q404" name="q" type="search" placeholder="Search news, CVEs, vendors, APT groups…" style="width:min(100%,520px);padding:10px 12px;font:inherit;border:1px solid var(--line-strong);border-radius:var(--radius);background:var(--bg);color:var(--text)"> <button type="submit" class="save">Search</button></form>
<ul class="rel"><li><a href="${esc(base)}">Latest cybersecurity news</a></li><li><a href="${esc(base)}?tab=cves">Exploited CVEs</a></li><li><a href="${esc(base)}stories/">Developing stories</a></li><li><a href="${esc(base)}actors/">Threat actors</a></li><li><a href="${esc(base)}vendors/">Vendors</a></li><li><a href="${esc(base)}groups/">Ransomware groups</a></li><li><a href="${esc(base)}timelines/">Attack timelines</a></li><li><a href="${esc(base)}affected/">Am I affected?</a></li></ul>` }).replace('<head>', '<head><meta name="robots" content="noindex">'));
  }
  return urls.length;
}
