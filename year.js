// The year in review (public/<year>/index.html) and the yearly ransomware report (public/<year>/ransomware.html).
// Built on every run from the year's archive in cache/archive, so the current year is "so far" until
// December 31 and then stays as the final version. Every earlier year with an archive keeps its pages.
import fs from 'node:fs/promises';
import path from 'node:path';
import { ACTOR_INFO } from './actors.js';

const DAY = 864e5;
const readJSON = async (f, d) => { try { return JSON.parse(await fs.readFile(f, 'utf8')); } catch { return d; } };
const tally = (list, f) => { const m = new Map(); for (const x of list) { const k = f(x); if (k) m.set(k, (m.get(k) || 0) + 1); } return [...m].sort((a, b) => b[1] - a[1]); };
const N = n => Number(n).toLocaleString('en-US');
const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const HIDDEN_NAME = /^(company|victim|target)\s*#?\s*\d+$|^\W*(redacted|unknown|n\/a|hidden)\W*$|\*{3,}/i;

// Years that have an archive. The current year is included once there is a month of data to report.
export async function archiveYears(root, now) {
  let files = []; try { files = await fs.readdir(path.join(root, 'cache', 'archive')); } catch {}
  const cur = new Date(now).getUTCFullYear();
  const years = new Set(files.map(f => (f.match(/^ransomware-(\d{4})\.json$/) || [])[1]).filter(Boolean).map(Number));
  return [...years].filter(y => y < cur || (y === cur && now - Date.UTC(y, 0, 1) > 31 * DAY)).sort((a, b) => b - a);
}

// Month counts (news, CVEs) come from the archive index of the running year; a copy is kept for later years.
async function yearStats(root, year) {
  const saved = path.join(root, 'cache', 'archive', `stats-${year}.json`);
  const idx = await readJSON(path.join(root, 'public', 'data', 'archive', 'index.json'), null);
  if (idx?.year === year) { await fs.writeFile(saved, JSON.stringify({ months: idx.months, totals: idx.totals })).catch(() => {}); return idx; }
  return readJSON(saved, null);
}

export async function writeYear({ root, year, news, kevList, cveAll, hibpAll = [], topics, kit, now = Date.now() }) {
  const { page, esc, write, addUrl, siteUrl, clip155, country, barsHtml, colsHtml, groupKey, groupName, groupSlugs, countrySlugs, cveLink, slug, info, figure } = kit;
  const t0 = Date.UTC(year, 0, 1), t1 = Date.UTC(year + 1, 0, 1), done = now >= t1, end = Math.min(now, t1), up = '../';
  const days = Math.max(1, Math.ceil((end - t0) / DAY));
  const asOf = done ? `Final figures for ${year}` : `January 1 to ${new Date(now).toLocaleDateString('en-US', { month: 'long', day: 'numeric', timeZone: 'UTC' })}, ${year}`;
  const soFar = done ? '' : ' so far';
  const inYear = t => t >= t0 && t < t1;
  const lastMonth = new Date(end - 1).getUTCMonth();
  const thisMonthNote = done ? '' : `${MONTHS[lastMonth]} is not over yet.`;

  // ---------- ransomware ----------
  const claims = (await readJSON(path.join(root, 'cache', 'archive', `ransomware-${year}.json`), [])).filter(v => inYear(v.d));
  const gLink = k => (groupSlugs[k] ? `${up}groups/${groupSlugs[k]}.html` : '');
  const groups = tally(claims, v => groupKey(v.g)), sect = tally(claims, v => (v.a && v.a !== 'Not Found' && v.a !== 'Other' ? v.a : '')), ctry = tally(claims, v => v.c);
  const perMonth = MONTHS.slice(0, lastMonth + 1).map((m, i) => [m.slice(0, 3), claims.filter(v => new Date(v.d).getUTCMonth() === i).length]);
  const fullMonths = done || new Date(now).getUTCDate() >= 28 ? perMonth : perMonth.slice(0, -1);
  const peakM = perMonth.map((x, i) => [i, x[1]]).sort((a, b) => b[1] - a[1])[0];
  const byDay = tally(claims, v => new Date(v.d).toISOString().slice(0, 10));
  const h1 = claims.filter(v => v.d < Date.UTC(year, 6, 1)).length, h2 = claims.length - h1, d1 = Math.min(181, days), d2 = days - d1;
  const known = ctry.reduce((a, x) => a + x[1], 0), knownS = claims.filter(v => v.a && v.a !== 'Not Found').length;
  const top5 = groups.slice(0, 5).reduce((a, x) => a + x[1], 0);
  const anon = claims.filter(v => HIDDEN_NAME.test(v.t)).length;
  const gName = k => groupName(k, claims);
  // Who grew and who faded: claims in the last 90 days against the 90 before.
  const r90 = tally(claims.filter(v => v.d > end - 90 * DAY), v => groupKey(v.g)), p90 = new Map(tally(claims.filter(v => v.d <= end - 90 * DAY && v.d > end - 180 * DAY), v => groupKey(v.g)));
  const moves = days >= 180 ? [...new Set([...r90.map(x => x[0]), ...p90.keys()])].map(k => ({ k, now: new Map(r90).get(k) || 0, was: p90.get(k) || 0 })) : [];
  const risers = moves.filter(m => m.now >= 30).sort((a, b) => (b.now - b.was) - (a.now - a.was)).slice(0, 8).filter(m => m.now > m.was);
  const faders = moves.filter(m => m.was >= 30).sort((a, b) => (a.now - a.was) - (b.now - b.was)).slice(0, 8).filter(m => m.now < m.was);
  const lead = (key, val) => { const l = tally(claims.filter(v => key(v) === val), v => groupKey(v.g)).slice(0, 3); return l.map(([k, n]) => `${gLink(k) ? `<a href="${gLink(k)}">${esc(gName(k))}</a>` : esc(gName(k))} <span class="muted">${n}</span>`).join(', '); };
  const hasRw = claims.length >= 50;

  if (hasRw) {
    const g0 = gName(groups[0][0]), g1 = groups[1] ? gName(groups[1][0]) : '';
    const url = `${year}/ransomware.html`;
    const src = `Leak-site claims via ransomware.live, ${asOf.replace(/^Final figures for /, 'full year ')}`;
    const moveTable = (rows, cap) => `<div class="table-wrap"><table><thead><tr><th>Group</th><th>Previous 90 days</th><th>Last 90 days</th></tr></thead><tbody>${rows.map(m => `<tr><td>${gLink(m.k) ? `<a href="${gLink(m.k)}"><strong>${esc(gName(m.k))}</strong></a>` : `<strong>${esc(gName(m.k))}</strong>`}</td><td class="num">${m.was}</td><td class="num">${m.now}</td></tr>`).join('')}</tbody></table></div>`;
    await write(url, page({ siteUrl, pathName: url, type: 'article', image: `og-${year}-ransomware.png`, scripts: ['share.js'], title: `${year} ransomware report: top groups, countries & sectors`,
      desc: clip155(`${N(claims.length)} ransomware victims claimed in ${year}${soFar}. Most active: ${groups.slice(0, 3).map(([k]) => gName(k)).join(', ')}. Charts by month, group, country and sector.`), body: `
<p><a href="./">← ${year} in review</a></p>
<p class="hero-label">${esc(asOf)}</p><h1 style="margin:0 0 10px">The ${year} ransomware report</h1>
<p class="lede">Ransomware and extortion groups claimed <strong>${N(claims.length)}</strong> victims in ${year}${soFar}, about ${Math.round(claims.length / days)} a day. ${esc(g0)} claimed the most, with ${N(groups[0][1])}${g1 ? `, followed by ${esc(g1)} with ${N(groups[1][1])}` : ''}. ${ctry[0] ? `${pct(ctry[0][1], known)}% of victims with a known country were in ${ctry[0][0] === 'US' ? 'the United States' : esc(country(ctry[0][0]))}.` : ''}</p>
<div class="note">These are claims criminals post on their own leak sites, not confirmed attacks. Groups exaggerate, repeat old thefts and leave out victims who paid.</div>
<div class="brief"><div class="tile"><div class="k">Claimed victims</div><div class="v">${N(claims.length)}</div></div><div class="tile"><div class="k">Groups</div><div class="v">${groups.length}</div><div class="s">top five: ${pct(top5, claims.length)}% of claims</div></div><div class="tile"><div class="k">Countries</div><div class="v">${ctry.length}</div></div><div class="tile"><div class="k">Busiest month</div><div class="v sm">${MONTHS[peakM[0]]}</div><div class="s">${N(peakM[1])} claims</div></div><div class="tile"><div class="k">Busiest day</div><div class="v sm">${new Date(byDay[0][0] + 'T12:00:00Z').toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })}</div><div class="s">${N(byDay[0][1])} claims</div></div></div>
${figure({ id: 'months', kind: 'cols', title: `Ransomware claims per month, ${year}`, note: d2 >= 30 ? `${Math.round(h1 / d1)} claims a day in the first half of the year, ${Math.round(h2 / d2)} a day since July. ${thisMonthNote}` : thisMonthNote, rows: perMonth, html: colsHtml(perMonth, 'claims'), src })}
${figure({ id: 'groups', kind: 'bars', title: `Most active ransomware groups, ${year}`, note: `The five busiest groups made ${pct(top5, claims.length)}% of all claims; the other ${groups.length - 5} share the rest.`, rows: groups.slice(0, 15).map(([k, n]) => [gName(k), n]), html: barsHtml(groups.slice(0, 15), k => gName(k), k => gLink(k)), src })}
<div class="grid-2">
${figure({ id: 'countries', kind: 'bars', title: `Countries with the most claimed victims, ${year}`, note: `Country is known for ${pct(known, claims.length)}% of claims.`, rows: ctry.slice(0, 12).map(([c, n]) => [country(c), n]), html: barsHtml(ctry.slice(0, 12), country, c => (countrySlugs[c] ? `${up}countries/${countrySlugs[c]}.html` : '')), src })}
${figure({ id: 'sectors', kind: 'bars', title: `Sectors with the most claimed victims, ${year}`, note: `Sector is known for ${pct(knownS, claims.length)}% of claims. “Other” is left out.`, rows: sect.slice(0, 12), html: barsHtml(sect.slice(0, 12)), src })}
</div>
${risers.length || faders.length ? `<div class="grid-2">${risers.length ? `<div class="panel"><h2>Growing fastest</h2>${moveTable(risers)}</div>` : ''}${faders.length ? `<div class="panel"><h2>Slowing down</h2>${moveTable(faders)}</div>` : ''}</div>` : ''}
<div class="grid-2"><div class="panel"><h2>Who hits which country</h2><div class="table-wrap"><table><thead><tr><th>Country</th><th>Most active groups</th></tr></thead><tbody>${ctry.slice(0, 10).map(([c]) => `<tr><td class="nowrap">${countrySlugs[c] ? `<a href="${up}countries/${countrySlugs[c]}.html">${esc(country(c))}</a>` : esc(country(c))}</td><td>${lead(v => v.c, c)}</td></tr>`).join('')}</tbody></table></div></div>
<div class="panel"><h2>Who hits which sector</h2><div class="table-wrap"><table><thead><tr><th>Sector</th><th>Most active groups</th></tr></thead><tbody>${sect.slice(0, 10).map(([a]) => `<tr><td>${esc(a)}</td><td>${lead(v => v.a, a)}</td></tr>`).join('')}</tbody></table></div></div></div>
<div class="panel" id="method"><h2>How this is counted</h2><p>Every claim ransomware.live recorded with a discovery date in ${year}. Different spellings of one group are merged. A company claimed by two groups counts twice.${anon >= 10 ? ` ${N(anon)} claims hide the victim’s name (for example “Company #12”), so nobody outside the group can check them.` : ''} Charts are free to reuse with credit to Threat Recap.</p>
<p><a href="${up}groups/">All ransomware groups</a> · <a href="${up}compare/">Compare two groups</a> · <a href="${up}countries/">All countries</a></p></div>` }));
    addUrl(url, end);
  }

  // ---------- year in review ----------
  const stats = await yearStats(root, year);
  const kev = kevList.filter(k => inYear(Date.parse(k.d)));
  const kevV = tally(kev, k => k.v), rwKev = kev.filter(k => k.rw).length;
  const withPub = kev.map(k => ({ k, pub: cveAll[k.id]?.pub })).filter(x => x.pub);
  const fast = withPub.filter(x => Date.parse(x.k.d + 'T23:59:59Z') - x.pub <= 7 * DAY).length;
  const list = news.filter(x => inYear(x.d));
  const outletsOf = l => new Set(l.map(x => x.s)).size;
  const cvMap = new Map(); for (const x of list) if ((x.cv || []).length <= 4) for (const c of x.cv || []) (cvMap.get(c) || cvMap.set(c, []).get(c)).push(x);
  const cveTop = [...cvMap].map(([c, l]) => ({ c, n: l.length, o: outletsOf(l), l })).sort((a, b) => b.o - a.o || b.n - a.n);
  const kevBy = kit.kevBy;
  const vpOf = c => { const k = kevBy[c]; return k ? (k.p.toLowerCase().startsWith(k.v.toLowerCase()) ? k.p : `${k.v} ${k.p}`) : info[c]?.vp || cveAll[c]?.vp || ''; };
  const actors = tally(list.flatMap(x => (x.ac || []).map(a => a)), x => x).filter(([a]) => ACTOR_INFO.some(i => i.name === a)).slice(0, 12);
  const breaches = hibpAll.filter(b => String(b.bd || '').startsWith(String(year)) && b.c && !/stealer logs|combolist|credential stuffing|data troll/i.test(b.n)).sort((a, b) => b.c - a.c).slice(0, 10);
  const mine = topics.filter(t => inYear(t.first)).slice().sort((a, b) => b.outlets - a.outlets || b.n - a.n);
  // One headline story per month: the biggest one that began that month, else its most covered CVE.
  const used = new Set();
  const months = MONTHS.slice(0, lastMonth + 1).map((name, i) => {
    const m = `${year}-${String(i + 1).padStart(2, '0')}`, st = stats?.months?.find(x => x.m === m);
    const began = mine.filter(t => new Date(t.first).getUTCMonth() === i).slice(0, 3); began.forEach(t => used.add(t.id));
    const inM = cveTop.map(x => ({ c: x.c, o: outletsOf(x.l.filter(y => new Date(y.d).getUTCMonth() === i)) })).filter(x => x.o >= 3 && !mine.some(t => t.cves.includes(x.c))).sort((a, b) => b.o - a.o)[0];
    return { name, m, st, began, cve: began.length < 2 ? inM : null, rw: perMonth[i]?.[1] };
  });
  const url = `${year}/`;
  const named = mine.slice(0, 4).map(t => t.name);
  await write(`${year}/index.html`, page({ siteUrl, pathName: url, type: 'article', image: `og-${year}.png`, scripts: ['share.js'], title: `${year} in cybersecurity: the year in review`,
    desc: clip155(`The biggest hacks, exploited vulnerabilities, breaches and ransomware groups of ${year}: ${named.join(', ')} and more.`), body: `
<p class="hero-label">${esc(asOf)}</p><h1 style="margin:0 0 10px">${year} in cybersecurity</h1>
<p class="lede">The year in security, from the ${N(list.length)} reports in the Threat Recap archive: the biggest stories, the vulnerabilities attackers used, the largest breaches and the busiest groups.</p>
<div class="brief"><div class="tile"><div class="k">Exploited CVEs</div><div class="v">${N(kev.length)}</div><div class="s">added to CISA’s list</div></div>${hasRw ? `<div class="tile"><div class="k">Ransomware claims</div><div class="v">${N(claims.length)}</div><div class="s">by ${groups.length} groups</div></div>` : ''}${stats?.totals?.cves ? `<div class="tile"><div class="k">New CVEs tracked</div><div class="v">${N(stats.totals.cves)}</div></div>` : ''}${withPub.length >= kev.length * 0.8 && kev.length ? `<div class="tile"><div class="k">Exploited within a week</div><div class="v">${pct(fast, withPub.length)}%</div><div class="s">of those CVEs, counted from publication</div></div>` : ''}</div>
${mine.length ? `<h2 id="stories">The biggest stories</h2><p class="desc">Ranked by how many outlets covered them. Each links to a day-by-day timeline.</p><div class="cve-list">${mine.slice(0, 12).map((t, i) => `<article class="cve-row"><div class="cr-main"><h3 class="cr-title"><a href="${up}timelines/${t.id}.html">${i + 1}. ${esc(t.title)}</a></h3>${t.intro ? `<p class="cr-sum">${esc(t.intro)}</p>` : ''}<p class="cr-sum muted">${MONTHS[new Date(t.first).getUTCMonth()]} · ${t.outlets} outlets · ${t.n} reports</p></div></article>`).join('')}</div><p><a href="${up}timelines/">All attack timelines</a></p>` : ''}
<h2 id="months">Month by month</h2>
<div class="panel"><div class="table-wrap"><table class="year-months"><thead><tr><th>Month</th><th>What started</th><th>Exploited CVEs</th>${hasRw ? '<th>Ransomware claims</th>' : ''}</tr></thead><tbody>
${months.map(m => `<tr><th scope="row">${m.name}</th><td>${[...m.began.map(t => `<a href="${up}timelines/${t.id}.html">${esc(t.name)}</a>`), m.cve ? `<a href="${cveLink(m.cve.c, up)}">${esc(m.cve.c)}</a>${vpOf(m.cve.c) ? ` (${esc(vpOf(m.cve.c))})` : ''}` : ''].filter(Boolean).join(', ') || '<span class="muted">No single story stood out</span>'}</td><td class="num">${kev.filter(k => k.d.startsWith(m.m)).length}</td>${hasRw ? `<td class="num">${N(m.rw || 0)}</td>` : ''}</tr>`).join('')}
</tbody></table></div></div>
<h2 id="cves">Exploited vulnerabilities</h2>
<p>CISA added <strong>${N(kev.length)}</strong> vulnerabilities to its list of flaws known to be used in attacks${rwKev ? `, and ${rwKev} of them are known to be used by ransomware groups` : ''}.</p>
<div class="grid-2">${figure({ id: 'kev-vendors', kind: 'bars', title: `Vendors with the most exploited CVEs, ${year}`, note: '', rows: kevV.slice(0, 12), html: barsHtml(kevV.slice(0, 12)), src: `CISA KEV catalog, ${asOf}` })}
<div class="panel"><h2>Most covered CVEs</h2><div class="table-wrap"><table><thead><tr><th>CVE</th><th>Product</th><th>Outlets</th><th>Exploited</th></tr></thead><tbody>${cveTop.slice(0, 12).map(x => `<tr><td class="nowrap"><a href="${cveLink(x.c, up)}"><strong>${esc(x.c)}</strong></a></td><td>${esc(vpOf(x.c))}</td><td class="num">${x.o}</td><td>${kevBy[x.c] ? 'Yes' : ''}</td></tr>`).join('')}</tbody></table></div></div></div>
<p><a href="${up}affected/">Check whether your products are affected</a></p>
${breaches.length ? `<h2 id="breaches">Largest breaches</h2>${figure({ id: 'breaches', kind: 'bars', title: `Largest breaches of ${year} by accounts exposed`, note: 'Breaches dated this year whose data was loaded into Have I Been Pwned. Breaches it never received are missing.', rows: breaches.map(b => [b.n.replace(/ \(\d{4}\)$/, ''), b.c]), html: barsHtml(breaches.map(b => [b.n.replace(/ \(\d{4}\)$/, ''), b.c])), src: `Have I Been Pwned, ${asOf}` })}` : ''}
${hasRw ? `<h2 id="ransomware">Ransomware</h2><p>Groups claimed <strong>${N(claims.length)}</strong> victims. The busiest were ${groups.slice(0, 3).map(([k, n]) => `${esc(gName(k))} (${N(n)})`).join(', ')}. These are the groups’ own claims.</p>
${figure({ id: 'rw-groups', kind: 'bars', title: `Most active ransomware groups, ${year}`, note: '', rows: groups.slice(0, 8).map(([k, n]) => [gName(k), n]), html: barsHtml(groups.slice(0, 8), k => gName(k), k => gLink(k)), src: `Leak-site claims via ransomware.live, ${asOf}` })}
<p><a href="ransomware.html" data-new="report">Read the full ${year} ransomware report</a></p>` : ''}
${actors.length ? `<h2 id="actors">Most reported hacker groups</h2><div class="panel">${barsHtml(actors, a => a, a => `${up}actors/${slug(a)}.html`)}<p class="desc" style="margin-top:12px">Reports that name the group. More coverage does not mean more attacks.</p></div>` : ''}
<p class="desc">Names and groups are found by keyword, so some counts are off by a little. ${done ? '' : `This page updates through December 31, ${year}.`}</p>` }));
  addUrl(url, end);
  return { year, hasRw };
}
