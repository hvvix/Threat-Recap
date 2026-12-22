// Attack timelines: one page per big story of the year, day by day, built from the news archive.
//   public/timelines/<id>.html, public/timelines/index.html
// STORIES is hand-picked: a name, what to look for in headlines, the period, and a short introduction that
// only says what the listed reports say. Big stories that are not in the list yet are found automatically
// (a new name that many outlets start using within three weeks) and get a page without an introduction.
//
// To add one: { id, name, title, re: headline pattern, from: 'YYYY-MM-DD', to?: 'YYYY-MM-DD', cves?, intro }

import { VENDORS } from './taxonomy.js';
import { PRODUCTS } from './topics.js';
import { ACTORS } from './actors.js';

const DAY = 864e5;

export const STORIES = [
  { id: 'nemesiis', name: 'NemesIIS', title: 'NemesIIS: the Microsoft IIS flaw that turned into a worm', re: /NemesIIS|IIS2Bleed|CVE-2026-142748/i, from: '2026-12-07', cves: ['CVE-2026-142748'],
    intro: 'NemesIIS (CVE-2026-142748) is a remote code execution flaw in the Microsoft .NET Framework that lets an attacker take over an IIS web server with a single request. Mass exploitation began within days of the fix, self-spreading malware followed, and Trend Micro was among the organizations that confirmed a breach.' },
  { id: 'php2shell', name: 'PHP2Shell', title: 'PHP2Shell: critical PHP flaws leak before the patch', re: /PHP2Shell|CVE-2026-10961[89]/i, from: '2026-10-19', cves: ['CVE-2026-109618', 'CVE-2026-109619'],
    intro: 'Two critical flaws in PHP (CVE-2026-109618 and CVE-2026-109619) became public before the fix was ready, leaving defenders to wait for a patch at a set hour. Exploit attempts reached the millions, and Palo Alto Networks confirmed attacks on exposed PAN-OS management interfaces.' },
  { id: 'node2shell-brotli', name: 'Node2Shell / HTTP2Shell', title: 'Node2Shell and HTTP2Shell: the Brotli flaw that spread beyond Node.js', re: /Node2Shell|HTTP2Shell|\bBrotli\b|CVE-2026-111497/i, from: '2026-10-20', cves: ['CVE-2026-111497'],
    intro: 'A memory bug in Brotli decompression (CVE-2026-111497) was first reported as a Node.js flaw and then found in many other libraries and products that accept compressed web traffic. Microsoft, Cloudflare and Palo Alto Networks were among those that responded.' },
  { id: 'java4shell', name: 'Java4Shell', title: 'Java4Shell: remote code execution in OpenJDK', re: /Java4Shell|CVE-2026-114938/i, from: '2026-11-16', cves: ['CVE-2026-114938'],
    intro: 'Java4Shell (CVE-2026-114938) is a flaw in the Base64 decoder of OpenJDK that can give an attacker remote code execution in Java applications without logging in.' },
  { id: 'citrix-netscaler-zero-days', name: 'Citrix NetScaler zero-days', title: 'Citrix NetScaler zero-days: three exploited flaws in days', re: /NetScaler|CVE-2026-8877[129]/i, from: '2026-09-26', cves: ['CVE-2026-88771', 'CVE-2026-88772', 'CVE-2026-88779'],
    intro: 'Citrix confirmed that attackers were exploiting two critical NetScaler ADC and Gateway flaws before a fix existed, and disclosed a third exploited flaw days later. Investigators said suspected state-sponsored hackers had been using one of them since early September.' },
  { id: 'binance-heist', name: 'Binance heist', title: 'The $6.3 billion Binance heist', re: /\bBinance\b|TraderTraitor/i, from: '2026-10-28',
    intro: 'Binance paused withdrawals after hackers took about $6.3 billion in crypto, reported as the largest theft of its kind. The FBI blamed North Korea’s TraderTraitor group, and later reports traced the way in to a fake job interview.' },
  { id: 'shinyhunters', name: 'ShinyHunters', title: 'ShinyHunters in 2026: data theft, the FBI breach and the arrests', re: /Shiny ?Hunters/i, from: '2026-01-01', cves: ['CVE-2026-35273'],
    intro: 'ShinyHunters spent the year stealing data from cloud services and extorting the owners, with claims against Odido, Telus Digital, ADT, Instructure (Canvas) and McKesson. After the group claimed a breach of the FBI through an Oracle PeopleSoft zero-day in September, arrests followed in several countries.' },
  { id: 'canvas-instructure', name: 'Canvas / Instructure breach', title: 'The Canvas breach: Instructure, schools and ShinyHunters', re: /Instructure|\bCanvas\b.*(hack|breach|attack|portal|login|deface|school|extort)/i, from: '2026-04-30',
    intro: 'Instructure, the company behind the Canvas learning platform, disclosed an incident on May 1. ShinyHunters then defaced school login pages, and the company said it had reached an agreement with the group to stop a data leak.' },
  { id: 'fortibleed', name: 'FortiBleed', title: 'FortiBleed: stolen logins for tens of thousands of Fortinet firewalls', re: /FortiBleed/i, from: '2026-06-15',
    intro: 'FortiBleed is a large credential-harvesting operation against internet-facing Fortinet FortiGate firewalls, counted at more than 86,000 devices. It relies on stolen and reused logins, so updating the firewall does not end it. The FBI confirmed in October that attacks were continuing.' },
  { id: 'stryker-handala', name: 'Stryker wiper attack', title: 'The Stryker wiper attack and the Handala group', re: /Stryker|Handala/i, from: '2026-03-10', to: '2026-06-30',
    intro: 'Medical device maker Stryker confirmed a cyberattack on March 11 as employees reported wiped devices. The Iran-linked Handala group claimed it. Manufacturing and shipping were disrupted for weeks, and the FBI seized the group’s leak site.' },
  { id: 'axios-npm', name: 'Axios npm compromise', title: 'The Axios npm compromise', re: /\baxios\b/i, from: '2026-03-29', to: '2026-06-30',
    intro: 'A hijacked maintainer account was used to publish malicious versions of axios, one of the most used JavaScript packages, which installed a cross-platform remote access trojan. Google linked the attack to the North Korean group UNC1069.' },
  { id: 'teampcp-supply-chain', name: 'TeamPCP supply chain attacks', title: 'TeamPCP: from Trivy to LiteLLM and the European Commission', re: /TeamPCP|\bTrivy\b|CanisterWorm|LiteLLM.*(PyPI|compromis|supply|backdoor)|Telnyx/i, from: '2026-03-19', to: '2026-09-30',
    intro: 'Attackers known as TeamPCP compromised the Trivy security scanner in March and used the stolen secrets to reach more projects, including the LiteLLM and Telnyx packages on PyPI. CERT-EU tied the campaign to the European Commission cloud breach.' },
  { id: 'shai-hulud', name: 'Shai-Hulud worm', title: 'Shai-Hulud: the npm worm that kept coming back', re: /Shai[- ]?Hulud|TanStack.*(npm|supply|attack|breach|compromis)|ChainDrop/i, from: '2026-01-01',
    intro: 'Shai-Hulud is malware that spreads by itself through developer packages, stealing credentials and using them to infect more. New waves in 2026, many called Mini Shai-Hulud, hit SAP, TanStack, Mistral and Red Hat packages, among others.' },
  { id: 'copy-fail-dirty-frag', name: 'Copy Fail and Dirty Frag', title: 'Copy Fail and Dirty Frag: two ways to root on almost every Linux', re: /Copy ?Fail|Dirty ?Frag|Fragnesia|CVE-2026-31431|CVE-2026-43284|CVE-2026-43500/i, from: '2026-04-28', cves: ['CVE-2026-31431', 'CVE-2026-43284', 'CVE-2026-43500'],
    intro: 'Copy Fail (CVE-2026-31431) lets any local user become root on major Linux distributions released since 2017. A second flaw with the same effect, Dirty Frag, followed about a week later.' },
  { id: 'connectwise-microsoft-365', name: 'ConnectWise breach', title: 'The ConnectWise breach and the Microsoft 365 tenants behind it', re: /ConnectWise/i, from: '2026-10-15', to: '2026-12-31',
    intro: 'Attackers used a stolen ConnectWise application credential to sign in to customers’ Microsoft 365 tenants. ConnectWise took its cloud backups offline, and Microsoft attributed the activity to a Chinese state actor that used AI.' },
  { id: 'doordash-breach', name: 'DoorDash breach', title: 'The DoorDash data breach', re: /DoorDash/i, from: '2026-12-03',
    intro: 'DoorDash disclosed on December 4 that attackers used automated AI tools to take user data. Reports put the number of exposed email addresses at about 274 million.' },
  { id: 'ivanti-connect-secure', name: 'Ivanti Connect Secure zero-days', title: 'Ivanti Connect Secure: the October zero-days', re: /Ivanti.*Connect Secure|Connect Secure.*(zero|0-day|exploit)|CVE-2026-104935|CVE-2026-111357|CVE-2026-118527/i, from: '2026-10-12', to: '2026-12-31', cves: ['CVE-2026-104935', 'CVE-2026-111357', 'CVE-2026-118527'],
    intro: 'CISA ordered federal agencies to fix an Ivanti Connect Secure flaw that was exploited before it was patched. More exploited flaws in the same VPN product followed at the end of October.' },
  { id: 'cpanel-cve-2026-41940', name: 'cPanel zero-day', title: 'The cPanel login bypass (CVE-2026-41940)', re: /cPanel|CVE-2026-41940/i, from: '2026-04-28', to: '2026-07-31', cves: ['CVE-2026-41940'],
    intro: 'cPanel released an emergency patch for a login bypass (CVE-2026-41940) in software that runs millions of websites. Attackers were already using it, and government and military servers were among those breached.' },
  { id: 'vercel-breach', name: 'Vercel breach', title: 'The Vercel breach', re: /\bVercel\b/i, from: '2026-04-18', to: '2026-07-31',
    intro: 'Web hosting company Vercel confirmed a breach in April after hackers offered its data for sale. Investigators traced it to malware disguised as Roblox cheats and to a connected third-party AI tool, Context.ai.' },
  { id: 'papercut-zero-days', name: 'PaperCut zero-days', title: 'PaperCut zero-days: print servers as a way in', re: /PaperCut/i, from: '2026-08-27', to: '2026-12-31', cves: ['CVE-2026-81578', 'CVE-2026-82078'],
    intro: 'Attackers exploited flaws in the PaperCut NG/MF print management software before a fix was available, and a second emergency patch followed. Schools in the United States and Europe were hit, and researchers described an attacker using hundreds of AI agents to break into servers.' },
  { id: 'beyondtrust-zero-day', name: 'BeyondTrust zero-day', title: 'BeyondTrust: a remote support zero-day used for espionage', re: /BeyondTrust|ARMORY CASTLE/i, from: '2026-10-14', to: '2026-12-31', cves: ['CVE-2026-102764'],
    intro: 'Suspected Chinese espionage hackers exploited a flaw in BeyondTrust remote support software (CVE-2026-102764) before it was patched.' },
  { id: 'notepad-plus-plus', name: 'Notepad++ hijack', title: 'The Notepad++ update hijack', re: /Notepad\+\+/i, from: '2026-02-01', to: '2026-03-31',
    intro: 'The update system of the text editor Notepad++ was hijacked for about six months to send malware to selected users. Researchers linked the operation to a China-based espionage group.' },
  { id: 'darksword-ios', name: 'DarkSword', title: 'DarkSword: the iPhone exploit kit used by many attackers', re: /DarkSword|\bCoruna\b/i, from: '2026-03-01',
    intro: 'DarkSword is a chain of iOS exploits that Google reported in the hands of several different attackers. Apple took the unusual step of patching it for the older iOS 18.' },
  { id: 'lg-energy-solution', name: 'LG Energy Solution attack', title: 'The LG Energy Solution attack that stopped battery plants', re: /LG Energy/i, from: '2026-12-06',
    intro: 'A cyberattack made battery maker LG Energy Solution halt production at plants worldwide. Some factories were running again within a day.' },
  { id: 'hashicorp-terraform', name: 'HashiCorp breach', title: 'The HashiCorp breach: stolen signing keys and Terraform offline', re: /HashiCorp|HCP Terraform/i, from: '2026-12-06',
    intro: 'HashiCorp disclosed a GitHub breach that exposed keys used to publish its software, including Terraform and Vault. Days later it took HCP Terraform offline after a cloud intrusion.' },
  { id: 'denmark-cpr', name: 'Denmark population register breach', title: 'Denmark’s population register breach', re: /Denmark.*(regist|CPR|8\.8|breach)|Danish.*(regist|CPR)/i, from: '2026-10-04', to: '2026-12-31',
    intro: 'Attackers reached Denmark’s national population register through a company account and accessed records of 8.8 million people.' },
  { id: 'kiteworks-shutdown', name: 'Kiteworks shutdown', title: 'The day Kiteworks told customers to shut down', re: /Kiteworks/i, from: '2026-09-24', to: '2026-10-31',
    intro: 'Kiteworks asked customers to switch off their file-transfer servers after federal intelligence agencies warned of a possible attack. It lifted the warning days later and patched a critical flaw.' },
];

const RECAP = /weekly|week in review|\brecap\b|newsletter|roundup|round-up|threatsday|risky bulletin|what we missed|\btag:|podcast/i;
// Outlets whose headlines tell the story best when several cover the same day.
const LEAD = ['BleepingComputer', 'The Record', 'Krebs on Security', 'CyberScoop', 'The Hacker News', 'SecurityWeek', 'TechCrunch Security', 'The Register', 'Dark Reading', 'Ars Technica', 'Help Net Security', 'CISA Advisories', 'Cybersecurity Dive', 'Security Affairs', 'Infosecurity Magazine'];
const LABEL = { exploit: 'Attack', patch: 'Patch / fix', analysis: 'Analysis', news: 'News', advisory: 'Advisory', kev: 'CISA KEV', poc: 'Public exploit', cve: 'CVE published', breach: 'Breach', law: 'Law enforcement' };
export function kindOf(x) {
  const t = x.t;
  if (/\b(arrest(s|ed)?|detain(s|ed)?|indict(s|ed|ment)?|charge[sd]?|seize[sd]?|sentenced|extradit\w+|takedown|FBI blames|sanction(s|ed)?)\b/i.test(t)) return 'law';
  if (/\b(PoC|proof[- ]of[- ]concept|exploit (code )?(released|published|available))\b/i.test(t)) return 'poc';
  if (/\b(data (breach|leak|theft)|breach(ed|es)?|leaked|stole|stolen|(confirms?|discloses?|disclosed) (a |an |the )?(\w+ )?(cyber ?attack|attack|hack|incident|theft))\b/i.test(t) && !/\b(flaws?|bugs?|vulnerabilit\w+) (lets?|leaks?|allows?|could)\b/i.test(t)) return 'breach';
  if (/\b(exploit(ed|ation|ing|s)?|in the wild|zero-?days?|0-?days?|attack(s|ed|ers)?|hack(ed|ers|s)?|hijack(ed|s)?|worm|compromise[sd]?|wiper)\b/i.test(t)) return 'exploit';
  if (/\b(patch(es|ed|ing)?|fix(es|ed)?|updates?(?!:)|hotfix|mitigat\w+)\b/i.test(t)) return 'patch';
  if ((x.tg || []).includes('advisory')) return 'advisory';
  return (x.tg || []).includes('research') ? 'analysis' : 'news';
}
const words = t => new Set(String(t).toLowerCase().replace(/[^a-z0-9 ]/g, ' ').split(/\s+/).filter(w => w.length > 3));
const alike = (a, b) => { const x = words(a), y = words(b); let k = 0; for (const w of x) if (y.has(w)) k++; return k / Math.max(1, Math.min(x.size, y.size)) >= 0.6; };

const STOP = new Set('january february march april may june july august september october november december monday tuesday wednesday thursday friday saturday sunday weekly recap review news security cyber hackers hacker attack attacks critical new data breach patch black hat christmas holiday summit conference university health agency justice department federal state'.split(' '));
// Names many outlets start using within three weeks, that are not vendors, products, places or groups we know.
function findNew(news, taken, known) {
  const by = new Map(), lower = {}, upper = {};
  for (const x of news) {
    if (RECAP.test(x.t)) continue;
    const ws = x.t.match(/[A-Za-z][A-Za-z0-9+]{4,}/g) || [];
    ws.forEach((w, i) => { const k = w.toLowerCase(); if (/^[a-z]/.test(w)) lower[k] = (lower[k] || 0) + 1; else if (i) upper[k] = (upper[k] || 0) + 1; });
    for (const w of new Set(ws.filter(w => /^[A-Z]/.test(w)))) { const k = w.toLowerCase(); if (!by.has(k)) by.set(k, { w, l: [] }); by.get(k).l.push(x); }
  }
  const out = [];
  for (const [k, { w, l }] of by) {
    if (l.length < 12 || STOP.has(k) || known.has(k) || (lower[k] || 0) > 0.1 * (upper[k] || 1)) continue;
    // Coined names only (inner capital or digit, like NemesIIS or PHP2Shell): ordinary names need a person to look.
    if (!/[a-z][A-Z]|\d/.test(w)) continue;
    if ([...VENDORS.map(v => v[1]), ...PRODUCTS.map(p => p[2]), ...ACTORS.map(a => a[1])].some(re => re.test(w))) continue;
    l.sort((a, b) => a.d - b.d);
    let best = 0, at = 0;
    for (let i = 0, j = 0; i < l.length; i++) { while (l[i].d - l[j].d > 21 * DAY) j++; if (i - j + 1 > best) { best = i - j + 1; at = j; } }
    const outlets = new Set(l.slice(at, at + best).map(x => x.s)).size;
    if (outlets < 9 || best / l.length < 0.6) continue;
    const ids = new Set(l.map(x => x.u)); let shared = 0; for (const u of ids) if (taken.has(u)) shared++;
    if (shared / ids.size > 0.4) continue;
    out.push({ id: k.replace(/[^a-z0-9]+/g, '-'), name: w, title: `${w}: what happened, day by day`, re: new RegExp(`\\b${w.replace(/\+/g, '\\+')}\\b`, 'i'), from: new Date(l[at].d - 2 * DAY).toISOString().slice(0, 10), auto: true });
  }
  return out;
}

export function collectTimelines({ news, kevBy = {}, poc = {}, cveAll = {}, groupNames = [], now = Date.now() }) {
  const make = def => {
    const from = Date.parse(def.from), to = def.to ? Date.parse(def.to) + DAY : now + DAY;
    const seen = new Set();
    const list = news.filter(x => x.d >= from && x.d < to && def.re.test(x.t)).filter(x => { const k = x.s + '|' + x.t.toLowerCase().slice(0, 60); if (seen.has(k)) return false; seen.add(k); return true; }).sort((a, b) => a.d - b.d);
    if (list.length < 5) return null;
    const cves = def.cves || Object.entries(list.flatMap(x => (x.cv || []).length <= 3 ? x.cv : []).reduce((m, c) => (m[c] = (m[c] || 0) + 1, m), {})).filter(([, n]) => n >= 3).sort((a, b) => b[1] - a[1]).slice(0, 4).map(x => x[0]);
    const facts = [];
    for (const c of cves) {
      if (cveAll[c]?.pub && cveAll[c].pub >= from - 7 * DAY) facts.push({ d: cveAll[c].pub, k: 'cve', t: `${c} published`, cve: c });
      if (poc[c]?.first && poc[c].first >= from - 3 * DAY && poc[c].first < now) facts.push({ d: poc[c].first, k: 'poc', t: `First public exploit code for ${c} on GitHub`, cve: c });
      if (kevBy[c]) facts.push({ d: Date.parse(kevBy[c].d + 'T12:00:00Z'), k: 'kev', t: `${c} added to CISA’s Known Exploited Vulnerabilities catalog`, cve: c });
    }
    const days = new Map();
    for (const x of list) { const k = new Date(x.d).toISOString().slice(0, 10); (days.get(k) || days.set(k, { d: k, facts: [], list: [] }).get(k)).list.push(x); }
    for (const f of facts) { const k = new Date(f.d).toISOString().slice(0, 10); (days.get(k) || days.set(k, { d: k, facts: [], list: [] }).get(k)).facts.push(f); }
    const out = [...days.values()].sort((a, b) => a.d.localeCompare(b.d));
    for (const day of out) {
      // Up to three headlines a day tell the story: different angles first, established newsrooms before others.
      const rank = x => (RECAP.test(x.t) ? -50 : 0) + (LEAD.includes(x.s) ? 20 - LEAD.indexOf(x.s) : 0) + ({ breach: 4, law: 4, exploit: 3, patch: 2 }[kindOf(x)] || 0);
      const pool = day.list.slice().sort((a, b) => rank(b) - rank(a)); day.top = []; const kinds = new Set();
      for (const pass of [0, 1]) for (const x of pool) {
        if (day.top.length >= 3 || day.top.includes(x) || RECAP.test(x.t) || day.top.some(y => alike(x.t, y.t))) continue;
        if (!pass && kinds.has(kindOf(x))) continue;
        day.top.push(x); kinds.add(kindOf(x));
      }
      if (!day.top.length && !day.facts.length) day.top.push(pool[0]);
      day.top.sort((a, b) => a.d - b.d);
      day.rest = day.list.filter(x => !day.top.includes(x));
    }
    const peak = out.slice().sort((a, b) => b.list.length - a.list.length)[0];
    return { ...def, cves, list, days: out, n: list.length, outlets: new Set(list.map(x => x.s)).size, first: list[0].d, last: list.at(-1).d, peak };
  };
  const main = STORIES.map(make).filter(Boolean);
  const taken = new Set(main.flatMap(t => t.list.map(x => x.u)));
  const auto = findNew(news, taken, new Set(groupNames.map(g => String(g).toLowerCase()))).map(make).filter(Boolean).filter(t => !main.some(m => m.id === t.id));
  // Two automatic names for one story ("Foo2Shell" and "FooBleed"): keep the bigger one.
  auto.sort((a, b) => b.n - a.n);
  const kept = []; for (const t of auto) { const u = new Set(t.list.map(x => x.u)); if (!kept.some(k => k.list.filter(x => u.has(x.u)).length / Math.min(k.n, t.n) > 0.4)) kept.push(t); }
  return [...main, ...kept].sort((a, b) => b.outlets - a.outlets || b.n - a.n);
}

export async function writeTimelines({ topics, kit, now = Date.now() }) {
  const { page, esc, write, addUrl, siteUrl, cveLink, clip155, info, colsHtml } = kit;
  const nice = (d, o = { weekday: 'short', day: 'numeric', month: 'long', year: 'numeric' }) => new Date(d.length === 10 ? d + 'T12:00:00Z' : +d).toLocaleDateString('en-GB', { ...o, timeZone: 'UTC' });
  const li = x => `<li class="tl-ev tl-${kindOf(x)}"><span class="tl-kind">${LABEL[kindOf(x)]}</span><span class="tl-what"><a href="${esc(x.u)}" rel="noopener">${esc(x.t)}</a> <span class="muted">${esc(x.s)}</span></span></li>`;
  const short = t => nice(new Date(t).toISOString().slice(0, 10), { day: 'numeric', month: 'short', year: 'numeric' });
  for (const t of topics) {
    const up = '../', span = Math.round((t.last - t.first) / DAY) + 1, live = now - t.last < 7 * DAY;
    // Coverage chart: a bar a day for short stories, a bar a week for long ones.
    const step = span > 60 ? 7 : 1, t0 = Date.parse(new Date(t.first).toISOString().slice(0, 10)), bins = [];
    for (let s = t0; s <= t.last; s += step * DAY) bins.push([(step > 1 ? 'Week of ' : '') + short(s), t.list.filter(x => x.d >= s && x.d < s + step * DAY).length]);
    const others = topics.filter(x => x.id !== t.id).slice(0, 8);
    const cveRows = t.cves.map(c => { const k = kit.kevBy[c], i = info[c] || {}; return `<li><a href="${cveLink(c, up)}"><strong>${esc(c)}</strong></a>${i.s != null ? ` <span class="sev ${esc(i.v)}">${i.s}</span>` : ''}${k ? ` <span class="muted">added to CISA KEV on ${esc(k.d)}</span>` : ''}</li>`; }).join('');
    const desc = clip155(`${t.name} timeline: ${t.n} reports from ${t.outlets} outlets, ${short(t.first)} to ${short(t.last)}. ${t.intro || ''}`);
    await write(`timelines/${t.id}.html`, page({ siteUrl, pathName: `timelines/${t.id}.html`, type: 'article', title: `${t.name} timeline: what happened, day by day`, desc, body: `
<p><a href="./">← All attack timelines</a></p>
<p class="hero-label">${live ? 'Attack timeline · still developing' : 'Attack timeline'}</p><h1 style="margin:0 0 10px">${esc(t.title)}</h1>
${t.intro ? `<p class="lede">${esc(t.intro)}</p>` : ''}
<div class="brief"><div class="tile"><div class="k">First report</div><div class="v sm">${short(t.first)}</div></div><div class="tile"><div class="k">Busiest day</div><div class="v sm">${nice(t.peak.d, { day: 'numeric', month: 'short', year: 'numeric' })}</div><div class="s">${t.peak.list.length} reports</div></div><div class="tile"><div class="k">Reports</div><div class="v">${t.n}</div></div><div class="tile"><div class="k">Outlets</div><div class="v">${t.outlets}</div></div></div>
${cveRows ? `<div class="panel"><h2>Vulnerabilities involved</h2><ul class="rel">${cveRows}</ul></div>` : ''}
${bins.length > 2 ? `<div class="panel"><h2>Coverage per ${step > 1 ? 'week' : 'day'}</h2>${colsHtml(bins, 'reports')}</div>` : ''}
<h2>Day by day</h2>
<ol class="timeline tl-days">${t.days.map(d => `<li class="tl-day">${nice(d.d)}${d.list.length > 1 ? ` <span class="muted">${d.list.length} reports</span>` : ''}</li>${d.facts.map(f => `<li class="tl-ev tl-${f.k}"><span class="tl-kind">${LABEL[f.k]}</span><span class="tl-what"><a href="${cveLink(f.cve, up)}">${esc(f.t)}</a></span></li>`).join('')}${d.top.map(li).join('')}${d.rest.length ? `<li class="tl-more"><details><summary>${d.rest.length} more ${d.rest.length === 1 ? 'report' : 'reports'}</summary><ul class="rel">${d.rest.map(x => `<li><a href="${esc(x.u)}" rel="noopener">${esc(x.t)}</a> <span class="muted">${esc(x.s)}</span></li>`).join('')}</ul></details></li>` : ''}`).join('')}</ol>
<p class="desc">Built from headlines in the Threat Recap archive that name this story. Labels are keyword guesses, dates are when each report was published (UTC), and some reports may be missing.</p>
<div class="panel"><h2>More timelines</h2><ul class="rel">${others.map(x => `<li><a href="${x.id}.html">${esc(x.title)}</a></li>`).join('')}</ul></div>` }));
    addUrl(`timelines/${t.id}.html`, t.last);
  }
  const order = topics.slice().sort((a, b) => b.last - a.last), active = order.filter(t => now - t.last < 14 * DAY && now - t.first < 75 * DAY), rest = order.filter(t => !active.includes(t)).sort((a, b) => b.first - a.first);
  const row = t => `<article class="cve-row"><div class="cr-main"><h3 class="cr-title"><a href="${t.id}.html">${esc(t.title)}</a></h3>${t.intro ? `<p class="cr-sum">${esc(clip155(t.intro))}</p>` : ''}<p class="cr-sum muted">${short(t.first)} to ${short(t.last)} · ${t.n} reports · ${t.outlets} outlets</p></div></article>`;
  await write('timelines/index.html', page({ siteUrl, pathName: 'timelines/', title: 'Cyber attack timelines: the biggest stories, day by day', desc: clip155(`Day-by-day timelines of the biggest cyber attacks: ${topics.slice(0, 6).map(t => t.name).join(', ')} and more.`), body: `
<h1>Attack timelines</h1><p class="lede">The biggest security stories, day by day: first report, patch, exploitation, victims and arrests.</p>
${active.length ? `<h2>Recent</h2><div class="cve-list">${active.map(row).join('')}</div>` : ''}
${rest.length ? `<h2>${active.length ? 'Earlier' : 'All timelines'}</h2><div class="cve-list">${rest.map(row).join('')}</div>` : ''}
<p class="muted">Looking for something that started this week? See <a href="../stories/">developing stories</a>.</p>` }));
  addUrl('timelines/', now);
}
