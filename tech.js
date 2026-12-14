// "By technology": new CVEs from the last 7 days grouped by the technology they affect (PHP, Node.js,
// Linux, network devices…), for the CVEs section. Called from build.js; the result goes into cves.json
// as "tech".
//
// Sources: NVD's newly published CVEs (description and, when NVD has analysed them, CPE product names)
// and GitHub's reviewed security advisories, which say which package ecosystem (npm, pip, Maven…) is
// affected. Grouping is a keyword heuristic, so a CVE can land in more than one group or in none.

const DAY = 864e5;
export const TECH_DAYS = 7;

// eco: GitHub advisory ecosystems that put a CVE in the group for sure. re: keywords in the product
// name, title or description.
export const TECH = [
  { id: 'php', label: 'PHP', eco: ['composer'], re: /\bphp\b|laravel|symfony|\bcomposer\b|codeigniter|\byii\b/i },
  { id: 'java', label: 'Java', eco: ['maven'], re: /\bjava\b(?!script)|\bspring (framework|boot|security|cloud)|apache struts|\bjdk\b|openjdk|\bkotlin\b|\bscala\b|log4j|\bmaven\b|\bgradle\b/i },
  { id: 'node', label: 'Node.js & JavaScript', eco: ['npm'], re: /node\.?js|\bnpm\b|javascript|typescript|\breact\b|next\.js|\bnuxt\b|\bvue(\.js)?\b|\bangular\b|\bvite\b|express\.js|\belectron\b|\bdeno\b|\bbun\b/i },
  { id: 'python', label: 'Python', eco: ['pip'], re: /python|\bdjango\b|\bflask\b|fastapi|\bpypi\b|jupyter|\bpip\b/i },
  { id: 'go', label: 'Go', eco: ['go'], re: /\bgolang\b|\bgo (module|package|library|programming)\b|written in go\b/i },
  { id: 'dotnet', label: '.NET', eco: ['nuget'], re: /(^|\s)\.net\b|asp\.net|\bnuget\b|\bc#(?=\s)/i },
  { id: 'rust', label: 'Rust', eco: ['rust'], re: /\brust\b|crates\.io|\brust crate\b/i },
  { id: 'ruby', label: 'Ruby', eco: ['rubygems'], re: /\bruby\b|\brails\b|rubygems/i },
  { id: 'os', label: 'Linux & operating systems', re: /linux kernel|in the linux kernel|\bubuntu\b|\bdebian\b|red hat|\brhel\b|almalinux|rocky linux|\bsuse\b|freebsd|openbsd|\bmacos\b|\bipados\b|\bios\b(?! app)|microsoft windows|windows (server|10|11|kernel)|\bandroid (os|kernel|framework|system)\b/i },
  { id: 'web', label: 'Web servers & middleware', re: /\bnginx\b|apache http server|haproxy|apache tomcat|\btomcat\b|kubernetes|docker (engine|desktop|daemon)|containerd|\biis\b|internet information services|\bgitlab\b|\bjenkins\b|openssl|openssh|\benvoy\b|traefik|\bistio\b|\bkafka\b|activemq|rabbitmq/i },
  { id: 'db', label: 'Databases', re: /\bmysql\b|mariadb|postgres|mongodb|\bredis\b|sql server|oracle database|\bsqlite\b|elasticsearch|opensearch|cassandra|clickhouse|couchdb|influxdb/i },
  { id: 'cms', label: 'CMS & plugins', re: /wordpress|woocommerce|\bdrupal\b|\bjoomla\b|typo3|magento|adobe commerce|prestashop|craft cms|concrete cms|\bghost\b cms|opencart|\bmoodle\b|\bwp-/i },
  { id: 'browser', label: 'Browsers', re: /google chrome|chromium|firefox|thunderbird|\bsafari\b|webkit|microsoft edge/i },
  { id: 'collab', label: 'Chat, wikis & collaboration', re: /mattermost|rocket\.chat|nextcloud|owncloud|confluence|\bjira\b|mediawiki|wiki\.js|dokuwiki|\bgrowi\b|\bzoom\b|microsoft teams|sharepoint|exchange server|zimbra|roundcube/i },
  { id: 'network', label: 'Network & VPN devices', re: /fortinet|forti(os|gate|web|manager|analyzer|proxy|switch|client|siem|sandbox)|pan-os|palo alto|\bcisco\b|juniper|\bjunos\b|sonicwall|ivanti|citrix|netscaler|big-ip|check point|zyxel|tp-link|d-link|netgear|mikrotik|routeros|ubiquiti|draytek|\btenda\b|totolink|\brouter\b|\bfirewall\b|\bvpn\b|wireless access point/i },
  { id: 'ai', label: 'AI & LLM tools', re: /\bllms?\b|llama\.cpp|langchain|langgraph|\bollama\b|\bopenai\b|hugging ?face|\bvllm\b|comfyui|stable diffusion|\bmcp server|model context protocol|\bai agents?\b|\bcopilot\b|\bgradio\b/i },
  { id: 'iot', label: 'Industrial & IoT', re: /\bscada\b|\bics\b|\bplcs?\b|siemens|schneider electric|rockwell|mitsubishi electric|hikvision|dahua|\bip cameras?\b|\bnvr\b|\biot\b|smart (home|meter)/i },
  { id: 'mobile', label: 'Mobile apps', eco: ['pub', 'swift'], re: /android app|\bios app|react native|flutter|capacitor|\bionic\b|\bfor android\b/i },
];

const SEV = { critical: 'CRITICAL', high: 'HIGH', moderate: 'MEDIUM', medium: 'MEDIUM', low: 'LOW' };
const clip = (s, n) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n).replace(/\s+\S*$/, '') + '…' : s; };
// First paragraph of a GitHub advisory's Markdown description, as plain text.
const firstPara = md => String(md || '').replace(/\r/g, '').split(/\n\s*\n/).map(p => p.replace(/^#+.*$/gm, '').replace(/[`*_>#]|\[([^\]]*)\]\([^)]*\)/g, '$1').trim()).find(p => p.length > 30) || '';

// Reviewed GitHub advisories of the last week, one call per ecosystem (the list API has no page numbers,
// so a busy ecosystem is cut at 100: the group then shows "100+").
export async function fetchGhsaRecent(fetchJSON, token, log = () => {}) {
  const since = new Date(Date.now() - TECH_DAYS * DAY).toISOString().slice(0, 10);
  const ecos = [...new Set(TECH.flatMap(t => t.eco || []))];
  const out = [], full = new Set();
  for (const eco of ecos) {
    try {
      const j = await fetchJSON(`https://api.github.com/advisories?type=reviewed&ecosystem=${eco}&per_page=100&published=%3E%3D${since}&sort=published&direction=desc`,
        { headers: { accept: 'application/vnd.github+json', ...(token ? { authorization: `Bearer ${token}` } : {}) } });
      if (j.length >= 100) full.add(eco);
      for (const a of j) {
        if (a.withdrawn_at) continue;
        const cv = a.cvss_severities || {};
        out.push({ id: a.cve_id || a.ghsa_id, gh: a.ghsa_id, u: a.html_url, eco, p: Date.parse(a.published_at),
          t: clip(a.summary, 160), x: clip(firstPara(a.description), 320), s: cv.cvss_v4?.score || cv.cvss_v3?.score || a.cvss?.score || undefined,
          v: SEV[a.severity], pk: [...new Set((a.vulnerabilities || []).map(v => v.package?.name).filter(Boolean))].slice(0, 3) });
      }
    } catch (e) { log(`GitHub advisories (${eco}) failed:`, e.message); }
  }
  return { list: out, full };
}

// NVD CPE "cpe:2.3:a:vendor:product:…" names, readable: "jetbrains teamcity" -> "jetbrains teamcity".
export function cpeNames(cve) {
  const out = [];
  for (const cfg of cve.configurations || []) for (const n of cfg.nodes || []) for (const m of n.cpeMatch || []) {
    if (!m.vulnerable) continue;
    const p = String(m.criteria || '').split(':');
    const s = `${p[2]}:${p[3]}:${p[4]}`;
    if (p.length > 4 && !out.includes(s)) out.push(s);
  }
  return out.slice(0, 4);
}

export function classify({ eco, text, cpe = [] }) {
  const cats = [];
  const os = cpe.some(c => c.startsWith('o:'));
  for (const t of TECH) {
    if ((eco && t.eco?.includes(eco)) || t.re.test(text) || (t.id === 'os' && os)) cats.push(t.id);
  }
  return cats;
}

// recent: NVD CVEs of the last 7 days ({ id, p, x, sc, cwe, cp }). ghsa: fetchGhsaRecent's result.
// Returns { days, cats: [{ id, label, n, more, ids }], i: { id: row } } with the newest 40 per group.
export function buildTech({ recent, ghsa, now = Date.now() }) {
  const since = now - TECH_DAYS * DAY;
  const rows = new Map();
  for (const r of recent) {
    if (r.p < since) continue;
    const vp = (r.cp || []).map(c => c.split(':').slice(1).join(' ').replace(/_/g, ' ')).find(Boolean) || '';
    rows.set(r.id, { id: r.id, p: r.p, x: r.x, s: r.sc?.s, v: r.sc?.v, vp, cp: r.cp || [] });
  }
  for (const g of ghsa?.list || []) {
    if (!(g.p >= since)) continue;
    const prev = rows.get(g.id);
    rows.set(g.id, { ...(prev || {}), id: g.id, p: prev?.p || g.p, x: prev?.x || g.x, s: prev?.s ?? g.s, v: prev?.v || g.v, t: g.t, vp: prev?.vp || g.pk.join(', '),
      eco: g.eco, u: g.u, cp: prev?.cp || [] });
  }
  const byCat = Object.fromEntries(TECH.map(t => [t.id, []]));
  for (const r of rows.values()) {
    for (const c of classify({ eco: r.eco, text: `${r.vp} ${r.t || ''} ${r.x || ''} ${r.cp.join(' ')}`, cpe: r.cp })) byCat[c].push(r);
  }
  const keep = new Set();
  const cats = TECH.map(t => {
    const l = byCat[t.id].sort((a, b) => b.p - a.p);
    const ids = l.slice(0, 40).map(r => r.id);
    ids.forEach(id => keep.add(id));
    return { id: t.id, label: t.label, n: l.length, more: t.eco?.some(e => ghsa?.full?.has(e)) ? 1 : 0, ids };
  });
  const i = {};
  for (const id of keep) {
    const r = rows.get(id);
    i[id] = { p: r.p, x: clip(r.x, 300), s: r.s, v: r.v, ...(r.t ? { t: r.t } : {}), ...(r.vp ? { vp: clip(r.vp, 80) } : {}), ...(r.u ? { u: r.u } : {}) };
  }
  return { days: TECH_DAYS, cats, i };
}
