// Comparison pages: public/compare/index.html (pick any two), ready-made pages for the pairs people search
// for (the ten busiest ransomware groups, and products that do the same job), and public/data/compare.json.
import { render, summary } from './public/compare.js';

const DAY = 864e5;
const PRODUCT_PAIRS = [
  ['FortiGate', 'PAN-OS'], ['FortiGate', 'Cisco ASA'], ['PAN-OS', 'Cisco ASA'], ['FortiGate', 'SonicOS'], ['PAN-OS', 'SonicOS'], ['FortiGate', 'Check Point Gateway'], ['PAN-OS', 'Check Point Gateway'],
  ['Ivanti Connect Secure', 'NetScaler'], ['Ivanti Connect Secure', 'FortiGate'], ['NetScaler', 'F5 BIG-IP'], ['Chrome', 'Firefox'], ['Chrome', 'Edge'], ['Chrome', 'Safari'], ['Firefox', 'Safari'],
  ['iOS', 'Android'], ['Windows', 'macOS'], ['Windows', 'Linux kernel'], ['macOS', 'Linux kernel'], ['VMware ESXi', 'Hyper-V'], ['VMware ESXi', 'Proxmox'], ['WordPress', 'Drupal'], ['WordPress', 'Magento'],
  ['Exchange', 'Zimbra'], ['MOVEit', 'GoAnywhere'], ['MOVEit', 'CrushFTP'], ['ScreenConnect', 'AnyDesk'], ['ScreenConnect', 'TeamViewer'], ['GitHub', 'GitLab'], ['Jenkins', 'TeamCity'], ['Confluence', 'SharePoint'],
  ['npm', 'PyPI'], ['ChatGPT', 'Claude'], ['ChatGPT', 'Gemini'], ['AWS', 'Azure'], ['AWS', 'Google Cloud'], ['TP-Link', 'D-Link'], ['WhatsApp', 'Telegram'],
];

export async function writeCompare({ groups, products, months, store, kit, now = Date.now() }) {
  const { page, esc, write, addUrl, siteUrl, clip155 } = kit;
  const G = groups.slice().sort((a, b) => b.n12 - a.n12), P = products.slice().sort((a, b) => b.s12 - a.s12);
  await write('data/compare.json', JSON.stringify({ generated: now, months, groups: G, products: P }));
  // A pair that once had a page keeps it while both sides still have data, so links don't break.
  const saved = store.compare ||= {};
  const top = G.slice(0, 10);
  for (let i = 0; i < top.length; i++) for (let j = i + 1; j < top.length; j++) { const [a, b] = [top[i], top[j]].sort((x, y) => x.id.localeCompare(y.id)); saved[`${a.id}-vs-${b.id}`] = ['groups', a.id, b.id]; }
  for (const [x, y] of PRODUCT_PAIRS) { const a = P.find(p => p.n === x), b = P.find(p => p.n === y); if (a && b) saved[`${a.id}-vs-${b.id}`] = ['products', a.id, b.id]; }
  const made = [];
  for (const [file, [kind, ai, bi]] of Object.entries(saved)) {
    const list = kind === 'groups' ? G : P, a = list.find(x => x.id === ai), b = list.find(x => x.id === bi);
    if (!a || !b) continue;      // no data right now (a source can be down); the pair stays remembered
    made.push({ file, kind, a, b });
  }
  const chip = m => `<a class="chip" href="${m.file}.html">${esc(m.a.n)} vs ${esc(m.b.n)}</a>`;
  for (const m of made) {
    const { a, b, kind } = m, near = made.filter(x => x !== m && x.kind === kind && [x.a.id, x.b.id].some(i => i === a.id || i === b.id)).slice(0, 12);
    await write(`compare/${m.file}.html`, page({ siteUrl, pathName: `compare/${m.file}.html`, title: kind === 'groups' ? `${a.n} vs ${b.n}: ransomware groups compared` : `${a.n} vs ${b.n}: exploited vulnerabilities compared`, desc: clip155(summary(a, b, kind)), body: `
<p><a href="./">← Compare any two</a></p>
<h1 style="margin:0 0 10px">${esc(a.n)} vs ${esc(b.n)}</h1>
${render(a, b, { kind, months })}
${near.length ? `<div class="panel"><h2>More comparisons</h2><div class="chips">${near.map(chip).join('')}</div></div>` : ''}` }));
    addUrl(`compare/${m.file}.html`, now);
  }
  const busiest = made.filter(m => m.kind === 'groups').sort((x, y) => y.a.n12 + y.b.n12 - x.a.n12 - x.b.n12).slice(0, 20);
  await write('compare/index.html', page({ siteUrl, pathName: 'compare/', scripts: ['compare.js'], title: 'Compare ransomware groups and products side by side', desc: 'Put two ransomware groups or two products next to each other: victims, countries, sectors, exploited CVEs and news, updated all day.', body: `
<h1>Compare</h1><p class="lede">Put two ransomware groups, or two products, side by side.</p>
<form id="cmp" class="panel tool-form"><fieldset class="seg"><legend class="sr">What to compare</legend><label><input type="radio" name="kind" value="groups" checked> Ransomware groups</label><label><input type="radio" name="kind" value="products"> Products</label></fieldset>
<label class="field">First<select id="cmp-a"></select></label><label class="field">Second<select id="cmp-b"></select></label></form>
<div id="cmp-out" aria-live="polite"><noscript><p>Picking two names needs JavaScript. The ready-made comparisons below work without it.</p></noscript></div>
<div class="grid-2"><div class="panel"><h2>Ransomware groups</h2><div class="chips">${busiest.map(chip).join('')}</div></div><div class="panel"><h2>Products</h2><div class="chips">${made.filter(m => m.kind === 'products').map(chip).join('')}</div></div></div>` }));
  addUrl('compare/', now);
  return made.length;
}
