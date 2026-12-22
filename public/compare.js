// Side-by-side comparison of two ransomware groups or two products. render() is used by the build for the
// ready-made pages (compare/akira-vs-qilin.html) and in the browser for any other pair (compare/?a=…&b=…).
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const N = n => Number(n || 0).toLocaleString('en-US');
const monthName = m => new Date(m + '-01T00:00:00Z').toLocaleString('en-US', { month: 'short', timeZone: 'UTC' });
const more = (x, y, unit) => (x === y ? `the same number of ${unit}` : null);

function chart(a, b, months, unit) {
  const max = Math.max(1, ...a.m, ...b.m);
  return `<div class="legend2"><span><i class="k1"></i>${esc(a.n)}</span><span><i class="k2"></i>${esc(b.n)}</span></div>
<div class="cols cols2" role="img" aria-label="${esc(`${unit} per month for ${a.n} and ${b.n}; the numbers are in the table below`)}"><span class="ymax">${N(max)}</span>${months.map((m, i) => `<div class="col" title="${esc(`${monthName(m)}: ${a.n} ${N(a.m[i])}, ${b.n} ${N(b.m[i])}`)}"><i class="k1" style="height:${(a.m[i] / max) * 100}%${a.m[i] ? '' : ';min-height:0'}"></i><i class="k2" style="height:${(b.m[i] / max) * 100}%${b.m[i] ? '' : ';min-height:0'}"></i></div>`).join('')}</div>
<div class="cols-axis"><span>${esc(monthName(months[0]))} ${months[0].slice(0, 4)}</span><span>${esc(monthName(months.at(-1)))} ${months.at(-1).slice(0, 4)}</span></div>
<details class="as-table"><summary>Show the numbers</summary><div class="table-wrap"><table><thead><tr><th>Month</th><th>${esc(a.n)}</th><th>${esc(b.n)}</th></tr></thead><tbody>${months.map((m, i) => `<tr><td>${esc(monthName(m))} ${m.slice(0, 4)}</td><td class="num">${N(a.m[i])}</td><td class="num">${N(b.m[i])}</td></tr>`).join('')}</tbody></table></div></details>`;
}
const sideTable = (a, b, rows, up, dir) => `<div class="table-wrap"><table class="vs"><thead><tr><th></th><th><a href="${up}${dir}/${esc(a.id)}.html">${esc(a.n)}</a></th><th><a href="${up}${dir}/${esc(b.id)}.html">${esc(b.n)}</a></th></tr></thead><tbody>${rows.map(([k, x, y]) => `<tr><th scope="row">${k}</th><td>${x}</td><td>${y}</td></tr>`).join('')}</tbody></table></div>`;
// Ranked lists next to each other; entries on both lists are marked.
function lists(title, a, b, key, total) {
  const A = new Set(a[key].map(x => x[0])), B = new Set(b[key].map(x => x[0]));
  const col = (r, other) => `<div><h3>${esc(r.n)}</h3>${r[key].length ? `<ol class="vs-list">${r[key].map(([k, n]) => `<li${other.has(k) ? ' class="both"' : ''}><span>${esc(k)}</span><b>${Math.round((n / Math.max(1, r[total])) * 100)}%</b></li>`).join('')}</ol>` : '<p class="muted">Not reported.</p>'}</div>`;
  return `<div class="panel"><h2>${title}</h2><div class="vs-cols">${col(a, B)}${col(b, A)}</div>${[...A].some(k => B.has(k)) ? '<p class="desc"><b>Bold</b>: on both lists.</p>' : ''}</div>`;
}

export function summary(a, b, kind) {
  if (kind === 'groups') {
    const [x, y] = a.n12 >= b.n12 ? [a, b] : [b, a];
    const first = more(a.n12, b.n12, 'victims') ? `${a.n} and ${b.n} each claimed ${N(a.n12)} victims in the past 12 months.` : `${x.n} claimed ${N(x.n12)} victims in the past 12 months, against ${N(y.n12)} for ${y.n}.`;
    const second = a.d30 === b.d30 ? ` In the last 30 days they claimed ${N(a.d30)} each.` : ` In the last 30 days ${a.d30 > b.d30 ? a.n : b.n} was the more active, with ${N(Math.max(a.d30, b.d30))} claims to ${N(Math.min(a.d30, b.d30))}.`;
    const same = a.c[0] && b.c[0] && a.c[0][0] === b.c[0][0] ? ` Both hit ${a.c[0][0] === 'United States' ? 'the United States' : a.c[0][0]} most.` : a.c[0] && b.c[0] ? ` ${a.n} hits ${a.c[0][0]} most, ${b.n} ${b.c[0][0]}.` : '';
    return first + second + same;
  }
  const [x, y] = a.kev >= b.kev ? [a, b] : [b, a];
  return (a.kev === b.kev ? `CISA lists ${N(a.kev)} exploited ${a.kev === 1 ? 'vulnerability' : 'vulnerabilities'} for each of ${a.n} and ${b.n}.` : `CISA lists ${N(x.kev)} exploited ${x.kev === 1 ? 'vulnerability' : 'vulnerabilities'} in ${x.n} and ${N(y.kev)} in ${y.n}.`)
    + (a.kevY || b.kevY ? ` In the past 12 months it added ${N(a.kevY)} for ${a.n} and ${N(b.kevY)} for ${b.n}.` : '');
}

export function render(a, b, { kind, months, up = '../' }) {
  if (kind === 'groups') return `<p class="lede">${esc(summary(a, b, kind))}</p>
<div class="note">These are the groups’ own claims from their leak sites, not confirmed attacks.</div>
<div class="panel"><h2>Side by side</h2>${sideTable(a, b, [
    ['Claims, last 30 days', N(a.d30), N(b.d30)], ['Claims, 12 months', N(a.n12), N(b.n12)], ['Countries hit', N(a.cT), N(b.cT)],
    ['Top country', esc(a.c[0]?.[0] || 'Not reported'), esc(b.c[0]?.[0] || 'Not reported')], ['Top sector', esc(a.a[0]?.[0] || 'Not reported'), esc(b.a[0]?.[0] || 'Not reported')], ['Latest claim', esc(a.last), esc(b.last)],
  ], up, 'groups')}</div>
<div class="panel"><h2>Claims per month</h2>${chart(a, b, months, 'Claims')}</div>
${lists('Countries, share of claims', a, b, 'c', 'cN')}${lists('Sectors, share of claims', a, b, 'a', 'aN')}`;
  const cves = r => (r.k5.length ? `<ul class="rel">${r.k5.map(k => `<li><a href="${up}cve/${esc(k[0])}.html"><strong>${esc(k[0])}</strong></a> ${esc(k[1])} <span class="muted">${esc(k[2])}</span></li>`).join('')}</ul>` : '<p class="muted">None listed by CISA.</p>');
  return `<p class="lede">${esc(summary(a, b, kind))}</p>
<div class="note">More exploited flaws does not simply mean less secure: widely used products attract more attackers and more research.</div>
<div class="panel"><h2>Side by side</h2>${sideTable(a, b, [
    ['Kind', esc(a.kind), esc(b.kind)], ['Exploited CVEs (CISA KEV)', N(a.kev), N(b.kev)], ['Added in the past 12 months', N(a.kevY), N(b.kevY)], ['Used by ransomware', N(a.rw), N(b.rw)],
    ['Latest one added', esc(a.k5[0]?.[2] || 'None'), esc(b.k5[0]?.[2] || 'None')], ['News stories, 30 days', N(a.s30), N(b.s30)], ['News stories, 12 months', N(a.s12), N(b.s12)],
  ], up, 'products')}</div>
<div class="panel"><h2>News stories per month</h2>${chart(a, b, months, 'News stories')}</div>
<div class="grid-2"><div class="panel"><h2>${esc(a.n)}: latest exploited</h2>${cves(a)}</div><div class="panel"><h2>${esc(b.n)}: latest exploited</h2>${cves(b)}</div></div>`;
}

// ---------- in the browser: the picker on compare/ ----------
if (typeof document !== 'undefined' && document.getElementById('cmp')) (async () => {
  const el = id => document.getElementById(id), out = el('cmp-out');
  let D; try { D = await (await fetch('../data/compare.json')).json(); } catch { out.innerHTML = '<div class="empty">The comparison data could not be loaded. Try again in a minute.</div>'; return; }
  const q = new URLSearchParams(location.search);
  let kind = D.products.some(p => p.id === q.get('a')) && !D.groups.some(p => p.id === q.get('a')) || q.get('kind') === 'products' ? 'products' : 'groups';
  if (!D.groups.length) { kind = 'products'; document.querySelector('input[value=groups]').disabled = true; }
  const fill = (a, b) => {
    const list = D[kind].slice().sort((x, y) => x.n.localeCompare(y.n)), opts = list.map(x => `<option value="${esc(x.id)}">${esc(x.n)}</option>`).join('');
    el('cmp-a').innerHTML = opts; el('cmp-b').innerHTML = opts;
    const has = id => list.some(x => x.id === id), [d1, d2] = D[kind];     // defaults: the two busiest
    el('cmp-a').value = has(a) ? a : d1.id; const cur = el('cmp-a').value, kindOf = x => String(x?.kind || '').split(/\W/)[0], own = kindOf(list.find(x => x.id === cur));
    const like = kind === 'products' && D[kind].find(x => x.id !== cur && kindOf(x) === own);     // compare a firewall with a firewall
    el('cmp-b').value = has(b) ? b : like ? like.id : d2.id === cur ? d1.id : d2.id;
    for (const r of document.querySelectorAll('input[name=kind]')) r.checked = r.value === kind;
  };
  const show = push => {
    const a = D[kind].find(x => x.id === el('cmp-a').value), b = D[kind].find(x => x.id === el('cmp-b').value);
    if (a === b) { out.innerHTML = '<p class="muted">Pick two different names.</p>'; return; }
    out.innerHTML = `<h2 class="vs-title">${esc(a.n)} vs ${esc(b.n)}</h2>${render(a, b, { kind, months: D.months })}`;
    if (push) history.replaceState(null, '', `?kind=${kind}&a=${encodeURIComponent(a.id)}&b=${encodeURIComponent(b.id)}`);
  };
  fill(q.get('a'), q.get('b')); show(false);
  el('cmp').addEventListener('change', e => { if (e.target.name === 'kind') { kind = e.target.value; fill(); } show(true); });
  el('cmp').addEventListener('submit', e => e.preventDefault());
})();
