// The menu shared by the home page (app.js) and every other page: section names, icons, groups and the
// "Explore" pages. On pages other than the home page it also draws the menu itself, before the page is
// painted. Their <body> says where the site root is (data-up), which sections are off (data-hide) and
// which year has a review (data-review).
(() => {
// Order = order of the tabs on phones.
const LABELS = {
  latest: 'Latest',
  mystack: 'My stack',
  developing: 'Developing',
  zeroday: 'Zero-days',
  cves: 'CVEs',
  breach: 'Breaches',
  apt: 'APT',
  ransomware: 'Ransomware',
  malware: 'Malware',
  supply: 'Supply chain',
  pulse: 'Internet pulse',
  research: 'Research',
  landmarks: 'Top of the decade',
  plugins: 'Tenable plugins',
  iocs: 'IOCs',
  advisory: 'Advisories',
  topics: 'Topics',
  categories: 'Categories',
  trends: 'Trends',
  archive: 'Archive',
  patch: 'Patch Tuesday',
  saved: 'Saved',
  sources: 'Sources',
};
const ICON_PATHS = {
  latest: '<path d="M4 5h12v14H6a2 2 0 0 1-2-2z"/><path d="M16 8h4v9a2 2 0 0 1-2 2h-2"/><path d="M7 9h6M7 13h6M7 17h3"/>',
  mystack: '<path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z"/>',
  saved: '<path d="M6 3h12v18l-6-4-6 4z"/>', bookmark: '<path d="M6 3h12v18l-6-4-6 4z"/>',
  zeroday: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  breach: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  ransomware: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  apt: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 1v4M12 19v4M1 12h4M19 12h4"/>',
  malware: '<rect x="7" y="7" width="10" height="13" rx="5"/><path d="M12 7V4M9 4l1.5 3M15 4l-1.5 3M3 11h4M17 11h4M3 17h4M17 17h4"/>',
  supply: '<path d="M3 7l9-4 9 4v10l-9 4-9-4z"/><path d="m3 7 9 4 9-4M12 11v10"/>',
  cves: '<path d="M12 2 4 5v6c0 5 3.5 9.5 8 11 4.5-1.5 8-6 8-11V5z"/><path d="M12 8v5M12 16v.5"/>',
  landmarks: '<path d="M8 21h8M12 17v4M7 4h10v5a5 5 0 0 1-10 0z"/><path d="M7 6H4a3 3 0 0 0 3 4M17 6h3a3 3 0 0 1-3 4"/>',
  plugins: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l6.4-6.4"/>',
  iocs: '<path d="M9 3 7 21M17 3l-2 18M4 8h17M3 16h17"/>',
  research: '<path d="M9 3h6M10 3v6L4 19a2 2 0 0 0 1.7 3h12.6A2 2 0 0 0 20 19l-6-10V3"/><path d="M7 15h10"/>',
  advisory: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10 21h4"/>',
  trends: '<path d="m3 17 6-6 4 4 8-8"/><path d="M14 7h7v7"/>',
  topics: '<path d="M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8z"/><circle cx="7.5" cy="7.5" r="1.5"/>',
  categories: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  archive: '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M10 13h4"/>',
  patch: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  sources: '<path d="M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1.5"/>',
  users: '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0M16 3.5a4 4 0 0 1 0 8M22 21a7 7 0 0 0-5-6.7"/>',
  building: '<rect x="4" y="3" width="16" height="18" rx="1"/><path d="M9 7h1M14 7h1M9 11h1M14 11h1M9 15h1M14 15h1M10 21v-3h4v3"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  code: '<path d="m8 6-6 6 6 6M16 6l6 6-6 6"/>',
  developing: '<path d="M12 22c4 0 7-2.7 7-7 0-4-3-6-4-9-1 2-2 3-3.5 3.5C11 7 10 5 10 2 6 5 5 9 5 13c0 5 3 9 7 9z"/>',
  eyeoff: '<path d="M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8M9.9 5.1A10 10 0 0 1 12 5c5 0 9 4.5 10 7-.4 1-1.2 2.3-2.4 3.6M6.1 6.1C4.2 7.4 2.8 9.3 2 12c1 2.5 5 7 10 7 1.7 0 3.3-.5 4.7-1.3"/>',
  flame: '<path d="M12 22c4 0 7-2.7 7-7 0-4-3-6-4-9-1 2-2 3-3.5 3.5C11 7 10 5 10 2 6 5 5 9 5 13c0 5 3 9 7 9z"/>',
  bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>', list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  pulse: '<path d="M2 12h4l3-8 4 16 3-8h6"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.7 2.7L16 9.5"/>',
  compare: '<path d="M12 3v18M4 7h5M4 12h5M4 17h5M15 7h5M15 12h5M15 17h5"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
};
const icon = name => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${ICON_PATHS[name] || ICON_PATHS.list}</svg>`;
const NAV_GROUPS = [
  ['Your feed', ['latest', 'mystack', 'saved']],
  ['Threats', ['developing', 'zeroday', 'breach', 'ransomware', 'apt', 'malware', 'supply', 'pulse']],
  ['Intelligence', ['cves', 'landmarks', 'plugins', 'iocs', 'research', 'advisory', 'topics', 'categories', 'trends']],
  ['Tools', ['archive', 'patch', 'sources']],
];
const exploreItems = review => [
  { href: 'actors/', label: 'Threat actors', icon: 'users' },
  { href: 'vendors/', label: 'Vendors', icon: 'building' },
  { href: 'products/', label: 'Products', icon: 'archive' },
  { href: 'groups/', label: 'Ransomware groups', icon: 'ransomware' },
  { href: 'cve/', label: 'CVE pages', icon: 'cves' },
  { href: 'countries/', label: 'Countries', icon: 'globe' },
  { href: 'affected/', label: 'Am I affected?', icon: 'check' },
  { href: 'timelines/', label: 'Attack timelines', icon: 'history' },
  { href: 'compare/', label: 'Compare', icon: 'compare' },
  ...(review ? [{ href: `${review}/`, label: `${review} in review`, icon: 'landmarks' }] : []),
  { href: 'digest.html', label: 'Weekly digest', icon: 'mail' },
  { href: 'api.html', label: 'API &amp; RSS', icon: 'code' },
];

// "New" tags for features added on NEW.on: shown for 31 days, and gone for a reader once they open or use the
// feature. For the next batch, change the date and the list. Ids are menu addresses, or data-new="…" on a link.
const NEW = { on: '2026-12-22', ids: ['affected/', 'timelines/', 'compare/', '2026/', 'report', 'follow'] };
const used = () => { try { const [on, ids] = JSON.parse(localStorage.getItem('cih.newUsed')) || []; return on === NEW.on ? ids : []; } catch { return []; } };
const isNew = id => NEW.ids.includes(id) && Date.now() < Date.parse(NEW.on) + 31 * 864e5 && !used().includes(id);
const newTag = id => (isNew(id) ? ' <span class="new-tag">New</span>' : '');
const useNew = id => { if (isNew(id)) try { localStorage.setItem('cih.newUsed', JSON.stringify([NEW.on, [...used(), id]])); } catch {} };
window.TRNav = { LABELS, NAV_GROUPS, icon, exploreItems, newTag, useNew };

// The "summary of the year" strip: closing it or opening the summary hides it until the next one.
document.addEventListener('click', e => {
  const n = e.target.closest('#notice'); if (!n || !e.target.closest('a, button')) return;
  try { localStorage.setItem('cih.notice', n.dataset.year); } catch {}
  if (e.target.closest('button')) n.remove();
});

const { up, hide = '', review = '', path = '' } = document.body.dataset;
if (up === undefined) return;      // the home page draws its own menu, with counts
const off = new Set(hide.split(' ')), here = x => path.startsWith(x.href) || (x.href === 'digest.html' && path === 'monthly.html');
const home = id => `${up}${id === 'latest' ? '' : `?tab=${id}`}`, now = on => (on ? ' aria-current="page"' : '');
for (const id of NEW.ids) if (id.endsWith('/') && path.startsWith(id)) useNew(id);
if (/^\d{4}\/ransomware/.test(path)) useNew('report');
document.addEventListener('DOMContentLoaded', () => { for (const a of document.querySelectorAll('[data-new]')) a.insertAdjacentHTML('beforeend', newTag(a.dataset.new)); });
const dev = id => id === 'developing' && path.startsWith('stories/');
const more = exploreItems(review);
document.getElementById('tabs').innerHTML = NAV_GROUPS.map(([g, ids]) => `<h4>${g}</h4>${ids.filter(id => !off.has(id)).map(id => `<a class="nav-item" href="${home(id)}"${now(dev(id))}>${icon(id)}<span>${LABELS[id]}</span></a>`).join('')}`).join('')
  + `<h4>Explore</h4>${more.map(x => `<a class="nav-item" href="${up}${x.href}"${now(here(x))}>${icon(x.icon)}<span>${x.label}</span>${newTag(x.href)}</a>`).join('')}`;
const side = document.getElementById('tabs'), on = side.querySelector('[aria-current]');
if (on && on.offsetTop > side.clientHeight - 60) side.scrollTop = on.offsetTop - side.clientHeight / 2;   // the menu is taller than the screen
const tabs = document.getElementById('tabs-m');
tabs.innerHTML = Object.keys(LABELS).filter(id => !off.has(id)).map(id => `<a class="tab" href="${home(id)}"${now(dev(id))}>${LABELS[id]}</a>`).join('') + more.map(x => `<a class="tab" href="${up}${x.href}"${now(here(x))}>${x.label}${newTag(x.href)}</a>`).join('');
const cur = tabs.querySelector('[aria-current]'); if (cur) tabs.scrollLeft = cur.offsetLeft - 40;
})();
