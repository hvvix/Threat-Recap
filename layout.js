// The frame around every generated page (profiles, CVEs, reports, digest, API page): the same top bar, menu
// and footer as the home page. The top bar and footer are taken from public/index.html, so there is one copy
// to edit. The menu and the breaking-news bar are drawn by public/nav.js, shell.js and ticker-bar.js.
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const PUB = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
export const FONTS = '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&family=Source+Serif+4:opsz,wght@8..60,600;8..60,700&display=swap">';

// What the pages need to know about this build. writeSite() sets the year of the newest review.
const site = { review: 0, pub: PUB };
export const setLayout = o => Object.assign(site, o);

let parts = null;
function frame() {
  if (parts) return parts;
  const html = readFileSync(path.join(PUB, 'index.html'), 'utf8');
  const top = html.match(/<header class="top">[\s\S]*?<\/header>/)[0]
    .replace(/<div class="search" role="search">([\s\S]*?)<\/div>/, '<form class="search" role="search" action="./" method="get">$1</form>')
    .replace('<input id="q" ', '<input id="q" name="q" ')
    .replace(/\s*<button class="install-btn"[\s\S]*?<\/button>/, '')
    .replace('<button class="clear" id="q-clear"', '<button type="button" class="clear" id="q-clear"');
  const foot = html.match(/<footer>[\s\S]*?<\/footer>/)[0]
    .replace(/\s*<div id="newsletter"[\s\S]*?<\/form>\s*<\/div>/, '')
    .replace(/\s*<div class="lang-foot">[\s\S]*?<\/div>/, '')
    .replace(/<span id="wall-link">[\s\S]*?<\/span>/, '')
    .replace(' · <a href="#" id="about-sources">Sources</a><span id="repo-links"></span>', ' · <a href="./?tab=sources">Sources</a>')
    .replace(/>\s+</g, '> <');
  return (parts = { top: top.replace(/>\s+</g, '><'), foot });
}
// "actors/" → "../actors/", "./?tab=x" → "../?tab=x"; full addresses and #anchors stay.
const rebase = (html, up) => html.replace(/\b(href|src|action)="(?![a-z]+:|#|\/)(?:\.\/)?([^"]*)"/g, (m, a, u) => `${a}="${up}${u || (up ? '' : './')}"`);

// Sections this deployment does not have.
const hidden = () => [...new Set([...(process.env.HIDE_SECTIONS || '').split(','), ...(existsSync(path.join(PUB, 'data', 'radar.json')) ? [] : ['pulse'])])].filter(Boolean).join(' ');

// Plain links for search engines and readers without JavaScript; nav.js replaces them with the full menu.
const PLAIN = [['', 'Latest news'], ['actors/', 'Threat actors'], ['vendors/', 'Vendors'], ['products/', 'Products'], ['groups/', 'Ransomware groups'], ['cve/', 'CVEs'], ['countries/', 'Countries'], ['affected/', 'Am I affected?'], ['timelines/', 'Attack timelines'], ['compare/', 'Compare']];

// "The summary of the year is here": a strip under the top bar on every page, from December 1 to January 31.
// Closing it, or opening the summary, hides it in that browser until the next year (public/nav.js).
export function yearNotice(up = '', now = Date.now()) {
  const m = new Date(now).getUTCMonth(), year = new Date(now).getUTCFullYear() - (m === 0 ? 1 : 0);
  if ((m !== 0 && m !== 11) || site.review < year) return '';
  return `<div class="notice" id="notice" data-year="${year}" data-nosnippet role="region" aria-label="Notice"><p><strong>${year} in cybersecurity</strong> <span>The summary of the year is here: the biggest stories, exploited CVEs, breaches and ransomware.</span> <a href="${up}${year}/">Read the summary</a></p><button type="button" id="notice-x" aria-label="Close" title="Close">✕</button></div>`;
}
export const NOTICE_SEEN = `<script>try{var n=document.getElementById('notice');if(n&&localStorage.getItem('cih.notice')===n.dataset.year)n.remove()}catch(e){}</script>`;

export function page({ title, desc, body, depth = 1, siteUrl = '', pathName = '', up = '../'.repeat(depth), type = 'website', image = '', scripts = [], head = '', cls = '' }) {
  const base = siteUrl.replace(/\/$/, ''), canonical = base ? `${base}/${pathName}` : '';
  const og = image && existsSync(path.join(site.pub, image)) ? image : 'og.png', { top, foot } = frame(), root = up || './';
  const note = site.review && pathName.startsWith(`${site.review}/`) ? '' : yearNotice(up);
  const plain = [...PLAIN, ...(site.review ? [[`${site.review}/`, `${site.review} in review`]] : [])];
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark"><title>${esc(title)} · Threat Recap</title><meta name="description" content="${esc(desc)}">
${canonical ? `<link rel="canonical" href="${esc(canonical)}"><meta property="og:url" content="${esc(canonical)}"><meta property="og:image" content="${esc(base)}/${og}">` : ''}
<meta property="og:title" content="${esc(title)} · Threat Recap"><meta property="og:description" content="${esc(desc)}"><meta property="og:type" content="${type}"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${up}icon.svg" type="image/svg+xml">${FONTS}<link rel="stylesheet" href="${up}style.css">
<script>try{var t=localStorage.getItem('cih.theme');if(t==='light'||t==='dark')document.documentElement.dataset.theme=t}catch(e){}</script>${head}
<script defer src="${up}ticker-bar.js"></script><script defer src="${up}shell.js"></script>${scripts.map(f => `<script type="module" src="${up}${f}"></script>`).join('')}</head>
<body data-up="${esc(root)}" data-path="${esc(pathName)}" data-hide="${hidden()}"${site.review ? ` data-review="${site.review}"` : ''}><a class="skip" href="#main">Skip to content</a>${rebase(top, up)}${note && note + NOTICE_SEEN}
<div class="shell page"><nav class="side" id="tabs" aria-label="Sections">${plain.map(([u, l]) => `<a class="nav-item" href="${esc(up + u || './')}">${esc(l)}</a>`).join('')}</nav><script src="${up}nav.js"></script>
<main id="main"${cls ? ` class="${cls}"` : ''}>${body}</main></div>
${rebase(foot, up).replace(/<div id="gen-status">[^<]*<\/div>/, `<div>Updated ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC</div>`)}</body></html>`;
}
