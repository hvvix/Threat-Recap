// Extracts interface strings from app.js and index.html, the way they appear as text nodes at runtime:
// template literals are split on HTML tags; ${…} inside a text run becomes {0}, {1}… (a pattern).
// Also title / placeholder / aria-label attribute values. Output: JSON array of unique keys.
const fs = require('fs');
const acorn = require('acorn');
const walk = require('acorn-walk');
const [appFile, htmlFile, outFile] = process.argv.slice(2);
const src = fs.readFileSync(appFile, 'utf8');
const ast = acorn.parse(src, { ecmaVersion: 'latest', sourceType: 'script' });
const keys = new Map();   // key -> count
const MARK = '\u0000';
const add = k => { k = k.replace(/\s+/g, ' ').trim(); if (ok(k)) keys.set(k, (keys.get(k) || 0) + 1); };
// Placeholders get renumbered per key after trimming.
const norm = k => { let i = 0; return k.replace(/\u0000/g, () => `{${i++}}`); };
function ok(k) {
  const plain = k.replace(/\{\d+\}/g, '').trim();
  if (!/[A-Za-z]{2}/.test(plain)) return false;                       // needs real words
  if (/^\{\d+\}$/.test(k)) return false;
  if (/[<>]|=>|\$\{|^[.#][\w-]|^[\w-]+:[\w-]|;\s*$|^\w+\(|^[a-z][\w-]*$|^[a-z]+[A-Z]\w*$|^https?:|^\/|\.(js|json|css|html|png|svg|xml)\b|^[\w.-]+\.(com|org|net|io)\b/.test(plain)) return false;
  if (/^(var|function|return|const|let|if|true|false|null|undefined)\b/.test(plain)) return false;
  if (/^[A-Z0-9_]{2,}$/.test(plain)) return false;                     // CONSTANTS, codes
  if (/^[a-z-]+( [a-z-]+)*$/.test(plain) && !plain.includes(' ')) return false;  // css class-ish single token
  return true;
}
function harvestHtml(text) {
  // attributes first
  for (const m of text.matchAll(/\b(?:title|placeholder|aria-label|alt)="([^"]*)"/g)) for (const part of m[1].split(MARK.repeat(0) || /(?!)/)) add(norm(part));
  // then text between tags
  const stripped = text.replace(/<[^>]*>/g, '\u0001');
  for (const run of stripped.split('\u0001')) {
    // a run that is only placeholders/punctuation is skipped by ok()
    const t = run.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&mdash;/g, '—').replace(/&middot;/g, '·');
    // drop leading/trailing separators like "·" so "· mark as seen" and "mark as seen" match the runtime trim
    add(norm(t.replace(/^[\s·|•,;:–—-]+/, (m) => m.includes('·') ? '' : m).replace(/[\s·|•–—-]+$/, '')));
    add(norm(t));
  }
}
walk.full(ast, node => {
  if (node.type === 'TemplateLiteral') {
    const text = node.quasis.map((q, i) => (q.value.cooked ?? q.value.raw) + (i < node.expressions.length ? MARK : '')).join('');
    harvestHtml(text);
  } else if (node.type === 'Literal' && typeof node.value === 'string') {
    const v = node.value;
    if (/<[a-z][^>]*>/i.test(v)) harvestHtml(v);
    else if (/[A-Za-z]/.test(v) && (/ /.test(v.trim()) || /^[A-Z][a-z]/.test(v))) add(v);
  }
});
// index.html
const html = fs.readFileSync(htmlFile, 'utf8').replace(/<script[\s\S]*?<\/script>/gi, '').replace(/<style[\s\S]*?<\/style>/gi, '').replace(/<head>[\s\S]*?<\/head>/i, '');
harvestHtml(html);
// The runtime trims text nodes; also store the bare form of keys wrapped in punctuation like "(optional)".
const out = [...keys.keys()].filter(k => k.length <= 400).sort((a, b) => a.localeCompare(b));
fs.writeFileSync(outFile, JSON.stringify(out, null, 1));
console.log(`keys: ${out.length} (patterns: ${out.filter(k => /\{\d+\}/.test(k)).length})`);
