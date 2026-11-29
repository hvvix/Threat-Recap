// Builds public/i18n/<lang>.json from keys-clean.json (English, by index) and tr-*.json batches
// ({ "<index>": [ar, de, es, fr, pt, ru, zh] }) plus extra-*.json ({ "<English>": [ar, de, …] }) for
// fragments found by the audit. Keys that start or end with an icon placeholder ("{0} Follow")
// also get a bare variant ("Follow"), because the icon is an element and the text node is separate.
const fs = require('fs');
const path = require('path');
const [outDir] = process.argv.slice(2);
const LANGS = ['ar', 'de', 'es', 'fr', 'pt', 'ru', 'zh'];
const keys = require('./keys-clean.json');
const dicts = Object.fromEntries(LANGS.map(l => [l, {}]));
let n = 0, problems = [];
const put = (en, vals, where) => {
  if (!Array.isArray(vals) || vals.length !== LANGS.length) { problems.push(`${where}: expected ${LANGS.length} values`); return; }
  const ph = s => (s.match(/\{\d+\}/g) || []).sort().join();
  LANGS.forEach((l, i) => {
    const v = vals[i];
    if (typeof v !== 'string' || !v) return;
    // every placeholder in the translation must exist in the English key
    const bad = (v.match(/\{\d+\}/g) || []).filter(p => !en.includes(p));
    if (bad.length) { problems.push(`${where} ${l}: unknown placeholder ${bad.join()}`); return; }
    dicts[l][en] = v;
    // icon-prefixed / suffixed keys: add the bare form
    const m = en.match(/^\{0\} (.+)$/); if (m && !/\{\d+\}/.test(m[1]) && /^\{0\}\s*/.test(v)) dicts[l][m[1]] ??= v.replace(/^\{0\}\s*/, '');
    if (m && !/\{\d+\}/.test(m[1]) && /\s*\{0\}$/.test(v)) dicts[l][m[1]] ??= v.replace(/\s*\{0\}$/, '');
  });
  n++;
};
for (const f of fs.readdirSync(__dirname).filter(f => /^tr-.*\.json$/.test(f)).sort()) {
  const batch = JSON.parse(fs.readFileSync(path.join(__dirname, f), 'utf8'));
  for (const [i, vals] of Object.entries(batch)) { if (keys[+i] == null) { problems.push(`${f}#${i}: no such key`); continue; } put(keys[+i], vals, `${f}#${i}`); }
}
for (const f of fs.readdirSync(__dirname).filter(f => /^extra-.*\.json$/.test(f)).sort()) {
  const batch = JSON.parse(fs.readFileSync(path.join(__dirname, f), 'utf8'));
  for (const [en, vals] of Object.entries(batch)) put(en, vals, `${f}:${en.slice(0, 30)}`);
}
fs.mkdirSync(outDir, { recursive: true });
for (const l of LANGS) {
  const sorted = Object.fromEntries(Object.entries(dicts[l]).sort(([a], [b]) => a.localeCompare(b)));
  fs.writeFileSync(path.join(outDir, `${l}.json`), JSON.stringify(sorted));
}
console.log(`translated keys: ${n} of ${keys.length}; per language: ${LANGS.map(l => `${l} ${Object.keys(dicts[l]).length}`).join(', ')}`);
if (problems.length) { console.log('PROBLEMS:\n' + problems.join('\n')); process.exitCode = 1; }
