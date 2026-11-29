# Interface translations

The interface is written in English in `public/app.js` and `public/index.html`. Translations live in
`public/i18n/<code>.json` (ar, de, es, fr, pt, ru, zh) as `{ "English text": "translation" }`, with
`{0}`, `{1}` for parts that change ("{0} stories"). The app swaps text on screen as it appears; headlines,
summaries, names and indicators are never translated by these files.

These files are the source of those dictionaries:

- `keys-clean.json`: the English strings, by index (from `extract.cjs`).
- `tr-*.json`: translations by index: `{ "<index>": [ar, de, es, fr, pt, ru, zh] }`.
- `extra-*.json`: translations by English text, for strings found on screen but not in the index.

## Adding or changing text

1. Add the English string and its 7 translations to an `extra-*.json` file (order: ar, de, es, fr, pt, ru, zh).
2. Run `node i18n-src/merge.cjs public/i18n` and commit the changed `public/i18n/*.json`.

Missing translations fall back to English, so nothing breaks while a string is untranslated.

To find untranslated text, open the site with `?i18n-audit` in a non-English language: the page then keeps a
list of English text it could not translate in `<script id="i18n-miss">` (visible in the browser's dev tools).

`extract.cjs` re-reads every string from the code (needs `npm i --no-save acorn acorn-walk`); after it runs,
indexes can shift, so prefer `extra-*.json` for small additions.
