# FormForge — BSides Algiers 2026 (work in progress)

**Category:** web (XSS / CSP)
**Given:** `public(5).zip` → handout with `app/server.js`, `app/lib/sanitize.js`, `bot/bot.js`
**Target:** http://136.71.2.216:6011/
**Flag:** not yet recovered

---

## What the app does

* `POST /api/forms` with `markup=` stores `sanitizeForm(markup)` in a Map and
  returns `{id, url:/forms/<id>}`.
* `GET /forms/:id` renders the stored (sanitized) string into a
  `<script type="application/json" id="form-data">` (with `<` replaced by
  `\u003c`) plus `<script src="/static/js/preview.js">`.
* `preview.js` does `tpl.innerHTML = JSON.parse(raw.textContent)` then
  `el.innerHTML = tpl.innerHTML`; a `MutationObserver` sweeps framing tags
  (`iframe,frame,object,embed,frameset,portal`) and strips `svg > script`.
* Posting `/forms/:id/report` queues the id. The bot (`bot/bot.js`) logs in
  with cookie `ff_mod=<MOD_TOKEN>` via WebKit and visits the preview, thus
  acting as the moderator; `/moderator/export` returns the flag only for that
  cookie.
* CSP on the preview page:
  `default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; base-uri 'none'; frame-src 'none'; child-src 'none'`.

Decoys/notes: local `flag.txt` is `flag{local_test_placeholder}` (not the real
flag — must be read from the moderator export). The live static JS files match
the handout byte-for-byte.

## Vulnerability found (sanitize-html 2.17.5 mutation-XSS)

`app/lib/sanitize.js` uses:

```js
const OPTS = {
  allowedTags: ['b','i','em','strong','a','p','br','h1','h2','h3','label','input','form','ul','ol','li','style'],
  allowedAttributes: {},
  allowVulnerableTags: true,
};
```

`style` is a raw-text element. sanitize-html 2.17.5 emits raw-text content
unescaped, and its parser (htmlparser2) does not recognise `</style/>` (solidus
right after the end-tag name) as a close tag. A spec-compliant browser does.
This is the same class as GHSA-jxwj-j7wr-gfrw (which uses `textarea`/`xmp`).
Consequently:

```
input:   <style></style/><img src=x onerror=alert(1)>
sanitized output: <style></style/><img src=x onerror=alert(1)></style>
browser DOM after preview.js: <style></style><img src=x onerror="alert(1)">
```

Verified locally with the exact `sanitizeForm()` and WebKit through the
`template.innerHTML` → `innerHTML` pipeline: the `<img onerror>` / `<script src>`
survive **live** into the preview DOM despite `allowedAttributes: {}`.

## Same-origin script gadgets (CSP `script-src 'self'`)

```
/static/js/telemetry.js?page=...  ->  var __page="${page}";
```
Only `"` is escaped to `\"`, so `page = '\\' + '"' + ';' + JS + '//'` breaks
out and executes arbitrary JS. (widget.js uses JSON.stringify and is safe.)

## Where it stalls

* The mXSS gives a live `<script src="/static/js/telemetry.js?page=...">` or
  `<img onerror=...>` in the preview DOM.
* CSP `script-src 'self'` blocks the inline `onerror` handler.
* Scripts inserted via `innerHTML` (including SVG/MathML `<script href>`) do
  **not** execute in WebKit, even with a same-origin `src`, `async`, `defer`,
  or `type=module`.
* Meta-refresh to same-origin URLs works, but `javascript:`/`data:` URLs are
  blocked by CSP; there is no reflected same-origin page that yields script
  execution.
* No exfiltration hit was observed on an external listener from either live or
  local bot runs with the `script src` payload.

Final code-execution/CSP-bypass step remains open. See `solve_formforge.py`
for the helper that creates and reports a form with the bypass payload.
