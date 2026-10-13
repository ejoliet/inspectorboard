---
name: viewer-single-file
description: Constraints and patterns for inspectorboard's single-file HTML viewer — inlining JS/CSS, embedding gzip+base64 report data, airy responsive card layout, severity grouping, filters and search index, slide-over detail panel, URL-hash state, keyboard navigation, localStorage marks with export, escaping, performance budgets, and the synthetic demo dataset. Use when editing src/inspectorboard/viewer/, render.py, or demo.py.
---

# Single-file viewer

## Hard constraints

- One HTML file. `render.py` inlines `app.css` and `app.js` into `index.html` and injects data as
  `<script type="application/octet-stream" id="data">BASE64_GZIP</script>`.
- No external scripts, stylesheets, fonts, images, or `fetch()`. System font stack. Icons as inline SVG.
- Works from `file://` in current Chrome, Firefox, Safari.
- Decode:
  ```js
  const b = Uint8Array.from(atob(el.textContent.trim()), c => c.charCodeAt(0));
  const text = await new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
  const report = JSON.parse(text);
  ```
- Render data with `textContent` / `createElement`. `innerHTML` only for static templates without data. Links: only `http:`/`https:`, `target="_blank" rel="noopener noreferrer"`.
- No business logic: severity order, scripts, reboot flag, mark status, ranking all come from the data (AGENTS invariant 5).

## Layout (airy)

- Sticky top bar: account · region · generated time (relative; absolute on hover), severity chips with counts (toggle), search, toggles (fix available, exploit/KEV, running only, mark), view switch (Severity / AMI groups).
- Strips under the bar, only when non-empty: partial-data banner (amber), unscanned instances, resolved since last run, "fix one package" top 10 (horizontal scroll).
- Groups: header per severity with count; cards in `grid-template-columns: repeat(auto-fill, minmax(320px, 1fr))`, gap 20–24 px, card padding 20 px, radius 12 px, 1 px border, no heavy shadows, generous whitespace.
- Card: name (or id) + muted id; platform · AMI · state; stacked severity bar; badges (KEV, reboot likely, mark status); fix-available %; top 3 CVEs; last scanned age.
- Detail panel: right slide-over 480–640 px on desktop; full-screen sheet below 720 px. Tabs: Instance, CVE. Script block with Copy and Download. Mark buttons. Rescan commands with Copy.
- Below 720 px: one column, filters collapse into a "Filters" sheet.
- Colors as CSS variables on `:root`, dark values under `@media (prefers-color-scheme: dark)`. Severity colors pass WCAG AA in both themes; always show a text label, never color alone.

## Data and performance

- On load build `byInstance` and a search index: per instance one lowercased string of name, id, CVE ids, package names. Filter = loop with `includes` over ≤ 1k strings; no library needed.
- Render groups lazily: first 60 cards per group, rest via IntersectionObserver.
- Panel finding lists > 200 rows: windowed rendering.
- Budgets (10k findings, 500 instances): first cards < 300 ms, filter < 16 ms, HTML < 3 MB. `test_render.py` checks size and absence of external URLs; Emmanuel checks timing in DevTools.

## State

- URL hash holds view state: `#q=openssl&sev=CRITICAL,HIGH&fix=1&kev=1&run=1&view=ami&i=i-0abc&cve=CVE-2026-1234`. Parse on load and `hashchange`; write with `history.replaceState`.
- Marks: `localStorage` key `inspectorboard:<account>:<region>`; merge over embedded `state` by newest timestamp. When local marks are newer, show "N unsaved marks — Export state". Export downloads `inspectorboard-state-<account>-<region>.json` (state.json schema) through a Blob URL.
- Mark status labels (awaiting rescan, verified, still open…) come from the report; a mark set in the browser shows "pending — run inspectorboard to verify".
- No credentials ever exist in the page.

## Keyboard and a11y

- `/` search, `j`/`k` move card focus, `Enter` open, `Esc` close, `?` shortcut sheet, `c` copy script in panel.
- Panel: `role="dialog"`, focus trap, focus returns to the card on close. Cards focusable with key handlers.
- Respect `prefers-reduced-motion`.

## Demo data (`demo.py`)

- Deterministic seed. Families: al2023 60%, al2 20%, ubuntu 15%, windows 5%. Realistic packages (openssl-libs, glibc, kernel, curl, python3, sudo, libxml2), some KEV, some `fixAvailable=NO`, a few unscanned, marks in every lifecycle status, AMI groups.
- `inspectorboard demo --instances 500` reaches ~10k findings for budget checks.

## Review hand-off

The agent does not open browsers. End viewer work with:

```bash
uv run inspectorboard demo --instances 50             # visual review
uv run inspectorboard demo --instances 500 --no-open  # open printed path; DevTools Performance
```

Ask Emmanuel to check: desktop width, ~390 px width (device mode), dark mode, keyboard-only flow.
