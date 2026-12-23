# UI notes

How the website is put together, so new pages match the old ones.

## Files

| File | Contents |
| :--- | :--- |
| `ui/static/css/app.css` | Colors, type and every shared component. Start here. |
| `ui/static/js/theme.js` | Light and dark theme, saved in the browser as `autosec-theme` |
| `ui/static/js/matrix.js` | The code pattern that lights up around the mouse cursor |
| `ui/static/js/scan.js` | Scan form, live progress, cancel |
| `ui/templates/_app.html` | Top bar and page frame. Signed-in pages extend it. |
| `ui/templates/landing.html` | Public page, with the scan card that tilts towards the cursor |
| `reports/templates/report.html` | Report page, also saved as a standalone file |

CSS and scripts are placed inside each page (`inline_static` in `ui/app.py`, `page_assets` in `reports/generator.py`). Chrome sometimes loses connections to this computer while Docker Desktop runs, and a page without its script would not work.

## Rules

- **Colors** come from the variables at the top of `app.css`. Never write a hex value in a page.
- **Three text colors:** `--text` for content, `--text-2` for supporting text, `--text-3` for labels.
- **One accent**, the indigo of the logo, for the main action, the selection and links.
- **Severity colors** only mean severity. Use `<span class="sev sev-high">High</span>`, never color alone.
- **Contrast** is at least 4.5 to 1 in both themes.
- **Spacing** is in steps of 4px. Controls have a radius of 8px, cards 12px.
- **Type** is Inter, with JetBrains Mono for addresses, payloads and code. Weights 400, 500 and 600.
- **Words** are plain and in sentence case. No emoji, no exclamation marks, and no figure that cannot be traced to a real scan or to `benchmark/RESULTS.md`.
- **Motion** is short and stops when the system asks for reduced motion.
- **Text from a scanned app is hostile.** Insert it with `textContent`, never `innerHTML`.

`tests/test_ui_pages.py` checks most of this. `python audit/ux_check.py` opens every page in Chrome and checks labels, sizes, contrast and the main flows.
