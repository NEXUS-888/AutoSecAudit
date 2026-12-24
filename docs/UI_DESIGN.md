# UI notes

How the website is put together, so new pages match the old ones.

## The idea

**Light shows what is hidden.** The logo is an A with a keyhole, and the tool shows what a page does not. Behind every page runs real traffic from a scan of the practice app, almost invisible until light passes over it:

- one light follows the cursor, two run down the sides while you scroll, and a beam sweeps while a scan runs
- the edge of a card near the cursor catches the light
- the sign-in page looks into the traffic through the keyhole, and the grade in the report has the same shape
- on the landing page the light turns a sign-in form into what an attacker sees

The light goes around text, never through it. Text that is not on a card gets `class="quiet"`.

## Files

| File | Contents |
| :--- | :--- |
| `ui/static/css/app.css` | Colors, type and every shared component. Start here. |
| `ui/static/css/fonts.css` | The two typefaces, embedded, so no page or report contacts another server |
| `ui/static/js/field.js` | The traffic and the light. `window.field.sweep(true)` starts the beam. |
| `ui/static/js/theme.js` | Light and dark theme, saved in the browser as `autosec-theme`, and closing of menus |
| `ui/static/js/scan.js` | Scan form, live progress, cancel |
| `ui/templates/_app.html` | Top bar and page frame. Every page except sign-in extends it. |
| `ui/templates/landing.html` | Public page |
| `ui/static/img/report-*.webp` | Screenshots on the landing page. Take new ones when the report changes. |
| `reports/templates/report.html` | Report page, also saved as a standalone file |

CSS, fonts and scripts are placed inside each page (`inline_static` in `ui/app.py`, `page_assets` in `reports/generator.py`). Chrome sometimes loses connections to this computer while Docker Desktop runs, and a page without its script would not work.

## The report

Three tabs, and a fourth when an earlier report was given: **Overview** (verdict, counts, where to start), **Findings** (list on the left, one finding on the right), **Changes**, **Scanners**. The part after `#` in the address decides what is open, so the back button works and a link to `#finding-3` can be shared. On a narrow screen the list and the finding take turns. On paper every finding is printed.

A finding always has the same order: what it means, proof, how to fix it. Everything else is under Technical details.

## Rules

- **Colors** come from the variables at the top of `app.css`. Never write a hex value in a page.
- **Three text colors:** `--text` for content, `--text-2` for supporting text, `--text-3` for labels.
- **The brightest thing is what you can act on:** the main button, the selected row, the selected option. One main button for each task.
- **Severity colors** only mean severity. Use `<span class="sev sev-high">High</span>`, never color alone. `--critical` and the others are for text, `--fill-critical` and the others for bars and squares.
- **Contrast** is at least 4.5 to 1 in both themes.
- **Type** is Schibsted Grotesk, with Spline Sans Mono for addresses, payloads and code.
- **Extras are folded.** Show what most people need, and put the rest in `<details class="fold">` or `<details class="menu">`.
- **Words** are plain and in sentence case. No emoji, no exclamation marks, and no figure that cannot be traced to a real scan or to `benchmark/RESULTS.md`.
- **Motion** is short and stops when the system asks for reduced motion.
- **Text from a scanned app is hostile.** Insert it with `textContent`, never `innerHTML`.

`tests/test_ui_pages.py` checks most of this. `python audit/ux_check.py` opens every page in Chrome and checks labels, sizes, contrast and the main flows.
