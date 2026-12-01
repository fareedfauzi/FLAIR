# FLAIR keyboard map

Verified against the source, not from memory: `electron/menu.js` (native accelerators),
`src/App.jsx` (window key handler), `src/components/MenuBar.jsx` (in-app menu labels)
and `src/app/CaseShell.jsx` (case shell navigation). `tests/flair-phase4-accessibility.test.js`
re-checks every binding listed here against those files, so this document cannot drift
away from the code without failing a test.

`Ctrl` is the Windows/Linux modifier; on macOS the same menu accelerators are `Cmd`
(`CmdOrCtrl` in Electron). Inside FLAIR, `Ctrl` is what the accelerators resolve to on
Windows.

## Files, sessions, export

| Shortcut | Action | Source |
| --- | --- | --- |
| `Ctrl+O` | Open file… | `menu.js` File → Open… |
| `Ctrl+S` | Save session (`.tle`) | `menu.js` File → Save Session… |
| `Ctrl+Shift+O` | Open session (`.tle`) | `menu.js` File → Open Session… |
| `Ctrl+E` | Export filtered view | `menu.js` File → Export Filtered View… |
| `Ctrl+Shift+R` | Generate report (`.html`) | `menu.js` File → Generate Report… |
| `Ctrl+W` | Close tab | `menu.js` File → Close Tab |
| `Ctrl+Shift+Q` | Close all tabs | `menu.js` File → Close All Tabs |

## Search and navigation

| Shortcut | Action | Source |
| --- | --- | --- |
| `Ctrl+F` | Find in the current tab | `menu.js` Edit → Find… |
| `Ctrl+Shift+F` | Find in all tabs | `menu.js` Edit → Find in All Tabs… |
| `F3` / `Shift+F3` | Next / previous search match | `App.jsx` key handler |
| `Ctrl+→` / `Ctrl+←` | Next / previous search match | `App.jsx` key handler |
| `↑` / `↓` | Move the selected row | `App.jsx` key handler |
| `Shift+F10` | Row context menu | `App.jsx` key handler |
| `Escape` | Close the open modal or menu | `App.jsx` key handler |
| `Ctrl+/` or `Ctrl+?` | Keyboard shortcuts (this list, in app) | `menu.js` Help, `App.jsx` |

## View and layout

| Shortcut | Action | Source |
| --- | --- | --- |
| `Ctrl+B` | Toggle bookmarked-only view | `menu.js` View |
| `Ctrl+Shift+C` | Column Manager | `menu.js` View |
| `Ctrl+Shift+L` | Conditional Formatting | `menu.js` View |
| `Ctrl+Alt+F` | Full-width cells | `menu.js` View |
| `Ctrl+Alt+N` | Narrow-width cells | `menu.js` View |
| `Ctrl+R` | Reset column widths | `App.jsx` key handler |
| `Ctrl+Plus` / `Ctrl+-` | Increase / decrease font size | `menu.js` View → Font Size |
| `Ctrl+Shift+I` | Toggle Developer Tools | `menu.js` View (Electron role) |

## Rows, tags and columns

| Shortcut | Action | Source |
| --- | --- | --- |
| `Ctrl+C` | Copy selected rows (or the selected column's values) | `App.jsx` key handler |
| `Ctrl+Shift+1` … `Ctrl+Shift+9` | Apply palette tag 1–9 to the selected row | `App.jsx` key handler |
| `Ctrl+Shift+A` | Select the whole column | `App.jsx` key handler |

## Case shell

| Shortcut | Action | Source |
| --- | --- | --- |
| `Tab` / `Shift+Tab` | Move focus; the first stop is **Skip to content** | `CaseShell.jsx` |
| `Enter` / `Space` | Activate the focused nav tab, facet filter, or logon edge | `CaseShell.jsx`, `InvestigationViews.jsx` |

## Notes and limits

- These are the bindings that exist in the code today. There is no user-editable
  keymap; a binding can only be changed by changing the source.
- Screen-reader behaviour has **not** been tested with a real assistive technology on
  Windows. What exists: labels on every new control, `scope="col"` on data-table
  headers, `aria-current="page"` on the active case-shell tab, `aria-live="polite"`
  status for query progress, a skip link, and focus-visible rings. Treat this as a
  baseline, not a conformance claim.
- The large grid (`VirtualGrid`) virtualises rows and pages from DuckDB; it is keyboard
  scrollable, but column resizing is mouse-only.
