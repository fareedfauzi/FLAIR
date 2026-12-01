/**
 * FLAIR-P4-010 — accessibility and keyboard baseline.
 *
 * There is no DOM test environment in this repo (no jsdom, no testing-library), so
 * these are *source* assertions: they prove the specific affordances still exist in
 * the renderer and that the documented keyboard map still matches the code. They do
 * not prove screen-reader behaviour — docs/KEYBOARD_MAP.md says so explicitly, and
 * claiming otherwise would be the more dangerous mistake.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), "utf8");

const CASE_SHELL = read("src", "app", "CaseShell.jsx");
const INVESTIGATION = read("src", "app", "InvestigationViews.jsx");
const EXPORT_VIEW = read("src", "app", "ExportView.jsx");
const MENU = read("electron", "menu.js");
const APP = read("src", "App.jsx");
const INDEX_HTML = read("index.html");
const KEYBOARD_MAP = read("docs", "KEYBOARD_MAP.md");

test("the case shell opens with a skip link that lives outside the tab order by CSS only", () => {
  assert.match(CASE_SHELL, /href="#flair-main"/, "skip link points at the main region");
  assert.match(CASE_SHELL, /id="flair-main"/, "main region carries the skip target id");
  assert.match(CASE_SHELL, /tabIndex=\{-1\}/, "the target is focusable programmatically");
  assert.match(INDEX_HTML, /\.flair-skip-link:focus\s*\{[^}]*left:\s*14px/, "the skip link becomes visible on focus");
});

test("case-shell navigation exposes the current view to assistive technology", () => {
  assert.match(CASE_SHELL, /aria-current=\{view === id \? "page" : undefined\}/);
  // Every view is a button, not a div with an onClick: keyboard reachable by default.
  assert.match(CASE_SHELL, /\.map\(\(\[id, label\]\) => <button/);
});

test("new Phase 4/5 views label their controls and table headers", () => {
  assert.match(INVESTIGATION, /aria-label="Search canonical events"/);
  assert.match(INVESTIGATION, /aria-label="Filter detections by severity"/);
  assert.match(INVESTIGATION, /aria-label="Filter logon edges by type"/);
  assert.match(INVESTIGATION, /aria-label=\{`Pivot record \$\{row\.record_id\}/);

  const scopeHeaders = (INVESTIGATION.match(/scope="col"/g) || []).length;
  assert.ok(scopeHeaders >= 3, `expected scope="col" on all three data tables, found ${scopeHeaders}`);
  assert.match(INVESTIGATION, /<caption style=/, "event table has a caption explaining the page");
});

test("the logon graph is operable from the keyboard, not only by click", () => {
  assert.match(INVESTIGATION, /onKeyDown=\{\(event\) => \{ if \(event\.key === "Enter" \|\| event\.key === " "\)/);
  assert.match(INVESTIGATION, /tabIndex=\{0\}/);
  assert.match(INVESTIGATION, /aria-pressed=\{selected\?\.auth_edge_id === edge\.auth_edge_id\}/);
});

test("long-running queries announce their state politely", () => {
  assert.match(INVESTIGATION, /aria-live="polite"/);
  assert.match(INVESTIGATION, /Query running/);
});

test("the export view uses real form labels and states what each option writes", () => {
  assert.match(EXPORT_VIEW, /function Field\(\{ label, hint, children \}\)/);
  assert.match(EXPORT_VIEW, /<label style=\{\{ display: "block", marginBottom: 12 \}\}>/, "fields wrap their control in a label");
  assert.match(EXPORT_VIEW, /Include raw parser records/, "the raw-record option is described");
  assert.match(EXPORT_VIEW, /opt-in: large, and may contain unredacted tool text/, "the native-output risk is stated");
  assert.match(EXPORT_VIEW, /role="alert"/, "errors are announced");
});

test("every shortcut documented in the keyboard map exists in the code", () => {
  const documented = [...KEYBOARD_MAP.matchAll(/^\| `([^`]+)` \| /gm)].map((match) => match[1]);
  assert.ok(documented.length >= 20, `expected a substantial map, parsed ${documented.length}`);

  // Electron accelerator spelling → the key handler or menu expression that backs it.
  const byDocumentedLabel = {
    "Ctrl+O": [/CmdOrCtrl\+O/, /e\.key === "o"/],
    "Ctrl+S": [/CmdOrCtrl\+S/, /e\.key === "s"/],
    "Ctrl+Shift+O": [/CmdOrCtrl\+Shift\+O/],
    "Ctrl+E": [/CmdOrCtrl\+E/],
    "Ctrl+Shift+R": [/CmdOrCtrl\+Shift\+R/],
    "Ctrl+W": [/CmdOrCtrl\+W/, /e\.key === "w"/],
    "Ctrl+Shift+Q": [/CmdOrCtrl\+Shift\+Q/],
    "Ctrl+F": [/e\.key === "f" && !e\.shiftKey/],
    "Ctrl+Shift+F": [/e\.shiftKey && e\.key === "f"/],
    "Ctrl+B": [/CmdOrCtrl\+B/, /e\.key === "b"/],
    "Ctrl+Shift+C": [/CmdOrCtrl\+Shift\+C/],
    "Ctrl+Shift+L": [/CmdOrCtrl\+Shift\+L/],
    "Ctrl+Alt+F": [/CmdOrCtrl\+Alt\+F/, /e\.code === "KeyF"/],
    "Ctrl+Alt+N": [/CmdOrCtrl\+Alt\+N/, /e\.code === "KeyN"/],
    "Ctrl+R": [/CmdOrCtrl\+R/, /e\.key === "r"/],
    "Ctrl+Plus": [/CmdOrCtrl\+Plus/],
    "Ctrl+-": [/CmdOrCtrl\+-/],
    "Ctrl+/": [/CmdOrCtrl\+\//, /e\.key === "\?"/],
    "F3": [/e\.key === "F3"/],
    "Shift+F10": [/e\.key === "F10" && e\.shiftKey/],
    "Escape": [/e\.key === "Escape"/],
    "Ctrl+C": [/e\.key === "c"/],
    "Ctrl+Shift+A": [/e\.shiftKey && \(e\.key === "A"/],
    // Electron's toggleDevTools role binds Ctrl+Shift+I itself; the app only names the role.
    "Ctrl+Shift+I": [/role: "toggleDevTools"/],
    "Enter": [/event\.key === "Enter"/],
    "Tab": [/Skip to content/],
  };

  const source = `${MENU}\n${APP}\n${CASE_SHELL}\n${INVESTIGATION}`;
  for (const label of documented) {
    if (label.startsWith("Ctrl+Shift+1")) {
      assert.match(source, /\^\[1-9\]\$/, "palette-tag shortcuts are still handled");
      continue;
    }
    const patterns = byDocumentedLabel[label];
    assert.ok(patterns, `documented shortcut "${label}" has no verification rule — add one or drop the row`);
    assert.ok(patterns.some((pattern) => pattern.test(source)), `documented shortcut "${label}" is not backed by any handler`);
  }
});

test("the keyboard map states that screen-reader testing has not been done", () => {
  assert.match(KEYBOARD_MAP, /not\*\* been tested with a real assistive technology/);
  assert.match(KEYBOARD_MAP, /Treat this as a\s+baseline, not a conformance claim/);
});
