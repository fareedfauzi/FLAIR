"use strict";

/**
 * FLAIR-P5-010 — renderer/IPC hardening that can be verified without launching Electron.
 *
 * Three things are checked:
 *   1. the sender-validation policy itself (pure function, fully unit-tested);
 *   2. that main.js actually routes every handler through it and keeps the renderer
 *      unprivileged (contextIsolation, sandbox, no nodeIntegration, navigation locked);
 *   3. that the shipped CSP is strict and the renderer contains no eval-like sink.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const {
  E_IPC_FOREIGN_WEB_CONTENTS,
  E_IPC_NO_ALLOWLIST,
  E_IPC_NO_SENDER,
  E_IPC_SUBFRAME,
  E_IPC_UNTRUSTED_ORIGIN,
  createIpcSenderGuard,
  isGuardEnabled,
  validateIpcSender,
} = require("../electron/security/ipc-sender-guard");

const ROOT = path.join(__dirname, "..");
const DIST_PREFIX = "file:///opt/flair/dist/";
const DEV_PREFIX = "http://localhost:5173/";

function fakeEvent({ url = `${DIST_PREFIX}index.html`, top = true, senderId = 7 } = {}) {
  return {
    senderFrame: { url, parent: top ? null : { url: "about:blank" } },
    sender: { id: senderId, getURL: () => url },
  };
}

// ── policy ─────────────────────────────────────────────────────────

test("ipc sender: a top frame of the app bundle is accepted", () => {
  const verdict = validateIpcSender({
    frameUrl: `${DIST_PREFIX}index.html`,
    frameIsTopFrame: true,
    senderId: 7,
    mainWebContentsId: 7,
    allowedUrlPrefixes: [DIST_PREFIX],
  });
  assert.equal(verdict.ok, true);
});

test("ipc sender: an empty allow-list fails closed", () => {
  const verdict = validateIpcSender({
    frameUrl: `${DIST_PREFIX}index.html`,
    frameIsTopFrame: true,
    allowedUrlPrefixes: [],
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.code, E_IPC_NO_ALLOWLIST);
});

test("ipc sender: a subframe, a foreign webContents and a missing URL are all refused", () => {
  const base = { frameUrl: `${DIST_PREFIX}index.html`, allowedUrlPrefixes: [DIST_PREFIX] };

  const subframe = validateIpcSender({ ...base, frameIsTopFrame: false });
  assert.equal(subframe.ok, false);
  assert.equal(subframe.code, E_IPC_SUBFRAME);

  const foreign = validateIpcSender({ ...base, frameIsTopFrame: true, senderId: 9, mainWebContentsId: 7 });
  assert.equal(foreign.ok, false);
  assert.equal(foreign.code, E_IPC_FOREIGN_WEB_CONTENTS);

  const noUrl = validateIpcSender({ frameUrl: "", frameIsTopFrame: true, allowedUrlPrefixes: [DIST_PREFIX] });
  assert.equal(noUrl.ok, false);
  assert.equal(noUrl.code, E_IPC_NO_SENDER);
});

test("ipc sender: remote and lookalike origins are refused", () => {
  const allowed = [DIST_PREFIX];
  for (const url of [
    "https://evil.example/index.html",
    "http://localhost:3000/index.html",
    "file:///opt/flair/dist-evil/index.html",
    "file:///etc/passwd",
    "about:blank",
  ]) {
    const verdict = validateIpcSender({ frameUrl: url, frameIsTopFrame: true, allowedUrlPrefixes: allowed });
    assert.equal(verdict.ok, false, `expected ${url} to be refused`);
    assert.equal(verdict.code, E_IPC_UNTRUSTED_ORIGIN, url);
  }
});

test("ipc sender: guard accepts the dev origin only when it is in the allow-list", () => {
  const devOnly = [DEV_PREFIX];
  assert.equal(
    validateIpcSender({ frameUrl: `${DEV_PREFIX}index.html`, frameIsTopFrame: true, allowedUrlPrefixes: devOnly }).ok,
    true,
  );
  assert.equal(
    validateIpcSender({ frameUrl: `${DIST_PREFIX}index.html`, frameIsTopFrame: true, allowedUrlPrefixes: devOnly }).ok,
    false,
  );
});

test("ipc sender: guard falls back to webContents.getURL() and reports rejections", () => {
  const rejections = [];
  const guard = createIpcSenderGuard({
    allowedUrlPrefixes: () => [DIST_PREFIX],
    mainWebContentsId: () => 7,
    onReject: (verdict) => rejections.push(verdict.code),
  });

  // senderFrame unavailable (destroyed): the webContents URL is still authoritative.
  assert.equal(guard.check({ senderFrame: null, sender: { id: 7, getURL: () => `${DIST_PREFIX}index.html` } }).ok, true);

  const denied = guard.check(fakeEvent({ url: "https://evil.example/x", senderId: 7 }));
  assert.equal(denied.ok, false);
  assert.deepEqual(rejections, [E_IPC_UNTRUSTED_ORIGIN]);

  // A throwing logger must not turn a rejection into an acceptance.
  const brittle = createIpcSenderGuard({
    allowedUrlPrefixes: () => [DIST_PREFIX],
    mainWebContentsId: () => 7,
    onReject: () => { throw new Error("log sink offline"); },
  });
  assert.equal(brittle.check(fakeEvent({ url: "https://evil.example/x" })).ok, false);
});

test("ipc sender: FLAIR_IPC_GUARD=0 disables enforcement with an explicit marker", () => {
  assert.equal(isGuardEnabled({}), true);
  assert.equal(isGuardEnabled({ FLAIR_IPC_GUARD: "0" }), false);
  const guard = createIpcSenderGuard({
    allowedUrlPrefixes: () => [],
    enabled: () => false,
  });
  const verdict = guard.check(fakeEvent({ url: "https://evil.example/x" }));
  assert.equal(verdict.ok, true);
  assert.equal(verdict.enforced, false);
});

// ── wiring and renderer posture ────────────────────────────────────

test("main.js routes every handler through the sender guard and keeps the renderer sandboxed", () => {
  const mainJs = fs.readFileSync(path.join(ROOT, "electron", "main.js"), "utf8");

  assert.match(mainJs, /const ipcSenderGuard = createIpcSenderGuard\(/, "guard must be constructed");
  assert.match(
    mainJs,
    /ipcMain\.handle\(channel, async \(event, \.\.\.args\) => \{[^]*?ipcSenderGuard\.check\(event\)[^]*?const result = await handler\(event, \.\.\.args\)/,
    "safeHandle must verify the sender before invoking the handler",
  );
  assert.match(mainJs, /throw new Error\("IPC request rejected"\)/, "rejections must be indistinguishable from handler errors");

  for (const requirement of [
    /contextIsolation:\s*true/,
    /nodeIntegration:\s*false/,
    /sandbox:\s*true/,
    /webSecurity:\s*true/,
    /allowRunningInsecureContent:\s*false/,
    /setWindowOpenHandler\(/,
    /"will-navigate"/,
  ]) {
    assert.match(mainJs, requirement, `main.js lost a renderer hardening control: ${requirement}`);
  }
});

test("the shipped CSP is strict: no unsafe-eval, no wildcard sources, object-src none", () => {
  const viteConfig = fs.readFileSync(path.join(ROOT, "vite.config.js"), "utf8");
  assert.match(viteConfig, /Content-Security-Policy/, "the build must inject a CSP meta tag");

  const match = viteConfig.match(/content:\s*\[([\s\S]*?)\]\.join\("; "\)/);
  assert.ok(match, "CSP directive list not found in vite.config.js");
  const directives = [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  const policy = directives.join("; ");

  assert.ok(directives.some((d) => d.startsWith("default-src")), "default-src must be set");
  assert.ok(directives.some((d) => d === "script-src 'self'"), "script-src must be exactly 'self'");
  assert.ok(directives.some((d) => d === "object-src 'none'"), "object-src must be none");
  assert.ok(directives.some((d) => d.startsWith("base-uri")), "base-uri must be constrained");

  assert.equal(/unsafe-eval/.test(policy), false, "unsafe-eval must never be allowed");
  assert.equal(/script-src[^;]*unsafe-inline/.test(policy), false, "inline script must not be allowed");
  assert.equal(/(^|;|\s)\*(\s|;|$)/.test(policy), false, "no bare wildcard source");
  assert.equal(/https?:\/\//.test(policy), false, "no remote source in the CSP");
});

test("the renderer contains no eval-like sink", () => {
  const offenders = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(js|jsx|mjs)$/.test(entry.name)) {
        const text = fs.readFileSync(full, "utf8");
        if (/\beval\s*\(|new\s+Function\s*\(/.test(text)) offenders.push(path.relative(ROOT, full));
      }
    }
  };
  walk(path.join(ROOT, "src"));
  assert.deepEqual(offenders, [], `eval-like sinks found in the renderer: ${offenders.join(", ")}`);
});
