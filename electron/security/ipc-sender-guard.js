"use strict";

/**
 * IPC sender validation (FLAIR-P5-010).
 *
 * `contextIsolation`, `sandbox` and the navigation handlers already stop the renderer
 * from loading remote content. This closes the remaining gap: an IPC message should
 * only be accepted from the top frame of the app window, and only from a page that is
 * part of FLAIR. Without it, any frame that somehow loads inside the app window — a
 * `srcDoc` iframe, a renderer compromise that calls the preload bridge from a subframe
 * — speaks with the same privilege as the app.
 *
 * The policy is a pure function over a plain descriptor so it is testable without a
 * running Electron instance.
 */

const IPC_GUARD_ENV = "FLAIR_IPC_GUARD";

const E_IPC_NO_SENDER = "E_IPC_NO_SENDER";
const E_IPC_FOREIGN_WEB_CONTENTS = "E_IPC_FOREIGN_WEB_CONTENTS";
const E_IPC_SUBFRAME = "E_IPC_SUBFRAME";
const E_IPC_NO_ALLOWLIST = "E_IPC_NO_ALLOWLIST";
const E_IPC_UNTRUSTED_ORIGIN = "E_IPC_UNTRUSTED_ORIGIN";

class IpcSenderError extends Error {
  constructor(message, code, details = {}) {
    super(message);
    this.name = "IpcSenderError";
    this.code = code;
    this.details = details;
  }
}

function isGuardEnabled(env = process.env) {
  return String(env[IPC_GUARD_ENV] ?? "1") !== "0";
}

/** Normalize a frame URL for prefix comparison; returns "" when unavailable. */
function frameUrlOf(frame) {
  if (!frame) return "";
  let url = "";
  try {
    url = typeof frame.url === "string" ? frame.url : "";
  } catch {
    url = "";
  }
  return String(url || "").trim();
}

/**
 * Decide whether one IPC call may proceed.
 *
 * Descriptor shape (all optional except a URL of some kind):
 *   { frameUrl, frameIsTopFrame, senderId, mainWebContentsId, allowedUrlPrefixes }
 *
 * Fails closed: a missing allow-list, a missing URL, or a URL that matches nothing is
 * a rejection, because "we could not tell" must never mean "allowed".
 */
function validateIpcSender(descriptor = {}) {
  const {
    frameUrl,
    frameIsTopFrame,
    senderId,
    mainWebContentsId,
    allowedUrlPrefixes,
  } = descriptor;

  const prefixes = Array.isArray(allowedUrlPrefixes)
    ? allowedUrlPrefixes.filter((prefix) => typeof prefix === "string" && prefix.length > 0)
    : [];
  if (prefixes.length === 0) {
    return { ok: false, code: E_IPC_NO_ALLOWLIST, reason: "No trusted renderer origin is configured" };
  }

  const url = String(frameUrl || "").trim();
  if (!url) {
    return { ok: false, code: E_IPC_NO_SENDER, reason: "IPC sender frame had no URL" };
  }

  if (frameIsTopFrame === false) {
    return { ok: false, code: E_IPC_SUBFRAME, reason: `IPC came from a subframe: ${url}` };
  }

  if (Number.isInteger(senderId) && Number.isInteger(mainWebContentsId) && senderId !== mainWebContentsId) {
    return {
      ok: false,
      code: E_IPC_FOREIGN_WEB_CONTENTS,
      reason: `IPC came from webContents ${senderId}, not the app window (${mainWebContentsId})`,
    };
  }

  // `about:blank` is what a not-yet-navigated frame reports; it is not the app.
  const trusted = prefixes.some((prefix) => url.startsWith(prefix));
  if (!trusted) {
    return { ok: false, code: E_IPC_UNTRUSTED_ORIGIN, reason: `IPC came from an untrusted origin: ${url}` };
  }

  return { ok: true, code: null, reason: null, url };
}

/**
 * Bind the policy to a live Electron event.
 *
 * `allowedUrlPrefixes` and `mainWebContentsId` are functions so the guard can be
 * created before the window exists and still see the current values per call.
 */
function createIpcSenderGuard(options = {}) {
  const {
    allowedUrlPrefixes = () => [],
    mainWebContentsId = () => null,
    enabled = () => isGuardEnabled(),
    onReject = () => {},
  } = options;

  function describe(event) {
    const frame = event?.senderFrame || null;
    let frameUrl = frameUrlOf(frame);
    if (!frameUrl) {
      try {
        frameUrl = event?.sender?.getURL?.() || "";
      } catch {
        frameUrl = "";
      }
    }
    // `parent === null` is the top frame; Electron returns undefined for a destroyed
    // frame, which we treat as "not known to be top" and therefore untrusted.
    let frameIsTopFrame;
    if (frame && typeof frame === "object") frameIsTopFrame = frame.parent === null;
    let senderId = null;
    try {
      senderId = event?.sender?.id ?? null;
    } catch {
      senderId = null;
    }
    return { frameUrl, frameIsTopFrame, senderId };
  }

  function check(event) {
    if (!enabled()) return { ok: true, code: null, reason: null, url: null, enforced: false };
    let prefixes = [];
    try {
      prefixes = allowedUrlPrefixes() || [];
    } catch {
      prefixes = [];
    }
    let mainId = null;
    try {
      mainId = mainWebContentsId();
    } catch {
      mainId = null;
    }
    const verdict = validateIpcSender({ ...describe(event), mainWebContentsId: mainId, allowedUrlPrefixes: prefixes });
    if (!verdict.ok) {
      try {
        onReject({ ...verdict, mainWebContentsId: mainId });
      } catch { /* logging must never change the verdict */ }
    }
    return verdict;
  }

  return { check, describe };
}

module.exports = {
  IPC_GUARD_ENV,
  IpcSenderError,
  E_IPC_NO_SENDER,
  E_IPC_FOREIGN_WEB_CONTENTS,
  E_IPC_SUBFRAME,
  E_IPC_NO_ALLOWLIST,
  E_IPC_UNTRUSTED_ORIGIN,
  createIpcSenderGuard,
  frameUrlOf,
  isGuardEnabled,
  validateIpcSender,
};
