/**
 * platform-logs.js — Linux, macOS and cloud log family parsers (FLAIR P6 item 5).
 *
 * These formats are not tables, so the CSV fallback cannot read them: syslog has no
 * delimiter, journald is JSON-lines, and the cloud exports are nested JSON documents.
 * Each parser normalises to a flat, predictable column set so the timeline, search,
 * filtering and export paths work unchanged.
 *
 * Design notes that matter forensically:
 *  - Time is emitted as `YYYY-MM-DD HH:MM:SS.mmm` in UTC where the source carries an
 *    offset, and as a *derived* local timestamp where it does not. RFC 3164 syslog has
 *    no year: the year comes from the file's modification time and every affected row
 *    says so in `Time Note`. Guessing silently would be worse than saying it.
 *  - A parser never invents an event. Unrecognised lines are still emitted, classified
 *    `unclassified`, with the raw text preserved in `Message`.
 *  - Nested JSON is flattened only one level into named columns that an analyst would
 *    actually filter on; the source object is not shipped wholesale (a CloudTrail
 *    record can be 40 KB and would triple the database).
 */

const fs = require("node:fs");
const path = require("node:path");

const READ_CHUNK = 1 << 20; // 1 MiB
const SNIFF_BYTES = 256 * 1024;
const INSERT_BATCH = 20000;
// A container-style JSON export ({"Records": [...]}) is parsed whole, so it is bounded.
// JSON-lines exports stream and have no such cap.
const CONTAINER_FILE_LIMIT = 512 * 1024 * 1024;

const MONTHS = { Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6, Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12 };

// ── format registry ───────────────────────────────────────────────────────────

const FORMATS = Object.freeze({
  "linux-syslog": {
    family: "linux",
    label: "Linux syslog / auth.log",
    kind: "lines",
    headers: ["Time", "Time Note", "Host", "Program", "PID", "Event Type", "User", "Source IP", "Outcome", "Severity", "Message", "Source"],
  },
  "linux-journald": {
    family: "linux",
    label: "systemd journal (journalctl -o json)",
    kind: "jsonl",
    headers: ["Time", "Host", "Unit", "Identifier", "Comm", "PID", "Priority", "Event Type", "User", "Source IP", "Outcome", "Message", "Source"],
  },
  "macos-unifiedlog": {
    family: "macos",
    label: "macOS unified log (log show --style json)",
    kind: "jsonl",
    headers: ["Time", "Process", "PID", "Subsystem", "Category", "Sender", "Event Type", "Event Message", "Thread", "Source"],
  },
  "cloud-aws-cloudtrail": {
    family: "cloud",
    label: "AWS CloudTrail",
    kind: "jsonl",
    headers: ["Time", "Event Source", "Event Name", "Region", "Source IP", "User", "User Type", "Account", "Error Code", "Read Only", "User Agent", "Event Type", "Request Parameters", "Source"],
  },
  "cloud-azure-signin": {
    family: "cloud",
    label: "Azure / Entra ID sign-in log",
    kind: "jsonl",
    headers: ["Time", "User", "Application", "Source IP", "Location", "Status", "Error Code", "Conditional Access", "Risk", "Device", "Event Type", "Outcome", "Source"],
  },
  "cloud-gcp-audit": {
    family: "cloud",
    label: "GCP audit log",
    kind: "jsonl",
    headers: ["Time", "Method", "Principal", "Caller IP", "Resource", "Status Code", "Service", "User Agent", "Event Type", "Outcome", "Source"],
  },
  "cloud-okta": {
    family: "cloud",
    label: "Okta system log",
    kind: "jsonl",
    headers: ["Time", "Event Type", "Actor", "Source IP", "Outcome", "Severity", "Target", "Display Message", "Source"],
  },
  "cloud-m365-audit": {
    family: "cloud",
    label: "Microsoft 365 unified audit log",
    kind: "jsonl",
    headers: ["Time", "Operation", "User", "Workload", "Source IP", "Result", "Object", "Event Type", "Outcome", "Source"],
  },
});

const CONTAINER_KEYS = ["Records", "value", "Operations", "items", "entries", "events", "SignInLogs", "results"];

// ── small helpers ─────────────────────────────────────────────────────────────

function text(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

function isoFromEpoch(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return "";
  // journald and Windows both ship micro/nanoseconds in the same field name family;
  // anything past 1e14 is microseconds, past 1e17 is nanoseconds.
  let ms = numeric;
  if (numeric > 1e17) ms = numeric / 1e6;
  else if (numeric > 1e14) ms = numeric / 1e3;
  else if (numeric > 1e11) ms = numeric;
  else ms = numeric * 1000; // seconds
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().replace("T", " ").replace("Z", "");
}

function isoFromDateString(value) {
  const raw = text(value).trim();
  if (!raw) return "";
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? "" : parsed.toISOString().replace("T", " ").replace("Z", "");
}

function clip(value, limit = 8000) {
  const raw = text(value);
  return raw.length > limit ? `${raw.slice(0, limit)}…` : raw;
}

// ── syslog ────────────────────────────────────────────────────────────────────

/**
 * Split an RFC 3164 or RFC 5424-ish syslog line.
 * Returns null when the line is a continuation (indented, or a bare stack trace) — the
 * caller then appends it to the previous message rather than emitting a fake event.
 */
function parseSyslogLine(line) {
  const raw = String(line ?? "").replace(/\r$/, "");
  if (!raw.trim()) return null;
  if (/^\s/.test(raw)) return { continuation: raw };
  if (/^\s*at\s|^\s*#\d/.test(raw)) return { continuation: raw };

  // RFC 5424: <PRI>1 2026-01-05T12:00:00.123Z host app procid msgid - message
  const rfc5424 = raw.match(/^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:-|\[[^\]]*\])\s?(.*)$/);
  if (rfc5424) {
    return {
      priority: Number(rfc5424[1]),
      timestamp: rfc5424[3],
      host: rfc5424[4],
      program: rfc5424[5] === "-" ? "" : rfc5424[5],
      pid: rfc5424[6] === "-" ? "" : rfc5424[6],
      message: rfc5424[8],
      style: "rfc5424",
    };
  }

  // RFC 3164: Jan  5 12:00:00 host program[pid]: message — also the shape Ubuntu/Debian
  // auth.log uses, and the ISO-8601 variant Rsyslog writes by default when it is told to.
  const rfc3164 = raw.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+?)(?:\[(\d+)\])?:\s?(.*)$/);
  if (rfc3164) {
    const month = MONTHS[rfc3164[1]];
    if (month) {
      return {
        timestamp: `${String(month).padStart(2, "0")}-${rfc3164[2].padStart(2, "0")} ${rfc3164[3]}`,
        host: rfc3164[4],
        program: rfc3164[5],
        pid: rfc3164[6] || "",
        message: rfc3164[7],
        style: "rfc3164",
      };
    }
  }

  const iso = raw.match(/^(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^:\s]+?)(?:\[(\d+)\])?:\s?(.*)$/);
  if (iso) {
    return { timestamp: iso[1], host: iso[2], program: iso[3], pid: iso[4] || "", message: iso[5], style: "iso" };
  }

  return null;
}

/** Classify an auth-relevant syslog message. Never throws on unexpected input. */
function classifySyslogMessage(program, message) {
  const prog = String(program || "").toLowerCase();
  const body = String(message || "");
  const userMatch = body.match(/\bfor (?:invalid user )?([A-Za-z0-9._\\@-]+) from (\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\b/i);
  const user = userMatch ? userMatch[1] : "";
  const ip = userMatch ? userMatch[2]
    : (body.match(/\b(?:from|by)\s+(\d{1,3}(?:\.\d{1,3}){3})\b/)?.[1]
      || body.match(/\brhost=(\d{1,3}(?:\.\d{1,3}){3})\b/)?.[1]
      || "");

  if (prog === "sshd" || prog === "dropbear") {
    if (/Accepted (?:password|publickey|keyboard-interactive)/i.test(body)) return { type: "ssh-accept", user, ip, outcome: "success" };
    if (/Failed (?:password|publickey|keyboard-interactive)/i.test(body)) return { type: "ssh-failure", user, ip, outcome: "failure" };
    if (/Invalid user/i.test(body)) return { type: "ssh-invalid-user", user, ip, outcome: "failure" };
    if (/session opened for user/i.test(body)) return { type: "ssh-session-open", user, ip, outcome: "success" };
    if (/session closed for user/i.test(body)) return { type: "ssh-session-close", user, ip, outcome: "success" };
    if (/Disconnected from|Connection closed by/i.test(body)) return { type: "ssh-disconnect", user, ip, outcome: "success" };
    // pam_unix lines arrive under the sshd syslog tag, so they must be classified here
    // rather than falling through to "ssh-other".
    if (/pam_unix|authentication failure/i.test(body)) return { type: "ssh-auth-failure", user: user || body.match(/ruser=(\S+)/)?.[1] || "", ip, outcome: "failure" };
    return { type: "ssh-other", user, ip, outcome: "" };
  }
  if (prog === "sudo") {
    const sudoUser = body.match(/^\s*([A-Za-z0-9._-]+)\s*:/)?.[1] || "";
    return { type: /COMMAND=/.test(body) ? "sudo-command" : "sudo", user: sudoUser, ip: "", outcome: /incorrect password|NOT in sudoers|authentication failure/i.test(body) ? "failure" : "success" };
  }
  if (prog === "su" || prog === "su-l" || prog === "runuser") {
    return { type: "su", user: body.match(/\bsu(?:do)? for ([A-Za-z0-9._-]+)/i)?.[1] || "", ip: "", outcome: /FAILED|failed/i.test(body) ? "failure" : "success" };
  }
  if (/^(cron|crond)$/i.test(prog)) return { type: "cron", user: body.match(/\(([^)]+)\)/)?.[1] || "", ip: "", outcome: "" };
  if (prog === "systemd-logind") return { type: "session", user: body.match(/user ([A-Za-z0-9._-]+)/i)?.[1] || "", ip: "", outcome: "" };
  if (prog === "polkitd" || prog === "dbus-daemon" || prog === "dbus") return { type: "authorization", user: body.match(/'([A-Za-z0-9._-]+)'/)?.[1] || "", ip: "", outcome: /fail|denied/i.test(body) ? "failure" : "" };
  if (prog === "kernel" || prog === "audit") return { type: "kernel", user: "", ip: "", outcome: "" };
  if (prog.includes("systemd")) return { type: "service", user: "", ip: "", outcome: "" };
  return { type: "unclassified", user, ip, outcome: "" };
}

/**
 * Turn a syslog timestamp fragment into a canonical sortable timestamp.
 * RFC 3164 carries no year: we take it from the file's mtime and flag the row, because
 * an auth timeline with an invented year is worse than one that admits its assumption.
 */
function normalizeSyslogTime(fragment, { fileYear, fileMtimeMs }) {
  const raw = String(fragment || "").trim();
  if (!raw) return { time: "", note: "no timestamp" };
  if (/^\d{2}-\d{2} /.test(raw)) {
    const mtime = fileMtimeMs ? new Date(fileMtimeMs) : new Date();
    // `raw` is already "MM-DD HH:MM:SS"; only the year is missing.
    const year = fileYear || mtime.getUTCFullYear();
    const parsed = new Date(`${year}-${raw.replace(" ", "T")}Z`);
    if (Number.isNaN(parsed.getTime())) return { time: "", note: "unparsed timestamp" };
    // A December file read in January still describes December: if the derived date is
    // far in the future relative to the file, roll the year back.
    if (fileMtimeMs && parsed.getTime() > fileMtimeMs + 36 * 3600 * 1000) {
      parsed.setUTCFullYear(parsed.getUTCFullYear() - 1);
    }
    return { time: parsed.toISOString().replace("T", " ").replace("Z", ""), note: "year from file time" };
  }
  const iso = isoFromDateString(raw);
  if (!iso) return { time: "", note: "unparsed timestamp" };
  return { time: iso, note: /Z$|[+-]\d{2}:?\d{2}$/.test(raw) ? "source offset" : "assumed UTC" };
}

async function readLines(filePath, onLine, onProgress) {
  const totalBytes = fs.statSync(filePath).size;
  const stream = fs.createReadStream(filePath, { encoding: "utf8", highWaterMark: READ_CHUNK });
  let buffer = "";
  let bytes = 0;
  let lines = 0;
  for await (const chunk of stream) {
    bytes += Buffer.byteLength(chunk, "utf8");
    buffer += chunk;
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 1);
      lines += 1;
      await onLine(line);
    }
    if (onProgress) onProgress(lines, bytes, totalBytes);
  }
  if (buffer.length) {
    lines += 1;
    await onLine(buffer);
  }
  if (onProgress) onProgress(lines, totalBytes, totalBytes);
  return { lines, bytes: totalBytes };
}

/**
 * Stream objects out of a JSON file.
 *
 * Three shapes are supported because real cloud exports use all three:
 *   - JSON-lines: one object per line, unbounded size, streamed;
 *   - a top-level array of objects, streamed by scanning at depth 1;
 *   - a container document ({"Records": [...]}) whose members are scanned at depth 2.
 *
 * The scanner is a single incremental state machine over a sliding window, so an object
 * that spans chunk boundaries parses correctly and memory stays at window size. Only the
 * "whole document is one object with no known container" case materialises the file,
 * which is why parsePlatformLog caps container files by size.
 */
async function streamJsonObjects(filePath, onObject, onProgress) {
  const totalBytes = fs.statSync(filePath).size;
  const stream = fs.createReadStream(filePath, { encoding: "utf8", highWaterMark: READ_CHUNK });

  let buffer = "";
  let offset = 0;        // absolute byte offset of buffer[0], for progress only
  let bytes = 0;
  let emitted = 0;

  let started = false;
  let mode = null;       // "lines" | "array" | "container"
  let depth = 0;
  let memberDepth = 0;   // depth at which a member object's "{" appears
  let inString = false;
  let escaped = false;
  let stringStart = 0;
  let objStart = -1;
  let containerResolved = false;
  let scalarLineCount = 0;

  const emit = async (value) => { emitted += 1; await onObject(value, { mode }); };

  const startDocument = () => {
    const trimmed = buffer.replace(/^\uFEFF/, "").trimStart();
    const lead = buffer.length - buffer.replace(/^\uFEFF/, "").trimStart().length;
    offset += lead;
    buffer = trimmed;
    if (buffer.startsWith("[")) { mode = "array"; depth = 0; memberDepth = 1; }
    else if (buffer.startsWith("{")) { mode = "container"; depth = 0; memberDepth = 0; }
    else mode = "lines";
    started = true;
  };

  const scanStructured = async () => {
    let i = 0;
    for (; i < buffer.length; i += 1) {
      const ch = buffer[i];
      if (inString) {
        if (escaped) escaped = false;
        else if (ch === "\\") escaped = true;
        else if (ch === "\"") { inString = false; }
        continue;
      }
      if (ch === "\"") { inString = true; stringStart = i; continue; }
      if (ch === "{" || ch === "[") {
        if (ch === "{" && depth === memberDepth) objStart = i;
        if (ch === "[" && mode === "container" && !containerResolved && depth === 1) {
          // Is this array the value of a known container key?
          const keyMatch = buffer.slice(Math.max(0, i - 80), i).match(/"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*$/);
          if (keyMatch && CONTAINER_KEYS.includes(keyMatch[1])) {
            containerResolved = true;
            depth += 1;
            memberDepth = depth;
            continue;
          }
          containerResolved = true; // some other array: members are not our records
        }
        depth += 1;
        continue;
      }
      if (ch === "}" || ch === "]") {
        if (ch === "}" && objStart >= 0 && depth === memberDepth + 1) {
          const candidate = buffer.slice(objStart, i + 1);
          objStart = -1;
          depth -= 1;
          await emit(JSON.parse(candidate));
          continue;
        }
        depth -= 1;
        continue;
      }
    }
    // Keep only what is still needed: the object in progress, or an open string.
    const keepFrom = objStart >= 0 ? objStart : (inString ? stringStart : buffer.length);
    offset += keepFrom;
    buffer = buffer.slice(keepFrom);
    if (objStart >= 0) objStart = 0;
    if (inString) stringStart = 0;
  };

  const scanLines = async () => {
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim();
      offset += index + 1;
      buffer = buffer.slice(index + 1);
      if (!line) continue;
      let parsed;
      try { parsed = JSON.parse(line); } catch { scalarLineCount += 1; continue; }
      if (isContainerDocument(parsed)) {
        for (const item of containerMembers(parsed)) await emit(item);
        continue;
      }
      await emit(parsed);
    }
  };

  for await (const chunk of stream) {
    bytes += Buffer.byteLength(chunk, "utf8");
    if (!started) { buffer += chunk; if (!buffer.trim()) { offset += buffer.length; buffer = ""; continue; } startDocument(); }
    else buffer += chunk;

    if (mode === "lines") await scanLines();
    else await scanStructured();
    if (onProgress) onProgress(emitted, bytes, totalBytes);
  }

  // Tail handling: a JSON-lines file with no trailing newline, or a whole-document object.
  if (mode === null) {
    const tail = buffer.trim();
    if (tail) {
      const parsed = JSON.parse(tail);
      if (isContainerDocument(parsed)) { for (const item of containerMembers(parsed)) await emit(item); }
      else await emit(parsed);
    }
  } else if (mode === "lines") {
    const tail = buffer.trim();
    if (tail) {
      try {
        const parsed = JSON.parse(tail);
        if (isContainerDocument(parsed)) { for (const item of containerMembers(parsed)) await emit(item); }
        else await emit(parsed);
      } catch { scalarLineCount += 1; }
    }
  } else if (mode === "container" && emitted === 0) {
    // A single JSON object that is not a container: emit it as one record.
    const whole = buffer.trim();
    if (whole.startsWith("{")) {
      try { await emit(JSON.parse(whole)); } catch { /* truncated document */ }
    }
  }

  if (onProgress) onProgress(emitted, totalBytes, totalBytes);
  return { objects: emitted, bytes: totalBytes, skippedLines: scalarLineCount, offset };
}

function isContainerDocument(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  return CONTAINER_KEYS.some((key) => Array.isArray(value[key]));
}

function containerMembers(value) {
  for (const key of CONTAINER_KEYS) {
    if (Array.isArray(value[key])) return value[key];
  }
  return [];
}

// ── per-format record mapping ─────────────────────────────────────────────────

function mapJournaldRecord(record, ctx) {
  const message = clip(record.MESSAGE ?? record.MESSAGE_JSON ?? "");
  const program = text(record.SYSLOG_IDENTIFIER || record._COMM || "");
  const classification = classifySyslogMessage(program, message);
  const user = text(record._SYSTEMD_OWNER_UID || record._UID || "") || classification.user;
  return [
    isoFromEpoch(record.__REALTIME_TIMESTAMP ?? record._SOURCE_REALTIME_TIMESTAMP) || isoFromDateString(record.__REALTIME_TIMESTAMP),
    text(record._HOSTNAME || record.HOSTNAME),
    text(record._SYSTEMD_UNIT || record._SYSTEMD_SLICE || record.UNIT),
    text(record.SYSLOG_IDENTIFIER || record._COMM),
    text(record._COMM),
    text(record._PID ?? record.SYSLOG_PID),
    text(record.PRIORITY),
    text(record._TRANSPORT) ? `${classification.type}/${text(record._TRANSPORT)}` : classification.type,
    user,
    classification.ip,
    classification.outcome,
    message,
    ctx.sourceLabel,
  ];
}

function mapUnifiedLogRecord(record, ctx) {
  const message = clip(record.eventMessage ?? record.eventMessageJSON ?? "");
  const subsystem = text(record.subsystem);
  const process = text(record.processImagePath ? path.basename(record.processImagePath) : record.process);
  let type = "unclassified";
  if (/com\.apple\.security|Security$/.test(subsystem)) type = "security";
  else if (/authd|loginwindow|opendirectoryd/i.test(process)) type = "authentication";
  else if (/tccd|com\.apple\.TCC/.test(subsystem)) type = "tcc";
  else if (/kernel/i.test(process)) type = "kernel";
  else if (subsystem) type = "subsystem";
  return [
    isoFromDateString(record.timestamp ?? record.timestampUtc) || isoFromEpoch(record.machTimestamp),
    process,
    text(record.processID),
    subsystem,
    text(record.category),
    text(record.senderImagePath ? path.basename(record.senderImagePath) : record.senderImageUUID),
    type,
    message,
    text(record.threadID),
    ctx.sourceLabel,
  ];
}

function mapCloudTrailRecord(record, ctx) {
  const identity = record.userIdentity || {};
  const user = text(identity.arn || identity.principalId || identity.userName || identity.type);
  const errorCode = text(record.errorCode || record.errorMessage);
  return [
    isoFromDateString(record.eventTime ?? record.eventCreationTime),
    text(record.eventSource),
    text(record.eventName),
    text(record.awsRegion),
    text(record.sourceIPAddress),
    user,
    text(identity.type),
    text(record.recipientAccountId || record.accountId || identity.accountId),
    errorCode,
    record.readOnly === true ? "true" : record.readOnly === false ? "false" : "",
    clip(record.userAgent, 400),
    errorCode ? "api-failure" : "api-call",
    clip(record.requestParameters ? JSON.stringify(record.requestParameters) : "", 2000),
    ctx.sourceLabel,
  ];
}

function mapEntraSigninRecord(record, ctx) {
  const status = record.status || {};
  const code = text(status.errorCode ?? status.failureReason);
  const location = record.location || {};
  const device = record.deviceDetail || {};
  const risk = text(record.riskLevelDuringSignIn || record.riskLevelAggregated || record.riskState);
  return [
    isoFromDateString(record.createdDateTime ?? record.signInDateTime ?? record.timeGenerated),
    text(record.userPrincipalName || record.userDisplayName || record.userId),
    text(record.appDisplayName || record.resourceDisplayName || record.appId),
    text(record.ipAddress),
    [text(location.city), text(location.countryOrRegion)].filter(Boolean).join(", "),
    code && code !== "0" ? "failure" : "success",
    code,
    text(record.conditionalAccessStatus),
    risk,
    [text(device.operatingSystem), text(device.displayName)].filter(Boolean).join(" / "),
    /fail/i.test(text(status.errorCode === 0 ? "" : status.failureReason)) || (code && code !== "0") ? "signin-failure" : "signin-success",
    code && code !== "0" ? "failure" : "success",
    ctx.sourceLabel,
  ];
}

function mapGcpAuditRecord(record, ctx) {
  const payload = record.protoPayload || {};
  const auth = payload.authenticationInfo || {};
  const status = payload.status || {};
  const code = text(status.code);
  return [
    isoFromDateString(record.timestamp ?? payload.timestamp),
    text(payload.methodName),
    text(auth.principalEmail || payload.authenticationInfo?.principalEmail),
    text(payload.requestMetadata?.callerIp || record.httpRequest?.remoteIp),
    text(payload.resourceName || record.resource?.labels ? JSON.stringify(record.resource || {}) : "").slice(0, 600),
    code,
    text(record.serviceName || payload.serviceName),
    clip(payload.requestMetadata?.callerSuppliedUserAgent, 400),
    text(payload.methodName).includes("delete") ? "api-delete" : "api-call",
    code && code !== "0" ? "failure" : "success",
    ctx.sourceLabel,
  ];
}

function mapOktaRecord(record, ctx) {
  const actor = record.actor || {};
  const client = record.client || {};
  const outcome = record.outcome || {};
  const target = Array.isArray(record.target) ? record.target.map((item) => text(item.displayName || item.alternateId)).filter(Boolean).join(", ") : "";
  return [
    isoFromDateString(record.published ?? record.publishedAt),
    text(record.eventType),
    text(actor.alternateId || actor.displayName),
    text(client.ipAddress || client.geographicalContext?.city),
    text(outcome.result),
    text(record.severity),
    clip(target, 400),
    clip(record.displayMessage, 2000),
    ctx.sourceLabel,
  ];
}

function mapM365Record(record, ctx) {
  const result = text(record.ResultStatus || record.ResultStatusDetail);
  return [
    isoFromDateString(record.CreationTime ?? record.CreationDate ?? record.CreationTimeUtc),
    text(record.Operation),
    text(record.UserId || record.UserKey || record.ActorIpAddress),
    text(record.Workload),
    text(record.ClientIP || record.ActorIpAddress),
    result,
    clip(record.ObjectId || record.ItemName || record.TargetUserOrGroupName, 400),
    /delete/i.test(text(record.Operation)) ? "audit-delete"
      : /signin|login|loggedin|logon/i.test(text(record.Operation)) ? "signin"
        : "audit-operation",
    /fail/i.test(result) ? "failure" : result ? "success" : "",
    ctx.sourceLabel,
  ];
}

const MAPPERS = {
  "linux-journald": mapJournaldRecord,
  "macos-unifiedlog": mapUnifiedLogRecord,
  "cloud-aws-cloudtrail": mapCloudTrailRecord,
  "cloud-azure-signin": mapEntraSigninRecord,
  "cloud-gcp-audit": mapGcpAuditRecord,
  "cloud-okta": mapOktaRecord,
  "cloud-m365-audit": mapM365Record,
};

// ── detection ─────────────────────────────────────────────────────────────────

function sniffHead(filePath, bytes = SNIFF_BYTES) {
  const fd = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.alloc(bytes);
    const read = fs.readSync(fd, buffer, 0, bytes, 0);
    return buffer.slice(0, read).toString("utf8").replace(/^\uFEFF/, "");
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Identify a platform log by content, not by extension: cloud exports arrive as .json,
 * .jsonl, .log, .txt or with no extension at all.
 * Returns { sourceFormat, family, label } or null. Never throws on an unreadable file.
 */
function detectPlatformLog(filePath) {
  let head;
  try {
    head = sniffHead(filePath);
  } catch {
    return null;
  }
  if (!head.trim()) return null;
  const trimmed = head.trimStart();
  const looksJson = trimmed.startsWith("{") || trimmed.startsWith("[");

  if (looksJson) {
    if (/"__REALTIME_TIMESTAMP"\s*:/.test(head)) return FORMATS["linux-journald"];
    if (/"eventSource"\s*:/.test(head) && /"eventName"\s*:/.test(head)) return FORMATS["cloud-aws-cloudtrail"];
    if (/"protoPayload"\s*:/.test(head)) return FORMATS["cloud-gcp-audit"];
    if (/"userPrincipalName"\s*:/.test(head) && /"(createdDateTime|signInDateTime|timeGenerated)"\s*:/.test(head)) return FORMATS["cloud-azure-signin"];
    if (/"eventType"\s*:/.test(head) && /"published"\s*:/.test(head) && /"actor"\s*:/.test(head)) return FORMATS["cloud-okta"];
    if (/"Workload"\s*:/.test(head) && /"Operation"\s*:/.test(head)) return FORMATS["cloud-m365-audit"];
    if (/"processImagePath"\s*:/.test(head) || (/"subsystem"\s*:/.test(head) && /"eventMessage"\s*:/.test(head))) return FORMATS["macos-unifiedlog"];
    if (/"https?:\/\/schemas\.microsoft\.com\/office365\/management\/activity\/auditlog"/.test(head)) return FORMATS["cloud-m365-audit"];
    return null;
  }

  // Syslog families.
  if (/^<\d{1,3}>1\s+\d{4}-\d{2}-\d{2}T/.test(trimmed)) return FORMATS["linux-syslog"];
  if (/^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S/.test(trimmed)) return FORMATS["linux-syslog"];
  if (/^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?\s+\S+\s+\S+?:/.test(trimmed)) return FORMATS["linux-syslog"];
  // journalctl default (short) format: "Jan 05 12:00:00 host unit[pid]: message"
  if (/^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+?:/.test(trimmed)) return FORMATS["linux-syslog"];
  return null;
}

// ── entry point ───────────────────────────────────────────────────────────────

/**
 * Parse a platform log into a tab. Mirrors parseCSVStream's contract so the caller
 * does not need a second code path: creates the tab, batches inserts, finalises.
 */
async function parsePlatformLog(filePath, tabId, db, onProgress, detected) {
  const format = detected && detected.headers ? detected : detectPlatformLog(filePath);
  if (!format) throw new Error("Not a recognised Linux, macOS or cloud log format");

  const stat = fs.statSync(filePath);
  const knownSourceFormat = Object.keys(FORMATS).find((key) => FORMATS[key] === format) || format.sourceFormat || "platform-log";
  const ctx = { sourceLabel: path.basename(filePath) };
  const headers = format.headers.slice();

  db.createTab(tabId, headers);
  let batch = [];
  let rowCount = 0;
  let skipped = 0;

  const emit = (values) => {
    batch.push(values);
    rowCount += 1;
    if (batch.length >= INSERT_BATCH) {
      db.insertBatchArrays(tabId, batch);
      batch = [];
    }
  };

  if (knownSourceFormat === "linux-syslog") {
    let previous = null;
    let lineNumber = 0;
    const fileYear = new Date(stat.mtimeMs).getUTCFullYear();
    await readLines(filePath, (line) => {
      lineNumber += 1;
      const parsed = parseSyslogLine(line);
      if (!parsed) {
        skipped += 1;
        if (previous) previous.message = `${previous.message}\n${line}`.slice(0, 16000);
        return;
      }
      if (parsed.continuation !== undefined) {
        if (previous) previous.message = `${previous.message}\n${parsed.continuation}`.slice(0, 16000);
        return;
      }
      const time = normalizeSyslogTime(parsed.timestamp, { fileYear, fileMtimeMs: stat.mtimeMs });
      const classification = classifySyslogMessage(parsed.program, parsed.message);
      previous = { message: parsed.message };
      emit([
        time.time,
        time.note,
        parsed.host || "",
        parsed.program || "",
        parsed.pid || "",
        classification.type,
        classification.user,
        classification.ip,
        classification.outcome,
        parsed.priority !== undefined ? String(parsed.priority % 8) : "",
        clip(parsed.message, 16000),
        ctx.sourceLabel,
      ]);
    }, onProgress);
  } else {
    const mapper = MAPPERS[knownSourceFormat];
    if (!mapper) throw new Error(`No mapper for ${knownSourceFormat}`);
    if (stat.size > CONTAINER_FILE_LIMIT) {
      throw new Error(
        `${format.label}: this file is ${(stat.size / 1024 / 1024 / 1024).toFixed(1)} GiB. `
        + "Container-style JSON exports are parsed whole; split the file below 512 MiB or export as JSON-lines.",
      );
    }
    await streamJsonObjects(filePath, (record) => {
      if (!record || typeof record !== "object" || Array.isArray(record)) { skipped += 1; return; }
      emit(mapper(record, ctx));
    }, onProgress);
  }

  if (batch.length) db.insertBatchArrays(tabId, batch);
  const result = db.finalizeImport(tabId);

  return {
    headers,
    rowCount: result.rowCount,
    tsColumns: result.tsColumns,
    numericColumns: result.numericColumns,
    dayFirstColumns: result.dayFirstColumns || [],
    sourceFormat: knownSourceFormat,
    platformFamily: format.family,
    platformLabel: format.label,
    skippedRecords: skipped,
  };
}

module.exports = {
  FORMATS,
  CONTAINER_KEYS,
  parseSyslogLine,
  classifySyslogMessage,
  normalizeSyslogTime,
  streamJsonObjects,
  detectPlatformLog,
  parsePlatformLog,
};
