/**
 * FLAIR-P4-001 — import path into the canonical investigation plane.
 *
 * `canonical-writer.js` is the row-at-a-time adapter used by analyzers and tests.
 * Replaying a finished tab import through it would cost one DuckDB round trip per
 * record, so imports use this batch path instead, following
 * docs/FLAIR_DATA_MODEL.md §7:
 *
 *   1. metadata transaction: `import_batches` + `analytics_outbox` = prepared
 *   2. stage canonical rows into `ingest_staging_events` (own batch id)
 *   3. validate: counts match, ids well formed, evidence exists in the case
 *   4. one DuckDB transaction merges staging into the canonical tables
 *   5. metadata transaction marks batch + outbox committed
 *
 * Two properties matter more than throughput:
 *
 *  - **Idempotent.** `record_id` is derived from (case, evidence, parser, version,
 *    source record key), so re-importing the same evidence inserts nothing new and
 *    only adds an observation row per batch (§6.1).
 *  - **Honest.** A batch that stages nothing is recorded as committed with zero
 *    records rather than silently reported as a success; a failed merge leaves the
 *    batch `failed` with the error attached.
 *
 * The legacy per-tab DuckDB file stays the tab's own truth. This module only reads
 * it (ATTACH … READ_ONLY) and never writes to it.
 */

const fs = require("fs");
const path = require("path");
const { uuidV7 } = require("../cases/ids");
const { sourceRecordId } = require("../normalize/provenance");
const { dbg } = require("../logger");

const STAGING_TABLE = "ingest_staging_events";
const READ_BATCH = 20000;
const NUMERIC_FACET_COLUMNS = new Set(["process_id", "parent_process_id", "size_bytes", "source_port", "destination_port", "entropy"]);
const INSERT_CHUNK = 2000;

const PARSER_IDS = Object.freeze({
  evtx: "flair.parser.evtx",
  mft: "flair.parser.mft",
  usn: "flair.parser.usn",
  plaso: "flair.parser.plaso",
  xlsx: "flair.parser.xlsx",
  csv: "flair.parser.tabular",
  triage: "flair.parser.triage",
  linuxSyslog: "flair.parser.linux-syslog",
  linuxJournald: "flair.parser.linux-journald",
  macosUnified: "flair.parser.macos-unifiedlog",
  cloudTrail: "flair.parser.aws-cloudtrail",
  azureSignin: "flair.parser.azure-signin",
  gcpAudit: "flair.parser.gcp-audit",
  okta: "flair.parser.okta",
  m365Audit: "flair.parser.m365-audit",
});

const PARSER_VERSION = "3";

class CanonicalIngestError extends Error {
  constructor(message, code = "E_CANONICAL_INGEST") {
    super(message);
    this.name = "CanonicalIngestError";
    this.code = code;
  }
}

function rowsOf(result) {
  const rows = typeof result?.getRowObjects === "function" ? result.getRowObjects() : result;
  return rows || [];
}

/** DuckDB hands back TIMESTAMP and COUNT as BigInt-bearing wrapper objects. */
function toIso(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const parsed = new Date(trimmed.replace(" ", "T"));
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }
  if (typeof value === "number") {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }
  if (typeof value === "bigint") {
    const parsed = new Date(Number(value));
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }
  if (typeof value === "object") {
    if (value.micros !== undefined) {
      const micros = typeof value.micros === "bigint" ? value.micros : BigInt(value.micros);
      return new Date(Number(micros / 1000n)).toISOString();
    }
    if (value.days !== undefined) {
      // DuckDB DATE
      const days = typeof value.days === "bigint" ? Number(value.days) : Number(value.days);
      return new Date(days * 86400000).toISOString();
    }
    if (typeof value.toISOString === "function") return value.toISOString();
    if (value.toString && value.toString !== Object.prototype.toString) {
      const text = String(value);
      if (text && text !== "[object Object]") return toIso(text);
    }
  }
  return null;
}

/**
 * DuckDB TIMESTAMP takes `YYYY-MM-DD HH:MM:SS[.sss]`. The mappers hold ISO strings
 * with a `T` and a `Z`, which some DuckDB versions reject inside a parameterised
 * INSERT, so normalise once here rather than at every call site.
 */
function sqlTimestamp(iso) {
  if (!iso) return null;
  return String(iso).replace("T", " ").replace("Z", "");
}

function scalar(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "bigint") return value <= 9007199254740991n ? Number(value) : String(value);
  if (typeof value === "object") {
    if (value.micros !== undefined || value.days !== undefined) return toIso(value);
    if (value.toString && value.toString !== Object.prototype.toString) return String(value);
    return null;
  }
  if (typeof value === "number" && !Number.isFinite(value)) return null;
  return value;
}

function text(value) {
  const out = scalar(value);
  if (out === null || out === undefined) return null;
  const str = String(out).trim();
  return str ? str : null;
}

function number(value) {
  const out = scalar(value);
  if (out === null || out === undefined || out === "") return null;
  const parsed = Number(out);
  return Number.isFinite(parsed) ? parsed : null;
}

function pick(row, names) {
  for (const name of names) {
    if (Object.prototype.hasOwnProperty.call(row, name)) {
      const value = row[name];
      if (value !== null && value !== undefined && String(value).trim() !== "") return value;
    }
  }
  return null;
}

function pickText(row, names) { return text(pick(row, names)); }
function pickNumber(row, names) { return number(pick(row, names)); }
function pickIso(row, names) { return toIso(pick(row, names)); }

function normalizeKey(value) {
  return String(value).toLowerCase().replace(/[^a-z0-9]/g, "");
}

/**
 * Case-insensitive column lookup. Legacy EVTX headers are the raw provider field
 * names, which vary in case between event logs ("Image" vs "image").
 */
function indexHeaders(headers = []) {
  const map = new Map();
  for (const header of headers) map.set(normalizeKey(header), header);
  return map;
}

function getter(row, headerIndex) {
  return (...candidates) => {
    for (const candidate of candidates) {
      const header = headerIndex.get(normalizeKey(candidate));
      if (!header) continue;
      const value = row[header];
      if (value !== null && value !== undefined && String(value).trim() !== "") return value;
    }
    return null;
  };
}

const AUTH_EVENT_CODES = new Set([4624, 4625, 4634, 4647, 4648, 4672, 4740, 4768, 4769, 4776, 4778, 4779]);
const PROCESS_EVENT_CODES = new Set([4688, 4689, 1, 5]);

function eventCodeOf(value) {
  const parsed = Number(scalar(value));
  return Number.isFinite(parsed) ? parsed : null;
}

function logonType(value) {
  const raw = text(value);
  if (!raw) return null;
  const named = {
    2: "interactive", 3: "network", 4: "batch", 5: "service", 7: "unlock",
    8: "network-cleartext", 9: "new-credentials", 10: "remote-interactive", 11: "cached-interactive",
  };
  const parsed = Number(raw);
  if (Number.isFinite(parsed) && named[parsed]) return `${named[parsed]} (${parsed})`;
  if (!Number.isFinite(parsed)) return raw.toLowerCase().replace(/\s+/g, "-");
  return raw;
}

/**
 * Maps one legacy tab row to a canonical event plus at most one typed facet.
 *
 * Facets are only emitted when the parser actually found the fields — an EVTX row
 * without `Image` gets no process facet instead of an all-NULL one.
 */
function mapEvtxRow(row, { headerIndex }) {
  const get = getter(row, headerIndex);
  const eventCode = eventCodeOf(get("EventID", "EventId", "event_id"));
  const timestampOriginal = text(get("datetime", "TimeCreated", "SystemTime", "timestamp"));
  const timestampUtc = toIso(get("datetime", "TimeCreated", "SystemTime", "timestamp"));
  const provider = text(get("Provider", "ProviderName", "SourceName"));
  const channel = text(get("Channel", "LogName"));
  const message = text(get("Message", "RenderedMessage", "Summary"));

  let category = "log";
  let action = null;
  let facetKind = null;
  let facet = null;

  if (eventCode !== null && AUTH_EVENT_CODES.has(eventCode)) {
    category = "authentication";
    action = eventCode === 4624 || eventCode === 4648 || eventCode === 4768 || eventCode === 4769
      ? "logon"
      : eventCode === 4625 ? "logon-failed"
        : eventCode === 4634 || eventCode === 4647 ? "logoff"
          : eventCode === 4672 ? "special-privileges-assigned"
            : eventCode === 4740 ? "account-locked"
              : eventCode === 4776 ? "credential-validation"
                : "session-reconnect";
    const sourceAccount = text(get("SubjectUserName", "TargetUserName", "AccountName"));
    const targetAccount = text(get("TargetUserName", "AccountName", "SubjectUserName"));
    facetKind = "authentication";
    facet = {
      logon_id: text(get("TargetLogonId", "SubjectLogonId", "LogonId")),
      logon_type: logonType(get("LogonType")),
      source_account: sourceAccount,
      target_account: targetAccount,
      source_host: text(get("WorkstationName", "Workstation", "SourceWorkstation")),
      target_host: text(get("Computer", "ComputerName")),
      source_ip: text(get("IpAddress", "SourceIp", "IpAddressValue")),
    };
  } else if (eventCode !== null && PROCESS_EVENT_CODES.has(eventCode)) {
    category = "process";
    action = eventCode === 4689 || eventCode === 5 ? "process-terminated" : "process-created";
    facetKind = "process";
    // 4688 puts the new pid in NewProcessId and the creator's pid in ProcessId; Sysmon
    // event 1 uses ProcessId for the new process and ParentProcessId for the parent.
    const newPid = number(get("NewProcessId"));
    const creatorPid = number(get("ProcessId", "ProcessID"));
    const declaredParent = number(get("ParentProcessId", "ParentProcessID", "CreatorProcessId"));
    facet = {
      process_id: newPid ?? creatorPid,
      parent_process_id: declaredParent ?? (newPid !== null ? creatorPid : null),
      image: text(get("Image", "NewProcessName", "ProcessName")),
      command_line: text(get("CommandLine", "ProcessCommandLine")),
      working_directory: text(get("CurrentDirectory")),
      integrity_level: text(get("IntegrityLevel")),
    };
  } else {
    const targetFilename = text(get("TargetFilename", "FileName"));
    const targetObject = text(get("TargetObject", "ObjectName", "RegistryKey"));
    const destinationIp = text(get("DestinationIp", "DestAddress", "dest_ip"));
    if (targetFilename) {
      category = "file";
      action = text(get("EventType", "Operation")) || "file-activity";
      facetKind = "file";
      facet = {
        path: targetFilename,
        file_name: path.basename(targetFilename.replace(/\\/g, "/")),
        extension: path.extname(targetFilename).toLowerCase() || null,
        operation: action,
      };
    } else if (targetObject && /\\|hkey_|hkcu|hklm/i.test(targetObject)) {
      category = "registry";
      action = text(get("EventType", "Operation")) || "registry-activity";
      const hiveMatch = targetObject.match(/^(hkey_[a-z_]+|hklm|hkcu|hkcr|hku|hkcc)/i);
      facetKind = "registry";
      facet = {
        hive: hiveMatch ? hiveMatch[1].toUpperCase() : null,
        key_path: targetObject,
        value_name: text(get("Details", "ValueName")),
        value_data: text(get("Details", "ValueData")),
        value_type: text(get("ValueType")),
      };
    } else if (destinationIp) {
      category = "network";
      action = text(get("EventType", "Operation")) || "network-connection";
      facetKind = "network";
      facet = {
        direction: "outbound",
        protocol: text(get("Protocol", "ProtocolName")),
        source_ip: text(get("SourceIp", "SourceAddress", "src_ip")),
        source_port: number(get("SourcePort", "src_port")),
        destination_ip: destinationIp,
        destination_port: number(get("DestinationPort", "dest_port")),
        destination_hostname: text(get("DestinationHostname", "QueryName")),
      };
    }
  }

  const raw = {};
  const skip = new Set(["Message"]);
  for (const [key, value] of Object.entries(row)) {
    if (skip.has(key)) continue;
    const flat = scalar(value);
    if (flat === null || flat === undefined) continue;
    raw[key] = flat;
  }

  return {
    sourceRecordKey: text(get("RecordId", "RecordID", "EventRecordID")) || null,
    timestampUtc,
    timestampOriginal,
    timestampStatus: timestampUtc ? "parsed" : (timestampOriginal ? "invalid" : "missing"),
    category,
    action,
    outcome: eventCode === 4625 ? "failure" : eventCode === 4624 ? "success" : null,
    sourceProvider: provider,
    sourceChannel: channel,
    sourceEventCode: eventCode === null ? null : String(eventCode),
    severity: text(get("Level", "LevelName")),
    userName: text(get("SubjectUserName", "TargetUserName", "AccountName")),
    computerName: text(get("Computer", "ComputerName")),
    message,
    summary: message ? message.slice(0, 240) : (action || category),
    facetKind,
    facet,
    raw,
  };
}

function mapMftRow(row, { headerIndex }) {
  const get = getter(row, headerIndex);
  const fullPath = text(get("Full Path", "FullPath", "Path", "FileName", "Filename"));
  const createdAt = toIso(get("Created0x10", "CreationTime", "Created", "Timestamp", "SI Created"));
  const modifiedAt = toIso(get("Modified0x10", "LastModified", "Modified", "SI Modified"));
  const entry = text(get("Entry", "EntryNumber", "RecordNumber", "MFTReference"));
  const sequence = text(get("Sequence", "SequenceNumber"));
  const timestampUtc = createdAt || modifiedAt;
  return {
    sourceRecordKey: entry ? `entry=${entry};seq=${sequence || ""}` : (fullPath ? `path=${fullPath}` : null),
    timestampUtc,
    timestampOriginal: text(get("Created0x10", "CreationTime", "Timestamp")),
    timestampStatus: timestampUtc ? "parsed" : "missing",
    category: "file",
    action: "file-entry",
    outcome: null,
    sourceProvider: "NTFS",
    sourceChannel: null,
    sourceEventCode: text(get("Flags")),
    severity: null,
    userName: text(get("Owner", "OwnerId")),
    computerName: null,
    message: fullPath,
    summary: fullPath ? fullPath.slice(-240) : "MFT entry",
    facetKind: fullPath ? "file" : null,
    facet: fullPath ? {
      path: fullPath,
      file_name: path.basename(String(fullPath).replace(/\\/g, "/")),
      extension: path.extname(String(fullPath)).toLowerCase() || null,
      size_bytes: number(get("Size", "FileSize", "RealSize")),
      file_reference: entry,
      operation: "file-entry",
    } : null,
    raw: slimRaw(row),
  };
}

function mapUsnRow(row, { headerIndex }) {
  const get = getter(row, headerIndex);
  const target = text(get("FileName", "Name", "Path", "FullPath"));
  const timestampUtc = toIso(get("Timestamp", "TimeStamp", "datetime"));
  const usn = text(get("USN", "Usn", "UpdateSequenceNumber"));
  const reason = text(get("Reason", "UpdateReasons", "Reasons"));
  return {
    sourceRecordKey: usn ? `usn=${usn}` : (target ? `path=${target};t=${timestampUtc || ""}` : null),
    timestampUtc,
    timestampOriginal: text(get("Timestamp", "TimeStamp", "datetime")),
    timestampStatus: timestampUtc ? "parsed" : "missing",
    category: "file",
    action: reason ? String(reason).toLowerCase() : "usn-change",
    outcome: null,
    sourceProvider: "USN",
    sourceChannel: null,
    sourceEventCode: null,
    severity: null,
    userName: null,
    computerName: null,
    message: target,
    summary: reason ? `${reason}: ${target || ""}`.slice(0, 240) : (target || "USN record"),
    facetKind: target ? "file" : null,
    facet: target ? {
      path: target,
      file_name: path.basename(String(target).replace(/\\/g, "/")),
      extension: path.extname(String(target)).toLowerCase() || null,
      operation: reason ? String(reason).toLowerCase() : null,
      file_reference: text(get("FileReference", "MftReference")),
    } : null,
    raw: slimRaw(row),
  };
}

function mapPlasoRow(row, { headerIndex }) {
  const get = getter(row, headerIndex);
  const timestampUtc = toIso(get("datetime", "timestamp", "Timestamp", "date"));
  const message = text(get("message", "Message", "desc", "Description"));
  const source = text(get("source", "Source", "source_short", "parser"));
  const type = text(get("type", "Type"));
  return {
    sourceRecordKey: text(get("rowid", "row_id", "ID")) || (timestampUtc ? `t=${timestampUtc};m=${(message || "").slice(0, 120)}` : null),
    timestampUtc,
    timestampOriginal: text(get("datetime", "timestamp", "Timestamp", "date")),
    timestampStatus: timestampUtc ? "parsed" : "missing",
    category: "timeline",
    action: type ? String(type).toLowerCase() : null,
    outcome: null,
    sourceProvider: source,
    sourceChannel: null,
    sourceEventCode: type,
    severity: null,
    userName: text(get("username", "user", "Username")),
    computerName: text(get("host", "hostname", "Host")),
    message,
    summary: message ? message.slice(0, 240) : (type || "plaso event"),
    facetKind: null,
    facet: null,
    raw: slimRaw(row),
  };
}

/**
 * Linux / macOS / cloud log rows (parsers/platform-logs.js).
 *
 * These formats carry authentication wherever they appear — sshd, sudo, su, Entra
 * sign-in, Okta session events, GCP IAM changes — so they emit authentication facets and
 * therefore populate the P4-011 logon graph. Without this mapper the graph would only
 * ever show Windows 4624s, which is exactly the blind spot a cross-platform case cannot
 * afford.
 */
const PLATFORM_AUTH_ACTIONS = new Map([
  ["ssh-accept", "logon"],
  ["ssh-session-open", "logon"],
  ["ssh-session-close", "logoff"],
  ["ssh-failure", "logon-failed"],
  ["ssh-auth-failure", "logon-failed"],
  ["ssh-invalid-user", "logon-failed"],
  ["sudo-command", "privilege-use"],
  ["su", "privilege-use"],
  ["session", "logon"],
  ["signin-success", "logon"],
  ["signin-failure", "logon-failed"],
  ["user.session.start", "logon"],
  ["user.session.end", "logoff"],
]);

function mapPlatformLogRow(row, { headerIndex }) {
  const get = getter(row, headerIndex);
  const eventType = text(get("Event Type", "eventType", "EventType", "Operation"));
  const rawTime = get("Time", "timestamp", "published", "eventTime", "createdDateTime");
  const timestampUtc = toIso(rawTime);
  const message = text(get("Message", "Event Message", "Display Message", "eventMessage", "summary"));
  const user = text(get("User", "userName", "Actor", "Principal", "UserId"));
  const host = text(get("Host", "host", "Process", "Workload", "Computer"));
  const sourceIp = text(get("Source IP", "ipAddress", "sourceIPAddress", "ClientIP", "Caller IP", "sourceIp"));
  const outcome = text(get("Outcome", "Result", "Status"));
  const authAction = PLATFORM_AUTH_ACTIONS.get(eventType.toLowerCase());
  const isAuth = Boolean(authAction) || /signin|login|logon|auth/i.test(eventType);

  return {
    sourceRecordKey: text(get("rowid", "RowId", "Id", "Id ", "RecordId")) || null,
    timestampUtc,
    timestampOriginal: text(rawTime),
    timestampStatus: timestampUtc ? (text(get("Time Note")) ? "derived" : "parsed") : "missing",
    category: isAuth ? "authentication" : "log",
    action: authAction || (eventType ? eventType.toLowerCase() : null),
    outcome: outcome ? outcome.toLowerCase() : null,
    sourceProvider: text(get("Program", "Identifier", "Event Name", "Application", "Method", "Operation", "Subsystem")),
    sourceChannel: text(get("Unit", "Channel", "Workload", "Service")),
    sourceEventCode: eventType || text(get("Priority", "Status Code", "Error Code")),
    severity: text(get("Severity", "Priority")),
    userName: user,
    computerName: host,
    message,
    summary: message ? message.slice(0, 240) : (eventType || "platform log event"),
    facetKind: isAuth ? "authentication" : null,
    facet: isAuth ? {
      logon_id: text(get("PID", "Thread")),
      logon_type: eventType ? eventType.toLowerCase() : null,
      source_account: user,
      target_account: user,
      source_host: text(get("Host", "Process", "Sender")),
      target_host: text(get("Host", "Application", "Resource")),
      source_ip: sourceIp,
    } : null,
    raw: slimRaw(row),
  };
}

function mapGenericRow(row, { headerIndex, tsHeaders }) {
  const get = getter(row, headerIndex);
  let timestampUtc = null;
  let timestampOriginal = null;
  for (const header of tsHeaders) {
    const value = row[header];
    const iso = toIso(value);
    if (iso) { timestampUtc = iso; timestampOriginal = text(value); break; }
  }
  if (!timestampUtc) {
    timestampUtc = toIso(get("datetime", "timestamp", "TimeCreated", "Timestamp", "Date", "Time"));
    timestampOriginal = text(get("datetime", "timestamp", "TimeCreated", "Timestamp", "Date", "Time"));
  }
  const message = text(get("Message", "message", "Description", "Details", "Summary", "Event"));
  const filename = text(get("TargetFilename", "FileName", "Path", "FullPath", "Name"));
  const eventCode = eventCodeOf(get("EventID", "EventId", "EventCode"));
  return {
    sourceRecordKey: text(get("RecordId", "RecordID", "USN", "Entry", "Id", "ID")) || null,
    timestampUtc,
    timestampOriginal,
    timestampStatus: timestampUtc ? "parsed" : "missing",
    category: eventCode !== null ? "log" : (filename ? "file" : "record"),
    action: text(get("EventType", "Operation", "Action")) || null,
    outcome: null,
    sourceProvider: text(get("Provider", "Source", "SourceName", "Tool")),
    sourceChannel: text(get("Channel", "LogName")),
    sourceEventCode: eventCode === null ? text(get("EventID", "EventCode")) : String(eventCode),
    severity: text(get("Level", "Severity", "Risk")),
    userName: text(get("User", "UserName", "Account", "SubjectUserName")),
    computerName: text(get("Computer", "ComputerName", "Host", "Hostname")),
    message,
    summary: message ? message.slice(0, 240) : (filename ? String(filename).slice(-240) : "record"),
    facetKind: filename ? "file" : null,
    facet: filename ? {
      path: filename,
      file_name: path.basename(String(filename).replace(/\\/g, "/")),
      extension: path.extname(String(filename)).toLowerCase() || null,
      operation: text(get("EventType", "Operation", "Action")),
    } : null,
    raw: slimRaw(row),
  };
}

function slimRaw(row) {
  const out = {};
  for (const [key, value] of Object.entries(row)) {
    const flat = scalar(value);
    if (flat === null || flat === undefined) continue;
    out[key] = flat;
  }
  return Object.keys(out).length ? out : null;
}

const MAPPERS = Object.freeze({
  [PARSER_IDS.evtx]: mapEvtxRow,
  [PARSER_IDS.mft]: mapMftRow,
  [PARSER_IDS.usn]: mapUsnRow,
  [PARSER_IDS.plaso]: mapPlasoRow,
  [PARSER_IDS.csv]: mapGenericRow,
  [PARSER_IDS.xlsx]: mapGenericRow,
  [PARSER_IDS.triage]: mapGenericRow,
  [PARSER_IDS.linuxSyslog]: mapPlatformLogRow,
  [PARSER_IDS.linuxJournald]: mapPlatformLogRow,
  [PARSER_IDS.macosUnified]: mapPlatformLogRow,
  [PARSER_IDS.cloudTrail]: mapPlatformLogRow,
  [PARSER_IDS.azureSignin]: mapPlatformLogRow,
  [PARSER_IDS.gcpAudit]: mapPlatformLogRow,
  [PARSER_IDS.okta]: mapPlatformLogRow,
  [PARSER_IDS.m365Audit]: mapPlatformLogRow,
});

const EXTENSION_PARSERS = Object.freeze({
  ".evtx": PARSER_IDS.evtx,
  ".mft": PARSER_IDS.mft,
  ".usn": PARSER_IDS.usn,
  ".plaso": PARSER_IDS.plaso,
  ".timeline": PARSER_IDS.plaso,
  ".csv": PARSER_IDS.csv,
  ".tsv": PARSER_IDS.csv,
  ".txt": PARSER_IDS.csv,
  ".log": PARSER_IDS.csv,
  ".json": PARSER_IDS.csv,
  ".jsonl": PARSER_IDS.csv,
  ".xlsx": PARSER_IDS.xlsx,
  ".xls": PARSER_IDS.xlsx,
  ".xlsm": PARSER_IDS.xlsx,
});

const SOURCE_FORMAT_PARSERS = Object.freeze({
  "raw-evtx": PARSER_IDS.evtx,
  "raw-mft": PARSER_IDS.mft,
  "linux-syslog": PARSER_IDS.linuxSyslog,
  "linux-journald": PARSER_IDS.linuxJournald,
  "macos-unifiedlog": PARSER_IDS.macosUnified,
  "cloud-aws-cloudtrail": PARSER_IDS.cloudTrail,
  "cloud-azure-signin": PARSER_IDS.azureSignin,
  "cloud-gcp-audit": PARSER_IDS.gcpAudit,
  "cloud-okta": PARSER_IDS.okta,
  "cloud-m365-audit": PARSER_IDS.m365Audit,
  "raw-usnjrnl": PARSER_IDS.usn,
  plaso: PARSER_IDS.plaso,
  csv: PARSER_IDS.csv,
  tsv: PARSER_IDS.csv,
  xlsx: PARSER_IDS.xlsx,
  xls: PARSER_IDS.xlsx,
});

/** The worker reports the format it chose; the extension is only a fallback. */
function parserIdForSource({ sourceFormat, filePath } = {}) {
  const format = String(sourceFormat || "").toLowerCase();
  if (SOURCE_FORMAT_PARSERS[format]) return SOURCE_FORMAT_PARSERS[format];
  if (format.startsWith("ai-history-")) return PARSER_IDS.csv;
  return parserIdForFile(filePath);
}

function parserIdForFile(filePath) {
  const ext = path.extname(String(filePath || "")).toLowerCase();
  return EXTENSION_PARSERS[ext] || PARSER_IDS.csv;
}

class CanonicalIngest {
  /**
   * @param {object} options
   * @param {() => Promise<object>} options.connect analytics DuckDB connection (migrated)
   * @param {object} options.metadata better-sqlite3 case metadata handle
   * @param {string} options.caseId
   * @param {() => Promise<object>|object} [options.attachTab] test seam: returns an object
   *        with `{ rows(sql, params), detach() }` instead of ATTACHing a real tab file
   */
  constructor({ connect, metadata, caseId, attachTab = null, now = () => new Date().toISOString(), clock = () => Date.now() }) {
    if (typeof connect !== "function") throw new CanonicalIngestError("CanonicalIngest needs connect()");
    if (!metadata) throw new CanonicalIngestError("CanonicalIngest needs the case metadata handle");
    if (!caseId) throw new CanonicalIngestError("CanonicalIngest needs a caseId");
    this.connect = connect;
    this.db = metadata;
    this.caseId = caseId;
    this.attachTab = attachTab;
    this.now = now;
    this.clock = clock;
  }

  async connection() {
    if (!this._connection) this._connection = await this.connect();
    return this._connection;
  }

  async rows(sql, params = []) {
    const connection = await this.connection();
    const result = await connection.runAndReadAll(sql, params);
    return rowsOf(result);
  }

  // ---------------------------------------------------------------- metadata ledger

  beginBatch({ evidenceId, parserId, parserVersion = PARSER_VERSION, sourceLocator, mode = "canonical" }) {
    if (!evidenceId) throw new CanonicalIngestError("evidenceId is required");
    if (!parserId) throw new CanonicalIngestError("parserId is required");
    const evidence = this.db.prepare("SELECT evidence_id, collection_id FROM evidence_items WHERE evidence_id = ?").get(evidenceId);
    if (!evidence) throw new CanonicalIngestError(`unknown evidence ${evidenceId}`, "E_UNKNOWN_EVIDENCE");
    const importBatchId = uuidV7(this.clock());
    const createdAt = this.now();
    const insert = this.db.transaction(() => {
      this.db.prepare(
        `INSERT INTO import_batches(import_batch_id, case_id, evidence_id, parser_id, parser_version, source_locator, mode, state, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'staging', ?)`,
      ).run(importBatchId, this.caseId, evidenceId, parserId, String(parserVersion), String(sourceLocator || ""), mode, createdAt);
      this.db.prepare(
        `INSERT INTO analytics_outbox(outbox_id, case_id, import_batch_id, state, expected_record_count, created_at_utc, updated_at_utc)
         VALUES (?, ?, ?, 'prepared', 0, ?, ?)`,
      ).run(uuidV7(this.clock()), this.caseId, importBatchId, createdAt, createdAt);
    });
    insert();
    return { importBatchId, evidenceId, collectionId: evidence.collection_id, parserId, parserVersion: String(parserVersion), createdAt };
  }

  setExpectedCount(importBatchId, count) {
    this.db.prepare("UPDATE analytics_outbox SET expected_record_count = ?, updated_at_utc = ? WHERE import_batch_id = ?")
      .run(Number(count) || 0, this.now(), importBatchId);
  }

  markBatch(importBatchId, state, { staged, committed, skipped, details } = {}) {
    const stamp = this.now();
    const transaction = this.db.transaction(() => {
      this.db.prepare(
        `UPDATE import_batches SET state = ?, staged_record_count = ?, committed_record_count = ?, skipped_record_count = ?,
           details_json = ?, committed_at_utc = CASE WHEN ? = 'committed' THEN ? ELSE committed_at_utc END
         WHERE import_batch_id = ?`,
      ).run(
        state,
        Number(staged ?? 0), committed === undefined ? null : Number(committed), skipped === undefined ? null : Number(skipped),
        JSON.stringify(details || {}), state, stamp, importBatchId,
      );
      this.db.prepare("UPDATE analytics_outbox SET state = ?, committed_record_count = ?, updated_at_utc = ? WHERE import_batch_id = ?")
        .run(state === "committed" ? "committed" : "failed", committed === undefined ? null : Number(committed), stamp, importBatchId);
    });
    transaction();
  }

  failBatch(importBatchId, error, { staged } = {}) {
    const message = error?.message || String(error);
    const transaction = this.db.transaction(() => {
      this.markBatch(importBatchId, "failed", { staged, details: { error: message } });
      this.db.prepare("UPDATE analytics_outbox SET error_json = ?, updated_at_utc = ? WHERE import_batch_id = ?")
        .run(JSON.stringify({ message }), this.now(), importBatchId);
    });
    try { transaction(); } catch (failure) { dbg("CANONICAL", "could not record failed batch", { message: failure?.message, importBatchId }); }
  }

  // ---------------------------------------------------------------- staging

  /**
   * Stages mapped records. `records` is already canonical-shaped; this only persists
   * them so the merge can be validated before it becomes visible.
   */
  async stageRows(importBatchId, records, { batch } = {}) {
    if (!records.length) return 0;
    const connection = await this.connection();
    const columns = 27;
    for (let offset = 0; offset < records.length; offset += INSERT_CHUNK) {
      const chunk = records.slice(offset, offset + INSERT_CHUNK);
      const values = [];
      const params = [];
      for (const record of chunk) {
        values.push(`(${Array.from({ length: columns }, () => "?").join(", ")})`);
        params.push(
          importBatchId, record.recordId, record.evidenceId, record.sourceRecordKey,
          sqlTimestamp(record.timestampUtc), record.timestampOriginal, record.timestampStatus,
          record.category, record.action ?? null, record.outcome ?? null,
          record.sourceProduct ?? null, record.sourceProvider ?? null, record.sourceChannel ?? null,
          record.sourceEventCode ?? null, record.severity ?? null, record.userName ?? null,
          record.computerName ?? null, record.message ?? null, record.summary ?? null,
          record.sourceLocator, record.parserId, record.parserVersion,
          record.toolExecutionId ?? null, record.nativeOutputId ?? null,
          record.raw ? JSON.stringify(record.raw) : null,
          record.facetKind ?? null,
          record.facet ? JSON.stringify(record.facet) : null,
        );
      }
      await connection.run(
        `INSERT INTO ${STAGING_TABLE} VALUES ${values.join(", ")}`,
        params,
      );
      if (batch && typeof batch.onStaged === "function") batch.onStaged(offset + chunk.length);
    }
    return records.length;
  }

  async stagedCount(importBatchId) {
    const rows = await this.rows(`SELECT COUNT(*) AS total FROM ${STAGING_TABLE} WHERE import_batch_id = ?`, [importBatchId]);
    return Number(scalar(rows[0]?.total) ?? 0);
  }

  async discardStaging(importBatchId) {
    try { await this.rows(`DELETE FROM ${STAGING_TABLE} WHERE import_batch_id = ?`, [importBatchId]); } catch {}
  }

  // ---------------------------------------------------------------- mapping

  /**
   * Builds the canonical rows for one legacy tab, reading the tab's own DuckDB file.
   * Only the columns the mapper needs are read when the mapper declares them; EVTX
   * needs the whole row for `raw_record_json`, so that path selects `*`.
   */
  async mapTabRows({ tabId, dbPath, filePath, headers, tsColumns = [], evidenceId, importBatchId, parserId, parserVersion = PARSER_VERSION, onProgress }) {
    const mapper = MAPPERS[parserId] || mapGenericRow;
    const headerIndex = indexHeaders(headers || []);
    const headerList = headers || [];
    const tsHeaders = tsColumns && tsColumns.length ? tsColumns : [];
    const sourceLocator = path.resolve(filePath || dbPath || tabId);
    const records = [];
    const seen = new Set();
    let duplicates = 0;
    let ordinal = 0;

    const reader = await this.openTabReader({ tabId, dbPath });
    try {
      const total = await reader.count();
      let cursor = -1;
      let read = 0;
      while (read < total) {
        const rows = await reader.page(cursor, READ_BATCH);
        if (!rows.length) break;
        cursor = rows[rows.length - 1].__flair_rowid;
        for (const row of rows) {
          ordinal += 1;
          const attribute = {};
          for (const header of headerList) attribute[header] = row[header];
          const mapped = mapper(attribute, { headerIndex, tsHeaders });
          if (!mapped.sourceRecordKey) mapped.sourceRecordKey = `row=${ordinal + 1}`;
          mapped.recordId = sourceRecordId({
            caseId: this.caseId,
            evidenceId,
            parserId,
            parserIdentityVersion: parserVersion,
            sourceRecordKey: mapped.sourceRecordKey,
          });
          if (seen.has(mapped.recordId)) { duplicates += 1; continue; }
          seen.add(mapped.recordId);
          records.push({
            ...mapped,
            evidenceId,
            parserId,
            parserVersion,
            sourceLocator,
            importBatchId,
            collectionId: undefined,
          });
        }
        read += rows.length;
        if (typeof onProgress === "function") onProgress({ read, total });
      }
    } finally {
      await reader.close();
    }
    return { records, duplicates, sourceLocator };
  }

  async openTabReader({ tabId, dbPath }) {
    if (this.attachTab) {
      const attached = await this.attachTab({ tabId, dbPath });
      return attached;
    }
    if (!dbPath || !fs.existsSync(dbPath)) {
      throw new CanonicalIngestError(`tab database not found for ${tabId}: ${dbPath}`, "E_TAB_DB_MISSING");
    }
    const alias = `tab_${String(tabId).replace(/[^a-zA-Z0-9_]/g, "_")}`;
    const connection = await this.connection();
    await connection.run(`ATTACH IF NOT EXISTS '${dbPath.replace(/'/g, "''")}' AS ${alias} (READ_ONLY)`);
    const escaped = `${alias}.main."data"`;
    return {
      async count() {
        const result = await connection.runAndReadAll(`SELECT COUNT(*) AS total FROM ${escaped}`);
        const rows = rowsOf(result);
        return Number(scalar(rows[0]?.total) ?? 0);
      },
      async page(after, limit) {
        // Keyset pagination: OFFSET over a 1M-row table re-sorts every batch.
        const result = await connection.runAndReadAll(
          `SELECT rowid AS __flair_rowid, * FROM ${escaped} WHERE rowid > ? ORDER BY rowid LIMIT ?`,
          [after, limit],
        );
        return rowsOf(result);
      },
      async close() {
        try { await connection.run(`DETACH ${alias}`); } catch (error) { dbg("CANONICAL", "detach failed", { message: error?.message }); }
      },
    };
  }

  // ---------------------------------------------------------------- merge

  /**
   * Merges the staged rows into the canonical plane in one transaction.
   *
   * `forensic_events` dedupes on (evidence_id, parser_id, source_record_key); every
   * staged row that survives gets a facet and an observation entry, so a re-import
   * still records that the analyst observed the same record again (§6.1).
   */
  async mergeBatch(importBatchId) {
    const connection = await this.connection();
    const staged = await this.stagedCount(importBatchId);
    if (!staged) {
      await this.finishBatch(importBatchId, { staged: 0, inserted: 0, observations: 0 });
      return { staged: 0, inserted: 0, observations: 0, facets: 0 };
    }

    await connection.run("BEGIN TRANSACTION");
    try {
      await connection.run(
        `INSERT INTO forensic_events(
           record_id, case_id, asset_id, evidence_id, collection_id, import_batch_id, tool_execution_id, native_output_id,
           timestamp_utc, timestamp_original, timezone_original, timestamp_precision, timestamp_status,
           category, action, outcome, source_product, source_provider, source_channel, source_event_code,
           severity, user_name, computer_name, message, summary, source_locator, source_record_key,
           parser_id, parser_version, raw_record_json, created_at_utc)
         SELECT s.record_id, ?, NULL, s.evidence_id, NULL, s.import_batch_id, s.tool_execution_id, s.native_output_id,
                s.timestamp_utc, s.timestamp_original, NULL, NULL, s.timestamp_status,
                s.category, s.action, s.outcome, s.source_product, s.source_provider, s.source_channel, s.source_event_code,
                s.severity, s.user_name, s.computer_name, s.message, s.summary, s.source_locator, s.source_record_key,
                s.parser_id, s.parser_version, s.raw_record_json, current_timestamp
         FROM ${STAGING_TABLE} s
         WHERE s.import_batch_id = ?
         ON CONFLICT (evidence_id, parser_id, source_record_key) DO NOTHING`,
        [this.caseId, importBatchId],
      );

      // Facets are replaced per record so a repaired parser corrects the facet instead
      // of leaving a stale half behind (same rule as CanonicalWriter.writeFacets).
      // Staged rows carry the short kind ("authentication"); the tables are suffixed.
      for (const [table, columns] of Object.entries(FACET_TABLES)) {
        const kind = table.replace(/_facets$/, "");
        await connection.run(
          `DELETE FROM ${table} WHERE record_id IN (SELECT record_id FROM ${STAGING_TABLE} WHERE import_batch_id = ? AND facet_kind = ?)`,
          [importBatchId, kind],
        );
        const projections = columns.map((column) => {
          // Numeric facet columns must not be written as JSON strings: a port of 445
          // stored as '445' silently fails every range query later.
          const numeric = NUMERIC_FACET_COLUMNS.has(column);
          return numeric
            ? `TRY_CAST(json_extract_string(s.facet_json, '$.${column}') AS BIGINT)`
            : `json_extract_string(s.facet_json, '$.${column}')`;
        }).join(", ");
        await connection.run(
          `INSERT INTO ${table}(record_id, ${columns.join(", ")})
           SELECT s.record_id, ${projections}
           FROM ${STAGING_TABLE} s
           WHERE s.import_batch_id = ? AND s.facet_kind = ?`,
          [importBatchId, kind],
        );
      }

      await connection.run(
        `INSERT INTO record_observations(record_id, import_batch_id, native_output_id, observed_at_utc)
         SELECT s.record_id, s.import_batch_id, s.native_output_id, current_timestamp
         FROM ${STAGING_TABLE} s
         WHERE s.import_batch_id = ?
         ON CONFLICT (record_id, import_batch_id) DO NOTHING`,
        [importBatchId],
      );

      const insertedRows = await connection.runAndReadAll(
        `SELECT COUNT(*) AS total FROM forensic_events WHERE import_batch_id = ?`, [importBatchId],
      );
      const inserted = Number(scalar(rowsOf(insertedRows)[0]?.total) ?? 0);
      const facetRows = await connection.runAndReadAll(
        `SELECT COUNT(*) AS total FROM ${STAGING_TABLE} WHERE import_batch_id = ? AND facet_kind IS NOT NULL`, [importBatchId],
      );
      const facets = Number(scalar(rowsOf(facetRows)[0]?.total) ?? 0);
      const authFacetRows = await connection.runAndReadAll(
        `SELECT COUNT(*) AS total FROM ${STAGING_TABLE} WHERE import_batch_id = ? AND facet_kind = 'authentication'`,
        [importBatchId],
      );
      const authFacets = Number(scalar(rowsOf(authFacetRows)[0]?.total) ?? 0);

      await connection.run("COMMIT");
      await this.discardStaging(importBatchId);
      await this.finishBatch(importBatchId, { staged, inserted, observations: staged, facets, authFacets });

      // The logon graph is materialised from facets, so it has to be rebuilt after any
      // import that wrote authentication facets — otherwise the Logons view stays empty
      // for every case, which is exactly what happened before this call existed. A
      // rebuild failure is reported, not swallowed: a stale graph is worse than a loud one.
      let authGraph = null;
      if (authFacets > 0) {
        const { CanonicalWriter } = require("./canonical-writer");
        const writer = new CanonicalWriter({ connect: () => this.connection(), caseId: this.caseId, now: this.now });
        authGraph = await writer.rebuildAuthenticationGraph({ parameters: { source: "import" } });
        writer.close?.();
      }
      return { staged, inserted, observations: staged, facets, authFacets, authGraph };
    } catch (error) {
      try { await connection.run("ROLLBACK"); } catch {}
      this.failBatch(importBatchId, error, { staged });
      throw error;
    }
  }

  async finishBatch(importBatchId, { staged, inserted, observations, facets, authFacets = 0 }) {
    this.markBatch(importBatchId, "committed", {
      staged,
      committed: inserted,
      skipped: Math.max(0, staged - inserted),
      details: { observations, facets, authFacets },
    });
  }

  /**
   * Full import for one tab: stage → validate → merge. Returns a summary the IPC layer
   * reports verbatim; it never claims rows were written when they were not.
   */
  async ingestTab({ tabId, dbPath, filePath, headers, tsColumns, evidenceId, parserId, parserVersion = PARSER_VERSION, mode = "canonical", onProgress }) {
    const resolvedParser = parserId || parserIdForFile(filePath);
    const ledger = this.beginBatch({ evidenceId, parserId: resolvedParser, parserVersion, sourceLocator: filePath || dbPath, mode });
    try {
      const mapped = await this.mapTabRows({
        tabId, dbPath, filePath, headers, tsColumns, evidenceId,
        importBatchId: ledger.importBatchId, parserId: resolvedParser, parserVersion,
        onProgress: (event) => { if (typeof onProgress === "function") onProgress({ phase: "mapping", ...event }); },
      });
      this.setExpectedCount(ledger.importBatchId, mapped.records.length);
      await this.stageRows(ledger.importBatchId, mapped.records, {
        batch: { onStaged: (count) => { if (typeof onProgress === "function") onProgress({ phase: "staging", staged: count, total: mapped.records.length }); } },
      });
      const staged = await this.stagedCount(ledger.importBatchId);
      if (staged !== mapped.records.length) {
        throw new CanonicalIngestError(`staged ${staged} of ${mapped.records.length} records`, "E_STAGE_COUNT_MISMATCH");
      }
      const merged = await this.mergeBatch(ledger.importBatchId);
      return {
        ...merged,
        importBatchId: ledger.importBatchId,
        parserId: resolvedParser,
        duplicates: mapped.duplicates,
        sourceLocator: mapped.sourceLocator,
      };
    } catch (error) {
      await this.discardStaging(ledger.importBatchId);
      this.failBatch(ledger.importBatchId, error, { staged: 0 });
      throw error;
    }
  }
}

const FACET_TABLES = Object.freeze({
  process_facets: ["process_id", "parent_process_id", "process_guid", "parent_guid", "image", "command_line", "working_directory", "integrity_level", "hashes_json"],
  file_facets: ["path", "file_name", "extension", "size_bytes", "file_reference", "operation", "hashes_json", "entropy"],
  network_facets: ["direction", "protocol", "source_ip", "source_port", "destination_ip", "destination_port", "destination_hostname"],
  registry_facets: ["hive", "key_path", "value_name", "value_type", "value_data"],
  authentication_facets: ["logon_id", "logon_type", "source_account", "target_account", "source_host", "target_host", "source_ip"],
});

module.exports = {
  CanonicalIngest,
  CanonicalIngestError,
  PARSER_IDS,
  PARSER_VERSION,
  parserIdForFile,
  parserIdForSource,
  mapEvtxRow,
  mapMftRow,
  mapUsnRow,
  mapPlasoRow,
  mapGenericRow,
  __test__: { toIso, scalar, sqlTimestamp, normalizeKey, logonType, FACET_TABLES },
};
