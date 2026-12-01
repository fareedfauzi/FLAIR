# Linux, macOS and cloud log parsers

`electron/parsers/platform-logs.js` turns platform logs into timeline tabs. The Formats
menu entries under **Tools → Platforms → Linux / macOS / Cloud** open the normal file
dialog; the format is identified from the file's **contents**, so a `.json`, `.log`,
`.txt` or extensionless export all import.

This page documents what each parser produces, what it derives, and what it does not do.

## Supported formats

| Source | Detected as | Rows produced from |
| --- | --- | --- |
| `/var/log/auth.log`, `/var/log/secure`, rsyslog text, `journalctl` short output | `linux-syslog` | one row per syslog line; continuation lines append to the previous message |
| `journalctl -o json` / `-o json-pretty` | `linux-journald` | one row per JSON object |
| `log show --style json` (macOS) | `macos-unifiedlog` | one row per log record |
| AWS CloudTrail (array or `{"Records":[…]}`) | `cloud-aws-cloudtrail` | one row per trail record |
| Azure / Entra ID sign-in log (`{"value":[…]}`) | `cloud-azure-signin` | one row per sign-in |
| GCP Cloud Audit Log (`{"entries":[…]}`) | `cloud-gcp-audit` | one row per audit entry |
| Okta `/api/v1/logs` | `cloud-okta` | one row per system-log event |
| Microsoft 365 unified audit (`{"Operations":[…]}`) | `cloud-m365-audit` | one row per audit record |

## Columns

Every format leads with `Time`, then source-specific columns. Missing fields are left
empty rather than filled with a placeholder, and no source object is stored whole — a
CloudTrail record can be tens of kilobytes and would triple the database for no analytic
gain. Long text fields are clipped with a visible `…`.

## Derived fields, and why they are marked

- **`Time Note`** (syslog only). RFC 3164 syslog has no year. The year is taken from the
  file's modification time, and the row says `year from file time`. If the derived date
  would land more than 36 hours after the file was last written, the year rolls back —
  a December auth.log opened in January is last year's.
- **`Event Type` / `Outcome`.** syslog messages are classified into `ssh-accept`,
  `ssh-failure`, `ssh-invalid-user`, `ssh-auth-failure`, `ssh-session-open`,
  `ssh-session-close`, `sudo-command`, `su`, `cron`, `session`, `authorization`,
  `kernel`, `service`, or `unclassified`. Cloud events map to `signin-success`,
  `signin-failure`, `api-call`, `api-failure`, `audit-operation`, `audit-delete`.
  Anything unrecognised is `unclassified` with the raw message preserved — the parser
  does not guess.
- **`User` / `Source IP`.** Extracted from the message text (`for <user> from <ip>`,
  `rhost=`, `USER=`) or from the structured field when the source is JSON.

## Canonical plane

Imported rows feed the canonical investigation plane like any other parser, with parser
ids `flair.parser.linux-syslog`, `flair.parser.azure-signin`, and so on. Authentication
events (ssh accept/failure, sudo, su, sign-ins, Okta session events) emit authentication
facets, so the **Logons** view draws Linux and cloud edges next to Windows 4624s. The
logon graph is rebuilt after an import that wrote authentication facets.

## Limits — read before relying on this

- **Not implemented:** Linux shell history (`~/.bash_history`), auditd `audit.log`
  records, and `last`/`wtmp` binary records; macOS FSEvents (`fseventsd`), quarantine
  (`com.apple.quarantine` xattrs), and TCC (`TCC.db`) databases; Azure activity logs
  (only Entra *sign-in* logs are supported). Those need binary or SQLite readers, not a
  text parser, and are not in this build.
- **Container JSON is bounded at 512 MiB.** A `{"Records":[…]}` document is parsed
  whole; JSON-lines files stream with no cap. Above the limit the import fails with a
  message telling you to split the file or export JSON-lines.
- **A truncated final record is dropped**, not repaired. The imported row count is
  authoritative; it is never inflated to match a partial parse.
- **No syslog severity** in RFC 3164 lines (the priority only exists in RFC 5424's
  `<PRI>` prefix), so `Severity` is empty for classic auth.log and the interval
  between an SSH failure burst and an accept is the reliable signal instead.
- **No payload decoding.** CloudTrail `requestParameters` and user agents are stored as
  text; base64/GZIP payloads inside records are not inflated.
- These parsers were written against the documented export shapes and synthetic
  fixtures, **not** against real customer captures. If a vendor changes its export,
  detection is content-based and may stop matching — the failure mode is a clear
  "not a recognised format" error, not a silently wrong table.
