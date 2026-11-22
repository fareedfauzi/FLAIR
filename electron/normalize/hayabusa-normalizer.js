const fs = require("fs");
const path = require("path");
const readline = require("readline");
const { once } = require("events");
const { sourceRecordId, uuidV5, FLAIR_RECORD_NAMESPACE } = require("./provenance");

function value(object, ...keys) {
  for (const key of keys) if (object[key] !== undefined && object[key] !== null) return object[key];
  return "";
}

async function writeLine(stream, object) {
  if (!stream.write(`${JSON.stringify(object)}\n`)) await once(stream, "drain");
}

async function normalizeHayabusaJsonl({ inputPath, outputPath, coveragePath, caseId, jobId, evidenceByFile = {}, signal }) {
  const evidenceMap = new Map(Object.entries(evidenceByFile).map(([key, item]) => [key.toLowerCase(), item]));
  const input = fs.createReadStream(inputPath, { encoding: "utf8", highWaterMark: 256 * 1024 });
  const output = fs.createWriteStream(outputPath, { flags: "wx", mode: 0o600 });
  const lines = readline.createInterface({ input, crlfDelay: Infinity });
  const coverage = { totalLines: 0, parsedRecords: 0, detectionRecords: 0, resolvedSourceRecords: 0, unresolvedSourceRecords: 0, malformedLines: 0, unresolvedReasons: {} };
  const unresolved = (reason) => { coverage.unresolvedSourceRecords++; coverage.unresolvedReasons[reason] = (coverage.unresolvedReasons[reason] || 0) + 1; };
  try {
    for await (const line of lines) {
      if (signal?.aborted) throw Object.assign(new Error("Hayabusa normalization cancelled"), { name: "AbortError" });
      if (!line.trim()) continue;
      coverage.totalLines++;
      let row;
      try { row = JSON.parse(line); coverage.parsedRecords++; } catch { coverage.malformedLines++; continue; }
      const ruleTitle = String(value(row, "RuleTitle", "rule_title"));
      if (!ruleTitle) continue;
      coverage.detectionRecords++;
      const evtxFile = String(value(row, "EvtxFile", "evtx_file"));
      const recordNumber = String(value(row, "RecordID", "record_id"));
      const evidence = evidenceMap.get(path.resolve(evtxFile || ".").toLowerCase()) || evidenceMap.get(path.basename(evtxFile).toLowerCase());
      let sourceId = null;
      if (!evidence) unresolved(evtxFile ? "evidence-not-mapped" : "missing-evtx-file");
      else if (!recordNumber) unresolved("missing-record-id");
      else {
        sourceId = sourceRecordId({ caseId, evidenceId: evidence.evidenceId || evidence, parserId: "irflow.evtx", parserIdentityVersion: "1", sourceRecordKey: `evtx-record:${recordNumber}` });
        coverage.resolvedSourceRecords++;
      }
      const ruleId = String(value(row, "RuleID", "rule_id") || ruleTitle);
      const nativeKey = [sourceId || `job:${jobId}:line:${coverage.totalLines}`, ruleId, String(value(row, "Timestamp", "timestamp"))].join("\n");
      await writeLine(output, {
        detection_id: uuidV5(FLAIR_RECORD_NAMESPACE, `hayabusa\n${caseId}\n${nativeKey}`),
        case_id: caseId,
        evidence_id: evidence?.evidenceId || evidence || null,
        source_record_id: sourceId,
        source_locator: evtxFile && recordNumber ? `evtx://${evtxFile}#record=${recordNumber}` : null,
        tool: { id: "yamato.hayabusa", job_id: jobId },
        rule: { id: ruleId, title: ruleTitle, file: String(value(row, "RuleFile", "rule_file")) || null },
        severity: String(value(row, "Level", "level")).toLowerCase() || null,
        timestamp: String(value(row, "Timestamp", "timestamp")) || null,
        asset: String(value(row, "Computer", "computer")) || null,
        event: { channel: String(value(row, "Channel", "channel")) || null, code: String(value(row, "EventID", "event_id")) || null, record_id: recordNumber || null },
        source_link_state: sourceId ? "resolved" : "unresolved",
      });
    }
  } finally {
    lines.close();
    output.end();
    await once(output, "close");
  }
  fs.writeFileSync(coveragePath, `${JSON.stringify(coverage, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  return coverage;
}

module.exports = { normalizeHayabusaJsonl };
