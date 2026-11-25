const crypto = require("crypto");
const { uuidV7 } = require("../cases/ids");
const { transaction } = require("../storage/sqlite");

const RULE_VERSION = "1";
function stable(value) { return JSON.stringify(value, Object.keys(value).sort()); }
function severityRank(value) { return ({ info: 0, low: 1, medium: 2, high: 3, critical: 4 })[value] ?? -1; }

function deriveProcessTree(processes) {
  const byPid = new Map();
  for (const process of processes) {
    const list = byPid.get(process.pid) || [];
    list.push(process); byPid.set(process.pid, list);
  }
  return processes.map((process) => {
    const candidates = byPid.get(process.parent_pid) || [];
    const parent = candidates.find((item) => !process.create_time_utc || !item.create_time_utc || item.create_time_utc <= process.create_time_utc) || candidates[0] || null;
    return { ...process, parentMemoryProcessId: parent?.memory_process_id || null, parentResolved: process.parent_pid == null || process.parent_pid === 0 || Boolean(parent) };
  });
}

function analyzeMemoryRun(db, memoryRunId) {
  const run = db.prepare("SELECT memory_run_id FROM memory_analysis_runs WHERE memory_run_id=?").get(memoryRunId);
  if (!run) throw new Error("Memory analysis run not found");
  const processes = db.prepare("SELECT * FROM memory_processes WHERE memory_run_id=? ORDER BY pid, create_time_utc").all(memoryRunId);
  const regions = db.prepare("SELECT * FROM memory_regions WHERE memory_run_id=?").all(memoryRunId);
  const network = db.prepare("SELECT * FROM memory_network WHERE memory_run_id=?").all(memoryRunId);
  const tree = deriveProcessTree(processes);
  const findings = [];
  const add = (process, ruleId, severity, title, explanation, evidence) => findings.push({ process, ruleId, severity, title, explanation, evidence });
  for (const process of tree) {
    if (!process.parentResolved && process.parent_pid > 0) add(process, "memory.process.orphan-parent", "medium", "Parent process is absent", "The captured process names a parent PID that is not present in this run. This can reflect termination, incomplete capture, or manipulation; it is not proof of malicious activity.", { pid: process.pid, parentPid: process.parent_pid });
    if (process.parentMemoryProcessId) {
      const parent = tree.find((item) => item.memory_process_id === process.parentMemoryProcessId);
      if (parent?.create_time_utc && process.create_time_utc && parent.create_time_utc > process.create_time_utc) add(process, "memory.process.parent-after-child", "high", "Parent timestamp follows child", "The resolved parent create time is later than the child create time. Validate clock and parser semantics before treating this as tampering.", { pid: process.pid, parentPid: process.parent_pid, childCreateTime: process.create_time_utc, parentCreateTime: parent.create_time_utc });
    }
    const suspiciousRegions = regions.filter((region) => region.memory_process_id === process.memory_process_id && /execute/i.test(region.protection || "") && !String(region.mapped_path || "").trim());
    if (suspiciousRegions.length) add(process, "memory.region.unbacked-executable", "high", "Unbacked executable memory", "One or more executable VAD regions have no mapped file path. JIT runtimes and unpackers can be legitimate; inspect bytes and surrounding allocation metadata.", { count: suspiciousRegions.length, regionIds: suspiciousRegions.slice(0, 50).map((item) => item.memory_region_id) });
    const remote = network.filter((item) => item.memory_process_id === process.memory_process_id && item.remote_address && !["0.0.0.0", "::", "*"].includes(item.remote_address));
    if (remote.length) add(process, "memory.network.remote-endpoint", "info", "Process has remote network endpoints", "The process owns captured network endpoints with a non-wildcard remote address. This is contextual pivot data, not an anomaly by itself.", { count: remote.length, networkIds: remote.slice(0, 50).map((item) => item.memory_network_id) });
  }
  const insert = db.prepare(`INSERT OR IGNORE INTO memory_findings(memory_finding_id, memory_run_id, memory_process_id, rule_id, rule_version, severity, title, explanation, evidence_json, created_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  transaction(db, () => {
    db.prepare("DELETE FROM memory_findings WHERE memory_run_id=? AND rule_version=?").run(memoryRunId, RULE_VERSION);
    for (const item of findings) insert.run(uuidV7(), memoryRunId, item.process.memory_process_id, item.ruleId, RULE_VERSION, item.severity, item.title, item.explanation, stable(item.evidence), new Date().toISOString());
  });
  return { memoryRunId, ruleVersion: RULE_VERSION, processCount: processes.length, findingCount: findings.length, bySeverity: Object.fromEntries(["info", "low", "medium", "high", "critical"].map((value) => [value, findings.filter((item) => item.severity === value).length])), tree };
}

function listMemoryInvestigation(db, caseId, { memoryRunId = null, limit = 500, offset = 0 } = {}) {
  const runs = db.prepare(`SELECT r.*, i.evidence_id, i.image_sha256, i.size_bytes FROM memory_analysis_runs r JOIN memory_images i ON i.memory_image_id=r.memory_image_id WHERE i.case_id=? ORDER BY r.started_at_utc DESC`).all(caseId);
  const selected = memoryRunId || runs[0]?.memory_run_id;
  if (!selected) return { runs, selectedRunId: null, processes: [], findings: [], coverage: {} };
  if (!runs.some((run) => run.memory_run_id === selected)) throw new Error("Memory run does not belong to the active case");
  const bounded = Math.max(1, Math.min(2000, Number(limit) || 500));
  const skip = Math.max(0, Number(offset) || 0);
  const processes = db.prepare(`SELECT p.*, (SELECT COUNT(*) FROM memory_modules m WHERE m.memory_process_id=p.memory_process_id) module_count, (SELECT COUNT(*) FROM memory_regions v WHERE v.memory_process_id=p.memory_process_id) region_count, (SELECT COUNT(*) FROM memory_network n WHERE n.memory_process_id=p.memory_process_id) network_count, (SELECT COUNT(*) FROM memory_findings f WHERE f.memory_process_id=p.memory_process_id) finding_count FROM memory_processes p WHERE p.memory_run_id=? ORDER BY p.pid LIMIT ? OFFSET ?`).all(selected, bounded, skip);
  const findings = db.prepare("SELECT * FROM memory_findings WHERE memory_run_id=? ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, rule_id LIMIT 2000").all(selected);
  const coverage = Object.fromEntries(["processes", "modules", "handles", "network", "regions", "findings", "recovered_artifacts"].map((name) => [name, Number(db.prepare(`SELECT COUNT(*) AS count FROM memory_${name} WHERE memory_run_id=?`).get(selected)?.count || 0)]));
  return { runs, selectedRunId: selected, processes, findings, coverage };
}

module.exports = { RULE_VERSION, analyzeMemoryRun, deriveProcessTree, listMemoryInvestigation, severityRank };
