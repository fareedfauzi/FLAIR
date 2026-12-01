import { useCallback, useEffect, useState } from "react";
import ArtifactDetailPanel from "../components/ArtifactDetailPanel";
import { CaseTimeline, DetectionExplorer, AuthenticationGraph } from "./InvestigationViews";
import { ExportView } from "./ExportView";

const palette = {
  bg: "#0d1015", panel: "#151a21", panel2: "#1b212a", border: "#2a323d",
  text: "#edf0f4", muted: "#96a0ad", accent: "#e6b94f", danger: "#ef6a6a",
};

function unwrap(value) {
  if (value?.__ipcError) throw new Error(value.message || "The operation failed");
  return value;
}

function Button({ children, primary, ...props }) {
  return <button {...props} style={{
    border: `1px solid ${primary ? palette.accent : palette.border}`,
    background: primary ? palette.accent : palette.panel2,
    color: primary ? "#15120a" : palette.text,
    borderRadius: 7, padding: "9px 14px", fontWeight: 650, cursor: "pointer",
    ...props.style,
  }}>{children}</button>;
}

function StartScreen({ cases, refresh, onOpened }) {
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const run = async (operation) => {
    setError("");
    try { const result = unwrap(await operation()); if (result) onOpened(result); await refresh(); }
    catch (err) { setError(err.message); }
  };
  return <main style={{ minHeight: "100vh", background: palette.bg, color: palette.text, display: "grid", placeItems: "center", padding: 32 }}>
    <section style={{ width: "min(880px, 100%)" }}>
      <div style={{ color: palette.accent, fontSize: 12, fontWeight: 800, letterSpacing: ".16em" }}>FLAIR</div>
      <h1 style={{ margin: "10px 0 8px", fontSize: 34 }}>Open an investigation</h1>
      <p style={{ color: palette.muted, margin: "0 0 28px" }}>Cases keep evidence identity, provenance, analyst state, and processing history together.</p>
      {error && <div role="alert" style={{ border: `1px solid ${palette.danger}`, color: palette.danger, padding: 12, borderRadius: 7, marginBottom: 16 }}>{error}</div>}
      <div style={{ display: "grid", gridTemplateColumns: "1fr auto auto", gap: 10, marginBottom: 28 }}>
        <input value={name} onChange={(event) => setName(event.target.value)} placeholder="New case name" style={{ background: palette.panel, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 7, padding: "10px 12px" }} />
        <Button primary disabled={!name.trim()} onClick={() => run(() => window.tle.createCaseDialog({ name: name.trim() }))}>Create case</Button>
        <Button onClick={() => run(() => window.tle.openCaseDialog())}>Open folder…</Button>
      </div>
      <div style={{ border: `1px solid ${palette.border}`, background: palette.panel, borderRadius: 10, overflow: "hidden" }}>
        <div style={{ padding: "12px 16px", borderBottom: `1px solid ${palette.border}`, fontWeight: 700 }}>Recent cases</div>
        {cases.length === 0 ? <div style={{ padding: 24, color: palette.muted }}>No cases in the rebuildable local catalog.</div> : cases.map((item) =>
          <button key={item.case_id} onClick={() => run(() => window.tle.openCase(item.workspace_path))} style={{ width: "100%", border: 0, borderBottom: `1px solid ${palette.border}`, background: "transparent", color: palette.text, padding: "13px 16px", textAlign: "left", cursor: "pointer" }}>
            <div style={{ fontWeight: 650 }}>{item.name}</div><div style={{ color: palette.muted, fontSize: 12, marginTop: 3 }}>{item.workspace_path}</div>
          </button>)}
      </div>
    </section>
  </main>;
}

function Dashboard({ data, go }) {
  const cards = [
    ["Assets", data.assetCount], ["Collections", data.collectionCount],
    ["Evidence items", data.evidenceCount], ["Unavailable", data.missingEvidenceCount],
  ];
  return <section style={{ padding: 28 }}>
    <h1 style={{ marginTop: 0 }}>{data.name}</h1>
    <p style={{ color: palette.muted }}>{data.workspacePath}</p>
    {data.mode === "read-only" && <p style={{ color: palette.accent }}>This case is already open elsewhere and is available read-only.</p>}
    <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(130px, 1fr))", gap: 12, margin: "24px 0" }}>
      {cards.map(([label, value]) => <div key={label} style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 18 }}><div style={{ color: palette.muted, fontSize: 12 }}>{label}</div><div style={{ fontSize: 28, fontWeight: 750, marginTop: 6 }}>{value}</div></div>)}
    </div>
    <div style={{ display: "flex", gap: 10 }}><Button primary onClick={() => go("timeline")}>Open timeline</Button><Button onClick={() => go("evidence")}>Evidence & artifacts</Button></div>
  </section>;
}

function EvidenceExplorer({ rows, reload }) {
  return <section style={{ padding: 24, overflow: "auto" }}>
    <h1 style={{ marginTop: 0 }}>Evidence & Artifact Explorer</h1>
    <div style={{ border: `1px solid ${palette.border}`, borderRadius: 8, overflow: "hidden" }}>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}><thead><tr>{["Artifact", "Collection", "Asset", "Status", "Source path", "SHA-256", "Actions"].map((h) => <th key={h} style={{ background: palette.panel2, color: palette.muted, textAlign: "left", padding: 10 }}>{h}</th>)}</tr></thead>
      <tbody>{rows.length === 0 ? <tr><td colSpan="7" style={{ padding: 24, color: palette.muted }}>No evidence registered yet. Files imported from the timeline are registered automatically.</td></tr> : rows.map((row) => <tr key={row.evidence_id} style={{ borderTop: `1px solid ${palette.border}` }}>
        <td style={{ padding: 10 }}>{row.artifact_type}</td><td style={{ padding: 10 }}>{row.collection_name}</td><td style={{ padding: 10 }}>{row.asset_name || "—"}</td>
        <td style={{ padding: 10, color: row.availability === "available" ? "#79d79b" : palette.danger }}>{row.availability}</td>
        <td style={{ padding: 10, maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{row.current_path || row.original_path}</td>
        <td style={{ padding: 10, fontFamily: "monospace", maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis" }}>{row.sha256 || "not verified"}</td>
        <td style={{ padding: 10, whiteSpace: "nowrap" }}><Button style={{ padding: "5px 8px", fontSize: 11 }} onClick={async () => { unwrap(await window.tle.verifyCaseEvidence(row.evidence_id)); await reload(); }}>Verify</Button>{row.availability !== "available" && <Button style={{ padding: "5px 8px", marginLeft: 6, fontSize: 11 }} onClick={async () => { unwrap(await window.tle.reconnectCaseEvidence(row.evidence_id)); await reload(); }}>Reconnect</Button>}</td>
      </tr>)}</tbody></table>
    </div>
  </section>;
}

function ProcessingDashboard() {
  const [jobs, setJobs] = useState([]);
  const [tools, setTools] = useState([]);
  const [adapterId, setAdapterId] = useState("yamato.hayabusa");
  const [inputPath, setInputPath] = useState("");
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    setJobs(unwrap(await window.tle.listProcessingJobs()) || []);
    setTools(unwrap(await window.tle.listTrustedTools()) || []);
  }, []);
  useEffect(() => { refresh().catch((err) => setError(err.message)); return window.tle.onProcessingChanged(() => refresh().catch(() => {})); }, [refresh]);
  const adapterTools = tools.filter((tool) => tool.tool_id === adapterId);
  const approved = adapterTools.find((tool) => tool.approval_state === "approved");
  const pickAndProbe = async () => {
    setError("");
    try {
      const executablePath = await window.tle.pickToolExecutable();
      if (!executablePath) return;
      unwrap(await window.tle.probeTool({ toolId: adapterId, executablePath, licenceId: "AGPL-3.0" }));
      await refresh();
    } catch (err) { setError(err.message); }
  };
  const submit = async () => {
    setError("");
    try {
      if (!approved) throw new Error("Approve the selected tool build first");
      const sourceJob = adapterId === "yamato.takajo" ? jobs.find((job) => job.adapterId === "yamato.hayabusa" && job.state === "completed") : null;
      const input = adapterId === "yamato.hayabusa"
        ? { evtxDirectory: inputPath }
        : { timelinePath: inputPath, sourceAdapterId: "yamato.hayabusa", sourceJobId: sourceJob?.jobId };
      unwrap(await window.tle.submitProcessingJob({
        adapterId, input, config: adapterId === "yamato.hayabusa" ? { profile: "verbose", outputMode: "jsonl", toolVersion: approved.version } : {},
        executablePath: approved.executable_path, executableSha256: approved.executable_sha256,
        dependencies: sourceJob ? [sourceJob.jobId] : [],
      }));
      await refresh();
    } catch (err) { setError(err.message); }
  };
  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Processing</h1>
    {error && <div style={{ color: palette.danger, border: `1px solid ${palette.danger}`, padding: 10, borderRadius: 7, marginBottom: 12 }}>{error}</div>}
    <div style={{ display: "grid", gridTemplateColumns: "180px 1fr auto auto", gap: 8, background: palette.panel, border: `1px solid ${palette.border}`, padding: 14, borderRadius: 9 }}>
      <select value={adapterId} onChange={(event) => { setAdapterId(event.target.value); setInputPath(""); }} style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }}><option value="yamato.hayabusa">Hayabusa</option><option value="yamato.takajo">Takajo</option></select>
      <input value={inputPath} onChange={(event) => setInputPath(event.target.value)} placeholder={adapterId === "yamato.hayabusa" ? "EVTX folder" : "Catalogued Hayabusa timeline.jsonl"} style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }} />
      <Button onClick={async () => { const selected = await window.tle.pickProcessingInput(adapterId === "yamato.hayabusa" ? "evtx-directory" : "hayabusa-jsonl"); if (selected) setInputPath(selected); }}>Browse…</Button>
      <Button primary disabled={!inputPath || !approved} onClick={submit}>Queue job</Button>
    </div>
    <div style={{ marginTop: 18, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
      <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14 }}><div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}><strong>Tool trust</strong><Button onClick={pickAndProbe}>Probe executable…</Button></div>
        {adapterTools.length === 0 ? <p style={{ color: palette.muted }}>No build probed for this adapter.</p> : adapterTools.map((tool) => <div key={`${tool.executable_path}-${tool.executable_sha256}`} style={{ borderTop: `1px solid ${palette.border}`, marginTop: 10, paddingTop: 10 }}><div>{tool.executable_path}</div><div style={{ color: palette.muted, fontSize: 11, fontFamily: "monospace" }}>{tool.executable_sha256}</div><div style={{ marginTop: 6 }}>{tool.approval_state === "approved" ? <span style={{ color: "#79d79b" }}>Approved</span> : <Button onClick={async () => { await window.tle.approveTool({ toolId: tool.tool_id, executablePath: tool.executable_path, sha256: tool.executable_sha256 }); await refresh(); }}>Approve this exact hash</Button>}</div></div>)}
      </div>
      <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14 }}><strong>Durable jobs</strong>
        {jobs.length === 0 ? <p style={{ color: palette.muted }}>No jobs queued.</p> : jobs.map((job) => <div key={job.jobId} style={{ borderTop: `1px solid ${palette.border}`, marginTop: 10, paddingTop: 10 }}><div style={{ display: "flex", justifyContent: "space-between" }}><span>{job.adapterId}</span><strong>{job.state}</strong></div><div style={{ color: palette.muted, fontSize: 11 }}>{job.jobId}</div><div style={{ marginTop: 6 }}>{["running", "cancelling"].includes(job.state) && <Button onClick={async () => { await window.tle.cancelProcessingJob(job.jobId); await refresh(); }}>Cancel</Button>}{["failed", "cancelled", "interrupted"].includes(job.state) && <Button onClick={async () => { await window.tle.retryProcessingJob(job.jobId); await refresh(); }}>Retry</Button>}</div></div>)}
      </div>
    </div>
  </section>;
}

const scannerFieldLabels = {
  sourceRecordKey: "Record ID", recordType: "Record type", timestamp: "Timestamp",
  severity: "Severity", title: "Title", message: "Message", category: "Category",
};

function JunteiPackageImport() {
  const [rootPath, setRootPath] = useState("");
  const [reportedVersion, setReportedVersion] = useState("");
  const [inspection, setInspection] = useState(null);
  const [selected, setSelected] = useState([]);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const inspect = async (root = rootPath) => {
    setError(""); setStatus("");
    try {
      if (!root) throw new Error("Select a Juntei output folder first");
      const result = unwrap(await window.tle.inspectJunteiPackage(root, reportedVersion.trim() || null));
      setInspection(result);
      setSelected(result.recognized.filter((item) => item.templateName !== "Juntei auto-parse Manifest").map((item) => item.relativePath));
    } catch (err) { setError(err.message); }
  };
  const importPackage = async () => {
    setError(""); setStatus("");
    try {
      const result = unwrap(await window.tle.importJunteiPackage({ rootPath, reportedVersion: reportedVersion.trim() || null, selectedRelativePaths: selected }));
      setStatus(`Preserved ${result.items.length} validated files and queued ${result.enqueued} timeline imports.`);
    } catch (err) { setError(err.message); }
  };
  const toggle = (relativePath) => setSelected((current) => current.includes(relativePath) ? current.filter((item) => item !== relativePath) : [...current, relativePath]);
  return <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14, marginBottom: 16 }}>
    <h2 style={{ margin: "0 0 6px", fontSize: 17 }}>Existing Juntei output package</h2>
    <p style={{ color: palette.muted, marginTop: 0, fontSize: 12 }}>Import only. FLAIR does not start or bundle Juntei. Each selected CSV is schema-validated, hashed and copied into the case before timeline import.</p>
    {error && <div role="alert" style={{ color: palette.danger, marginBottom: 8 }}>{error}</div>}
    {status && <div style={{ color: "#79d79b", marginBottom: 8 }}>{status}</div>}
    <div style={{ display: "grid", gridTemplateColumns: "160px 1fr auto auto", gap: 8 }}>
      <input value={reportedVersion} onChange={(event) => setReportedVersion(event.target.value)} placeholder="Producer version, if known" style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }} />
      <input value={rootPath} readOnly placeholder="Juntei output folder" style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }} />
      <Button onClick={async () => { const root = unwrap(await window.tle.selectJunteiPackage()); if (root) { setRootPath(root); await inspect(root); } }}>Select folder…</Button>
      <Button disabled={!rootPath} onClick={() => inspect()}>Reinspect</Button>
    </div>
    {inspection && <div style={{ marginTop: 12, borderTop: `1px solid ${palette.border}`, paddingTop: 10 }}>
      <div style={{ color: inspection.contractState === "contract-version-match" ? "#79d79b" : palette.accent, fontSize: 12 }}>
        {inspection.recognized.length} validated CSV files · {inspection.contractState} · target remains Juntei {inspection.qualificationTarget.version}
      </div>
      {inspection.warnings.map((warning) => <div key={warning} style={{ color: palette.accent, fontSize: 12, marginTop: 5 }}>{warning}</div>)}
      {inspection.manifest && <div style={{ color: palette.muted, fontSize: 12, marginTop: 5 }}>Manifest: {inspection.manifest.rowCount} rows · {inspection.manifest.errors.length} reported errors</div>}
      <div style={{ maxHeight: 220, overflow: "auto", marginTop: 8, border: `1px solid ${palette.border}`, borderRadius: 6 }}>
        {inspection.recognized.filter((item) => item.templateName !== "Juntei auto-parse Manifest").map((item) => <label key={item.relativePath} style={{ display: "grid", gridTemplateColumns: "24px 220px 1fr", gap: 6, padding: "7px 9px", borderTop: `1px solid ${palette.border}`, fontSize: 12 }}><input type="checkbox" checked={selected.includes(item.relativePath)} onChange={() => toggle(item.relativePath)} /><span>{item.templateName}</span><span style={{ color: palette.muted }}>{item.relativePath}</span></label>)}
      </div>
      <div style={{ marginTop: 10, display: "flex", gap: 8 }}><Button onClick={() => setSelected(inspection.recognized.filter((item) => item.templateName !== "Juntei auto-parse Manifest").map((item) => item.relativePath))}>Select all</Button><Button onClick={() => setSelected([])}>Clear</Button><Button primary disabled={!selected.length} onClick={importPackage}>Preserve and import selected</Button></div>
    </div>}
  </div>;
}

function ScannerImports() {
  const [filePath, setFilePath] = useState("");
  const [toolName, setToolName] = useState("");
  const [inspection, setInspection] = useState(null);
  const [mapping, setMapping] = useState({});
  const [imports, setImports] = useState([]);
  const [records, setRecords] = useState([]);
  const [selectedImport, setSelectedImport] = useState(null);
  const [error, setError] = useState("");
  const [profiles, setProfiles] = useState([]);
  const [profileId, setProfileId] = useState("");
  const refresh = useCallback(async () => setImports(unwrap(await window.tle.listScannerImports()) || []), []);
  useEffect(() => { refresh().catch((err) => setError(err.message)); window.tle.listPhase3ToolProfiles().then((value) => setProfiles(unwrap(value) || [])).catch((err) => setError(err.message)); }, [refresh]);
  const inspect = async (selectedPath = filePath) => {
    setError("");
    try {
      if (!selectedPath) throw new Error("Select a scanner result file first");
      const result = profileId ? unwrap(await window.tle.inspectPhase3ToolSource(profileId, selectedPath)) : unwrap(await window.tle.inspectScannerImportSource(selectedPath));
      setInspection(result); setMapping(result.suggestedMapping || {});
    } catch (err) { setError(err.message); }
  };
  const runImport = async () => {
    setError("");
    try {
      if (!toolName.trim()) throw new Error("Enter the tool that produced this file");
      if (profileId) unwrap(await window.tle.importPhase3ToolResults({ profileId, filePath, mapping }));
      else unwrap(await window.tle.importScannerResults({ filePath, toolName: toolName.trim(), format: inspection.format, mapping }));
      setFilePath(""); setInspection(null); setMapping({}); await refresh();
    } catch (err) { setError(err.message); }
  };
  const openImport = async (item) => {
    setSelectedImport(item);
    setRecords(unwrap(await window.tle.listScannerRecords(item.scanner_import_id, { limit: 100 })) || []);
  };
  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Scanner result imports</h1>
    <p style={{ color: palette.muted }}>Bring in existing CSV, JSON, or JSONL results. FLAIR preserves the original file and keeps fields that are not mapped.</p>
    <JunteiPackageImport />
    {error && <div role="alert" style={{ color: palette.danger, border: `1px solid ${palette.danger}`, padding: 10, borderRadius: 7, marginBottom: 12 }}>{error}</div>}
    <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14 }}>
      <div style={{ display: "grid", gridTemplateColumns: "220px 180px 1fr auto", gap: 8 }}>
        <select value={profileId} onChange={(event) => { const id = event.target.value; setProfileId(id); const profile = profiles.find((item) => item.id === id); if (profile) setToolName(profile.name); }} style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }}><option value="">Generic scanner import</option>{profiles.map((profile) => <option key={profile.id} value={profile.id} disabled={profile.mode === "profile-only"}>{profile.name} · {profile.mode}</option>)}</select>
        <input value={toolName} onChange={(event) => setToolName(event.target.value)} placeholder="Tool name, e.g. THOR" style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }} />
        <input value={filePath} onChange={(event) => setFilePath(event.target.value)} placeholder="Result file" style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 8 }} />
        <Button onClick={async () => { const selected = await window.tle.pickScannerImportSource(); if (selected) { setFilePath(selected); await inspect(selected); } }}>Browse and inspect…</Button>
      </div>
      {inspection && <div style={{ marginTop: 14, borderTop: `1px solid ${palette.border}`, paddingTop: 12 }}>
        <div style={{ color: palette.muted, fontSize: 12, marginBottom: 8 }}>{inspection.format.toUpperCase()} · {inspection.headers.length} fields detected</div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(220px, 1fr))", gap: 8 }}>
          {Object.entries(scannerFieldLabels).map(([field, label]) => <label key={field} style={{ display: "grid", gridTemplateColumns: "110px 1fr", gap: 8, alignItems: "center", fontSize: 12 }}><span style={{ color: palette.muted }}>{label}</span><select value={mapping[field] || ""} onChange={(event) => setMapping((current) => ({ ...current, [field]: event.target.value || undefined }))} style={{ background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: 7 }}><option value="">Not mapped</option>{inspection.headers.map((header) => <option value={header} key={header}>{header}</option>)}</select></label>)}
        </div>
        <Button primary style={{ marginTop: 12 }} onClick={runImport}>Preserve and import</Button>
      </div>}
    </div>
    <div style={{ display: "grid", gridTemplateColumns: "minmax(320px, .8fr) minmax(480px, 1.2fr)", gap: 14, marginTop: 16 }}>
      <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14 }}><strong>Import history</strong>
        {imports.length === 0 ? <p style={{ color: palette.muted }}>No scanner results imported.</p> : imports.map((item) => <button key={item.scanner_import_id} onClick={() => openImport(item)} style={{ width: "100%", background: selectedImport?.scanner_import_id === item.scanner_import_id ? palette.panel2 : "transparent", color: palette.text, border: 0, borderTop: `1px solid ${palette.border}`, textAlign: "left", padding: "10px 4px", cursor: "pointer" }}><div><strong>{item.tool_name}</strong> · {item.state}</div><div style={{ color: palette.muted, fontSize: 11 }}>{item.record_count} records · {item.malformed_count} malformed</div></button>)}
      </div>
      <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14, overflow: "auto" }}><strong>Mapped and unmapped fields</strong>
        {!selectedImport ? <p style={{ color: palette.muted }}>Select an import to inspect its first 100 records.</p> : records.map((record) => <ArtifactDetailPanel key={record.scanner_record_id} palette={palette} title={`${record.title || record.record_type} · ${record.severity || "no severity"}`} fields={{ timestamp: record.timestamp_utc, category: record.category, message: record.message }} provenance={{ source: record.source_locator, evidenceId: record.evidence_id, importId: record.scanner_import_id }} raw={{ mapped: JSON.parse(record.mapped_json), unmapped: JSON.parse(record.unmapped_json) }} />)}
      </div>
    </div>
  </section>;
}

function MemoryInvestigation() {
  const [data, setData] = useState({ runs: [], selectedRunId: null, processes: [], findings: [], coverage: {} });
  const [error, setError] = useState("");
  const load = useCallback(async (memoryRunId) => {
    setError("");
    try { setData(unwrap(await window.tle.listMemoryInvestigation(memoryRunId ? { memoryRunId } : {}))); }
    catch (err) { setError(err.message); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const selectedRun = data.runs.find((item) => item.memory_run_id === data.selectedRunId);
  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Memory Investigation</h1>
    <p style={{ color: palette.muted }}>Typed process, VAD, module, handle and network evidence with explainable analytics. Findings are pivots, not automatic malware verdicts.</p>
    {error && <div role="alert" style={{ color: palette.danger }}>{error}</div>}
    <div style={{ display: "flex", gap: 8, alignItems: "center", background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 8, padding: 12 }}>
      <select value={data.selectedRunId || ""} onChange={(event) => load(event.target.value)} style={{ flex: 1, background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, padding: 8, borderRadius: 6 }}>
        {data.runs.length === 0 && <option value="">No normalized memory runs</option>}
        {data.runs.map((run) => <option key={run.memory_run_id} value={run.memory_run_id}>{run.engine_id} {run.engine_version} · {run.started_at_utc}</option>)}
      </select>
      <Button disabled={!data.selectedRunId} onClick={async () => { unwrap(await window.tle.analyzeMemoryRun(data.selectedRunId)); await load(data.selectedRunId); }}>Run explainable analytics</Button>
    </div>
    {selectedRun && <div style={{ display: "grid", gridTemplateColumns: "repeat(7, minmax(90px, 1fr))", gap: 8, marginTop: 12 }}>{Object.entries(data.coverage).map(([name, count]) => <div key={name} style={{ background: palette.panel, border: `1px solid ${palette.border}`, padding: 10, borderRadius: 7 }}><div style={{ color: palette.muted, fontSize: 10 }}>{name.replaceAll("_", " ")}</div><strong>{count}</strong></div>)}</div>}
    <div style={{ display: "grid", gridTemplateColumns: "minmax(460px, 1.2fr) minmax(360px, .8fr)", gap: 14, marginTop: 14 }}>
      <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 8, padding: 12, overflow: "auto" }}><strong>Processes</strong>
        {data.processes.length === 0 ? <p style={{ color: palette.muted }}>No process records in this run.</p> : data.processes.map((process) => <ArtifactDetailPanel key={process.memory_process_id} palette={palette} title={`${process.image_name} · PID ${process.pid} · ${process.finding_count} findings`} fields={{ parentPid: process.parent_pid, path: process.image_path, commandLine: process.command_line, user: process.user_identity, created: process.create_time_utc, modules: process.module_count, regions: process.region_count, network: process.network_count }} provenance={{ memoryRunId: process.memory_run_id, source: process.source_locator, processObject: process.process_object_address }} raw={process.raw_fields_json} />)}
      </div>
      <div style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 8, padding: 12, overflow: "auto" }}><strong>Explainable findings</strong>
        {data.findings.length === 0 ? <p style={{ color: palette.muted }}>Run analytics to generate contextual findings.</p> : data.findings.map((finding) => <ArtifactDetailPanel key={finding.memory_finding_id} palette={palette} title={`${finding.severity.toUpperCase()} · ${finding.title}`} fields={{ rule: `${finding.rule_id}@${finding.rule_version}`, explanation: finding.explanation }} provenance={{ memoryRunId: finding.memory_run_id, processId: finding.memory_process_id }} raw={finding.evidence_json} />)}
      </div>
    </div>
  </section>;
}

export default function CaseShell({ children }) {
  const [active, setActive] = useState(null);
  const [cases, setCases] = useState([]);
  const [dashboard, setDashboard] = useState(null);
  const [evidence, setEvidence] = useState([]);
  const [view, setView] = useState("dashboard");
  const refresh = useCallback(async () => {
    setCases(unwrap(await window.tle.listCases()) || []);
    const current = unwrap(await window.tle.getActiveCase());
    setActive(current);
    if (current) setDashboard(unwrap(await window.tle.getCaseDashboard()));
  }, []);
  useEffect(() => { refresh().catch(console.error); }, [refresh]);
  const go = async (target) => {
    if (target === "evidence") setEvidence(unwrap(await window.tle.listCaseEvidence()) || []);
    if (target === "dashboard") setDashboard(unwrap(await window.tle.getCaseDashboard()));
    setView(target);
  };
  if (!active) return <StartScreen cases={cases} refresh={refresh} onOpened={(item) => { setActive(item); setView("dashboard"); }} />;
  return <div style={{ minHeight: "100vh", background: palette.bg, color: palette.text }}>
    {/* P4-010: keyboard users must be able to jump past the nav without tabbing it. */}
    <a href="#flair-main" className="flair-skip-link" style={{
      position: "absolute", left: -9999, top: 8, zIndex: 10, background: palette.accent, color: "#15120a",
      padding: "8px 12px", borderRadius: 7, fontWeight: 700, textDecoration: "none",
    }}>Skip to content</a>
    <header style={{ height: 48, display: "flex", alignItems: "center", gap: 8, padding: "0 14px", background: palette.panel, borderBottom: `1px solid ${palette.border}` }}>
      <strong style={{ color: palette.accent, marginRight: 12 }}>FLAIR</strong>
      {[["dashboard", "Case"], ["timeline", "Timeline"], ["case-timeline", "Case timeline"], ["detections", "Detections"],
        ["logons", "Logons"], ["export", "Export"], ["evidence", "Evidence"], ["processing", "Processing"], ["memory", "Memory"],
        ["scanner-imports", "Scanner imports"]].map(([id, label]) => <button
        key={id}
        onClick={() => go(id)}
        aria-current={view === id ? "page" : undefined}
        style={{ background: view === id ? palette.panel2 : "transparent", border: 0, color: view === id ? palette.text : palette.muted, borderRadius: 6, padding: "7px 10px", cursor: "pointer" }}
      >{label}</button>)}
      <span style={{ marginLeft: "auto", color: palette.muted, fontSize: 12 }}>{active.name} · {active.mode}</span>
      <Button style={{ padding: "6px 10px", fontSize: 12 }} onClick={async () => { await window.tle.closeCase(); setActive(null); setDashboard(null); setView("dashboard"); await refresh(); }}>Switch case</Button>
    </header>
    <div id="flair-main" tabIndex={-1}>
    {view === "timeline" ? children
      : view === "case-timeline" ? <CaseTimeline />
        : view === "detections" ? <DetectionExplorer />
          : view === "logons" ? <AuthenticationGraph />
            : view === "export" ? <ExportView />
            : view === "evidence" ? <EvidenceExplorer rows={evidence} reload={() => go("evidence")} /> : view === "processing" ? <ProcessingDashboard /> : view === "memory" ? <MemoryInvestigation /> : view === "scanner-imports" ? <ScannerImports /> : dashboard && <Dashboard data={dashboard} go={go} />}
    </div>
  </div>;
}
