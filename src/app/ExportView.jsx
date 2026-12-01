/**
 * FLAIR-P5-001 renderer surface — Stage 3 export.
 *
 * The exporter, the validator and the ledger all existed before this file; nothing in
 * `src/` called them, so producing a `flair.stage3` export meant pasting IPC calls into
 * DevTools. This view is the missing consumer.
 *
 * Two deliberate choices:
 *  - Defaults are the conservative ones (`includeRawRecords` on, native outputs off),
 *    matching the exporter, and the screen states exactly what will and will not be
 *    written before the analyst commits.
 *  - "Verify" re-reads a finished directory through the validator and reports what it
 *    found. An export nobody can verify is not evidence, so verification is a button
 *    next to the result, not a separate hidden step.
 */

import { useCallback, useEffect, useState } from "react";

const palette = {
  bg: "#0d1015", panel: "#151a21", panel2: "#1b212a", border: "#2a323d",
  text: "#edf0f4", muted: "#96a0ad", accent: "#e6b94f", danger: "#ef6a6a", ok: "#6fcf97",
};

function unwrap(value) {
  if (value?.__ipcError) throw new Error(value.message || "The operation failed");
  return value;
}

function Button({ children, primary, tone, disabled, ...props }) {
  const border = tone === "danger" ? palette.danger : primary ? palette.accent : palette.border;
  return <button {...props} disabled={disabled} style={{
    border: `1px solid ${border}`,
    background: primary ? palette.accent : palette.panel2,
    color: primary ? "#15120a" : tone === "danger" ? palette.danger : palette.text,
    opacity: disabled ? 0.5 : 1,
    borderRadius: 7, padding: "7px 12px", fontWeight: 650,
    cursor: disabled ? "not-allowed" : "pointer",
    ...props.style,
  }}>{children}</button>;
}

function Panel({ title, subtitle, children, style }) {
  return <section style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14, ...style }}>
    {title && <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginBottom: 10 }}>
      <strong>{title}</strong>{subtitle && <span style={{ color: palette.muted, fontSize: 12 }}>{subtitle}</span>}
    </div>}
    {children}
  </section>;
}

function Field({ label, hint, children }) {
  return <label style={{ display: "block", marginBottom: 12 }}>
    <div style={{ fontSize: 12, color: palette.muted, marginBottom: 4 }}>{label}</div>
    {children}
    {hint && <div style={{ fontSize: 11, color: palette.muted, marginTop: 4 }}>{hint}</div>}
  </label>;
}

const STATUS_COLOUR = { completed: "#6fcf97", failed: "#ef6a6a", cancelled: "#e6b94f", running: "#96a0ad" };

export function ExportView() {
  const [profiles, setProfiles] = useState([]);
  const [exchanges, setExchanges] = useState([]);
  const [status, setStatus] = useState({ running: false, exportId: null });
  const [options, setOptions] = useState({
    includeRawRecords: true,
    includeNativeOutputs: false,
    redactionProfileId: "",
    destinationDirectory: "",
    partMaxRecords: "",
    partMaxBytes: "",
  });
  const [result, setResult] = useState(null);
  const [verification, setVerification] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setProfiles(unwrap(await window.tle.listRedactionProfiles()) || []);
      setExchanges(unwrap(await window.tle.listExports({ limit: 20 })) || []);
      setStatus(unwrap(await window.tle.exportStatus()) || { running: false });
    } catch (err) { setError(err.message); }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  // Poll only while an export is actually running: a permanent interval in a forensic
  // tool is a permanent reason to wonder what it is doing.
  useEffect(() => {
    if (!status.running) return undefined;
    const timer = setInterval(async () => {
      try {
        const next = unwrap(await window.tle.exportStatus());
        setStatus(next || { running: false });
        if (!next?.running) await refresh();
      } catch { /* the next poll retries */ }
    }, 2000);
    return () => clearInterval(timer);
  }, [status.running, refresh]);

  const runExport = async () => {
    setBusy(true); setError(""); setResult(null); setVerification(null);
    try {
      const payload = {
        includeRawRecords: options.includeRawRecords,
        includeNativeOutputs: options.includeNativeOutputs,
      };
      if (options.redactionProfileId) payload.redactionProfile = options.redactionProfileId;
      if (options.destinationDirectory.trim()) payload.destinationDirectory = options.destinationDirectory.trim();
      if (String(options.partMaxRecords).trim()) payload.partMaxRecords = Number(options.partMaxRecords);
      if (String(options.partMaxBytes).trim()) payload.partMaxBytes = Number(options.partMaxBytes);
      const summary = unwrap(await window.tle.exportCase(payload));
      setResult(summary || null);
      await refresh();
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  };

  const verify = async (directory) => {
    setBusy(true); setError(""); setVerification(null);
    try { setVerification(unwrap(await window.tle.validateExport(directory)) || null); }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  };

  const cancel = async () => {
    setError("");
    try { unwrap(await window.tle.cancelExport(status.exportId)); } catch (err) { setError(err.message); }
    await refresh();
  };

  const inputStyle = { width: "100%", background: palette.panel2, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 6, padding: "7px 9px" };

  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Export</h1>
    <p style={{ color: palette.muted, marginTop: 0 }}>
      Produce a <code>flair.stage3/1.0.0</code> package: canonical events, facets, detections and coverage, partitioned, hashed and verifiable by a second party.
    </p>
    {error && <div role="alert" style={{ border: `1px solid ${palette.danger}`, color: palette.danger, padding: 10, borderRadius: 7, marginBottom: 12 }}>{error}</div>}

    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 380px) minmax(0, 1fr)", gap: 14 }}>
      <Panel title="New export" subtitle={status.running ? `running · ${status.exportId}` : "ready"}>
        <Field label="Destination directory" hint="Absolute path. Leave empty to use the case's exports folder.">
          <input value={options.destinationDirectory} onChange={(event) => setOptions({ ...options, destinationDirectory: event.target.value })}
            placeholder="D:\\cases\\ACME\\exports" style={inputStyle} />
        </Field>
        <Field label="Redaction profile" hint="Applies to message and facet text. The package records which profile was used.">
          <select value={options.redactionProfileId} onChange={(event) => setOptions({ ...options, redactionProfileId: event.target.value })} style={inputStyle}>
            <option value="">None (full fidelity)</option>
            {profiles.map((profile) => <option key={profile.profileId || profile.id} value={profile.profileId || profile.id}>
              {profile.name || profile.profileId || profile.id}
            </option>)}
          </select>
        </Field>
        <Field label="Part limits" hint="Defaults are 250,000 records and 256 MiB per part. Leave blank to use them.">
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
            <input value={options.partMaxRecords} onChange={(event) => setOptions({ ...options, partMaxRecords: event.target.value })} placeholder="max records" style={inputStyle} />
            <input value={options.partMaxBytes} onChange={(event) => setOptions({ ...options, partMaxBytes: event.target.value })} placeholder="max bytes" style={inputStyle} />
          </div>
        </Field>
        <label style={{ display: "flex", gap: 8, alignItems: "flex-start", marginBottom: 8, fontSize: 12 }}>
          <input type="checkbox" checked={options.includeRawRecords} onChange={(event) => setOptions({ ...options, includeRawRecords: event.target.checked })} />
          <span>Include raw parser records <span style={{ color: palette.muted }}>(default; needed to replay a record through another tool)</span></span>
        </label>
        <label style={{ display: "flex", gap: 8, alignItems: "flex-start", marginBottom: 12, fontSize: 12 }}>
          <input type="checkbox" checked={options.includeNativeOutputs} onChange={(event) => setOptions({ ...options, includeNativeOutputs: event.target.checked })} />
          <span>Include native tool outputs <span style={{ color: palette.muted }}>(opt-in: large, and may contain unredacted tool text)</span></span>
        </label>
        <div style={{ display: "flex", gap: 8 }}>
          <Button primary disabled={busy || status.running} onClick={runExport}>{busy ? "Working…" : "Start export"}</Button>
          <Button tone="danger" disabled={!status.running} onClick={cancel}>Cancel</Button>
        </div>
        {result && <div style={{ marginTop: 12, background: palette.panel2, border: `1px solid ${palette.border}`, borderRadius: 7, padding: 10, fontSize: 12 }}>
          <div style={{ color: palette.ok, fontWeight: 700, marginBottom: 6 }}>Export complete</div>
          {[["Export id", result.exportId || result.export_id], ["Directory", result.destinationPath || result.destination_path],
            ["Records", result.recordCount ?? result.records], ["Files", result.fileCount ?? result.files],
            ["Root hash", result.rootHash || result.root_hash], ["Completeness", result.completeness]]
            .filter(([, value]) => value !== undefined && value !== null && value !== "")
            .map(([label, value]) => <div key={label} style={{ display: "grid", gridTemplateColumns: "110px 1fr", gap: 8 }}>
              <span style={{ color: palette.muted }}>{label}</span><span style={{ wordBreak: "break-all" }}>{String(value)}</span>
            </div>)}
          {(result.destinationPath || result.destination_path) && <div style={{ marginTop: 8 }}>
            <Button onClick={() => verify(result.destinationPath || result.destination_path)} disabled={busy}>Verify package</Button>
          </div>}
        </div>}
      </Panel>

      <div>
        <Panel title="Verify a package" subtitle="independent integrity check">
          <p style={{ color: palette.muted, fontSize: 12, marginTop: 0 }}>
            Re-reads a finished export directory: manifest hashes, part sizes, schema version and completeness. Reports codes and counts, never file contents.
          </p>
          {verification && <div style={{ background: palette.panel2, border: `1px solid ${verification.ok ? palette.ok : palette.danger}`, borderRadius: 7, padding: 10, fontSize: 12 }}>
            <div style={{ color: verification.ok ? palette.ok : palette.danger, fontWeight: 700, marginBottom: 6 }}>
              {verification.ok ? "Package verifies" : `Package fails verification (${verification.errors.length} error${verification.errors.length === 1 ? "" : "s"})`}
            </div>
            <div style={{ color: palette.muted, wordBreak: "break-all", marginBottom: 6 }}>{verification.directory}</div>
            {verification.manifest && <div>{verification.manifest.files} files · schema {verification.manifest.schema_version} · completeness {verification.manifest.completeness || "unknown"}</div>}
            {verification.errors.slice(0, 20).map((item, index) => <div key={`${item.code}-${index}`} style={{ color: palette.danger, marginTop: 4 }}>
              {item.code}: {item.message}{item.path ? ` (${item.path})` : ""}
            </div>)}
            {verification.warnings?.length > 0 && <div style={{ marginTop: 6, color: palette.muted }}>
              {verification.warnings.length} warning{verification.warnings.length === 1 ? "" : "s"}
            </div>}
          </div>}
        </Panel>

        <Panel title="Export ledger" subtitle="newest first" style={{ marginTop: 14 }}>
          {exchanges.length === 0 ? <p style={{ color: palette.muted }}>No exports recorded for this case yet.</p>
            : <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead><tr style={{ color: palette.muted, textAlign: "left" }}>
                {["Started", "Status", "Files", "Root hash", "Directory"].map((heading) =>
                  <th key={heading} style={{ padding: "6px 8px", borderBottom: `1px solid ${palette.border}`, fontWeight: 600 }}>{heading}</th>)}
              </tr></thead>
              <tbody>{exchanges.map((row) => <tr key={row.export_id} style={{ borderBottom: `1px solid ${palette.border}` }}>
                <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>{row.started_at_utc}</td>
                <td style={{ padding: "6px 8px", color: STATUS_COLOUR[row.status] || palette.text }}>{row.status}</td>
                <td style={{ padding: "6px 8px" }}>{row.manifest_sha256 ? "hashed" : "—"}</td>
                <td style={{ padding: "6px 8px", fontFamily: "monospace", fontSize: 10 }}>{row.root_hash ? String(row.root_hash).slice(0, 24) : "—"}</td>
                <td style={{ padding: "6px 8px", wordBreak: "break-all" }}>{row.destination_path || "—"}
                  {row.destination_path && <div><button onClick={() => verify(row.destination_path)} disabled={busy}
                    style={{ background: "transparent", border: 0, color: palette.accent, cursor: "pointer", padding: 0, font: "inherit" }}>verify</button></div>}
                  {row.error && <div style={{ color: palette.danger }}>{row.error.message || JSON.stringify(row.error)}</div>}
                </td>
              </tr>)}</tbody>
            </table>}
        </Panel>
      </div>
    </div>
  </section>;
}
