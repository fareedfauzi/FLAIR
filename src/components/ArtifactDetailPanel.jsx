export default function ArtifactDetailPanel({ title = "Artifact details", fields = {}, provenance = {}, raw = null, palette }) {
  const entries = Object.entries(fields || {}).filter(([, value]) => value !== null && value !== undefined && value !== "");
  return <details style={{ borderTop: `1px solid ${palette.border}`, padding: "9px 0" }}>
    <summary style={{ cursor: "pointer" }}>{title}</summary>
    <div style={{ display: "grid", gridTemplateColumns: "140px minmax(0, 1fr)", gap: "5px 10px", marginTop: 9, fontSize: 12 }}>
      {entries.map(([key, value]) => <div key={key} style={{ display: "contents" }}><span style={{ color: palette.muted }}>{key}</span><span style={{ overflowWrap: "anywhere" }}>{typeof value === "object" ? JSON.stringify(value) : String(value)}</span></div>)}
    </div>
    {Object.keys(provenance || {}).length > 0 && <div style={{ marginTop: 9, padding: 8, background: palette.panel2, borderRadius: 6, fontSize: 11 }}><strong>Provenance</strong><pre style={{ whiteSpace: "pre-wrap", color: palette.muted }}>{JSON.stringify(provenance, null, 2)}</pre></div>}
    {raw != null && <details style={{ marginTop: 8 }}><summary style={{ cursor: "pointer", color: palette.muted, fontSize: 11 }}>Raw fields</summary><pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", color: palette.muted, fontSize: 11 }}>{typeof raw === "string" ? raw : JSON.stringify(raw, null, 2)}</pre></details>}
  </details>;
}
