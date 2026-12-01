/**
 * FLAIR Phase 4 renderer surfaces (P4-003, P4-004, P4-011).
 *
 * Until now the case-wide query service had no consumer: the IPC handlers existed and
 * the tests called them, but nothing in `src/` reached them, so an analyst could not
 * see a canonical row at all. These three views are deliberately read-only and
 * spec-driven — the renderer never sends SQL, only the filter spec the query service
 * validates.
 *
 * Every view has to survive an empty case: a case whose imports never reached the
 * canonical plane must say so, not render an empty grid that looks like "no findings".
 */

import { useCallback, useEffect, useMemo, useState } from "react";

const palette = {
  bg: "#0d1015", panel: "#151a21", panel2: "#1b212a", border: "#2a323d",
  text: "#edf0f4", muted: "#96a0ad", accent: "#e6b94f", danger: "#ef6a6a",
};

function unwrap(value) {
  if (value?.__ipcError) throw new Error(value.message || "The operation failed");
  return value;
}

function Button({ children, primary, disabled, ...props }) {
  return <button {...props} disabled={disabled} style={{
    border: `1px solid ${primary ? palette.accent : palette.border}`,
    background: primary ? palette.accent : palette.panel2,
    color: primary ? "#15120a" : palette.text,
    opacity: disabled ? 0.5 : 1,
    borderRadius: 7, padding: "7px 12px", fontWeight: 650,
    cursor: disabled ? "not-allowed" : "pointer",
    ...props.style,
  }}>{children}</button>;
}

function Panel({ title, subtitle, children, style }) {
  return <section style={{ background: palette.panel, border: `1px solid ${palette.border}`, borderRadius: 9, padding: 14, ...style }}>
    {title && <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginBottom: 10 }}>
      <strong>{title}</strong>
      {subtitle && <span style={{ color: palette.muted, fontSize: 12 }}>{subtitle}</span>}
    </div>}
    {children}
  </section>;
}

function Empty({ children }) {
  return <p style={{ color: palette.muted, margin: "10px 0" }}>{children}</p>;
}

function ErrorBanner({ message }) {
  if (!message) return null;
  return <div role="alert" style={{ border: `1px solid ${palette.danger}`, color: palette.danger, padding: 10, borderRadius: 7, marginBottom: 12 }}>{message}</div>;
}

/** Shared keyset-paged event table used by both the timeline and the pivot panel. */
function EventTable({ rows, onPivot }) {
  if (!rows.length) return null;
  return <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
    <caption style={{ textAlign: "left", color: palette.muted, fontSize: 11, paddingBottom: 6 }}>
      Canonical events, newest page first. Each row exposes a pivot action.
    </caption>
    <thead>
      <tr style={{ color: palette.muted, textAlign: "left" }}>
        {["Time (UTC)", "Category", "Action", "Computer", "User", "Event", "Summary", "Provenance"].map((heading) =>
          <th key={heading} scope="col" style={{ padding: "6px 8px", borderBottom: `1px solid ${palette.border}`, fontWeight: 600 }}>{heading}</th>)}
      </tr>
    </thead>
    <tbody>
      {rows.map((row) => <tr key={row.record_id} style={{ borderBottom: `1px solid ${palette.border}` }}>
        <td style={{ padding: "6px 8px", whiteSpace: "nowrap", color: row.timestamp_status === "missing" ? palette.danger : palette.text }}>
          {row.timestamp_utc || "(no timestamp)"}
        </td>
        <td style={{ padding: "6px 8px" }}>{row.category}</td>
        <td style={{ padding: "6px 8px" }}>{row.action || "—"}</td>
        <td style={{ padding: "6px 8px" }}>{row.computer_name || "—"}</td>
        <td style={{ padding: "6px 8px" }}>{row.user_name || "—"}</td>
        <td style={{ padding: "6px 8px" }}>{row.source_event_code || "—"}</td>
        <td style={{ padding: "6px 8px", maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{row.summary || row.message || "—"}</td>
        <td style={{ padding: "6px 8px" }}>
          <button
            onClick={() => onPivot(row.record_id)}
            aria-label={`Pivot record ${row.record_id}${row.summary ? `: ${row.summary}` : ""}`}
            style={{ background: "transparent", border: 0, color: palette.accent, cursor: "pointer", padding: 0, font: "inherit" }}
          >pivot</button>
        </td>
      </tr>)}
    </tbody>
  </table>;
}

function PivotDetail({ pivot, onClose }) {
  if (!pivot) return null;
  const { event, detections = [], observations = [], provenance } = pivot;
  // `facets` is keyed by kind ({ authentication: {…}, process: {…} }), not an array.
  const facets = Object.entries(pivot.facets || {}).map(([kind, values]) => ({ kind, values }));
  return <Panel title="Record pivot" subtitle={event?.record_id} style={{ marginTop: 12 }}>
    <Button onClick={onClose} style={{ padding: "4px 9px", fontSize: 11, marginBottom: 10 }}>Close</Button>
    <div style={{ display: "grid", gridTemplateColumns: "180px 1fr", gap: "4px 12px", fontSize: 12 }}>
      {[["Timestamp", event?.timestamp_utc], ["Status", event?.timestamp_status], ["Category", event?.category],
        ["Action", event?.action], ["Outcome", event?.outcome], ["Computer", event?.computer_name],
        ["User", event?.user_name], ["Parser", `${event?.parser_id}@${event?.parser_version}`],
        ["Source", event?.source_locator], ["Evidence", event?.evidence_id], ["Import batch", event?.import_batch_id]]
        .filter(([, value]) => value !== undefined && value !== null && value !== "")
        .map(([label, value]) => <div key={label} style={{ display: "contents" }}>
          <span style={{ color: palette.muted }}>{label}</span><span style={{ wordBreak: "break-all" }}>{String(value)}</span>
        </div>)}
    </div>
    <div style={{ marginTop: 12 }}>
      <strong style={{ fontSize: 13 }}>Typed facets</strong>
      {facets.length === 0 ? <Empty>This record has no typed facet. The parser did not extract a process, file, network, registry or logon field for it.</Empty> : facets.map((facet) =>
        <div key={facet.kind} style={{ marginTop: 8, background: palette.panel2, border: `1px solid ${palette.border}`, borderRadius: 7, padding: 10 }}>
          <div style={{ color: palette.accent, fontSize: 11, textTransform: "uppercase", letterSpacing: ".08em" }}>{facet.kind}</div>
          <div style={{ display: "grid", gridTemplateColumns: "160px 1fr", gap: "3px 10px", fontSize: 12, marginTop: 6 }}>
            {Object.entries(facet.values || {}).filter(([, value]) => value !== null && value !== undefined && value !== "")
              .map(([key, value]) => <div key={key} style={{ display: "contents" }}>
                <span style={{ color: palette.muted }}>{key}</span><span style={{ wordBreak: "break-all" }}>{String(value)}</span>
              </div>)}
          </div>
        </div>)}
    </div>
  </Panel>;
}

/**
 * P4-003 — the case-wide timeline.
 *
 * The facet rail is the point: counts are computed by the query service over every
 * evidence item in the case, not over whatever tab happens to be open.
 */
export function CaseTimeline() {
  const [spec, setSpec] = useState({});
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("");
  const [host, setHost] = useState("");
  const [page, setPage] = useState({ rows: [], nextCursor: null, hasMore: false });
  const [facets, setFacets] = useState(null);
  const [pivot, setPivot] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const filters = useMemo(() => {
    const out = {};
    if (category) out.category = [category];
    if (host) out.computer_name = [host];
    return out;
  }, [category, host]);

  const load = useCallback(async (nextSpec, { append = false } = {}) => {
    setBusy(true); setError("");
    try {
      const query = { ...nextSpec, limit: 200 };
      if (search.trim()) query.search = search.trim();
      const result = unwrap(await window.tle.queryEvents(query)) || { rows: [] };
      setPage((previous) => ({
        rows: append ? [...previous.rows, ...result.rows] : result.rows,
        nextCursor: result.nextCursor ?? null,
        hasMore: !!result.hasMore,
      }));
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }, [search]);

  const loadFacets = useCallback(async () => {
    try {
      const result = unwrap(await window.tle.queryEventFacets({ filters }, { keys: ["category", "computer_name", "severity", "source_provider"] }));
      setFacets(result || null);
    } catch (err) { setError(err.message); }
  }, [filters]);

  useEffect(() => { load({ filters }); }, [filters, load]);
  useEffect(() => { loadFacets(); }, [loadFacets]);

  const openPivot = async (recordId) => {
    setError("");
    try { setPivot(unwrap(await window.tle.pivotRecord(recordId))); } catch (err) { setError(err.message); }
  };

  const facetGroups = facets ? [
    ["Category", facets.category], ["Host", facets.computer_name],
    ["Severity", facets.severity], ["Provider", facets.source_provider],
  ].filter(([, values]) => Array.isArray(values) && values.length) : [];

  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Case timeline</h1>
    <p style={{ color: palette.muted, marginTop: 0 }}>
      Every canonical event across the case's evidence items, with the facets the parsers extracted. Counts are case-wide.
    </p>
    <ErrorBanner message={error} />
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 260px", gap: 14 }}>
      <div>
        <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
          <input value={search} onChange={(event) => setSearch(event.target.value)} aria-label="Search canonical events" placeholder="Search message, host, user…"
            onKeyDown={(event) => { if (event.key === "Enter") load({ filters }); }}
            style={{ flex: 1, background: palette.panel, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 7, padding: "8px 10px" }} />
          <Button primary disabled={busy} onClick={() => load({ filters })}>Search</Button>
          <Button disabled={busy} onClick={() => { setSearch(""); setCategory(""); setHost(""); load({ filters: {} }); }}>Clear</Button>
        </div>
        <Panel title={`${page.rows.length} record${page.rows.length === 1 ? "" : "s"} loaded`} subtitle={busy ? "querying…" : page.hasMore ? "more available" : "end of results"}>
          <div aria-live="polite" style={{ position: "absolute", left: -9999 }}>{busy ? "Query running" : `${page.rows.length} records loaded`}</div>
          {page.rows.length === 0
            ? <Empty>{busy ? "Querying the canonical plane…" : "No canonical events match this filter. If evidence was imported before the canonical ingest existed, re-import it or use the timeline tab view."}</Empty>
            : <EventTable rows={page.rows} onPivot={openPivot} />}
          {page.hasMore && <div style={{ marginTop: 10 }}>
            <Button disabled={busy} onClick={() => load({ filters, after: page.nextCursor }, { append: true })}>Load more</Button>
          </div>}
        </Panel>
        <PivotDetail pivot={pivot} onClose={() => setPivot(null)} />
      </div>
      <Panel title="Facets" subtitle="case-wide counts">
        {facetGroups.length === 0 ? <Empty>No facets yet. An empty rail means the canonical plane has no classified rows, not that the case has no evidence.</Empty> : facetGroups.map(([label, values]) =>
          <div key={label} style={{ marginBottom: 14 }}>
            <div style={{ color: palette.muted, fontSize: 11, textTransform: "uppercase", letterSpacing: ".08em", marginBottom: 5 }}>{label}</div>
            {values.slice(0, 12).map((entry) => <button key={String(entry.value)}
              aria-label={`Filter by ${label} ${entry.value ?? "none"}, ${entry.count} records`}
              onClick={() => { if (label === "Category") setCategory(entry.value || ""); if (label === "Host") setHost(entry.value || ""); }}
              style={{ display: "flex", justifyContent: "space-between", width: "100%", gap: 8, background: "transparent", border: 0, color: palette.text, padding: "3px 0", cursor: "pointer", font: "inherit", textAlign: "left" }}>
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{entry.value ?? "(none)"}</span>
              <span style={{ color: palette.muted }}>{entry.count}</span>
            </button>)}
          </div>)}
      </Panel>
    </div>
  </section>;
}

/** P4-004 — Detection Explorer: distinct hits across tools, with a pivot to canon. */
export function DetectionExplorer() {
  const [data, setData] = useState({ rows: [], hasMore: false, nextCursor: null });
  const [severity, setSeverity] = useState("");
  const [pivot, setPivot] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async ({ append = false, after = null } = {}) => {
    setBusy(true); setError("");
    try {
      const options = { limit: 200, filters: severity ? { severity } : {} };
      if (after) options.after = after;
      const result = unwrap(await window.tle.queryDetections(options)) || { rows: [] };
      setData((previous) => ({
        rows: append ? [...previous.rows, ...result.rows] : result.rows,
        hasMore: !!result.hasMore,
        nextCursor: result.nextCursor ?? null,
      }));
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }, [severity]);

  useEffect(() => { load(); }, [load]);

  const openPivot = async (recordId) => {
    setError("");
    try { setPivot(unwrap(await window.tle.pivotRecord(recordId))); } catch (err) { setError(err.message); }
  };

  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Detections</h1>
    <p style={{ color: palette.muted, marginTop: 0 }}>
      One row per tool hit. Two tools matching the same event stay two hits, each linked to the canonical records that support it.
    </p>
    <ErrorBanner message={error} />
    <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
      <select value={severity} aria-label="Filter detections by severity" onChange={(event) => setSeverity(event.target.value)}
        style={{ background: palette.panel, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 7, padding: "8px 10px" }}>
        <option value="">All severities</option>
        {["critical", "high", "medium", "low", "informational"].map((level) => <option key={level} value={level}>{level}</option>)}
      </select>
      <Button disabled={busy} onClick={() => load()}>Refresh</Button>
    </div>
    <Panel title={`${data.rows.length} detection${data.rows.length === 1 ? "" : "s"}`} subtitle={busy ? "querying…" : data.hasMore ? "more available" : "end of results"}>
      {data.rows.length === 0
        ? <Empty>{busy ? "Querying detections…" : "No detection hits recorded in this case. Run Sigma/Hayabusa and import its output to populate this view."}</Empty>
        : <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
          <thead><tr style={{ color: palette.muted, textAlign: "left" }}>
            {["Time (UTC)", "Severity", "Title", "Rule", "Ruleset", "Tool execution", "Supporting records"].map((heading) =>
              <th key={heading} scope="col" style={{ padding: "6px 8px", borderBottom: `1px solid ${palette.border}`, fontWeight: 600 }}>{heading}</th>)}
          </tr></thead>
          <tbody>{data.rows.map((row) => <tr key={row.detection_hit_id} style={{ borderBottom: `1px solid ${palette.border}` }}>
            <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>{row.timestamp_utc || "—"}</td>
            <td style={{ padding: "6px 8px", color: row.severity === "critical" || row.severity === "high" ? palette.danger : palette.text }}>{row.severity || "—"}</td>
            <td style={{ padding: "6px 8px" }}>{row.title}</td>
            <td style={{ padding: "6px 8px", fontFamily: "monospace" }}>{row.rule_key || "—"}</td>
            <td style={{ padding: "6px 8px" }}>{row.ruleset_name || "—"}</td>
            <td style={{ padding: "6px 8px", fontFamily: "monospace" }}>{row.tool_execution_id || "—"}</td>
            <td style={{ padding: "6px 8px" }}>{row.supporting_record_count}</td>
          </tr>)}</tbody>
        </table>}
      {data.hasMore && <div style={{ marginTop: 10 }}><Button disabled={busy} onClick={() => load({ append: true, after: data.nextCursor })}>Load more</Button></div>}
    </Panel>
    {pivot && <PivotDetail pivot={pivot} onClose={() => setPivot(null)} />}
    {!pivot && data.rows.length > 0 && <p style={{ color: palette.muted, fontSize: 12 }}>
      Supporting records are linked by the tool adapters. Use the case timeline to pivot on a specific record id.
    </p>}
  </section>;
}

/** P4-011 — the logon graph, built from canonical authentication events. */
export function AuthenticationGraph() {
  const [data, setData] = useState({ entities: [], edges: [] });
  const [edgeType, setEdgeType] = useState("");
  const [selected, setSelected] = useState(null);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true); setError("");
    try {
      const result = unwrap(await window.tle.queryAuthenticationGraph({ limit: 500, ...(edgeType ? { edgeType } : {}) }));
      setData({ entities: result?.entities || [], edges: result?.edges || [] });
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }, [edgeType]);

  useEffect(() => { load(); }, [load]);

  const openEdge = async (edge) => {
    setError(""); setSelected(edge); setEvents([]);
    try {
      const result = unwrap(await window.tle.queryAuthenticationEdgeEvents(edge.auth_edge_id, { limit: 200 }));
      setEvents(Array.isArray(result) ? result : (result?.rows || []));
    } catch (err) { setError(err.message); }
  };

  const edgeTypes = useMemo(() => [...new Set(data.edges.map((edge) => edge.edge_type))].sort(), [data.edges]);

  return <section style={{ padding: 24 }}>
    <h1 style={{ marginTop: 0 }}>Logon graph</h1>
    <p style={{ color: palette.muted, marginTop: 0 }}>
      Accounts and hosts as entities, logons as weighted edges. Rebuilt from canonical authentication events, so it can be recomputed and compared — never edited by hand.
    </p>
    <ErrorBanner message={error} />
    <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
      <select value={edgeType} aria-label="Filter logon edges by type" onChange={(event) => setEdgeType(event.target.value)}
        style={{ background: palette.panel, color: palette.text, border: `1px solid ${palette.border}`, borderRadius: 7, padding: "8px 10px" }}>
        <option value="">All edge types</option>
        {edgeTypes.map((type) => <option key={type} value={type}>{type}</option>)}
      </select>
      <Button disabled={busy} onClick={load}>{busy ? "Rebuilding view…" : "Refresh"}</Button>
    </div>
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1.4fr) minmax(0, 1fr)", gap: 14 }}>
      <Panel title={`${data.edges.length} edge${data.edges.length === 1 ? "" : "s"}`} subtitle={`${data.entities.length} entities`}>
        {data.edges.length === 0
          ? <Empty>{busy ? "Querying the graph…" : "No logon edges. The graph is built from authentication events; a case with no 4624/4625-class records in the canonical plane has nothing to plot."}</Empty>
          : <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead><tr style={{ color: palette.muted, textAlign: "left" }}>
              {["Type", "From", "To", "Events", "Success", "Failure", "First seen", "Last seen"].map((heading) =>
                <th key={heading} scope="col" style={{ padding: "6px 8px", borderBottom: `1px solid ${palette.border}`, fontWeight: 600 }}>{heading}</th>)}
            </tr></thead>
            <tbody>{data.edges.map((edge) => <tr key={edge.auth_edge_id}
              onClick={() => openEdge(edge)}
              onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openEdge(edge); } }}
              tabIndex={0}
              role="button"
              aria-pressed={selected?.auth_edge_id === edge.auth_edge_id}
              aria-label={`Logon edge ${edge.source_display || edge.source_entity_id} to ${edge.target_display || edge.target_entity_id}, ${edge.event_count} events, ${edge.failure_count} failures`}
              style={{ borderBottom: `1px solid ${palette.border}`, cursor: "pointer", background: selected?.auth_edge_id === edge.auth_edge_id ? palette.panel2 : "transparent" }}>
              <td style={{ padding: "6px 8px" }}>{edge.edge_type}</td>
              <td style={{ padding: "6px 8px" }}>{edge.source_display || edge.source_entity_id}</td>
              <td style={{ padding: "6px 8px" }}>{edge.target_display || edge.target_entity_id}</td>
              <td style={{ padding: "6px 8px" }}>{edge.event_count}</td>
              <td style={{ padding: "6px 8px" }}>{edge.success_count}</td>
              <td style={{ padding: "6px 8px", color: Number(edge.failure_count) > 0 ? palette.danger : palette.text }}>{edge.failure_count}</td>
              <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>{edge.first_seen_utc || "—"}</td>
              <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>{edge.last_seen_utc || "—"}</td>
            </tr>)}</tbody>
          </table>}
      </Panel>
      <Panel title="Edge evidence" subtitle={selected ? `${selected.source_display} → ${selected.target_display}` : "select an edge"}>
        {!selected ? <Empty>Pick an edge to list the canonical events behind it.</Empty>
          : events.length === 0 ? <Empty>No supporting events returned for this edge.</Empty>
            : <div style={{ maxHeight: 520, overflow: "auto", display: "grid", gap: 6 }}>
              {events.map((event) => <div key={event.record_id} style={{ background: palette.panel2, border: `1px solid ${palette.border}`, borderRadius: 4, padding: 8, fontSize: 11 }}>
                <div>{event.timestamp_utc || "(no timestamp)"} · {event.outcome || "unknown"}</div>
                <div style={{ color: palette.muted }}>{event.summary || event.message || event.record_id}</div>
              </div>)}
            </div>}
      </Panel>
    </div>
  </section>;
}
