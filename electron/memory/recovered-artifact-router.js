const path = require("path");

const ROUTES = Object.freeze({
  ".evtx": { artifactType: "windows-event-log", parserId: "flair.evtx", routingState: "queued" },
  ".pf": { artifactType: "windows-prefetch", parserId: "flair.prefetch", routingState: "queued" },
  ".lnk": { artifactType: "windows-shortcut", parserId: "flair.lnk", routingState: "queued" },
  ".automaticdestinations-ms": { artifactType: "jump-list", parserId: "flair.jump-list", routingState: "queued" },
  ".customdestinations-ms": { artifactType: "jump-list", parserId: "flair.jump-list", routingState: "queued" },
  ".dat": { artifactType: "registry-hive-candidate", parserId: "flair.registry-probe", routingState: "queued" },
  ".hve": { artifactType: "registry-hive-candidate", parserId: "flair.registry-probe", routingState: "queued" },
  ".log": { artifactType: "text-log", parserId: "flair.text-probe" },
});

function classifyRecoveredArtifact(filePath) {
  const name = path.basename(String(filePath || "")).toLowerCase();
  const extension = Object.keys(ROUTES).find((candidate) => name.endsWith(candidate));
  return extension ? { ...ROUTES[extension], extension, routingState: "queued" } : { artifactType: "memory-recovered-unknown", parserId: "none", extension: path.extname(name), routingState: "unsupported" };
}

function createRecoveredArtifactRoute({ filePath, preservedRoot, sourceLocator, memoryRunId, memoryProcessId = null }) {
  const resolved = path.resolve(filePath);
  const root = path.resolve(preservedRoot);
  const relative = path.relative(root, resolved);
  if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new Error("Recovered artifact is outside the preserved memory output root");
  if (!String(sourceLocator || "").trim() || !String(memoryRunId || "").trim()) throw new Error("Recovered artifact provenance is required");
  return { memoryRunId, memoryProcessId, filePath: resolved, relativePath: relative.replaceAll("\\", "/"), sourceLocator, ...classifyRecoveredArtifact(resolved) };
}

module.exports = { ROUTES, classifyRecoveredArtifact, createRecoveredArtifactRoute };
