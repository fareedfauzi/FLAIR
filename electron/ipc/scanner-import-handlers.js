module.exports = function registerScannerImportHandlers(safeHandle, _safeSend, { caseService, _activeWindow }) {
  safeHandle("scanner-import-pick-source", async () => {
    const { dialog } = require("electron");
    const result = await dialog.showOpenDialog(_activeWindow(), {
      title: "Select scanner result file",
      properties: ["openFile"],
      filters: [{ name: "Scanner results", extensions: ["csv", "tsv", "json", "jsonl", "ndjson"] }],
    });
    return result.canceled ? null : result.filePaths[0] || null;
  });
  safeHandle("scanner-import-inspect", (_event, { filePath, format } = {}) => caseService.inspectScannerSource(filePath, { format }));
  safeHandle("scanner-import-run", (_event, payload = {}) => caseService.importScannerResults(payload));
  safeHandle("scanner-import-list", () => caseService.listScannerImports());
  safeHandle("scanner-import-records", (_event, { importId, limit, offset } = {}) => caseService.listScannerRecords(importId, { limit, offset }));
};
