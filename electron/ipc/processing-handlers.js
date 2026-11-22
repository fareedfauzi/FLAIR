module.exports = function registerProcessingHandlers(safeHandle, _safeSend, { caseService, _activeWindow }) {
  safeHandle("processing-list", () => caseService.listProcessingJobs());
  safeHandle("processing-metrics", () => caseService.processingMetrics());
  safeHandle("processing-submit", (_event, payload = {}) => caseService.submitProcessingJob(payload));
  safeHandle("processing-cancel", (_event, { jobId } = {}) => caseService.cancelProcessingJob(jobId));
  safeHandle("processing-retry", (_event, { jobId } = {}) => caseService.retryProcessingJob(jobId));
  safeHandle("tools-list", () => caseService.listTools());
  safeHandle("tools-probe", (_event, payload = {}) => caseService.probeTool(payload));
  safeHandle("tools-approve", (_event, payload = {}) => caseService.approveTool(payload));
  safeHandle("processing-pick-executable", async () => {
    const { dialog } = require("electron");
    const result = await dialog.showOpenDialog(_activeWindow(), { title: "Select Tool Executable", properties: ["openFile"], filters: [{ name: "Executables", extensions: ["exe"] }] });
    return result.canceled ? null : result.filePaths[0] || null;
  });
  safeHandle("processing-pick-input", async (_event, { kind } = {}) => {
    const { dialog } = require("electron");
    const directory = kind === "evtx-directory";
    const result = await dialog.showOpenDialog(_activeWindow(), { title: directory ? "Select EVTX Folder" : "Select Hayabusa JSONL", properties: [directory ? "openDirectory" : "openFile"], filters: directory ? undefined : [{ name: "JSONL", extensions: ["jsonl"] }] });
    return result.canceled ? null : result.filePaths[0] || null;
  });
};
