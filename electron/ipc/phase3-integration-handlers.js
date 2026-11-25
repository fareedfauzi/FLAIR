module.exports = function registerPhase3IntegrationHandlers(safeHandle, _safeSend, { caseService }) {
  safeHandle("phase3-tool-profiles", () => caseService.listToolProfiles());
  safeHandle("phase3-tool-inspect", (_event, payload = {}) => caseService.inspectToolProfileSource(payload.profileId, payload.filePath));
  safeHandle("phase3-tool-import", (_event, payload = {}) => caseService.importToolProfileResults(payload));
  safeHandle("memory-investigation-list", (_event, options = {}) => caseService.listMemoryInvestigation(options));
  safeHandle("memory-investigation-analyze", (_event, { memoryRunId } = {}) => caseService.analyzeMemoryRun(memoryRunId));
};
