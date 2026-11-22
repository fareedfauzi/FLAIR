const path = require("path");

module.exports = function registerCaseHandlers(safeHandle, _safeSend, { caseService, _activeWindow, db, jobManager, _tabMeta }) {
  const releaseInvestigation = () => {
    jobManager.terminateAll();
    db.closeAll();
    _tabMeta.clear();
    caseService.closeCase();
  };
  safeHandle("cases-list", () => caseService.listCases());
  safeHandle("cases-active", () => caseService.getActiveCase());
  safeHandle("cases-dashboard", () => caseService.getDashboard());
  safeHandle("cases-evidence-list", () => caseService.listEvidence());
  safeHandle("cases-evidence-verify", (_event, { evidenceId } = {}) => caseService.verifyEvidence(evidenceId));
  safeHandle("cases-close", () => { releaseInvestigation(); return { ok: true }; });
  safeHandle("cases-open", (_event, { workspacePath } = {}) => { releaseInvestigation(); return caseService.openCase(workspacePath); });
  safeHandle("cases-create", (_event, payload = {}) => { releaseInvestigation(); return caseService.createCase(payload); });
  safeHandle("cases-add-asset", (_event, payload = {}) => ({ assetId: caseService.addAsset(payload) }));

  safeHandle("cases-open-dialog", async () => {
    const { dialog } = require("electron");
    const result = await dialog.showOpenDialog(_activeWindow(), { title: "Open FLAIR Case", properties: ["openDirectory"] });
    if (result.canceled || !result.filePaths[0]) return null;
    releaseInvestigation();
    return caseService.openCase(result.filePaths[0]);
  });
  safeHandle("cases-create-dialog", async (_event, payload = {}) => {
    const { dialog } = require("electron");
    const result = await dialog.showOpenDialog(_activeWindow(), { title: "Choose Parent Folder for FLAIR Case", properties: ["openDirectory", "createDirectory"] });
    if (result.canceled || !result.filePaths[0]) return null;
    releaseInvestigation();
    return caseService.createCase({
      parentDirectory: result.filePaths[0],
      directoryName: payload.directoryName || payload.name,
      name: payload.name,
      description: payload.description || null,
      defaultTimezone: payload.defaultTimezone || "UTC",
    });
  });
  safeHandle("cases-evidence-reconnect-dialog", async (_event, { evidenceId } = {}) => {
    const { dialog } = require("electron");
    const result = await dialog.showOpenDialog(_activeWindow(), { title: "Locate Evidence Under Folder", properties: ["openDirectory"] });
    if (result.canceled || !result.filePaths[0]) return null;
    return caseService.reconnectEvidence(evidenceId, [result.filePaths[0]]);
  });
};
