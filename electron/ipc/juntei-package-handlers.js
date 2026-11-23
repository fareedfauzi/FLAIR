const { PathAuthorizer } = require("../utils/path-authorizer");

const JUNTEI_SCOPE = "juntei-package-root";

module.exports = function registerJunteiPackageHandlers(safeHandle, _safeSend, ctx) {
  const { _activeWindow, caseService, enqueueImport } = ctx;
  const pathAuthorizer = ctx.pathAuthorizer || new PathAuthorizer();

  safeHandle("juntei-package-select", async () => {
    const { dialog } = require("electron");
    const result = await dialog.showOpenDialog(_activeWindow(), {
      title: "Select an existing Juntei output folder", properties: ["openDirectory"], buttonLabel: "Inspect",
    });
    if (result.canceled || !result.filePaths[0]) return null;
    return pathAuthorizer.authorize(JUNTEI_SCOPE, result.filePaths[0], { recursive: true, label: "Selected Juntei output package" }).path;
  });

  safeHandle("juntei-package-inspect", (_event, { rootPath, reportedVersion } = {}) => {
    const root = pathAuthorizer.assertAuthorized(JUNTEI_SCOPE, rootPath);
    return caseService.inspectJunteiPackage(root, { reportedVersion });
  });

  safeHandle("juntei-package-import", async (_event, { rootPath, reportedVersion, selectedRelativePaths } = {}) => {
    const root = pathAuthorizer.assertAuthorized(JUNTEI_SCOPE, rootPath);
    const imported = await caseService.importJunteiPackage(root, { reportedVersion, selectedRelativePaths });
    let enqueued = 0;
    for (const item of imported.items) {
      if (item.templateName === "Juntei auto-parse Manifest") continue;
      if (enqueueImport(item.preservedPath, {
        evidenceId: item.evidenceId, sourceFormat: "juntei-output", skipRecent: true,
        displayName: `${item.templateName} · ${item.relativePath}`, batchId: imported.packageId,
      })) enqueued++;
    }
    return { ...imported, items: imported.items.map(({ absolutePath, ...item }) => item), enqueued };
  });
};

module.exports.JUNTEI_SCOPE = JUNTEI_SCOPE;
