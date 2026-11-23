const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { buildSpawnSpec, runSupervisedProcess } = require("../electron/orchestrator/subprocess-supervisor");

test("Windows Job Object spawn plan is explicit and fail-closed", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-job-plan-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const host = path.join(root, "flair-job-host.exe");
  fs.writeFileSync(host, "synthetic host");
  const target = path.join(root, "MemProcFS.exe");
  fs.writeFileSync(target, "synthetic target");
  const spec = buildSpawnSpec({
    executable: target,
    args: ["-device", "C:\\Evidence Files\\memory.raw"],
    cwd: root,
    containment: "windows-job",
    jobHostPath: host,
    platform: "win32",
  });
  assert.equal(spec.executable, host);
  assert.equal(spec.detached, false);
  assert.deepEqual(spec.args, ["--", root, target, "-device", "C:\\Evidence Files\\memory.raw"]);
  assert.throws(() => buildSpawnSpec({ executable: target, args: [], cwd: root, containment: "windows-job", platform: "win32" }), /host path must be absolute/);
  assert.throws(() => buildSpawnSpec({ executable: target, args: [], cwd: root, containment: "windows-job", jobHostPath: host, platform: "linux" }), /only on Windows/);
});

test("native Windows Job Object host kills descendants when its handle closes", { skip: process.platform !== "win32" }, async (t) => {
  const source = path.resolve(__dirname, "../native/windows/flair-job-host.c");
  const compiler = spawnSync("gcc", ["--version"], { windowsHide: true, encoding: "utf8" });
  if (compiler.status !== 0) return t.skip("A Windows C compiler is not available for the native containment test");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-job-native-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const host = path.join(root, "flair-job-host.exe");
  const build = spawnSync("gcc", [source, "-municode", "-O2", "-s", "-o", host, "-lwintrust", "-lcrypt32", "-lversion", "-ladvapi32"], { windowsHide: true, encoding: "utf8" });
  assert.equal(build.status, 0, build.stderr || build.stdout);
  assert.match(spawnSync(host, ["--flair-job-host-version"], { encoding: "utf8", windowsHide: true }).stdout, /flair-job-host\/1\.0\.0/);

  const marker = path.join(root, "descendant-survived.txt");
  const descendant = `setTimeout(()=>require('fs').writeFileSync(${JSON.stringify(marker)},'alive'),1200)`;
  const parent = `require('child_process').spawn(process.execPath,['-e',${JSON.stringify(descendant)}],{stdio:'ignore'});setInterval(()=>{},1000)`;
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 150);
  const result = await runSupervisedProcess({
    executable: process.execPath,
    args: ["-e", parent],
    cwd: root,
    stdoutPath: path.join(root, "stdout.log"),
    stderrPath: path.join(root, "stderr.log"),
    timeoutMs: 5000,
    signal: controller.signal,
    containment: "windows-job",
    jobHostPath: host,
  });
  assert.equal(result.cancelled, true);
  assert.equal(result.containment, "windows-job");
  await new Promise((resolve) => setTimeout(resolve, 1400));
  assert.equal(fs.existsSync(marker), false);
});
