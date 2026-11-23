const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const {
  auditManifest, measureParser, validateManifest, writeJsonAtomic,
} = require("../electron/qualification/parser-parity");
const { detectFormatTemplate } = require("../electron/format-templates");
const junteiContracts = require("../electron/juntei-templates.json");

async function main() {
  const repositoryRoot = path.resolve(__dirname, "..");
  const manifestPath = path.join(repositoryRoot, "qualification", "parser-qualification-manifest.json");
  const outputPath = process.argv[2]
    ? path.resolve(process.argv[2])
    : path.join(repositoryRoot, "qualification", "parser-parity-current.json");
  const manifest = validateManifest(JSON.parse(fs.readFileSync(manifestPath, "utf8")));
  const audit = auditManifest(manifest, { junteiContractVersion: junteiContracts.junteiVersion });
  const junteiContractPath = path.join(repositoryRoot, "electron", "juntei-templates.json");
  const junteiContractSha256 = crypto.createHash("sha256").update(fs.readFileSync(junteiContractPath)).digest("hex");
  const contractResult = await measureParser({
    caseId: "FLAIR-QC-JUNTEI-CONTRACT-001",
    artifactId: "juntei.csv-output-contracts",
    parserId: "flair.juntei-csv-contract-import",
    parserVersion: junteiContracts.junteiVersion,
    sourceSha256: junteiContractSha256,
    run: async () => junteiContracts.templates.map((template) => ({
      name: template.name,
      exact: detectFormatTemplate(template.columns)?.name === template.name,
      reversed: detectFormatTemplate([...template.columns].reverse())?.name === template.name,
      columnCount: template.columns.length,
      timestampColumnCount: template.timestampColumns.length,
    })),
    summarize: (rows) => ({
      templateCount: rows.length,
      exactMatches: rows.filter((row) => row.exact).length,
      orderIndependentMatches: rows.filter((row) => row.reversed).length,
      totalColumns: rows.reduce((sum, row) => sum + row.columnCount, 0),
      totalTimestampColumns: rows.reduce((sum, row) => sum + row.timestampColumnCount, 0),
      failures: rows.filter((row) => !row.exact || !row.reversed).map((row) => row.name),
    }),
  });
  const report = {
    schema: "flair.parser-parity-report/1.0.0",
    generatedAtUtc: new Date().toISOString(),
    manifestPath: path.relative(repositoryRoot, manifestPath).replaceAll("\\", "/"),
    audit,
    measuredResults: [contractResult],
    artifactMatrix: manifest.artifacts.map((artifact) => ({
      artifactId: artifact.id,
      requiredFields: artifact.requiredFields,
      timestampFields: artifact.timestampFields,
      candidates: artifact.candidates,
      comparableCompletedResults: artifact.candidates.filter((candidate) => candidate.evidenceState === "completed").length,
      parityState: artifact.candidates.filter((candidate) => candidate.evidenceState === "completed").length >= 2 ? "ready" : "blocked",
    })),
    qualificationCases: manifest.cases,
  };
  writeJsonAtomic(outputPath, report);
  process.stdout.write(`${outputPath}\n${audit.state}\n`);
  if (contractResult.state !== "completed" || contractResult.summary.failures.length) process.exitCode = 1;
}

main().catch((error) => { process.stderr.write(`${error.stack || error}\n`); process.exitCode = 1; });
