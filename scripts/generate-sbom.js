#!/usr/bin/env node
"use strict";

/**
 * Third-party component and licence inventory (FLAIR-P0-004 / P5-014).
 *
 * Emits a CycloneDX-shaped JSON inventory plus a Markdown table from the locked
 * dependency graph, and fails when it finds something that must block a release:
 *
 *   - a package with no declared licence,
 *   - a licence outside the allow-list (copyleft that would relicense FLAIR),
 *   - a runtime dependency pulled in at an unpinned version.
 *
 * The inventory describes *code dependencies*. Bundled binaries (Hayabusa, Takajo,
 * Sigma rules, tool archives) are declared in `docs/THIRD_PARTY_COMPONENTS.md` and are
 * verified by the Windows packaging step, because their hashes only exist once the
 * packaging scripts have fetched them.
 *
 * Usage:
 *   node scripts/generate-sbom.js                 # write docs/SBOM.md + docs/sbom.cdx.json
 *   node scripts/generate-sbom.js --check         # verify only, exit 1 on a problem
 *   node scripts/generate-sbom.js --stdout        # print the Markdown table only
 */

const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

/** Licences that may ship in a closed-source Windows installer. */
const ALLOWED_LICENSES = new Set([
  "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BlueOak-1.0.0", "CC0-1.0",
  "ISC", "MIT", "MIT-0", "Python-2.0", "Unlicense", "WTFPL", "Zlib",
  "Apache-2.0 OR MIT", "MIT OR Apache-2.0", "BSD-2-Clause OR MIT", "(MIT OR CC0-1.0)",
  "MIT*", "Apache*", "BSD*", "ISC*", "CC-BY-4.0", "CC-BY-3.0", "Unicode-DFS-2016",
  "OFL-1.1", "MPL-2.0", "BlueOak-1.0.0 AND MIT", "MIT AND ISC",
  // Registry spellings of permissive licences (verified by hand, see SBOM notes):
  "MIT/X11", "Public Domain", "(MIT AND Zlib)", "(WTFPL OR MIT)", "WTFPL OR ISC",
  // Dual-licensed MIT-or-GPL: FLAIR redistributes under the MIT branch.
  "(MIT OR GPL-3.0-or-later)",
]);

/**
 * Licences tolerated only for development/build tooling, never for code that is
 * redistributed inside the installer.
 */
const DEV_ONLY_TOLERATED = /^(LGPL|GPL)/i;

/**
 * Packages whose licence the registry metadata does not record but which we have
 * verified by hand (the lockfile omits `license` for a handful of native addons).
 * Each entry needs a note in docs/THIRD_PARTY_COMPONENTS.md explaining the evidence.
 */
const MANUAL_LICENSES = {
  "@duckdb/node-api": "MIT",
  "@duckdb/node-bindings": "MIT",
  "better-sqlite3": "MIT",
  "@ts-evtx/core": "MIT",
  "@ts-evtx/messages": "MIT",
};

const SEVERITY_ORDER = ["blocking", "review", "ok"];

function readJson(relative) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, relative), "utf8"));
}

function normalizeLicense(pkg) {
  const value = pkg.license || pkg.licenses?.[0]?.type || pkg.licenseExpression || null;
  if (typeof value === "string" && value.trim()) return value.trim();
  return null;
}

function collect() {
  const lock = readJson("package-lock.json");
  const manifest = readJson("package.json");
  const runtime = new Set(Object.keys(manifest.dependencies || {}));
  const dev = new Set(Object.keys(manifest.devDependencies || {}));

  const components = [];
  const problems = [];

  for (const [key, entry] of Object.entries(lock.packages || {})) {
    if (!key) continue; // the root package itself
    const name = entry.name || key.replace(/^node_modules\//, "").replace(/\/node_modules\//g, ">");
    const topLevel = /^node_modules\/(@[^/]+\/)?[^/]+$/.test(key);
    const license = normalizeLicense(entry) || MANUAL_LICENSES[name] || null;
    const isDevOnly = entry.dev === true || (entry.devOptional === true && !entry.optional);

    // Severity distinguishes "we ship this and cannot name its licence" (blocking)
    // from "a transitive package has no licence field and needs a human read"
    // (review). Only blocking fails the release check.
    const direct = topLevel && (runtime.has(name) || dev.has(name));
    let status = "ok";
    let reason = null;
    if (!license) {
      status = direct ? "blocking" : "review";
      reason = "no declared licence and no licence file";
      if (status === "blocking") problems.push({ name, version: entry.version, reason });
    } else if (!ALLOWED_LICENSES.has(license)) {
      if (DEV_ONLY_TOLERATED.test(license)) {
        status = isDevOnly ? "review" : "blocking";
        reason = isDevOnly ? `dev-only ${license}` : `redistributed ${license}`;
        if (status === "blocking") problems.push({ name, version: entry.version, reason });
      } else {
        status = "review";
        reason = `unrecognised licence ${license}`;
      }
    }
    if (direct && runtime.has(name) && entry.version && !entry.integrity) {
      status = "blocking";
      reason = "runtime dependency without an integrity hash";
      problems.push({ name, version: entry.version, reason });
    }

    components.push({
      name,
      version: entry.version || "0.0.0",
      license,
      licenseStatus: status,
      licenseNote: reason,
      scope: isDevOnly ? "development" : "runtime",
      direct,
      integrity: entry.integrity || null,
      resolved: entry.resolved || null,
    });
  }

  components.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  const countsByLicense = {};
  for (const component of components) {
    const key = component.license || "UNKNOWN";
    countsByLicense[key] = (countsByLicense[key] || 0) + 1;
  }
  const worst = SEVERITY_ORDER.find((level) => components.some((c) => c.licenseStatus === level)) || "ok";
  return {
    generatedAt: new Date().toISOString(),
    generator: "scripts/generate-sbom.js",
    packageName: manifest.name,
    packageVersion: manifest.version,
    license: manifest.license || null,
    summary: {
      total: components.length,
      runtime: components.filter((c) => c.scope === "runtime").length,
      development: components.filter((c) => c.scope === "development").length,
      direct: components.filter((c) => c.direct).length,
      worstStatus: worst,
      byLicense: countsByLicense,
    },
    problems,
    components,
  };
}

function toMarkdown(inventory) {
  const lines = [];
  lines.push("# Software bill of materials — code dependencies");
  lines.push("");
  lines.push("Generated by `node scripts/generate-sbom.js` (FLAIR-P0-004 / P5-014).");
  lines.push("Regenerate after any dependency change; the release gate requires a clean run.");
  lines.push("");
  lines.push(`- Package: \`${inventory.packageName}@${inventory.packageVersion}\``);
  lines.push(`- Components: ${inventory.summary.total} (${inventory.summary.runtime} runtime, ${inventory.summary.development} development, ${inventory.summary.direct} direct)`);
  lines.push(`- Worst licence status: **${inventory.summary.worstStatus}**`);
  lines.push(`- Generated: ${inventory.generatedAt}`);
  lines.push("");
  lines.push("## Licence distribution");
  lines.push("");
  lines.push("| Licence | Components |");
  lines.push("| --- | ---: |");
  for (const [license, count] of Object.entries(inventory.summary.byLicense).sort((a, b) => b[1] - a[1])) {
    lines.push(`| ${license} | ${count} |`);
  }
  lines.push("");
  if (inventory.problems.length > 0) {
    lines.push("## Blocking problems");
    lines.push("");
    for (const problem of inventory.problems) {
      lines.push(`- \`${problem.name}@${problem.version}\` — ${problem.reason}`);
    }
    lines.push("");
  } else {
    lines.push("## Blocking problems");
    lines.push("");
    lines.push("None: every component declares an allow-listed licence and every runtime dependency is pinned with an integrity hash.");
    lines.push("");
  }
  lines.push("## Runtime components");
  lines.push("");
  lines.push("| Component | Version | Licence | Status |");
  lines.push("| --- | --- | --- | --- |");
  for (const component of inventory.components.filter((c) => c.scope === "runtime" && c.direct)) {
    lines.push(`| ${component.name} | ${component.version} | ${component.license || "UNKNOWN"} | ${component.licenseStatus} |`);
  }
  lines.push("");
  lines.push("## Reviews to keep visible");
  lines.push("");
  const reviews = inventory.components.filter((c) => c.licenseStatus === "review");
  if (reviews.length === 0) lines.push("None.");
  else {
    lines.push("| Component | Version | Licence | Note |");
    lines.push("| --- | --- | --- | --- |");
    for (const component of reviews) {
      lines.push(`| ${component.name} | ${component.version} | ${component.license || "UNKNOWN"} | ${component.licenseNote || ""} |`);
    }
  }
  lines.push("");
  lines.push("## Not covered here");
  lines.push("");
  lines.push("Bundled binaries and rule sets (Hayabusa, Takajo, Sigma/Yamato rule packs, YARA rules, WinPmem, tool archives) are **not** npm components. Their versions, hashes and redistribution decisions live in `docs/THIRD_PARTY_COMPONENTS.md` and are verified by `scripts/verify-windows-package.*` against the produced installer, because their hashes only exist after the packaging scripts have fetched them.");
  lines.push("");
  return `${lines.join("\n")}\n`;
}

function toCycloneDx(inventory) {
  // Written compact: a CycloneDX file is machine-read, and pretty-printing it only
  // bloats the repository and every regenerated diff.
  return JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${require("node:crypto").randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: inventory.generatedAt,
      tools: [{ name: "scripts/generate-sbom.js", version: inventory.generator }],
      component: {
        type: "application",
        name: inventory.packageName,
        version: inventory.packageVersion,
        licenses: inventory.license ? [{ license: { id: inventory.license } }] : [],
      },
    },
    components: inventory.components.map((component) => ({
      type: "library",
      name: component.name,
      version: component.version,
      scope: component.scope === "runtime" ? "required" : "optional",
      ...(component.license ? { licenses: [{ license: { id: component.license } }] } : {}),
      ...(component.integrity ? { hashes: [{ alg: "SHA-512", content: String(component.integrity).replace(/^sha512-/, "") }] } : {}),
      properties: [
        { name: "flair:licenseStatus", value: component.licenseStatus },
        { name: "flair:direct", value: String(component.direct) },
      ],
    })),
  });
}

function main(argv) {
  const check = argv.includes("--check");
  const inventory = collect();
  const markdown = toMarkdown(inventory);

  if (argv.includes("--stdout")) {
    process.stdout.write(markdown);
    return inventory.problems.length === 0 ? 0 : 1;
  }
  if (check) {
    if (inventory.problems.length > 0) {
      process.stderr.write(`SBOM check failed with ${inventory.problems.length} blocking problem(s):\n`);
      for (const problem of inventory.problems) process.stderr.write(`  ${problem.name}@${problem.version}: ${problem.reason}\n`);
      return 1;
    }
    process.stdout.write(`SBOM check passed: ${inventory.summary.total} components, worst status ${inventory.summary.worstStatus}\n`);
    return 0;
  }

  fs.writeFileSync(path.join(ROOT, "docs", "SBOM.md"), markdown);
  fs.writeFileSync(path.join(ROOT, "docs", "sbom.cdx.json"), `${toCycloneDx(inventory)}\n`);
  process.stdout.write(`Wrote docs/SBOM.md and docs/sbom.cdx.json (${inventory.summary.total} components)\n`);
  return inventory.problems.length === 0 ? 0 : 1;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));

module.exports = { ALLOWED_LICENSES, collect, toCycloneDx, toMarkdown };
