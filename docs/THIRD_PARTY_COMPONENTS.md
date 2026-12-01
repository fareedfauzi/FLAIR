# Third-party components shipped outside npm (FLAIR-P0-004 / P5-014)

`docs/SBOM.md` covers code dependencies resolved by `package-lock.json`. This page covers
the other half of the release: **binaries, runtimes and rule sets that are downloaded by
the packaging scripts or fetched at runtime**, because their hashes only exist after a
build, and some carry redistribution obligations that npm metadata never expresses.

Nothing here is bundled in the repository. Each row names the mechanism that pins it and
the check that fails the build when the pin does not hold.

## 1. Bundled into the Windows package

| Component | Version | Source | Pinned by | Licence | Obligation |
| --- | --- | --- | --- | --- | --- |
| Hayabusa | 4.1.0 (`win-x64`, `win-aarch64`) | `Yamato-Security/hayabusa` release asset | SHA-256 in `scripts/bundle-windows-tools.cjs` (x64 `4d304cc5…`, arm64 `f305183e…`); download aborts on mismatch | MIT (Yamato Security) | Ship the licence text; we already ship `LICENSE` via `extraFiles` |
| Takajo | bundled with the Hayabusa archive | same release | same archive hash | MIT | same |
| CPython embeddable runtime | 3.13.12 | `python.org` embeddable zip | SHA-256 taken from the publisher's `.spdx.json` and verified before extraction | PSF-2.0 | Ship the PSF licence; no relicensing of the interpreter |
| bmc-tools | commit `5a4cad32` | `ANSSI-FR/bmc-tools` (raw files, not a release) | per-file SHA-256 recorded in `bundle-manifest.json` at fetch time | MIT (ANSSI) | Ship `LICENCE.txt`, already copied into `tools/bmc-tools/` |
| EVTX message catalog (`merged-messages.db`) | from `@ts-evtx/messages` assets | npm | Covered by the npm SBOM; WAL checkpointed by `scripts/prepare-windows-package.cjs` | MIT | — |

`windows-vendor/<arch>/bundle-manifest.json` is the machine-readable record of exactly
what was fetched (version, URL, SHA-256, per-file hashes). `scripts/verify-windows-package.js`
requires its presence in the package, and `scripts/bundle-windows-tools.cjs` reuses a
prepared vendor directory only when the recorded version and hash still match.

## 2. Fetched at runtime, not bundled

| Component | Source | Gate | Licence note |
| --- | --- | --- | --- |
| Sigma rules | `SigmaHQ/sigma`, `blacklanternsecurity/sigma-rules` and other catalogues in `electron/analyzers/sigma/rule-cache.js` | Rules are cached per catalogue under the user data directory; download is explicit analyst action | Detection content (DRL), not code; the licence of each catalogue travels with the cached files |
| MemProcFS | `ufrisk/MemProcFS` release package | Refused unless the package manifest declares `flair.memprocfs-package/1.0.0`, version `5.19`, tag `v5.19`, `win32-x64`, and `licenceReview.status` of `approved-external`/`approved-bundled` (`electron/memory/memprocfs-policy.js`) | **Not redistributed.** The user supplies it. The licence gate exists because MemProcFS's terms are not settled for redistribution inside an installer |

MemProcFS deserves the emphasis: the policy module refuses to execute an unapproved
package rather than assuming the question is answered. If a future release bundles it, the
manifest's `licenceReview.status` is the switch, and a human has to set it.

## 3. What a release must do

1. Run `node scripts/generate-sbom.js --check` — npm components.
2. Run `node scripts/verify-windows-package.js` — the assembled tree, including the
   `bundle-manifest.json` that records the bundled binaries.
3. Publish SHA-256 sums for every distributed artifact next to the download.
4. Keep the open npm item visible: `buffers@0.1.1` (transitive via `unzipper` ← `exceljs`)
   declares no licence and ships no licence file. It is listed under "Reviews to keep
   visible" in `docs/SBOM.md`. Resolving it means replacing or pinning that chain and
   re-running the parser suite, so it is tracked as a dependency change, not a doc edit.

## 4. Deliberately not covered

- **Tool archives the analyst supplies** (e.g. KAPE output, Velociraptor exports,
  external YARA rule sets). They enter as case evidence, are hashed into the evidence
  ledger, and are never redistributed.
- **Runtime model files**: this build performs no model downloads.
- **Transitive native addons** are in the npm SBOM, but their *dynamic* dependencies
  (the Microsoft Visual C++ runtime, present on every supported Windows build) are
  documented as an OS prerequisite in `WINDOWS.md` rather than listed as components.
