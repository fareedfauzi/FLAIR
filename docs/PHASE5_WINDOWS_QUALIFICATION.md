# Windows install, upgrade and signing qualification (FLAIR-P5-012)

Status: **automated layout verification delivered; signing, installation and upgrade
testing are manual and have not been performed.** This document is the checklist plus
the exact commands, so the remaining work is an operator task on Windows rather than an
undefined gap.

Nothing in this document claims a signed or installed build has been verified. The
Stage 2 production gate stays closed until every row in §4 is ticked with evidence.

## 1. What is already automated

| Check | Where | Proves |
| --- | --- | --- |
| Package layout, required resources, native modules, absent dev material | `scripts/verify-windows-package.js` | The assembled app can start and reach its first analysis without a missing DuckDB binding, EVTX catalog, bundled tool or unpacked native module |
| Dependency and licence inventory | `scripts/generate-sbom.js` (`--check`) | Every shipped npm component declares an allow-listed licence; no copyleft is redistributed; direct runtime dependencies are pinned with integrity hashes |
| Explicit absence of IRIS/Kuiper egress | `docs/PHASE5_INTERCHANGE.md` | No installer build can transmit case data |
| Renderer posture and CSP | `tests/flair-phase5-ipc-hardening.test.js` | The packaged renderer runs sandboxed with a strict CSP and validated IPC senders |

Run them together before any build is handed to a tester:

```powershell
node scripts/generate-sbom.js --check
node scripts/verify-windows-package.js --dir release\windows\win-unpacked
```

`verify-windows-package.js` exits 2 when nothing has been built, so it never reports a
false pass.

## 2. Build

```powershell
npm ci
npm run dist:win:x64      # -> release\windows\win-unpacked
npm run dist:win:arm64
node scripts/verify-windows-package.js --dir release\windows\win-unpacked
```

The current `electron-builder.windows.cjs` produces an unsigned `dir` target with
`signAndEditExecutable: false`. Converting it to a distributable installer is part of
this task, not a configuration detail:

1. Add an NSIS target (`target: "nsis"`) with `oneClick: false`, `perMachine: false`,
   `allowToChangeInstallationDirectory: true`.
2. Set `win.signingHashAlgorithms: ["sha256"]`, `rfc3161TimeStampServer`, and either
   `certificateFile`/`certificatePassword` (from the vault, never the repo) or Azure
   Trusted Signing / a hardware token via `signtool`.
3. Sign the installer **and** `IRFlow Timeline.exe`, then verify:

   ```powershell
   signtool verify /pa /all /v "release\windows\IRFlow Timeline Setup <version>.exe"
   signtool verify /pa /all /v "release\windows\win-unpacked\IRFlow Timeline.exe"
   Get-AuthenticodeSignature "release\windows\IRFlow Timeline Setup <version>.exe" | Format-List
   ```

4. Publish the SHA-256 of every artifact next to the download; the update feed verifier
   (`scripts/verify-published-update-feed.cjs`) consumes it.

## 3. Upgrade path

The updater depends on `electron-updater`; the qualifications that matter are the ones a
user can actually hit:

| Scenario | Expected |
| --- | --- |
| Fresh install → launch | App starts, no missing-resource error, case creation works |
| Install over previous version (same channel) | Upgrade succeeds, existing cases in `%APPDATA%` still open, no duplicate shortcuts |
| Install a *newer* schema build over an older case | Case opens read-only with an explicit "case was created by a newer version" message; the file is never migrated downward |
| Install an *older* build over a newer case | Refuses to open, explains why, offers nothing destructive |
| Uninstall | Program files removed; `%APPDATA%` case data retained unless the user opts in to removal |

Each row needs a screenshot or log excerpt attached to the qualification record.

## 4. Checklist to close the gate

- [ ] `node scripts/generate-sbom.js --check` passes on the release commit
- [ ] `node scripts/verify-windows-package.js` passes on both architectures
- [ ] NSIS installer produced for x64 and ARM64
- [ ] Installer and executable both signed, `signtool verify /pa` clean, timestamp present
- [ ] SmartScreen no longer warns on a fresh machine profile
- [ ] Fresh install, upgrade, downgrade and uninstall scenarios from §3 executed and recorded
- [ ] 10M and 50M export qualification runs recorded in `PHASE5_PERFORMANCE.md`
- [ ] Long-path (>260 characters) case directory verified on Windows 11 with the manifest opt-in
- [ ] ARM64 build launched on real ARM64 hardware (not emulation)
- [ ] Licence inventory reviewed: the one open item (`buffers@0.1.1`, undeclared licence)
      either documented as acceptable or removed from the dependency graph

## 5. Known blockers in this environment

- No Windows host and no code-signing certificate, so `signtool`, SmartScreen and the
  upgrade scenarios cannot be executed.
- NSIS packaging needs Wine on Linux; the repository targets a Windows build host, so
  the installer step is not reproducible here.
- The `buffers@0.1.1` licence gap (`docs/SBOM.md`) arrives transitively through
  `unzipper` ← `exceljs`; resolving it means replacing or pinning that chain, which is a
  dependency change that must be tested with the parser suite, not a documentation edit.
