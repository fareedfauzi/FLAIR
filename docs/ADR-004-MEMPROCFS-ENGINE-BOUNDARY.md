# ADR-004: MemProcFS engine and licence boundary

Status: accepted architecture; distribution and execution package approval pending  
Date: 2026-11-23  
Related tasks: `FLAIR-P3-008`, `FLAIR-P3-008a` through `FLAIR-P3-008g`

## Context

FLAIR needs native Windows memory analysis without invoking MemProcFS-Analyzer, PowerShell or its collection of secondary tools. A low-level MemProcFS engine is technically suitable, but its executable package, dependencies, network defaults, filesystem driver and reciprocal licence create release and evidence-integrity boundaries that must be explicit before execution code is enabled.

This ADR is an engineering decision, not legal advice. Redistribution still requires an authorized licence review.

## Verified upstream findings

- The qualified source target is the upstream `v5.19` tag. The release adds Windows 11 26H2 support and memory-recovery fixes ([release](https://github.com/ufrisk/MemProcFS/releases/tag/v5.19)).
- Upstream identifies MemProcFS as AGPL-3.0, notes GPLv3 components and separately licensed Microsoft redistributables, and says alternative licensing may be available ([README licence section](https://github.com/ufrisk/MemProcFS/blob/v5.19/README.md#license)).
- Windows normally mounts a drive, defaulting to `M:`, and accepts a caller-selected drive letter through `-mount` ([command-line documentation](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine#-mount)).
- Command-line forensic mode is the recommended reproducible path for a file input at a fixed MemProcFS version. Mode 4 retains a known SQLite database ([forensic option](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine#-forensic)).
- MemProcFS attempts Microsoft symbol-server access by default. `-disable-symbolserver` prevents downloads while retaining a local cache ([symbol-server option](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine#-disable-symbolserver)).
- Python and YARA subsystems have separate disable switches. Built-in forensic YARA rules may involve Elastic License 2.0 acceptance ([Python option](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine#-disable-python), [YARA options](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine#-disable-yara)).
- Pagefiles can improve recovery only when contemporaneous with the dump and are associated by indexed `-pagefileX` arguments ([pagefile option](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine#-pagefilex)).
- The forensic CSV surface includes processes, modules, handles, network, services, timelines, findings and YARA summaries ([CSV inventory](https://github.com/ufrisk/MemProcFS/wiki/FS_Forensic_CSV)).
- The native API depends at least on `vmm.dll` and `leechcore.dll`; the complete executable release inventory is broader and must be captured from the exact approved archive ([C# API documentation](https://github.com/ufrisk/MemProcFS/wiki/API_CSharp)).

## Decision

1. FLAIR targets MemProcFS `v5.19` on Windows x64. No floating `latest` reference is permitted in a case or release manifest.
2. The first implementation directly supervises `MemProcFS.exe`; it does not invoke MemProcFS-Analyzer, PowerShell, Python scripts, EZ tools, Zircolite, ClamAV, Elasticsearch or an external viewer.
3. No MemProcFS binary is committed or bundled until an approved package manifest records every shipped file and SHA-256, the exact release/tag, platform, licence decision, notices, Authenticode result and archive provenance. An extra, missing or changed file fails closed.
4. FLAIR may support an analyst-supplied package only after the same manifest review and exact-hash approval. “External” is a distribution boundary, not a way to skip licence or trust review.
5. The baseline invocation is offline and uses only FLAIR-built argument arrays: `-device`, a unique `-mount`, `-forensic 4`, `-disable-symbolserver`, `-disable-python`, `-disable-yara`, bounded `-pagefileX`, and FLAIR-owned logging. Shell command strings and arbitrary extra arguments are prohibited.
6. YARA remains disabled until `FLAIR-P3-008e`; each selected ruleset needs separate provenance and licence approval. Network symbol retrieval remains disabled. A later symbol-cache workflow must hash and record cached material.
7. Mount letters are leased uniquely and reconciled on startup. A drive still present is quarantined as stale and cannot be reused. MemProcFS run plans require the first-party `flair-job-host` containment mode and cannot fall back to the ordinary subprocess path.
8. Evidence inputs are regular files opened read-only by policy. FLAIR records dump/pagefile hashes, engine/package hashes, full argv, mount lease, logs, output hashes, coverage and termination state.
9. Core normalization and analytics are FLAIR-owned implementations. Engine findings remain attributed to MemProcFS and are not relabelled as FLAIR detections.
10. The C API is deferred. Linking `vmm.dll` into the application would tighten the licence and crash boundary and requires a separate ADR revision.

## Implementation now unlocked

[`electron/memory/memprocfs-policy.js`](../electron/memory/memprocfs-policy.js) provides a non-executing, fail-closed package verifier and allowlisted argument-plan builder. [`electron/memory/mount-lease-store.js`](../electron/memory/mount-lease-store.js) adds durable drive-letter leasing, collision probes and restart reconciliation; metadata schema v4 preserves its state. [`native/windows/flair-job-host.c`](../native/windows/flair-job-host.c) creates the native Job Object before the engine can execute and uses `KILL_ON_JOB_CLOSE`; the Windows test verifies descendant termination. MemProcFS plans now require this containment mode. These controls deliberately do not download, bundle or start MemProcFS. A real run remains blocked until the helper and engine package are built, signed and hash-approved, and Dokany is qualified.

The same native helper exposes an offline `WinVerifyTrust` operation. [`electron/tools/windows-bundle-trust.js`](../electron/tools/windows-bundle-trust.js) first anchors the helper to a versioned release-manifest SHA-256; [`electron/tools/authenticode-verifier.js`](../electron/tools/authenticode-verifier.js) refuses to invoke a helper whose hash differs. MemProcFS package qualification distinguishes `valid`, explicitly reviewed `unsigned`, and `invalid` signatures. An invalid signature is never accepted, and a valid/unsigned policy mismatch blocks run-plan creation.

[`electron/memory/dokany-qualification.js`](../electron/memory/dokany-qualification.js) pins the runtime qualification target to Dokany `v2.2.0.1000`. Upstream documents `dokan2.dll` and `dokan2.sys` as the user/kernel components and uses service/device major `Dokan2`; the network provider is only needed for network-style mounts ([installation](https://github.com/dokan-dev/dokany/wiki/Installation), [packaging/version rules](https://github.com/dokan-dev/dokany/wiki/How-to-package-your-application-with-Dokan), [release](https://github.com/dokan-dev/dokany/releases/tag/v2.2.0.1000)). FLAIR performs only read-only file-version, offline-signature, service-state and elevation probes. It does not install, start, stop, update or remove Dokany. Even an exact, signed, running runtime reaches only `ready-for-mount-test`; an actual bounded mount/unmount/crash test is still required.

[`electron/memory/memprocfs-lifecycle.js`](../electron/memory/memprocfs-lifecycle.js) implements the mount lifecycle without enabling the engine: allocate a durable lease, reject a last-moment collision, require a Job Object run plan, wait for mount readiness, wait for a caller-supplied forensic completion contract, request controlled termination, confirm unmount, and release the lease. Cancellation, early engine exit, mount timeout and surviving-drive crashes are fail-closed; a surviving drive becomes `stale` and cannot be reused. Synthetic tests validate the state machine, but they do not constitute the required real MemProcFS/Dokany qualification.

[`qualification/memprocfs-output-contract-v5.19.json`](../qualification/memprocfs-output-contract-v5.19.json) and [`electron/memory/memprocfs-output-contract.js`](../electron/memory/memprocfs-output-contract.js) now make that completion boundary versioned. Upstream documents `forensic/progress_percent.txt` and says its forensic CSV/JSON directories appear only after processing completes ([forensic directory](https://github.com/ufrisk/MemProcFS/wiki/FS_Forensic), [CSV directory](https://github.com/ufrisk/MemProcFS/wiki/FS_Forensic_CSV), [JSON directory](https://github.com/ufrisk/MemProcFS/wiki/FS_Forensic_JSON)); v5.19 source defines the accepted process, module, handle and network headers in [`m_fc_proc.c`](https://github.com/ufrisk/MemProcFS/blob/v5.19/vmm/modules/m_fc_proc.c#L14), [`m_fc_module.c`](https://github.com/ufrisk/MemProcFS/blob/v5.19/vmm/modules/m_fc_module.c#L13), [`m_fc_handle.c`](https://github.com/ufrisk/MemProcFS/blob/v5.19/vmm/modules/m_fc_handle.c#L14) and [`m_sys_net.c`](https://github.com/ufrisk/MemProcFS/blob/v5.19/vmm/modules/m_sys_net.c#L151). FLAIR requires progress `100`, four regular CSV files plus `general.json`, valid ordered headers/envelope, newline-complete records and two stable observations. It preserves the complete bytes and SHA-256 before terminating the engine; appended fields are recorded rather than discarded. This is a synthetic, non-executing prerequisite for typed extraction, not evidence that the real v5.19 package produces these files correctly on FLAIR's supported hosts.

Metadata schema v5 and [`electron/memory/memprocfs-normalizer.js`](../electron/memory/memprocfs-normalizer.js) implement the next non-executing boundary. Only a hash-valid preserved `flair.memprocfs-preserved-output/1.0.0` package may create a run. The four CSVs stream in bounded byte/count batches; process identity uses `EPROCESS` rather than PID alone, while module/handle/network PID joins are reported as orphaned or ambiguous when they cannot resolve uniquely. Every typed row retains its raw source object, appended fields and file/row locator. Invalid timestamps or addresses become coverage warnings instead of fabricated values. Actual engine execution, real-output qualification and memory analytics remain separate gates.

`FLAIR-P3-008b-03` adds schema v6 `memory_regions` and consumes only `type:"vad"` lines from the pinned general forensic JSON. Upstream documents the VAD map semantics ([VAD filesystem](https://github.com/ufrisk/MemProcFS/wiki/FS_Process_MemMap)); v5.19 emits the JSON fields in [`m_proc_memmap.c`](https://github.com/ufrisk/MemProcFS/blob/v5.19/vmm/modules/m_proc_memmap.c#L250-L303) and formats their envelope in [`fc.c`](https://github.com/ufrisk/MemProcFS/blob/v5.19/vmm/fc.c#L301-L389). FLAIR validates address-span/size consistency, preserves VAD object, protection, type, mapped description, commit charge and pages, and reports invalid or orphaned records without inventing values. The full `general.json` remains immutable evidence; unrelated records are counted but not imported by this extractor.

## Unverified or pending

- Exact `v5.19` Windows release archive name, archive SHA-256, complete file inventory and per-file Authenticode state.
- Whether FLAIR will redistribute the AGPL package, require a separately installed package, or obtain alternative terms.
- Dokany `v2.2.0.1000` is the pinned qualification target; non-elevated/elevated mount behavior, dirty-unmount cleanup and reboot/install lifecycle still require an isolated Windows test matrix.
- Supported dump-type matrix under hostile, malformed and truncated fixtures.
- Reliable forensic-completion signal, mount cleanup behavior after crashes, and output schemas for the pinned package.
- Offline symbol-cache completeness and redistribution terms.

These are release gates, not assumed capabilities.

## Rejected alternatives

- **Port MemProcFS-Analyzer:** rejected because it would import PowerShell orchestration and unrelated tool dependencies instead of creating a FLAIR-owned subsystem.
- **Bundle the latest release automatically:** rejected because a mutable version and unreviewed transitive files violate reproducibility and licence controls.
- **Link the native API immediately:** rejected because in-process faults and reciprocal-licence implications need a separate review.
- **Allow arbitrary analyst flags:** rejected because flags can enable network access, Python execution, YARA licences or live-device/write-capable workflows outside the approved forensic profile.
