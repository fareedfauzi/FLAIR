# FLAIR Windows native helpers

`flair-job-host.c` is the first-party containment host for high-risk external engines such as MemProcFS. It creates a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, starts the requested process suspended, assigns it to the job before it can execute, and then resumes it. If FLAIR terminates or crashes the host, Windows closes the Job Object handle and terminates the assigned process tree.

The source is committed; a release binary is not. Release engineering must:

1. build separately for each supported Windows architecture with the pinned MSVC toolchain and hardening flags;
2. run the native descendant-termination acceptance test on that architecture;
3. sign the resulting executable and verify its Authenticode chain under the release policy;
4. record the compiler/toolchain, source revision, file SHA-256 and signature result in the Windows bundle manifest; and
5. package only the exact approved hash.

The runtime manifest uses `flair.windows-bundle/1.0.0`. FLAIR verifies the manifest architecture and source revision, hashes the helper before executing it, and then uses that hash-anchored helper for offline `WinVerifyTrust` checks. The helper never performs certificate or revocation downloads.

The helper also exposes read-only file-version, Windows service-state and token-elevation probes. These commands do not install, start, stop, unload or delete drivers/services. Access denial is returned as structured evidence rather than triggering a privileged fallback.

The test suite may compile this source with an available Windows C compiler to validate behavior. Such a temporary test binary is not a distributable release artifact and is deleted after the test.
