"use strict";

/**
 * Archive extraction limits and entry-name hardening (FLAIR-P5-009).
 *
 * Every archive that reaches the extractor is attacker-controlled: it arrived from
 * evidence, a download, or a colleague's package. Two classes of abuse matter:
 *
 *   1. Names that escape the destination or that mean something different on Windows
 *      than they do in the ZIP central directory (drive letters, UNC, `..`, alternate
 *      data streams, device names, trailing dots/spaces, reserved characters).
 *   2. Size abuse: entry-count floods, per-entry inflation, and compression-ratio
 *      bombs that turn a few kilobytes into terabytes.
 *
 * Both are enforced here so the two extractors (zip, tar.gz) share one policy, and so
 * the policy is unit-testable without building archives on disk.
 */

const DEFAULT_ARCHIVE_LIMITS = Object.freeze({
  /** Entries (files + directories) processed from one archive. */
  maxEntries: 20000,
  /** Bytes a single entry may expand to. */
  maxEntryBytes: 256 * 1024 * 1024,
  /** Bytes the whole archive may expand to. */
  maxTotalBytes: 2 * 1024 * 1024 * 1024,
  /** Uncompressed:compressed ratio allowed per entry. */
  maxCompressionRatio: 250,
  /** Path segments below the extraction root. */
  maxDepth: 32,
  /** UTF-8 bytes in a normalized relative path. */
  maxNameBytes: 255,
});

const DEVICE_NAMES = new Set([
  "con", "prn", "aux", "nul",
  "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
  "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
]);

const FORBIDDEN_CHARS = /[<>"|?*\u0000-\u001f\u007f]/;

class ArchiveLimitError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "ArchiveLimitError";
    this.code = code;
  }
}

function mergeLimits(limits = {}) {
  const merged = { ...DEFAULT_ARCHIVE_LIMITS };
  for (const [key, value] of Object.entries(limits || {})) {
    if (!(key in DEFAULT_ARCHIVE_LIMITS)) continue;
    const numeric = Number(value);
    if (Number.isFinite(numeric) && numeric > 0) merged[key] = numeric;
  }
  return Object.freeze(merged);
}

function reject(code, message) {
  return { ok: false, code, reason: message };
}

/**
 * Validate and normalize one archive entry name to a relative POSIX path.
 *
 * Returns `{ ok: true, name, isDirectory }` or `{ ok: false, code, reason }`.
 * Never throws for bad input: a caller that skips entries must be able to report
 * *why* it skipped them, and one hostile name should not abort a legitimate import
 * unless the caller decides it should.
 */
function analyzeArchiveEntryName(rawName, limits = DEFAULT_ARCHIVE_LIMITS) {
  if (typeof rawName !== "string" || rawName.length === 0) {
    return reject("E_ARCHIVE_NAME", "Archive entry has no name");
  }
  if (rawName.length > 4096) {
    return reject("E_ARCHIVE_NAME", "Archive entry name is unreasonably long");
  }
  if (rawName.includes("\0")) {
    return reject("E_ARCHIVE_NAME", "Archive entry name contains a NUL byte");
  }
  if (FORBIDDEN_CHARS.test(rawName)) {
    return reject("E_ARCHIVE_NAME", `Archive entry name contains a forbidden character: ${JSON.stringify(rawName)}`);
  }

  // Windows separators are ordinary characters in a ZIP name; a name containing them
  // is not "absolute" to the platform API but is to the archive's own readers.
  const unified = rawName.replace(/\\/g, "/");
  const isDirectory = unified.endsWith("/");
  const stripped = isDirectory ? unified.replace(/\/+$/, "") : unified;

  if (stripped.length === 0) {
    return reject("E_ARCHIVE_PATH", "Archive entry resolves to the extraction root");
  }
  if (/^[A-Za-z]:/.test(stripped)) {
    return reject("E_ARCHIVE_PATH", `Archive entry uses a drive letter: ${rawName}`);
  }
  if (stripped.includes(":")) {
    // Windows alternate data stream (file.txt:hidden) or a URL-ish scheme.
    return reject("E_ARCHIVE_PATH", `Archive entry uses an alternate data stream: ${rawName}`);
  }
  if (stripped.startsWith("//")) {
    return reject("E_ARCHIVE_PATH", `Archive entry uses a UNC path: ${rawName}`);
  }
  if (stripped.startsWith("/")) {
    return reject("E_ARCHIVE_PATH", `Archive entry uses an absolute path: ${rawName}`);
  }

  const segments = stripped.split("/");
  if (segments.length > limits.maxDepth) {
    return reject("E_ARCHIVE_DEPTH", `Archive entry exceeds ${limits.maxDepth} path segments: ${rawName}`);
  }
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") {
      return reject("E_ARCHIVE_PATH", `Archive entry escapes the destination: ${rawName}`);
    }
    if (segment.endsWith(".") || segment.endsWith(" ")) {
      // Windows silently strips these, so "evil.txt " and "evil.txt" become the same
      // file — a way to overwrite an earlier entry or dodge a name check.
      return reject("E_ARCHIVE_PATH", `Archive entry segment ends with a dot or space: ${rawName}`);
    }
    const base = segment.split(".")[0].toLowerCase();
    if (DEVICE_NAMES.has(base)) {
      return reject("E_ARCHIVE_PATH", `Archive entry uses a reserved device name: ${rawName}`);
    }
  }

  const name = segments.join("/");
  if (Buffer.byteLength(name, "utf8") > limits.maxNameBytes) {
    return reject("E_ARCHIVE_NAME", `Archive entry path exceeds ${limits.maxNameBytes} bytes: ${rawName}`);
  }
  return { ok: true, name, isDirectory };
}

/**
 * Running budget for one archive. Every entry must pass `noteEntry()`; every write
 * must pass `acceptBytes()`. Throws `ArchiveLimitError`, because exceeding a size
 * budget means the archive is hostile or corrupt — the caller must stop, not skip.
 */
class ArchiveBudget {
  constructor(limits = {}) {
    this.limits = mergeLimits(limits);
    this.entries = 0;
    this.bytes = 0;
    this.skipped = [];
    this.maxEntrySeen = 0;
  }

  /** Validate the next entry name and count it. Returns `{ name, isDirectory }`. */
  noteEntry(rawName) {
    const analysis = analyzeArchiveEntryName(rawName, this.limits);
    if (!analysis.ok) {
      this.skipped.push({ name: String(rawName).slice(0, 200), code: analysis.code, reason: analysis.reason });
      return { skipped: true, code: analysis.code, reason: analysis.reason };
    }
    this.entries += 1;
    if (this.entries > this.limits.maxEntries) {
      throw new ArchiveLimitError(
        `Archive exceeds ${this.limits.maxEntries} entries`,
        "E_ARCHIVE_ENTRY_COUNT",
      );
    }
    return analysis;
  }

  /** Check a declared or measured entry size before inflating or writing it. */
  checkEntrySize(name, declaredBytes, compressedBytes) {
    const declared = Number(declaredBytes);
    if (Number.isFinite(declared) && declared > this.limits.maxEntryBytes) {
      throw new ArchiveLimitError(
        `Archive entry ${name} declares ${declared} bytes, over the ${this.limits.maxEntryBytes} byte limit`,
        "E_ARCHIVE_ENTRY_SIZE",
      );
    }
    if (Number.isFinite(compressedBytes) && compressedBytes > 0 && Number.isFinite(declared) && declared > 0) {
      const ratio = declared / compressedBytes;
      if (ratio > this.limits.maxCompressionRatio) {
        throw new ArchiveLimitError(
          `Archive entry ${name} expands ${Math.round(ratio)}x, over the ${this.limits.maxCompressionRatio}x limit`,
          "E_ARCHIVE_RATIO",
        );
      }
    }
    return declared;
  }

  /** Upper bound to hand to an inflater so a lying header cannot exhaust memory. */
  inflateLimit(declaredBytes) {
    const declared = Number(declaredBytes);
    const headroom = Number.isFinite(declared) && declared > 0 ? declared : this.limits.maxEntryBytes;
    return Math.min(this.limits.maxEntryBytes, Math.max(headroom, 1));
  }

  /** Account for bytes actually produced, enforcing per-entry and total budgets. */
  acceptBytes(name, actualBytes) {
    const actual = Number(actualBytes) || 0;
    if (actual > this.limits.maxEntryBytes) {
      throw new ArchiveLimitError(
        `Archive entry ${name} expanded to ${actual} bytes, over the ${this.limits.maxEntryBytes} byte limit`,
        "E_ARCHIVE_ENTRY_SIZE",
      );
    }
    // Check the prospective total before committing it, so a refused entry does not
    // leave the budget accounting polluted for the caller's report.
    if (this.bytes + actual > this.limits.maxTotalBytes) {
      throw new ArchiveLimitError(
        `Archive exceeds the ${this.limits.maxTotalBytes} byte extraction budget`,
        "E_ARCHIVE_TOTAL_SIZE",
      );
    }
    this.bytes += actual;
    this.maxEntrySeen = Math.max(this.maxEntrySeen, actual);
    return actual;
  }

  /** Compression ratio for the archive as a whole, once compressed size is known. */
  checkArchiveRatio(compressedBytes) {
    const compressed = Number(compressedBytes);
    if (!Number.isFinite(compressed) || compressed <= 0 || this.bytes <= 0) return;
    const ratio = this.bytes / compressed;
    if (ratio > this.limits.maxCompressionRatio) {
      throw new ArchiveLimitError(
        `Archive expands ${Math.round(ratio)}x, over the ${this.limits.maxCompressionRatio}x limit`,
        "E_ARCHIVE_RATIO",
      );
    }
  }

  snapshot() {
    return {
      entries: this.entries,
      bytes: this.bytes,
      maxEntryBytes: this.maxEntrySeen,
      limits: { ...this.limits },
      skipped: this.skipped.slice(0, 50),
      skippedTotal: this.skipped.length,
    };
  }
}

/** True when `target` resolves inside `root` (used after construction of a path). */
function isInsideRoot(root, target, pathModule) {
  const resolvedRoot = pathModule.resolve(root);
  const resolvedTarget = pathModule.resolve(target);
  if (resolvedTarget === resolvedRoot) return false;
  return resolvedTarget.startsWith(resolvedRoot + pathModule.sep);
}

module.exports = {
  DEFAULT_ARCHIVE_LIMITS,
  ArchiveLimitError,
  ArchiveBudget,
  analyzeArchiveEntryName,
  isInsideRoot,
  mergeLimits,
};
