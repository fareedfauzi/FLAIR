const fs = require("fs");
const crypto = require("crypto");

function sameIdentity(before, after) {
  return before.size === after.size && before.mtimeMs === after.mtimeMs && before.dev === after.dev && before.ino === after.ino;
}

async function hashFileReadOnly(filePath, { algorithm = "sha256", signal, onProgress, chunkSize = 4 * 1024 * 1024 } = {}) {
  const before = await fs.promises.stat(filePath, { bigint: false });
  if (!before.isFile()) throw new Error("Evidence hashing requires a regular file");
  const hash = crypto.createHash(algorithm);
  let bytesRead = 0;
  const stream = fs.createReadStream(filePath, { flags: "r", highWaterMark: chunkSize });
  const abort = () => stream.destroy(Object.assign(new Error("Hashing cancelled"), { name: "AbortError" }));
  if (signal?.aborted) abort();
  signal?.addEventListener("abort", abort, { once: true });
  try {
    for await (const chunk of stream) {
      hash.update(chunk);
      bytesRead += chunk.length;
      onProgress?.({ bytesRead, totalBytes: before.size });
    }
  } finally {
    signal?.removeEventListener("abort", abort);
  }
  const after = await fs.promises.stat(filePath, { bigint: false });
  if (!sameIdentity(before, after)) throw new Error("Evidence changed while it was being hashed");
  return { algorithm, digestHex: hash.digest("hex"), sizeBytes: bytesRead, stat: after };
}

module.exports = { hashFileReadOnly, sameIdentity };
