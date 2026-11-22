const crypto = require("crypto");

const FLAIR_RECORD_NAMESPACE = "6e8d91de-a4df-5a42-90ca-2f9a9b5c5c16";

function uuidToBytes(uuid) { return Buffer.from(uuid.replace(/-/g, ""), "hex"); }

function uuidV5(namespace, name) {
  const digest = crypto.createHash("sha1").update(uuidToBytes(namespace)).update(String(name), "utf8").digest();
  const bytes = Buffer.from(digest.subarray(0, 16));
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function sourceRecordId({ caseId, evidenceId, parserId, parserIdentityVersion = "1", sourceRecordKey }) {
  for (const [label, value] of Object.entries({ caseId, evidenceId, parserId, parserIdentityVersion, sourceRecordKey })) {
    if (value === null || value === undefined || value === "") throw new Error(`${label} is required for source record identity`);
  }
  return uuidV5(FLAIR_RECORD_NAMESPACE, [caseId, evidenceId, parserId, parserIdentityVersion, sourceRecordKey].join("\n"));
}

module.exports = { FLAIR_RECORD_NAMESPACE, uuidV5, sourceRecordId };
