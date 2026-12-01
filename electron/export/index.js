/**
 * electron/export/index.js — Stage 3 export module barrel.
 *
 * Only the exporter, the reference reader and the contract constants are public;
 * the writers and policy helpers stay internal so callers cannot bypass manifest
 * finalization.
 */

const contract = require("./contract");
const { Stage3Exporter } = require("./stage3-exporter");
const { validateExportDirectory, readJsonlRecords, datasetForPath } = require("./stage3-reader");
const { TIMESKETCH_PROJECTION, toTimesketchRecord } = require("./timesketch");
const { BUILTIN_PROFILES, normalizeProfile, describeProfile, applyRedaction, redactRecordFactory } = require("./redaction");
const { buildCoverageRecords, decideCompleteness, coverageStatusForJob } = require("./completeness");
const { planNativeOutputs, sanitizeNativeRelativePath, sanitizeSegment } = require("./native-output-policy");
const { buildManifest, checksumText, computeRootHash } = require("./manifest");
const { validateSchema, formatErrors, stableStringify } = require("./schema-validator");

module.exports = {
  ...contract,
  Stage3Exporter,
  validateExportDirectory,
  readJsonlRecords,
  datasetForPath,
  TIMESKETCH_PROJECTION,
  toTimesketchRecord,
  BUILTIN_PROFILES,
  normalizeProfile,
  describeProfile,
  applyRedaction,
  redactRecordFactory,
  buildCoverageRecords,
  decideCompleteness,
  coverageStatusForJob,
  planNativeOutputs,
  sanitizeNativeRelativePath,
  sanitizeSegment,
  buildManifest,
  checksumText,
  computeRootHash,
  validateSchema,
  formatErrors,
  stableStringify,
};
