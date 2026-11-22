const PLATFORM_VALUES = new Set(["win32-x64", "win32-arm64"]);
const EXECUTION_KINDS = new Set(["subprocess", "import-only", "internal"]);

function assertString(value, label) {
  if (typeof value !== "string" || !value.trim()) throw new Error(`${label} must be a non-empty string`);
}

function validateAdapterContract(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Adapter contract must be an object");
  assertString(value.id, "id");
  if (!/^[a-z0-9]+(?:[.-][a-z0-9]+)+$/.test(value.id)) throw new Error("id must be a namespaced lowercase identifier");
  assertString(value.version, "version");
  assertString(value.displayName, "displayName");
  if (!Array.isArray(value.platforms) || !value.platforms.length || value.platforms.some((item) => !PLATFORM_VALUES.has(item))) throw new Error("platforms contains an unsupported target");
  if (!Array.isArray(value.capabilities) || !value.capabilities.length) throw new Error("capabilities is required");
  if (!Array.isArray(value.inputs) || !value.inputs.length || value.inputs.some((item) => !item?.kind)) throw new Error("inputs requires typed entries");
  if (!Array.isArray(value.outputs) || !value.outputs.length || value.outputs.some((item) => !item?.id || !item?.format || typeof item.required !== "boolean")) throw new Error("outputs requires id, format and required");
  for (const key of ["cpu", "memory", "io"]) if (!Number.isInteger(value.resources?.[key]) || value.resources[key] < 0) throw new Error(`resources.${key} must be a non-negative integer`);
  if (!EXECUTION_KINDS.has(value.execution?.kind) || !Number.isInteger(value.execution?.timeoutMs) || value.execution.timeoutMs < 1000) throw new Error("execution kind/timeout is invalid");
  if (value.execution.network === true) throw new Error("Stage 2 adapters may not require network access");
  assertString(value.licence?.id, "licence.id");
  if (!new Set(["required", "approved", "not-bundled"]).has(value.licence?.redistributionReview)) throw new Error("licence redistribution review is invalid");
  return Object.freeze(structuredClone(value));
}

module.exports = { validateAdapterContract };
