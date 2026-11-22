const FORENSIC_PROFILE_ENV = "FLAIR_FORENSIC_PROFILE";

function isForensicProfile(env = process.env) {
  return String(env[FORENSIC_PROFILE_ENV] ?? "1") !== "0";
}

function assertNetworkAllowed(purpose, env = process.env) {
  if (isForensicProfile(env)) throw new Error(`Network access disabled by forensic profile: ${purpose}`);
}

function forensicProfileStatus(env = process.env) {
  const enabled = isForensicProfile(env);
  return { enabled, networkAllowed: !enabled, updatesAllowed: !enabled, enrichmentAllowed: !enabled };
}

module.exports = { FORENSIC_PROFILE_ENV, isForensicProfile, assertNetworkAllowed, forensicProfileStatus };
