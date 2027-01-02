/**
 * File: claude-ui/src/shared/externalModelRoots.ts
 * Purpose: Pure client-side validation and overlap diagnostics mirroring
 *          `crates/nexus-runtime/src/direct_load.rs` (`DirectLoadSettings::validate`).
 * Security: Text-only validation prior to sending settings (`CWE-20`, `CWE-22`,
 *           `CWE-918`); rejects UNC/device prefixes (`\\`, `//`), traversal (`..`),
 *           NUL bytes, and relative paths.
 */

export const ALLOWED_TRANSCODE_POLICIES = ["q8_0", "q4_0", "f16"] as const;
export type TranscodePolicy = (typeof ALLOWED_TRANSCODE_POLICIES)[number];

export const MAX_EXTRA_MODEL_DIRS = 8;

export interface ExternalModelRootsDraft {
  enabled: boolean;
  transcode: TranscodePolicy;
  maxTranscodedMb: number | null;
  ollama: boolean;
  lmstudio: boolean;
  extraDirs: string[];
}

export interface ValidationResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
}

export interface DirectModelCounts {
  total: number;
  ollama: number;
  lmstudio: number;
  localFiles: number;
  dirPrefix: number;
}

/** Summarizes discovered direct-load models by source and counts `dir--` prefixed entries. */
export function summarizeDirectModelCounts(
  models: ReadonlyArray<{ name: string; source: string }>,
): DirectModelCounts {
  let ollama = 0;
  let lmstudio = 0;
  let localFiles = 0;
  let dirPrefix = 0;
  for (const m of models) {
    if (m.source === "ollama") ollama += 1;
    else if (m.source === "lmstudio") lmstudio += 1;
    else localFiles += 1;
    if (m.name.startsWith("dir--")) dirPrefix += 1;
  }
  return { total: models.length, ollama, lmstudio, localFiles, dirPrefix };
}

/** True when `raw` starts with two slashes or backslashes (UNC or Windows device path). */
export function isNetworkOrDevicePath(raw: string): boolean {
  const trimmed = raw.trimStart();
  return /^[/\\]{2}/.test(trimmed);
}

/** True when `raw` is a POSIX or Windows drive-qualified absolute path. */
export function isAbsoluteLocalPath(raw: string): boolean {
  if (raw.startsWith("/")) return true;
  return /^[A-Za-z]:[/\\]/.test(raw);
}

function normalizePathForCompare(raw: string): string {
  const slashNorm = raw.trim().replaceAll("\\", "/").replace(/\/+$/, "");
  // Windows drive-letter paths compare case-insensitively.
  return /^[A-Za-z]:/.test(slashNorm) ? slashNorm.toLowerCase() : slashNorm;
}

/** Validates a draft `DirectLoadSettings` payload and reports store-overlap warnings. */
export function validateExternalModelRoots(
  draft: ExternalModelRootsDraft,
  discoveredStores: { ollamaDir?: string; lmstudioDir?: string } = {},
): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  const policy = draft.transcode.trim().toLowerCase();
  if (!ALLOWED_TRANSCODE_POLICIES.includes(policy as TranscodePolicy)) {
    errors.push(`transcode must be q8_0, q4_0 or f16, not '${draft.transcode}'`);
  }

  if (draft.maxTranscodedMb !== null) {
    if (!Number.isInteger(draft.maxTranscodedMb) || draft.maxTranscodedMb < 1) {
      errors.push("max_transcoded_mb must be at least 1 (or null for no cap)");
    }
  }

  if (draft.extraDirs.length > MAX_EXTRA_MODEL_DIRS) {
    errors.push(`extra_dirs may contain at most ${MAX_EXTRA_MODEL_DIRS} folders`);
  }

  const ollamaNorm = discoveredStores.ollamaDir
    ? normalizePathForCompare(discoveredStores.ollamaDir)
    : "";
  const lmNorm = discoveredStores.lmstudioDir
    ? normalizePathForCompare(discoveredStores.lmstudioDir)
    : "";
  const seen = new Set<string>();

  for (const entry of draft.extraDirs) {
    const trimmed = entry.trim();
    if (isNetworkOrDevicePath(trimmed)) {
      errors.push(
        `extra_dirs entry '${trimmed}' is a network folder; only folders on this computer can be used`,
      );
      continue;
    }
    if (
      trimmed.length === 0 ||
      trimmed.includes("\0") ||
      trimmed.includes("..") ||
      !isAbsoluteLocalPath(trimmed)
    ) {
      errors.push(`extra_dirs entry '${trimmed}' must be an absolute path without '..'`);
      continue;
    }
    const norm = normalizePathForCompare(trimmed);
    if (seen.has(norm)) {
      warnings.push(`Duplicate folder entry '${trimmed}' will be deduplicated.`);
    }
    seen.add(norm);
    if (ollamaNorm && norm === ollamaNorm) {
      warnings.push(
        `'${trimmed}' matches the Ollama store root; raw blob scanning is skipped automatically to avoid duplicate dir-- entries.`,
      );
    }
    if (lmNorm && draft.lmstudio && norm === lmNorm) {
      warnings.push(
        `'${trimmed}' matches the LM Studio models folder; it is skipped automatically while LM Studio discovery is enabled.`,
      );
    }
  }

  return { ok: errors.length === 0, errors, warnings };
}
