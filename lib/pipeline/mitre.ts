import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

/**
 * MITRE ATT&CK technique-ID validation.
 *
 * The full Enterprise ATT&CK STIX bundle is ~18 MB; for our use case
 * (validating IDs the LLM suggests in its tool call) we only need the
 * set of currently-published technique IDs. We pin a derived JSON
 * under data/mitre-attack-techniques-v15.1.json containing just the
 * id -> name mapping.
 *
 * ARCHITECTURE.md §6.8.
 */

export interface MitreTechnique {
  id: string;
  name: string;
}

export interface MitreCatalogue {
  version: string;
  source: string;
  techniques: Map<string, string>;
}

let cached: MitreCatalogue | null = null;

/**
 * Load the pinned catalogue. Result is per-process cached so subsequent
 * triage runs don't re-read the JSON.
 */
export function loadMitreCatalogue(): MitreCatalogue {
  if (cached) return cached;
  const dataPath = resolveDataPath();
  const raw = JSON.parse(readFileSync(dataPath, 'utf8')) as MitreDataFile;
  const techniques = new Map<string, string>();
  for (const [id, name] of Object.entries(raw.techniques ?? {})) {
    // Skip internal meta keys (containing ':' characters that are not
    // valid subtechnique separators) — defensive.
    if (!/^T\d{4}(\.\d{3})?$/.test(id)) continue;
    techniques.set(id, name);
  }
  cached = {
    version: raw.__meta?.version ?? 'unknown',
    source: raw.__meta?.source ?? '',
    techniques,
  };
  return cached;
}

/**
 * Filter a list of LLM-suggested technique IDs against the pinned
 * catalogue. IDs that are not in the catalogue are silently dropped
 * and surfaced separately so the caller can log them to audit_log.
 */
export function validateTechniqueIds(
  suggestions: readonly string[],
  catalogue: MitreCatalogue = loadMitreCatalogue(),
): { valid: MitreTechnique[]; dropped: string[] } {
  const valid: MitreTechnique[] = [];
  const dropped: string[] = [];
  const seen = new Set<string>();
  for (const raw of suggestions) {
    const id = raw.trim().toUpperCase();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name = catalogue.techniques.get(id);
    if (name === undefined) {
      dropped.push(id);
      continue;
    }
    valid.push({ id, name });
  }
  return { valid, dropped };
}

/** Exposed for tests. */
export function clearMitreCatalogueCache(): void {
  cached = null;
}

// ---------------------------------------------------------------------------
// Internal
// ---------------------------------------------------------------------------

interface MitreDataFile {
  __meta?: { version?: string; source?: string };
  techniques?: Record<string, string>;
}

function resolveDataPath(): string {
  try {
    const here = fileURLToPath(new URL('.', import.meta.url));
    return path.join(here, '..', '..', 'data', 'mitre-attack-techniques-v15.1.json');
  } catch {
    return path.join(__dirname, '..', '..', 'data', 'mitre-attack-techniques-v15.1.json');
  }
}
