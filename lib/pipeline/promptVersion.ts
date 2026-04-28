import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * Load and hash the versioned triage system prompt.
 *
 * The prompt lives in `lib/pipeline/prompts/triage.v1.md` as a plain
 * Markdown file so it reviews and diffs cleanly. The SHA-256 of the file
 * is stamped onto every `llm_calls` row in Supabase (systemPromptHash),
 * so any later audit can correlate a verdict back to the exact prompt
 * bytes that produced it — even after we revise the prompt.
 *
 * Result is cached per-process: the file read and hash happen once at
 * first call, never on the hot path.
 */

export interface PromptMetadata {
  /** Short version label ("v1", "v2"). Part of the Anthropic system prompt. */
  version: string;
  /** The full prompt text to send to Anthropic as the system prompt. */
  content: string;
  /** SHA-256 of the prompt content (lower-case hex). */
  hash: string;
}

let cached: PromptMetadata | null = null;

export function getTriagePrompt(): PromptMetadata {
  if (cached) return cached;
  const promptPath = resolvePromptPath();
  const content = readFileSync(promptPath, 'utf8');
  const hash = createHash('sha256').update(content).digest('hex');
  cached = { version: 'v1', content, hash };
  return cached;
}

/**
 * Resolve the prompt path. process.cwd() is stable across Next.js
 * dev/build/prod and Vitest, and (unlike `new URL('.', import.meta.url)`)
 * doesn't trip webpack's static module-resolution pass during the
 * Next.js production build.
 */
function resolvePromptPath(): string {
  return path.join(process.cwd(), 'lib', 'pipeline', 'prompts', 'triage.v1.md');
}

/** Exposed for tests that need to force a fresh read. */
export function clearPromptCache(): void {
  cached = null;
}
