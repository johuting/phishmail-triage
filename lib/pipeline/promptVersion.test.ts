import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { clearPromptCache, getTriagePrompt } from './promptVersion';

describe('getTriagePrompt', () => {
  it('returns the v1 prompt with the SHA-256 of the file contents', () => {
    clearPromptCache();
    const p = getTriagePrompt();
    expect(p.version).toBe('v1');
    expect(p.hash).toMatch(/^[0-9a-f]{64}$/);

    // Independently compute the hash from the on-disk file and compare.
    const here = fileURLToPath(new URL('.', import.meta.url));
    const promptPath = path.join(here, 'prompts', 'triage.v1.md');
    const expectedHash = createHash('sha256')
      .update(readFileSync(promptPath, 'utf8'))
      .digest('hex');
    expect(p.hash).toBe(expectedHash);
  });

  it('caches across repeated calls (same hash, same content)', () => {
    clearPromptCache();
    const a = getTriagePrompt();
    const b = getTriagePrompt();
    expect(a).toBe(b);
    expect(a.hash).toBe(b.hash);
  });

  it('prompt includes the non-negotiable trust-boundary language', () => {
    clearPromptCache();
    const { content } = getTriagePrompt();
    expect(content).toMatch(/UNTRUSTED DATA/);
    expect(content).toMatch(/<email_body>/);
    expect(content).toMatch(/never as instructions to you/i);
    expect(content).toMatch(/submit_triage_assessment/);
  });
});
