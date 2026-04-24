import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { analyseAttachment } from '@/lib/analyzers/attachments';
import { parseEmail } from '@/lib/parsers/parseEmail';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures', 'emails');

describe('attachment pipeline — fixture 10 docm_attachment', () => {
  it('extracts the .docm attachment, computes three hashes, and flags macroRisk', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '10_docm_attachment.eml'));
    const parsed = await parseEmail(raw);

    expect(parsed.attachments).toHaveLength(1);
    const attachment = parsed.attachments[0]!;
    expect(attachment.filename).toBe('policy.docm');
    expect(attachment.contentType.startsWith('application/vnd.ms-word')).toBe(true);

    const result = analyseAttachment(attachment);

    // Three distinct hex digests of the same content.
    expect(result.hashes.md5).toMatch(/^[0-9a-f]{32}$/);
    expect(result.hashes.sha1).toMatch(/^[0-9a-f]{40}$/);
    expect(result.hashes.sha256).toMatch(/^[0-9a-f]{64}$/);

    // Magic bytes are a ZIP header — .docm is internally a ZIP.
    expect(result.magic.detectedFormat).toBe('zip');
    expect(result.magic.extensionMatchesMagic).toBe(true);

    // macro-risk must be true for .docm regardless of magic.
    expect(result.macroRisk).toBe(true);

    // Not in the dangerous-extension list (we flag macros separately from
    // "dangerous type" — dangerous means "executes on open").
    expect(result.dangerousType).toBe(false);
    expect(result.passwordProtectedArchive).toBe(false);
  });
});
