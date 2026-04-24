import { createHash } from 'node:crypto';

import { describe, expect, it, vi } from 'vitest';

import { memoryCache } from '@/lib/reputation/cache';
import { virusTotalClient, type FetchFn } from '@/lib/reputation/virustotal';
import type { ParsedAttachment } from '@/lib/types/email';

import { analyseAttachment, enrichWithVirusTotal } from './attachments';

function fakeAttachment(opts: {
  filename: string | null;
  contentType?: string;
  content: Buffer;
}): ParsedAttachment {
  return {
    filename: opts.filename,
    contentType: opts.contentType ?? 'application/octet-stream',
    contentDisposition: 'attachment',
    size: opts.content.length,
    content: opts.content,
  };
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

describe('analyseAttachment — hashing', () => {
  it('computes MD5, SHA-1, and SHA-256 over the full content', () => {
    const content = Buffer.from('hello world');
    const expectedSha256 = createHash('sha256').update(content).digest('hex');
    const expectedSha1 = createHash('sha1').update(content).digest('hex');
    const expectedMd5 = createHash('md5').update(content).digest('hex');
    const r = analyseAttachment(fakeAttachment({ filename: 'x.bin', content }));
    expect(r.hashes.sha256).toBe(expectedSha256);
    expect(r.hashes.sha1).toBe(expectedSha1);
    expect(r.hashes.md5).toBe(expectedMd5);
  });
});

// ---------------------------------------------------------------------------
// Magic-number sniffing
// ---------------------------------------------------------------------------

describe('analyseAttachment — magic-number sniffing', () => {
  it('detects a PE executable masquerading as a .pdf (extension spoofing)', () => {
    const buf = Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.alloc(100, 0)]);
    const r = analyseAttachment(fakeAttachment({ filename: 'invoice.pdf', content: buf }));
    expect(r.magic.detectedFormat).toBe('pe-executable');
    // .pdf extension but PE bytes → extension-mismatch is the high-value signal.
    expect(r.magic.extensionMatchesMagic).toBe(false);
  });

  it('detects a real PDF and reports extension-matches-magic=true', () => {
    const buf = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(50, 0)]);
    const r = analyseAttachment(
      fakeAttachment({ filename: 'report.pdf', contentType: 'application/pdf', content: buf }),
    );
    expect(r.magic.detectedFormat).toBe('pdf');
    expect(r.magic.extensionMatchesMagic).toBe(true);
  });

  it('detects a ZIP container', () => {
    const buf = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]),
      Buffer.alloc(20, 0),
    ]);
    const r = analyseAttachment(fakeAttachment({ filename: 'data.zip', content: buf }));
    expect(r.magic.detectedFormat).toBe('zip');
    expect(r.passwordProtectedArchive).toBe(false);
  });

  it('detects an OLE compound-file header (legacy Office, .msi, .msg)', () => {
    const buf = Buffer.concat([
      Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
      Buffer.alloc(30, 0),
    ]);
    const r = analyseAttachment(fakeAttachment({ filename: 'report.doc', content: buf }));
    expect(r.magic.detectedFormat).toBe('ole-compound');
  });

  it('detects an ELF executable', () => {
    const buf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(50, 0)]);
    const r = analyseAttachment(fakeAttachment({ filename: 'thing', content: buf }));
    expect(r.magic.detectedFormat).toBe('elf-executable');
  });

  it('returns unknown for content that does not match any known magic', () => {
    const buf = Buffer.from('plain text without a format');
    const r = analyseAttachment(fakeAttachment({ filename: 'notes.txt', content: buf }));
    expect(r.magic.detectedFormat).toBe('unknown');
  });
});

// ---------------------------------------------------------------------------
// Dangerous types
// ---------------------------------------------------------------------------

describe('analyseAttachment — dangerous-extension flagging', () => {
  it.each([
    ['invoice.exe', 'windows-executable'],
    ['setup.scr', 'windows-executable'],
    ['macro.bat', 'script'],
    ['payload.js', 'script'],
    ['dropper.hta', 'script'],
    ['installer.msi', 'installer'],
    ['shortcut.lnk', 'shortcut'],
    ['disk.iso', 'disk-image'],
    ['archive.7z', 'archive'],
  ])('flags %s as dangerous with category %s', (filename, category) => {
    const r = analyseAttachment(fakeAttachment({ filename, content: Buffer.alloc(10, 0) }));
    expect(r.dangerousType).toBe(true);
    expect(r.dangerCategory).toBe(category);
  });

  it('does NOT flag safe types like .txt or .png', () => {
    const r = analyseAttachment(fakeAttachment({ filename: 'photo.png', content: Buffer.alloc(10) }));
    expect(r.dangerousType).toBe(false);
    expect(r.dangerCategory).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Macro detection
// ---------------------------------------------------------------------------

describe('analyseAttachment — macro risk', () => {
  it('flags .docm, .xlsm, .pptm on extension alone', () => {
    for (const ext of ['docm', 'xlsm', 'pptm']) {
      const r = analyseAttachment(
        fakeAttachment({ filename: `file.${ext}`, content: Buffer.alloc(10) }),
      );
      expect(r.macroRisk).toBe(true);
    }
  });

  it('flags legacy .doc only when the magic bytes show OLE-compound format', () => {
    const olebuf = Buffer.concat([
      Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
      Buffer.alloc(30, 0),
    ]);
    const plainbuf = Buffer.from('not an OLE file at all');
    const r1 = analyseAttachment(fakeAttachment({ filename: 'report.doc', content: olebuf }));
    const r2 = analyseAttachment(fakeAttachment({ filename: 'report.doc', content: plainbuf }));
    expect(r1.macroRisk).toBe(true);
    expect(r2.macroRisk).toBe(false);
  });

  it('does NOT flag modern .docx (which is a ZIP, never carries macros)', () => {
    const zipbuf = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]),
      Buffer.alloc(20, 0),
    ]);
    const r = analyseAttachment(fakeAttachment({ filename: 'report.docx', content: zipbuf }));
    expect(r.macroRisk).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Password-protected archive detection
// ---------------------------------------------------------------------------

describe('analyseAttachment — password-protected ZIP detection', () => {
  it('flags a ZIP whose first local-file-header has flag bit 0 set', () => {
    const buf = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x01, 0x00]), // flag bit 0 set
      Buffer.alloc(20, 0),
    ]);
    const r = analyseAttachment(fakeAttachment({ filename: 'pw.zip', content: buf }));
    expect(r.passwordProtectedArchive).toBe(true);
  });

  it('does NOT flag an unencrypted ZIP', () => {
    const buf = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]),
      Buffer.alloc(20, 0),
    ]);
    const r = analyseAttachment(fakeAttachment({ filename: 'open.zip', content: buf }));
    expect(r.passwordProtectedArchive).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// VirusTotal enrichment
// ---------------------------------------------------------------------------

describe('enrichWithVirusTotal', () => {
  it('queries VT with the sha256 and attaches the verdict to the result', async () => {
    const fetchFn: FetchFn = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: { malicious: 50, suspicious: 2, harmless: 3, undetected: 10 },
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    );
    const client = virusTotalClient({ apiKey: 'k', cache: memoryCache(), fetchFn });
    const attachment = fakeAttachment({
      filename: 'bad.exe',
      content: Buffer.from('\x4d\x5a\x00\x00 payload'),
    });
    const base = analyseAttachment(attachment);
    const enriched = await enrichWithVirusTotal(base, client);

    expect(enriched.virustotal).toBeDefined();
    expect(enriched.virustotal?.malicious).toBe(50);
    const mock = fetchFn as unknown as ReturnType<typeof vi.fn>;
    const [url] = mock.mock.calls[0] ?? [];
    expect(url).toContain('/files/');
    expect(url).toContain(base.hashes.sha256);
  });

  it('still returns a populated result with {disabled: true} when no API key is configured', async () => {
    const fetchFn = vi.fn();
    const client = virusTotalClient({
      apiKey: null,
      cache: memoryCache(),
      fetchFn: fetchFn as unknown as FetchFn,
    });
    const base = analyseAttachment(
      fakeAttachment({ filename: 'x.exe', content: Buffer.from('MZ\x00') }),
    );
    const enriched = await enrichWithVirusTotal(base, client);
    expect(enriched.virustotal?.disabled).toBe(true);
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
