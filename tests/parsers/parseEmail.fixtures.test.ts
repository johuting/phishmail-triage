import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures', 'emails');

function loadFixture(name: string): Buffer {
  return readFileSync(join(FIXTURES_DIR, name));
}

describe('parseEmail over fixture corpus', () => {
  it('01 clean_microsoft: extracts the Microsoft sender subdomain as the From domain', async () => {
    const parsed = await parseEmail(loadFixture('01_clean_microsoft.eml'));
    expect(parsed.fromDomain).toBe('accountprotection.microsoft.com');
    expect(parsed.from?.[0]?.displayName).toBe('Microsoft account team');
    expect(parsed.subject).toMatch(/security info verification/i);
    expect(parsed.flags.missingFrom).toBe(false);
    expect(parsed.flags.parserDegraded).toBe(false);
    expect(parsed.returnPath).toBe('account-security-noreply@accountprotection.microsoft.com');
    expect(parsed.returnPathDomain).toBe('accountprotection.microsoft.com');
    expect(parsed.received.length).toBeGreaterThan(0);
    expect(parsed.raw).toContain('DKIM-Signature:');
  });

  it('02 forwarded_twice: unwraps two levels of nested message/rfc822', async () => {
    const parsed = await parseEmail(loadFixture('02_forwarded_twice.eml'));
    expect(parsed.fromDomain).toBe('example.com');
    expect(parsed.nestedForwards).toHaveLength(1);

    const middle = parsed.nestedForwards[0];
    expect(middle).toBeDefined();
    expect(middle!.from?.[0]?.address).toBe('carol@example.com');
    expect(middle!.nestedForwards).toHaveLength(1);

    const original = middle!.nestedForwards[0];
    expect(original).toBeDefined();
    expect(original!.from?.[0]?.displayName).toBe('CEO');
    expect(original!.from?.[0]?.domain).toBe('attacker.example');
    expect(original!.subject).toMatch(/URGENT invoice payment/i);
  });

  it('03 missing_from: flags.missingFrom is true and fromDomain is null', async () => {
    const parsed = await parseEmail(loadFixture('03_missing_from.eml'));
    expect(parsed.from).toBeNull();
    expect(parsed.fromDomain).toBeNull();
    expect(parsed.flags.missingFrom).toBe(true);
    expect(parsed.subject).toBe('Anonymous report');
    expect(parsed.to).toHaveLength(1);
    expect(parsed.to[0]?.address).toBe('soc@example.com');
  });

  it('04 malformed_mime: parser does not throw; From and Subject remain extractable', async () => {
    const parsed = await parseEmail(loadFixture('04_malformed_mime.eml'));
    expect(parsed.fromDomain).toBe('dodgy.example');
    expect(parsed.subject).toMatch(/Malformed MIME/i);
    expect(parsed.from?.[0]?.displayName).toBe('Dodgy Sender');
  });

  it('05 dkim_fail: DKIM-Signature header is present in raw source and parsed', async () => {
    const parsed = await parseEmail(loadFixture('05_dkim_fail.eml'));
    expect(parsed.fromDomain).toBe('invoices.example');
    expect(parsed.raw).toContain('DKIM-Signature:');
    expect(parsed.raw).toContain('d=invoices.example');
    expect(parsed.raw).toContain('MISMATCHEDBODYHASH');
  });

  it('06 dkim_pass: DKIM-Signature is present and syntactically well-formed', async () => {
    const parsed = await parseEmail(loadFixture('06_dkim_pass.eml'));
    expect(parsed.fromDomain).toBe('trusted.example');
    expect(parsed.raw).toContain('DKIM-Signature:');
    expect(parsed.raw).toContain('d=trusted.example');
    expect(parsed.raw).toContain('s=mail');
  });

  it('07 display_name_spoof: "Microsoft Support" appears as display name over random.ru sender', async () => {
    const parsed = await parseEmail(loadFixture('07_display_name_spoof.eml'));
    expect(parsed.fromDomain).toBe('random.ru');
    expect(parsed.from?.[0]?.displayName).toBe('Microsoft Support');
    expect(parsed.from?.[0]?.address).toBe('alerts@random.ru');
    expect(parsed.htmlBody).toContain('random.ru/verify');
    expect(parsed.visibleBody).toMatch(/Verify your account/i);
  });

  it('08 punycode_domain: mailparser decodes xn-- to its Unicode form; non-ASCII survives', async () => {
    const parsed = await parseEmail(loadFixture('08_punycode_domain.eml'));
    // mailparser converts xn--pple-43d.com back to its Unicode form
    // (first 'a' is Cyrillic U+0430). The homoglyph analyser
    // (lib/analyzers/auth.ts) consumes the Unicode form directly.
    expect(parsed.fromDomain).not.toBeNull();
    expect(parsed.fromDomain).not.toMatch(/^[\x00-\x7f]+$/);
    expect(parsed.fromDomain).toContain('pple.com');
    expect(parsed.from?.[0]?.displayName).toBe('Apple ID Security');
    expect(parsed.raw).toContain('xn--pple-43d.com');
  });

  it('parses every fixture without throwing', async () => {
    const names = [
      '01_clean_microsoft.eml',
      '02_forwarded_twice.eml',
      '03_missing_from.eml',
      '04_malformed_mime.eml',
      '05_dkim_fail.eml',
      '06_dkim_pass.eml',
      '07_display_name_spoof.eml',
      '08_punycode_domain.eml',
    ];
    for (const name of names) {
      const parsed = await parseEmail(loadFixture(name));
      expect(parsed.raw.length).toBeGreaterThan(0);
      expect(parsed.raw.includes('\r\n')).toBe(true);
    }
  });
});
