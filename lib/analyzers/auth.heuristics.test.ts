import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';

import { detectDisplayNameSpoof, detectHomoglyph } from './auth';
import { BRANDS } from './auth.brand-list';

const FIXTURES_DIR = join(__dirname, '..', '..', 'tests', 'fixtures', 'emails');
const CRLF = '\r\n';

function eml(lines: string[]): string {
  return lines.join(CRLF);
}

describe('detectDisplayNameSpoof', () => {
  it('flags "Microsoft Support" <alerts@random.ru> as a spoof of Microsoft', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '07_display_name_spoof.eml'));
    const parsed = await parseEmail(raw);
    const result = detectDisplayNameSpoof(parsed);
    expect(result.spoofed).toBe(true);
    expect(result.matchedBrand).toBe('Microsoft');
    expect(result.actualDomain).toBe('random.ru');
    expect(result.legitimateDomains).toContain('microsoft.com');
  });

  it('does NOT flag a legitimate Microsoft sender on a Microsoft subdomain', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '01_clean_microsoft.eml'));
    const parsed = await parseEmail(raw);
    const result = detectDisplayNameSpoof(parsed);
    expect(result.spoofed).toBe(false);
    expect(result.matchedBrand).toBe('Microsoft');
    expect(result.actualDomain).toBe('accountprotection.microsoft.com');
  });

  it('does NOT flag an unrelated display-name without a brand match', async () => {
    const raw = eml([
      'From: "Alice" <alice@example.com>',
      'To: <soc@example.com>',
      'Subject: hi',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const result = detectDisplayNameSpoof(parsed);
    expect(result.spoofed).toBe(false);
    expect(result.matchedBrand).toBeNull();
  });

  it('flags "RBC Royal Bank" <alerts@attacker.example> as a Canadian-bank spoof', async () => {
    const raw = eml([
      'From: "RBC Royal Bank" <alerts@attacker.example>',
      'To: <victim@example.com>',
      'Subject: Your account is locked',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Click to unlock.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const result = detectDisplayNameSpoof(parsed);
    expect(result.spoofed).toBe(true);
    expect(result.matchedBrand).toBe('RBC');
    expect(result.legitimateDomains).toContain('rbc.com');
  });

  it('requires word-boundary matches, so "pineapple" does not hit the Apple brand', async () => {
    const raw = eml([
      'From: "Pineapple Newsletter" <hello@pineapple.example>',
      'To: <subscriber@example.com>',
      'Subject: Weekly update',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Hi.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const result = detectDisplayNameSpoof(parsed);
    expect(result.spoofed).toBe(false);
  });

  it('returns spoofed=false when the From header is missing', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '03_missing_from.eml'));
    const parsed = await parseEmail(raw);
    const result = detectDisplayNameSpoof(parsed);
    expect(result.spoofed).toBe(false);
    expect(result.actualDomain).toBeNull();
  });

  it('every brand has at least one legitimate domain to compare against', () => {
    for (const brand of BRANDS) {
      expect(brand.domains.length).toBeGreaterThan(0);
      for (const d of brand.domains) {
        expect(d).toMatch(/^[a-z0-9.-]+$/i);
        expect(d).toContain('.');
      }
    }
  });
});

describe('detectHomoglyph', () => {
  it('flags the Cyrillic-а lookalike in the punycode fixture', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '08_punycode_domain.eml'));
    const parsed = await parseEmail(raw);
    const result = detectHomoglyph(parsed);
    expect(result.suspicious).toBe(true);
    expect(result.nonAsciiCodepoints.length).toBeGreaterThan(0);
    // Cyrillic small letter a is U+0430.
    expect(result.nonAsciiCodepoints).toContain(0x0430);
    expect(result.fromDomain).not.toBeNull();
    expect(result.punycode).toContain('xn--');
  });

  it('does NOT flag pure-ASCII domains', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '01_clean_microsoft.eml'));
    const parsed = await parseEmail(raw);
    const result = detectHomoglyph(parsed);
    expect(result.suspicious).toBe(false);
    expect(result.nonAsciiCodepoints).toHaveLength(0);
  });

  it('returns suspicious=false with a null domain when the From header is missing', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '03_missing_from.eml'));
    const parsed = await parseEmail(raw);
    const result = detectHomoglyph(parsed);
    expect(result.suspicious).toBe(false);
    expect(result.fromDomain).toBeNull();
  });
});
