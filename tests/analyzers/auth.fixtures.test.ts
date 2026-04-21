import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  detectDisplayNameSpoof,
  detectHomoglyph,
  evaluateDmarc,
  evaluateSpf,
  verifyDkim,
} from '@/lib/analyzers/auth';
import { fakeResolver, type FakeDnsRecords } from '@/lib/analyzers/dns';
import { parseEmail } from '@/lib/parsers/parseEmail';
import type { AuthResult } from '@/lib/types/email';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures', 'emails');

/**
 * Consolidated DNS corpus used by the fixture integration tests. Keys are
 * lower-cased hostnames; values mirror Node's dns.promises.resolve shape
 * (TXT = string[][], A/MX/etc = string[]). Every domain any fixture
 * mentions has an explicit entry, so the snapshots below are
 * reproducible and nothing touches live DNS.
 */
const DNS_CORPUS: FakeDnsRecords = {
  // 01 — a clean Microsoft sender.
  'accountprotection.microsoft.com': {
    TXT: [['v=spf1 ip4:40.107.92.41 -all']],
  },
  '_dmarc.accountprotection.microsoft.com': {
    TXT: [['v=DMARC1; p=quarantine; pct=100']],
  },
  // 04 — dodgy.example publishes -all but the Received chain has no
  //      external IP, so SPF surfaces as 'none'.
  'dodgy.example': { TXT: [['v=spf1 -all']] },
  // 05 — invoices.example publishes SPF that would fail against the
  //      sending IP, and has a DKIM-Signature but no public key.
  'invoices.example': { TXT: [['v=spf1 ip4:192.0.2.1 -all']] },
  '_dmarc.invoices.example': { TXT: [['v=DMARC1; p=quarantine']] },
  // 06 — trusted.example permits the sending IP (SPF pass). The
  //      DKIM-Signature on the fixture is synthetic, so DKIM still
  //      fails cryptographically — the point here is to exercise the
  //      "syntactically present, verification fails" code path.
  'trusted.example': { TXT: [['v=spf1 ip4:198.51.100.88 -all']] },
  '_dmarc.trusted.example': { TXT: [['v=DMARC1; p=none']] },
  // 07 — random.ru has no published SPF/DMARC; display-name spoof still fires.
  // 08 — xn--pple-43d.com is out of ASCII for us; leave DNS empty.
};

async function runAuth(raw: Buffer | string): Promise<AuthResult> {
  const parsed = await parseEmail(raw);
  const resolver = fakeResolver(DNS_CORPUS);
  const spf = await evaluateSpf(parsed, resolver);
  const dkim = await verifyDkim(parsed, resolver);
  const dmarc = await evaluateDmarc(parsed, spf, dkim, resolver);
  const displayNameSpoof = detectDisplayNameSpoof(parsed);
  const homoglyph = detectHomoglyph(parsed);
  return { spf, dkim, dmarc, displayNameSpoof, homoglyph };
}

function verdictSummary(a: AuthResult): {
  spf: string;
  dkim: string;
  dmarc: string;
  displayNameSpoof: boolean;
  matchedBrand: string | null;
  homoglyph: boolean;
} {
  return {
    spf: a.spf.verdict,
    dkim: a.dkim.verdict,
    dmarc: a.dmarc.verdict,
    displayNameSpoof: a.displayNameSpoof.spoofed,
    matchedBrand: a.displayNameSpoof.matchedBrand,
    homoglyph: a.homoglyph.suspicious,
  };
}

describe('auth pipeline — fixture integration', () => {
  it('01_clean_microsoft: SPF pass, DMARC pass, display-name not spoofed', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '01_clean_microsoft.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": false,
        "dkim": "fail",
        "dmarc": "pass",
        "homoglyph": false,
        "matchedBrand": "Microsoft",
        "spf": "pass",
      }
    `);
    expect(auth.spf.sendingIp).toBe('40.107.92.41');
    expect(auth.dmarc.policy).toBe('quarantine');
  });

  it('02_forwarded_twice: outer SOC forward has no external auth to evaluate', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '02_forwarded_twice.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": false,
        "dkim": "none",
        "dmarc": "none",
        "homoglyph": false,
        "matchedBrand": null,
        "spf": "none",
      }
    `);
  });

  it('03_missing_from: every analyser short-circuits to a safe no-op', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '03_missing_from.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": false,
        "dkim": "none",
        "dmarc": "none",
        "homoglyph": false,
        "matchedBrand": null,
        "spf": "none",
      }
    `);
    // SPF still looks up Return-Path (present) and returns 'none' when
    // relay.example has no TXT. Every analyser produces a structured
    // result rather than crashing on missing From — that is the
    // contract this test enforces.
    expect(auth.spf.verdict).toBe('none');
  });

  it('04_malformed_mime: parser degradation does not crash the pipeline', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '04_malformed_mime.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": false,
        "dkim": "none",
        "dmarc": "none",
        "homoglyph": false,
        "matchedBrand": null,
        "spf": "fail",
      }
    `);
  });

  it('05_dkim_fail: SPF fail + DKIM fail + DMARC fail', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '05_dkim_fail.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": false,
        "dkim": "fail",
        "dmarc": "fail",
        "homoglyph": false,
        "matchedBrand": null,
        "spf": "fail",
      }
    `);
    expect(auth.dmarc.policy).toBe('quarantine');
  });

  it('06_dkim_pass: SPF pass, DMARC pass via SPF-alignment even though DKIM fixture is synthetic', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '06_dkim_pass.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": false,
        "dkim": "fail",
        "dmarc": "pass",
        "homoglyph": false,
        "matchedBrand": null,
        "spf": "pass",
      }
    `);
    expect(auth.dmarc.policy).toBe('none');
  });

  it('07_display_name_spoof: Microsoft display-name, random.ru sender → spoof + DMARC none', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '07_display_name_spoof.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": true,
        "dkim": "none",
        "dmarc": "none",
        "homoglyph": false,
        "matchedBrand": "Microsoft",
        "spf": "none",
      }
    `);
    expect(auth.displayNameSpoof.legitimateDomains).toContain('microsoft.com');
    expect(auth.displayNameSpoof.actualDomain).toBe('random.ru');
  });

  it('08_punycode_domain: IDN homoglyph flagged, Unicode codepoint reported', async () => {
    const raw = readFileSync(join(FIXTURES_DIR, '08_punycode_domain.eml'));
    const auth = await runAuth(raw);
    expect(verdictSummary(auth)).toMatchInlineSnapshot(`
      {
        "displayNameSpoof": true,
        "dkim": "none",
        "dmarc": "none",
        "homoglyph": true,
        "matchedBrand": "Apple",
        "spf": "none",
      }
    `);
    expect(auth.homoglyph.nonAsciiCodepoints).toContain(0x0430); // Cyrillic а
    expect(auth.homoglyph.punycode).toContain('xn--');
  });

  it('pipeline completes without throwing on every fixture in the corpus', async () => {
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
      const raw = readFileSync(join(FIXTURES_DIR, name));
      const auth = await runAuth(raw);
      expect(auth.spf.verdict).toBeDefined();
      expect(auth.dkim.verdict).toBeDefined();
      expect(auth.dmarc.verdict).toBeDefined();
    }
  });
});
