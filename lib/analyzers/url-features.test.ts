import { describe, expect, it } from 'vitest';

import { normaliseUrl } from '@/lib/utils/url-normaliser';

import {
  computeUrlFeatures,
  resolveDomainAge,
  type WhoisLookupFn,
  type WhoisRecord,
} from './url-features';
import type { ExtractedUrl } from './urls';

function extractedFrom(raw: string): ExtractedUrl {
  const normalised = normaliseUrl(raw);
  return {
    ...normalised,
    sources: ['plaintext'],
    labels: [],
    labelMismatch: false,
  };
}

describe('computeUrlFeatures — host and scheme features', () => {
  it('flags an IPv4 host', () => {
    const f = computeUrlFeatures(extractedFrom('http://192.0.2.1/login'));
    expect(f.hasIpHost).toBe(true);
    expect(f.tld).toBe('');
    expect(f.suspiciousTld).toBe(false);
  });

  it('flags a punycode host label', () => {
    const f = computeUrlFeatures(extractedFrom('https://xn--pple-43d.com/verify'));
    expect(f.punycodeHost).toBe(true);
  });

  it('flags a suspicious TLD (.zip)', () => {
    const f = computeUrlFeatures(extractedFrom('https://update.zip/download'));
    expect(f.suspiciousTld).toBe(true);
    expect(f.tld).toBe('zip');
  });

  it('does NOT flag reputable TLDs (.com, .ca, .org)', () => {
    for (const host of ['https://example.com/', 'https://bank.ca/', 'https://nonprofit.org/']) {
      const f = computeUrlFeatures(extractedFrom(host));
      expect(f.suspiciousTld).toBe(false);
    }
  });

  it('flags known shortener hosts', () => {
    const f = computeUrlFeatures(extractedFrom('https://bit.ly/abc123'));
    expect(f.usesShortener).toBe(true);
  });

  it('reports redirectorChainLength based on the normalised chain', () => {
    const wrapped =
      'https://na.safelinks.protection.outlook.com/?url=' +
      encodeURIComponent('https://real.example/x');
    const f = computeUrlFeatures(extractedFrom(wrapped));
    expect(f.redirectorChainLength).toBeGreaterThanOrEqual(1);
  });
});

describe('computeUrlFeatures — credential-harvest keywords', () => {
  it('matches multiple keywords by word boundary', () => {
    const f = computeUrlFeatures(extractedFrom('https://example.com/account/login/verify'));
    expect(new Set(f.credentialHarvestKeywordsInPath)).toEqual(
      new Set(['account', 'login', 'verify']),
    );
  });

  it('does NOT match keywords nested inside an unrelated word', () => {
    const f = computeUrlFeatures(extractedFrom('https://example.com/photologist-bio/resumes'));
    // 'logi' or 'login' should not hit inside 'photologist'
    expect(f.credentialHarvestKeywordsInPath).not.toContain('login');
  });

  it('returns empty when the path has no credential-harvest tokens', () => {
    const f = computeUrlFeatures(extractedFrom('https://example.com/products/widgets'));
    expect(f.credentialHarvestKeywordsInPath).toEqual([]);
  });
});

describe('computeUrlFeatures — brand-in-subdomain', () => {
  it('detects microsoft.com appearing as a subdomain of evil.tld', () => {
    const f = computeUrlFeatures(extractedFrom('https://microsoft.com.login.evil.tld/reset'));
    expect(f.brandImpersonation.detected).toBe(true);
    expect(f.brandImpersonation.brandName).toBe('Microsoft');
    expect(f.brandImpersonation.matchedDomain).toBe('microsoft.com');
    expect(f.brandImpersonation.actualOrgDomain).toBe('evil.tld');
  });

  it('does NOT flag a legitimate microsoft.com subdomain', () => {
    const f = computeUrlFeatures(
      extractedFrom('https://accountprotection.microsoft.com/verify'),
    );
    expect(f.brandImpersonation.detected).toBe(false);
  });

  it('does NOT flag urls without a brand match in labels', () => {
    const f = computeUrlFeatures(extractedFrom('https://some.unrelated.example/path'));
    expect(f.brandImpersonation.detected).toBe(false);
  });

  it('detects rbc.com appearing in a subdomain of attacker.example', () => {
    const f = computeUrlFeatures(extractedFrom('https://rbc.com.secure-login.attacker.example/'));
    expect(f.brandImpersonation.detected).toBe(true);
    expect(f.brandImpersonation.brandName).toBe('RBC');
  });
});

describe('resolveDomainAge', () => {
  const fixedNow = new Date('2026-04-24T00:00:00.000Z').getTime();
  const realNow = Date.now;

  it('returns days since the WHOIS createdAt', async () => {
    Date.now = () => fixedNow;
    const lookup: WhoisLookupFn = async (domain) => ({
      domain,
      createdAt: '2026-04-01T00:00:00Z',
      registrar: 'Example Registrar LLC',
    });
    const age = await resolveDomainAge('example.com', lookup);
    expect(age.days).toBe(23);
    expect(age.registrar).toBe('Example Registrar LLC');
    Date.now = realNow;
  });

  it('returns null days but surfaces the registrar when createdAt is missing', async () => {
    const lookup: WhoisLookupFn = async (domain) => ({
      domain,
      createdAt: null,
      registrar: 'Some Registrar',
    });
    const age = await resolveDomainAge('no-created.example', lookup);
    expect(age.days).toBeNull();
    expect(age.registrar).toBe('Some Registrar');
  });

  it('returns all-null and never throws when the lookup function rejects', async () => {
    const lookup: WhoisLookupFn = async () => {
      throw new Error('WHOIS timeout');
    };
    const age = await resolveDomainAge('flaky.example', lookup);
    expect(age.days).toBeNull();
    expect(age.createdAt).toBeNull();
    expect(age.registrar).toBeNull();
  });

  it('returns null days when createdAt is unparseable', async () => {
    const lookup: WhoisLookupFn = async (domain): Promise<WhoisRecord> => ({
      domain,
      createdAt: 'not a date',
      registrar: null,
    });
    const age = await resolveDomainAge('bad-date.example', lookup);
    expect(age.days).toBeNull();
  });
});
