import { describe, expect, it } from 'vitest';

import type { Address, AuthResult } from '@/lib/types/email';

import type { LlmAssessment } from './claude';
import type { AttachmentFeatureRow, UrlFeatureRow } from './featureVector';
import { bucket, CATEGORY_CAPS, scoreTriage, type ScoringInputs } from './score';

// ---------------------------------------------------------------------------
// Builders — default to "all clean" so each test only sets the deltas
// ---------------------------------------------------------------------------

function cleanAuth(): AuthResult {
  return {
    spf: { verdict: 'pass', returnPathDomain: null, sendingIp: null, record: null, reason: '' },
    dkim: { verdict: 'pass', signatures: [] },
    dmarc: {
      verdict: 'pass',
      policy: 'reject',
      subdomainPolicy: null,
      percentage: 100,
      spfAligned: true,
      dkimAligned: true,
      alignmentMode: { spf: 'relaxed', dkim: 'relaxed' },
      fromDomain: 'clean.example',
      reason: '',
    },
    displayNameSpoof: { spoofed: false, matchedBrand: null, legitimateDomains: [], actualDomain: null },
    homoglyph: {
      suspicious: false,
      fromDomain: null,
      punycode: null,
      normalised: null,
      nonAsciiCodepoints: [],
    },
  };
}

function cleanLlm(): LlmAssessment {
  return {
    verdict: 'benign',
    confidence: 0.95,
    reasoning: 'Clean headers, clean URLs.',
    socialEngineeringFlags: [],
    urgencyLanguage: false,
    impersonatedBrand: null,
    requestedAction: 'none_detected',
    suggestedMitreTechniques: [],
    llmFailure: false,
    model: 'claude-sonnet-4-6',
    inputTokens: 0,
    outputTokens: 0,
  };
}

function addr(address: string, domain: string): Address {
  return { displayName: null, address, domain, raw: address };
}

function cleanInputs(overrides: Partial<ScoringInputs> = {}): ScoringInputs {
  return {
    auth: cleanAuth(),
    from: addr('user@clean.example', 'clean.example'),
    replyTo: [],
    urls: [],
    attachments: [],
    llm: cleanLlm(),
    ...overrides,
  };
}

// Test URL / attachment row helpers — all feature flags false by default.
function url(overrides: Partial<UrlFeatureRow> = {}): UrlFeatureRow {
  return {
    canonical: 'https://example.com/',
    defanged: 'hxxps://example[.]com/',
    scheme: 'https',
    host: 'example.com',
    path: '/',
    sources: ['plaintext'],
    labels: [],
    labelMismatch: false,
    redirectorChainLength: 0,
    features: {
      hasIpHost: false,
      punycodeHost: false,
      suspiciousTld: false,
      tld: 'com',
      usesShortener: false,
      redirectorChainLength: 0,
      credentialHarvestKeywordsInPath: [],
      brandImpersonation: {
        detected: false,
        brandName: null,
        matchedDomain: null,
        actualOrgDomain: 'example.com',
      },
    },
    domainAge: null,
    reputation: {
      virustotal: null,
      urlhaus: null,
      openphishHit: false,
      phishtankHit: false,
      phishtankTarget: null,
    },
    ...overrides,
  };
}

function attachment(overrides: Partial<AttachmentFeatureRow> = {}): AttachmentFeatureRow {
  return {
    filename: 'file.txt',
    size: 100,
    declaredContentType: 'text/plain',
    hashes: {
      md5: '0'.repeat(32),
      sha1: '0'.repeat(40),
      sha256: '0'.repeat(64),
    },
    magic: { detectedFormat: 'unknown', extensionMatchesMagic: true },
    dangerousType: false,
    dangerCategory: null,
    macroRisk: false,
    passwordProtectedArchive: false,
    virustotal: null,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('bucket', () => {
  it('maps scores to the four verdict bands', () => {
    expect(bucket(0)).toBe('benign');
    expect(bucket(14)).toBe('benign');
    expect(bucket(15)).toBe('benign-with-caveats');
    expect(bucket(39)).toBe('benign-with-caveats');
    expect(bucket(40)).toBe('suspicious');
    expect(bucket(74)).toBe('suspicious');
    expect(bucket(75)).toBe('phishing');
    expect(bucket(100)).toBe('phishing');
  });
});

describe('scoreTriage — clean inputs', () => {
  it('returns total=0 and verdict=benign when nothing is anomalous', () => {
    const result = scoreTriage(cleanInputs());
    expect(result.total).toBe(0);
    expect(result.verdict).toBe('benign');
    expect(result.contributions).toEqual([]);
  });
});

describe('scoreTriage — auth category', () => {
  it('adds 10 for SPF fail', () => {
    const auth = cleanAuth();
    auth.spf.verdict = 'fail';
    const result = scoreTriage(cleanInputs({ auth }));
    expect(result.raw.auth).toBe(10);
    expect(result.capped.auth).toBe(10);
    expect(result.contributions.map((c) => c.feature)).toContain('spf_fail');
  });

  it('adds 10 for DKIM none', () => {
    const auth = cleanAuth();
    auth.dkim.verdict = 'none';
    const result = scoreTriage(cleanInputs({ auth }));
    expect(result.raw.auth).toBe(10);
  });

  it('adds 15 for DMARC fail', () => {
    const auth = cleanAuth();
    auth.dmarc.verdict = 'fail';
    const result = scoreTriage(cleanInputs({ auth }));
    expect(result.raw.auth).toBe(15);
  });

  it('caps the auth category at CATEGORY_CAPS.auth even when every sub-feature fires', () => {
    const auth = cleanAuth();
    auth.spf.verdict = 'fail';
    auth.dkim.verdict = 'fail';
    auth.dmarc.verdict = 'fail';
    const result = scoreTriage(cleanInputs({ auth }));
    expect(result.raw.auth).toBe(35);
    expect(result.capped.auth).toBe(CATEGORY_CAPS.auth);
  });
});

describe('scoreTriage — headers category', () => {
  it('adds 10 for display-name spoof', () => {
    const auth = cleanAuth();
    auth.displayNameSpoof = {
      spoofed: true,
      matchedBrand: 'Microsoft',
      legitimateDomains: ['microsoft.com'],
      actualDomain: 'random.ru',
    };
    const result = scoreTriage(cleanInputs({ auth }));
    expect(result.raw.headers).toBe(10);
    const c = result.contributions.find((x) => x.feature === 'display_name_spoof');
    expect(c?.detail).toMatch(/Microsoft/);
  });

  it('adds 10 for homoglyph', () => {
    const auth = cleanAuth();
    auth.homoglyph = {
      suspicious: true,
      fromDomain: 'аpple.com',
      punycode: 'xn--pple-43d.com',
      normalised: 'аpple.com',
      nonAsciiCodepoints: [0x0430],
    };
    const result = scoreTriage(cleanInputs({ auth }));
    expect(result.raw.headers).toBe(10);
  });

  it('adds 5 when Reply-To domain differs from From domain', () => {
    const result = scoreTriage(
      cleanInputs({
        from: addr('user@sender.example', 'sender.example'),
        replyTo: [addr('attacker@elsewhere.example', 'elsewhere.example')],
      }),
    );
    expect(result.raw.headers).toBe(5);
  });

  it('caps headers at CATEGORY_CAPS.headers', () => {
    const auth = cleanAuth();
    auth.displayNameSpoof = {
      spoofed: true,
      matchedBrand: 'Microsoft',
      legitimateDomains: ['microsoft.com'],
      actualDomain: 'a.example',
    };
    auth.homoglyph = {
      suspicious: true,
      fromDomain: 'а.com',
      punycode: 'xn--80a.com',
      normalised: 'а.com',
      nonAsciiCodepoints: [0x0430],
    };
    const result = scoreTriage(
      cleanInputs({
        auth,
        from: addr('a@sender.example', 'sender.example'),
        replyTo: [addr('b@other.example', 'other.example')],
      }),
    );
    expect(result.raw.headers).toBe(25);
    expect(result.capped.headers).toBe(CATEGORY_CAPS.headers);
  });
});

describe('scoreTriage — URLs category', () => {
  it('adds 25 for URL reputation flagged as malicious by VirusTotal', () => {
    const result = scoreTriage(
      cleanInputs({
        urls: [
          url({
            reputation: {
              virustotal: {
                disabled: false,
                rateLimited: false,
                timeout: false,
                error: null,
                malicious: 2,
                suspicious: 0,
                harmless: 60,
                undetected: 10,
                lastAnalysisDate: null,
                reputation: null,
                identifier: 'id',
              },
              urlhaus: null,
              openphishHit: false,
              phishtankHit: false,
              phishtankTarget: null,
            },
          }),
        ],
      }),
    );
    expect(result.raw.urls).toBe(25);
  });

  it('adds 10 for a URL on a domain younger than 30 days', () => {
    const result = scoreTriage(
      cleanInputs({
        urls: [url({ domainAge: { days: 5, createdAt: new Date(), registrar: 'r' } })],
      }),
    );
    expect(result.raw.urls).toBe(10);
  });

  it('adds 10 for link label mismatch', () => {
    const result = scoreTriage(cleanInputs({ urls: [url({ labelMismatch: true })] }));
    expect(result.raw.urls).toBe(10);
  });

  it('caps the URLs category at CATEGORY_CAPS.urls when every signal fires', () => {
    const features = url().features;
    const result = scoreTriage(
      cleanInputs({
        urls: [
          url({
            labelMismatch: true,
            features: {
              ...features,
              credentialHarvestKeywordsInPath: ['login', 'verify'],
              brandImpersonation: {
                detected: true,
                brandName: 'Microsoft',
                matchedDomain: 'microsoft.com',
                actualOrgDomain: 'evil.tld',
              },
            },
            domainAge: { days: 1, createdAt: new Date(), registrar: 'r' },
            reputation: {
              virustotal: {
                disabled: false,
                rateLimited: false,
                timeout: false,
                error: null,
                malicious: 20,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                lastAnalysisDate: null,
                reputation: null,
                identifier: 'id',
              },
              urlhaus: null,
              openphishHit: true,
              phishtankHit: true,
              phishtankTarget: 'Microsoft',
            },
          }),
        ],
      }),
    );
    expect(result.raw.urls).toBe(60);
    expect(result.capped.urls).toBe(CATEGORY_CAPS.urls);
  });
});

describe('scoreTriage — attachments category', () => {
  it('adds 15 for a dangerous extension', () => {
    const result = scoreTriage(
      cleanInputs({
        attachments: [
          attachment({
            filename: 'invoice.exe',
            dangerousType: true,
            dangerCategory: 'windows-executable',
          }),
        ],
      }),
    );
    expect(result.raw.attachments).toBe(15);
  });

  it('adds 25 when VirusTotal flags the attachment with >=5 malicious engines', () => {
    const result = scoreTriage(
      cleanInputs({
        attachments: [
          attachment({
            virustotal: {
              disabled: false,
              rateLimited: false,
              timeout: false,
              error: null,
              malicious: 30,
              suspicious: 0,
              harmless: 2,
              undetected: 10,
              lastAnalysisDate: null,
              reputation: null,
              identifier: 'id',
            },
          }),
        ],
      }),
    );
    expect(result.raw.attachments).toBe(25);
  });

  it('adds 10 for macroRisk', () => {
    const result = scoreTriage(
      cleanInputs({ attachments: [attachment({ filename: 'x.docm', macroRisk: true })] }),
    );
    expect(result.raw.attachments).toBe(10);
  });
});

describe('scoreTriage — LLM category and the "cannot escalate alone" rule', () => {
  it('adds 20 for phishing at high confidence', () => {
    const llm = cleanLlm();
    llm.verdict = 'phishing';
    llm.confidence = 0.95;
    const result = scoreTriage(cleanInputs({ llm }));
    expect(result.raw.llm).toBe(20);
  });

  it('adds 12 for phishing at moderate confidence', () => {
    const llm = cleanLlm();
    llm.verdict = 'phishing';
    llm.confidence = 0.7;
    const result = scoreTriage(cleanInputs({ llm }));
    expect(result.raw.llm).toBe(12);
  });

  it('adds 6 for suspicious', () => {
    const llm = cleanLlm();
    llm.verdict = 'suspicious';
    const result = scoreTriage(cleanInputs({ llm }));
    expect(result.raw.llm).toBe(6);
  });

  it('contributes 0 when llmFailure=true', () => {
    const llm = cleanLlm();
    llm.verdict = 'phishing';
    llm.confidence = 1.0;
    llm.llmFailure = true;
    const result = scoreTriage(cleanInputs({ llm }));
    expect(result.raw.llm).toBe(0);
  });

  it('cannot alone push a clean case above "suspicious" even at maximum LLM output', () => {
    const llm = cleanLlm();
    llm.verdict = 'phishing';
    llm.confidence = 1.0;
    const result = scoreTriage(cleanInputs({ llm }));
    // Auth is clean (0), urls/attachments/headers are 0 — only LLM contributes.
    expect(result.total).toBe(20);
    expect(result.verdict).not.toBe('phishing');
    // 20 is below the 40 suspicious threshold — result stays in benign-with-caveats.
    expect(result.verdict).toBe('benign-with-caveats');
  });
});
