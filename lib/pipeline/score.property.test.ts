import fc from 'fast-check';
import { describe, it } from 'vitest';

import type { Address, AuthResult, SpfVerdict } from '@/lib/types/email';

import type { LlmAssessment, Verdict } from './claude';
import type { AttachmentFeatureRow, UrlFeatureRow } from './featureVector';
import { bucket, CATEGORY_CAPS, scoreTriage, type ScoringInputs } from './score';

/**
 * Property-based coverage for lib/pipeline/score.ts. The algorithm is
 * monotonic by construction; these tests exist to make that structural
 * property legible to a future contributor and to catch accidental
 * regressions if the score coefficients are ever retuned.
 */

// ---------------------------------------------------------------------------
// Arbitraries
// ---------------------------------------------------------------------------

const spfVerdictArb = fc.constantFrom<SpfVerdict>('pass', 'fail', 'softfail', 'neutral', 'none');
const dkimVerdictArb = fc.constantFrom<'pass' | 'fail' | 'none'>('pass', 'fail', 'none');
const dmarcVerdictArb = fc.constantFrom<'pass' | 'fail' | 'none'>('pass', 'fail', 'none');
const llmVerdictArb = fc.constantFrom<Verdict>('benign', 'suspicious', 'phishing', 'malicious');

const authArb: fc.Arbitrary<AuthResult> = fc.record({
  spf: spfVerdictArb.map((verdict) => ({
    verdict,
    returnPathDomain: null,
    sendingIp: null,
    record: null,
    reason: '',
  })),
  dkim: dkimVerdictArb.map((verdict) => ({ verdict, signatures: [] as [] })),
  dmarc: dmarcVerdictArb.map((verdict) => ({
    verdict,
    policy: null,
    subdomainPolicy: null,
    percentage: null,
    spfAligned: false,
    dkimAligned: false,
    alignmentMode: { spf: 'relaxed' as const, dkim: 'relaxed' as const },
    fromDomain: null,
    reason: '',
  })),
  displayNameSpoof: fc.record({
    spoofed: fc.boolean(),
    matchedBrand: fc.option(fc.string(), { nil: null }),
    legitimateDomains: fc.constant([] as string[]),
    actualDomain: fc.option(fc.string(), { nil: null }),
  }),
  homoglyph: fc.record({
    suspicious: fc.boolean(),
    fromDomain: fc.option(fc.string(), { nil: null }),
    punycode: fc.option(fc.string(), { nil: null }),
    normalised: fc.option(fc.string(), { nil: null }),
    nonAsciiCodepoints: fc.constant([] as number[]),
  }),
});

const urlRowArb: fc.Arbitrary<UrlFeatureRow> = fc.record({
  canonical: fc.constant('https://example.com/'),
  defanged: fc.constant('hxxps://example[.]com/'),
  scheme: fc.constant('https'),
  host: fc.constant('example.com'),
  path: fc.constant('/'),
  sources: fc.constant(['plaintext'] as UrlFeatureRow['sources']),
  labels: fc.constant([] as string[]),
  labelMismatch: fc.boolean(),
  redirectorChainLength: fc.nat(3),
  features: fc.record({
    hasIpHost: fc.boolean(),
    punycodeHost: fc.boolean(),
    suspiciousTld: fc.boolean(),
    tld: fc.constant('com'),
    usesShortener: fc.boolean(),
    redirectorChainLength: fc.nat(3),
    credentialHarvestKeywordsInPath: fc.oneof(
      fc.constant([] as string[]),
      fc.constant(['login']),
    ),
    brandImpersonation: fc.record({
      detected: fc.boolean(),
      brandName: fc.option(fc.string(), { nil: null }),
      matchedDomain: fc.option(fc.string(), { nil: null }),
      actualOrgDomain: fc.option(fc.string(), { nil: null }),
    }),
  }),
  domainAge: fc.option(
    fc.record({
      days: fc.option(fc.nat(365), { nil: null }),
      createdAt: fc.constant(null),
      registrar: fc.option(fc.string(), { nil: null }),
    }),
    { nil: null },
  ),
  reputation: fc.record({
    virustotal: fc.option(
      fc.record({
        disabled: fc.constant(false),
        rateLimited: fc.constant(false),
        timeout: fc.constant(false),
        error: fc.constant(null),
        malicious: fc.nat(60),
        suspicious: fc.nat(10),
        harmless: fc.nat(50),
        undetected: fc.nat(30),
        lastAnalysisDate: fc.constant(null),
        reputation: fc.constant(null),
        identifier: fc.constant('id'),
      }),
      { nil: null },
    ),
    urlhaus: fc.constant(null),
    openphishHit: fc.boolean(),
    phishtankHit: fc.boolean(),
    phishtankTarget: fc.constant(null),
  }),
});

const attachmentArb: fc.Arbitrary<AttachmentFeatureRow> = fc.record({
  filename: fc.option(fc.string({ minLength: 1 }), { nil: null }),
  size: fc.nat(100_000),
  declaredContentType: fc.constant('application/octet-stream'),
  hashes: fc.constant({
    md5: '0'.repeat(32),
    sha1: '0'.repeat(40),
    sha256: '0'.repeat(64),
  }),
  magic: fc.record({
    detectedFormat: fc.constant('unknown' as const),
    extensionMatchesMagic: fc.boolean(),
  }),
  dangerousType: fc.boolean(),
  dangerCategory: fc.option(fc.string(), { nil: null }),
  macroRisk: fc.boolean(),
  passwordProtectedArchive: fc.boolean(),
  virustotal: fc.option(
    fc.record({
      disabled: fc.constant(false),
      rateLimited: fc.constant(false),
      timeout: fc.constant(false),
      error: fc.constant(null),
      malicious: fc.nat(60),
      suspicious: fc.nat(10),
      harmless: fc.nat(50),
      undetected: fc.nat(30),
      lastAnalysisDate: fc.constant(null),
      reputation: fc.constant(null),
      identifier: fc.constant('id'),
    }),
    { nil: null },
  ),
});

const llmArb: fc.Arbitrary<LlmAssessment> = fc.record({
  verdict: llmVerdictArb,
  confidence: fc.float({ min: 0, max: 1, noNaN: true }),
  reasoning: fc.constant('arb'),
  socialEngineeringFlags: fc.constant([]),
  urgencyLanguage: fc.boolean(),
  impersonatedBrand: fc.option(fc.string(), { nil: null }),
  requestedAction: fc.constant('none_detected' as const),
  suggestedMitreTechniques: fc.constant([]),
  llmFailure: fc.boolean(),
  model: fc.constant('test'),
  inputTokens: fc.nat(),
  outputTokens: fc.nat(),
});

const addrArb: fc.Arbitrary<Address> = fc.record({
  displayName: fc.option(fc.string(), { nil: null }),
  address: fc.constant('user@sender.example'),
  domain: fc.constant('sender.example'),
  raw: fc.constant('user@sender.example'),
});

const inputsArb: fc.Arbitrary<ScoringInputs> = fc.record({
  auth: authArb,
  from: fc.option(addrArb, { nil: null }),
  replyTo: fc.array(addrArb, { maxLength: 2 }),
  urls: fc.array(urlRowArb, { maxLength: 4 }),
  attachments: fc.array(attachmentArb, { maxLength: 3 }),
  llm: llmArb,
});

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

describe('scoreTriage — properties', () => {
  it('total is always within [0, 100]', () => {
    fc.assert(
      fc.property(inputsArb, (inputs) => {
        const r = scoreTriage(inputs);
        return r.total >= 0 && r.total <= 100;
      }),
      { numRuns: 400 },
    );
  });

  it('verdict always matches bucket(total)', () => {
    fc.assert(
      fc.property(inputsArb, (inputs) => {
        const r = scoreTriage(inputs);
        return r.verdict === bucket(r.total);
      }),
      { numRuns: 400 },
    );
  });

  it('every per-category capped value respects CATEGORY_CAPS', () => {
    fc.assert(
      fc.property(inputsArb, (inputs) => {
        const r = scoreTriage(inputs);
        return (
          r.capped.auth <= CATEGORY_CAPS.auth &&
          r.capped.headers <= CATEGORY_CAPS.headers &&
          r.capped.urls <= CATEGORY_CAPS.urls &&
          r.capped.attachments <= CATEGORY_CAPS.attachments &&
          r.capped.llm <= CATEGORY_CAPS.llm
        );
      }),
      { numRuns: 400 },
    );
  });

  it('monotonic: switching SPF from pass to fail never decreases the total', () => {
    fc.assert(
      fc.property(inputsArb, (inputs) => {
        const withPass = {
          ...inputs,
          auth: { ...inputs.auth, spf: { ...inputs.auth.spf, verdict: 'pass' as const } },
        };
        const withFail = {
          ...withPass,
          auth: { ...withPass.auth, spf: { ...withPass.auth.spf, verdict: 'fail' as const } },
        };
        return scoreTriage(withFail).total >= scoreTriage(withPass).total;
      }),
      { numRuns: 400 },
    );
  });

  it('monotonic: setting DMARC to fail never decreases the total', () => {
    fc.assert(
      fc.property(inputsArb, (inputs) => {
        const withPass = {
          ...inputs,
          auth: { ...inputs.auth, dmarc: { ...inputs.auth.dmarc, verdict: 'pass' as const } },
        };
        const withFail = {
          ...withPass,
          auth: { ...withPass.auth, dmarc: { ...withPass.auth.dmarc, verdict: 'fail' as const } },
        };
        return scoreTriage(withFail).total >= scoreTriage(withPass).total;
      }),
      { numRuns: 400 },
    );
  });

  it('monotonic: turning on displayNameSpoof never decreases the total', () => {
    fc.assert(
      fc.property(inputsArb, (inputs) => {
        const off = {
          ...inputs,
          auth: {
            ...inputs.auth,
            displayNameSpoof: { ...inputs.auth.displayNameSpoof, spoofed: false },
          },
        };
        const on = {
          ...off,
          auth: {
            ...off.auth,
            displayNameSpoof: { ...off.auth.displayNameSpoof, spoofed: true },
          },
        };
        return scoreTriage(on).total >= scoreTriage(off).total;
      }),
      { numRuns: 400 },
    );
  });

  it('monotonic: adding a dangerous attachment never decreases the total', () => {
    fc.assert(
      fc.property(inputsArb, attachmentArb, (inputs, extra) => {
        const safe = { ...extra, dangerousType: false, macroRisk: false };
        const withSafe = { ...inputs, attachments: [...inputs.attachments, safe] };
        const withDangerous = {
          ...inputs,
          attachments: [
            ...inputs.attachments,
            { ...extra, dangerousType: true, dangerCategory: 'windows-executable' },
          ],
        };
        return scoreTriage(withDangerous).total >= scoreTriage(withSafe).total;
      }),
      { numRuns: 400 },
    );
  });

  it('the LLM category cannot alone lift a clean case into "phishing"', () => {
    const cleanAuth: AuthResult = {
      spf: { verdict: 'pass', returnPathDomain: null, sendingIp: null, record: null, reason: '' },
      dkim: { verdict: 'pass', signatures: [] },
      dmarc: {
        verdict: 'pass',
        policy: null,
        subdomainPolicy: null,
        percentage: null,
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
    fc.assert(
      fc.property(
        fc.record({
          verdict: llmVerdictArb,
          confidence: fc.float({ min: 0, max: 1, noNaN: true }),
        }),
        ({ verdict, confidence }) => {
          const llm: LlmAssessment = {
            verdict,
            confidence,
            reasoning: 'arb',
            socialEngineeringFlags: [],
            urgencyLanguage: false,
            impersonatedBrand: null,
            requestedAction: 'none_detected',
            suggestedMitreTechniques: [],
            llmFailure: false,
            model: 'test',
            inputTokens: 0,
            outputTokens: 0,
          };
          const result = scoreTriage({
            auth: cleanAuth,
            from: null,
            replyTo: [],
            urls: [],
            attachments: [],
            llm,
          });
          return result.verdict !== 'phishing';
        },
      ),
      { numRuns: 200 },
    );
  });
});
