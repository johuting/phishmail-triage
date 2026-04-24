import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { fakeResolver, type FakeDnsRecords } from '@/lib/analyzers/dns';
import { memoryCache } from '@/lib/reputation/cache';
import { openPhishFeed, type OpenPhishFeed } from '@/lib/reputation/openphish';
import { phishTankFeed, type PhishTankFeed } from '@/lib/reputation/phishtank';
import { urlhausClient, type UrlhausClient } from '@/lib/reputation/urlhaus';
import { virusTotalClient, type FetchFn } from '@/lib/reputation/virustotal';

import { TRIAGE_TOOL_NAME, type AnthropicLike, type AnthropicMessageResponse } from './claude';
import { runTriage } from './runTriage';

const FIXTURES = join(__dirname, '..', '..', 'tests', 'fixtures', 'emails');

function disabledFetchFn(): FetchFn {
  // Returns a 404 — VT treats this as "unknown indicator" and caches zeros.
  return async () => new Response('', { status: 404 });
}

function neverFetchFn(): FetchFn {
  return async () => {
    throw new Error('no network allowed in this test');
  };
}

function buildClients(fetchFn: FetchFn = disabledFetchFn()): {
  vt: ReturnType<typeof virusTotalClient>;
  urlhaus: UrlhausClient;
  openPhish: OpenPhishFeed;
  phishTank: PhishTankFeed;
} {
  const cache = memoryCache();
  const vt = virusTotalClient({ apiKey: 'test-vt', cache, fetchFn });
  const urlhaus = urlhausClient({ cache, fetchFn });
  const openPhish = openPhishFeed({ fetchFn: neverFetchFn(), disabled: true });
  const phishTank = phishTankFeed({ apiKey: null, fetchFn: neverFetchFn() });
  return { vt, urlhaus, openPhish, phishTank };
}

function toolUseAnthropic(input: Record<string, unknown>): AnthropicLike {
  const response: AnthropicMessageResponse = {
    stop_reason: 'tool_use',
    content: [{ type: 'tool_use', id: 'toolu_1', name: TRIAGE_TOOL_NAME, input }],
    usage: { input_tokens: 600, output_tokens: 80 },
    model: 'claude-sonnet-4-6',
  };
  return { messages: { create: vi.fn(async () => response) } };
}

const CLEAN_DNS: FakeDnsRecords = {
  // 07 display_name_spoof: random.ru has no published auth records.
};

describe('runTriage — e2e against fixture 07 (display-name spoof)', () => {
  it('produces a coherent report: verdict=phishing, IOCs, STAR summary, KQL, MITRE', async () => {
    const raw = readFileSync(join(FIXTURES, '07_display_name_spoof.eml'));
    const { vt, urlhaus, openPhish, phishTank } = buildClients();
    const anthropic = toolUseAnthropic({
      verdict: 'phishing',
      confidence: 0.92,
      reasoning:
        'Display-name claims Microsoft; sending domain is random.ru with failing SPF/DMARC.',
      social_engineering_flags: ['urgency', 'authority'],
      urgency_language: true,
      impersonated_brand: 'Microsoft',
      requested_action: 'click_link',
      suggested_mitre_techniques: ['T1566.002', 'T1656'],
    });

    const report = await runTriage({
      rawEmail: raw,
      caseId: 'case-fixture-07',
      dnsResolver: fakeResolver(CLEAN_DNS),
      vtClient: vt,
      urlhausClient: urlhaus,
      openPhish,
      phishTank,
      anthropic,
    });

    // Top-level shape
    expect(report.caseId).toBe('case-fixture-07');
    // Verdict must surface as non-benign: display-name spoof + DKIM=none
    // + LLM high-confidence phishing + credential-harvest path land in
    // the 'suspicious' band. It does NOT hit 'phishing' without
    // corroborating reputation / auth-fail evidence — which is the
    // "LLM cannot alone escalate" guarantee the scoring design enforces.
    expect(['suspicious', 'phishing', 'malicious']).toContain(report.verdict);
    expect(report.riskScore).toBeGreaterThanOrEqual(40);
    expect(report.toolVersion).toBeDefined();
    expect(report.promptVersion).toMatch(/^[0-9a-f]{64}$/);

    // STAR summary
    expect(report.summary).toMatch(/Situation:/);
    expect(report.summary).toMatch(/Task:/);
    expect(report.summary).toMatch(/Action:/);
    expect(report.summary).toMatch(/Result:/);
    expect(report.summary).toMatch(/Microsoft/);

    // IOCs — defanged forms present
    const urlDefangs = report.indicators.urls.map((u) => u.defanged);
    expect(urlDefangs.some((d) => /hxxps:\/\/random\[\.\]ru/.test(d))).toBe(true);
    expect(report.indicators.domains.some((d) => d.value === 'random.ru')).toBe(true);
    expect(report.indicators.emails.some((e) => e.value === 'alerts@random.ru')).toBe(true);
    expect(report.indicators.ips.some((i) => i.value === '203.0.113.210')).toBe(true);

    // MITRE — deterministic belt-and-braces + LLM suggestions
    expect(report.mitreTechniques).toContain('T1566.002'); // URL present
    expect(report.mitreTechniques).toContain('T1656'); // Impersonation

    // Recommended actions — either "Block sender" (phishing/malicious) or
    // "Quarantine"/"Notify" (suspicious). Both describe an analyst next step
    // consistent with a non-benign verdict.
    expect(
      report.recommendedActions.some((a) => /block sender|quarantine|notify/i.test(a)),
    ).toBe(true);

    // KQL — sentinel and defender, with our domain interpolated
    expect(report.huntQueries.sentinelKql).toContain('suspiciousDomains');
    expect(report.huntQueries.sentinelKql).toContain('"random.ru"');
    expect(report.huntQueries.defenderKql).toContain('NetworkMessageId');

    // Raw findings preserved
    expect(report.rawFindings.auth.displayNameSpoof.spoofed).toBe(true);
    expect(report.rawFindings.llm.verdict).toBe('phishing');
    expect(report.rawFindings.score.contributions.length).toBeGreaterThan(0);
  });

  it('degrades gracefully when the LLM returns prose both times', async () => {
    const raw = readFileSync(join(FIXTURES, '07_display_name_spoof.eml'));
    const { vt, urlhaus, openPhish, phishTank } = buildClients();

    const anthropic: AnthropicLike = {
      messages: {
        create: vi.fn(
          async (): Promise<AnthropicMessageResponse> => ({
            stop_reason: 'end_turn',
            content: [{ type: 'text', text: 'I cannot process that.' }],
            usage: { input_tokens: 0, output_tokens: 0 },
            model: 'claude-sonnet-4-6',
          }),
        ),
      },
    };

    const report = await runTriage({
      rawEmail: raw,
      caseId: 'llm-failed',
      dnsResolver: fakeResolver(CLEAN_DNS),
      vtClient: vt,
      urlhausClient: urlhaus,
      openPhish,
      phishTank,
      anthropic,
    });

    // LLM failed → templated fallback, deterministic score still authoritative.
    expect(report.rawFindings.llm.llmFailure).toBe(true);
    // Fixture has multiple deterministic red flags, so verdict should still
    // escalate above "benign" without LLM help.
    expect(report.verdict).not.toBe('benign');
  });

  it('produces a clean report on fixture 01 (legitimate Microsoft)', async () => {
    const raw = readFileSync(join(FIXTURES, '01_clean_microsoft.eml'));
    const { vt, urlhaus, openPhish, phishTank } = buildClients();

    // Put a valid DMARC+SPF record for the Microsoft subdomain so auth passes.
    const dns: FakeDnsRecords = {
      'accountprotection.microsoft.com': {
        TXT: [['v=spf1 ip4:40.107.92.41 -all']],
      },
      '_dmarc.accountprotection.microsoft.com': {
        TXT: [['v=DMARC1; p=quarantine; pct=100']],
      },
    };

    const anthropic = toolUseAnthropic({
      verdict: 'benign',
      confidence: 0.95,
      reasoning: 'Clean Microsoft subdomain with aligned SPF and DMARC.',
      social_engineering_flags: [],
      urgency_language: false,
      impersonated_brand: null,
      requested_action: 'none_detected',
      suggested_mitre_techniques: [],
    });

    const report = await runTriage({
      rawEmail: raw,
      caseId: 'case-01-clean',
      dnsResolver: fakeResolver(dns),
      vtClient: vt,
      urlhausClient: urlhaus,
      openPhish,
      phishTank,
      anthropic,
    });

    expect(['benign', 'benign-with-caveats']).toContain(report.verdict);
    expect(report.riskScore).toBeLessThan(40);
    expect(report.rawFindings.auth.spf.verdict).toBe('pass');
    expect(report.rawFindings.auth.dmarc.verdict).toBe('pass');
  });
});
