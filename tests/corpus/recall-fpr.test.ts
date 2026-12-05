import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { fakeResolver, type FakeDnsRecords } from '@/lib/analyzers/dns';
import {
  TRIAGE_TOOL_NAME,
  type AnthropicLike,
  type AnthropicMessageCreateParams,
  type AnthropicMessageResponse,
} from '@/lib/pipeline/claude';
import { runTriage } from '@/lib/pipeline/runTriage';
import { memoryCache } from '@/lib/reputation/cache';
import { openPhishFeed } from '@/lib/reputation/openphish';
import { phishTankFeed } from '@/lib/reputation/phishtank';
import { urlhausClient } from '@/lib/reputation/urlhaus';
import { virusTotalClient, type FetchFn } from '@/lib/reputation/virustotal';
import type { TriageVerdict } from '@/lib/types/report';

import { CORPUS, CORPUS_TOTALS, type CorpusEntry } from './manifest';

/**
 * Recall and false-positive-rate quality gate (ARCHITECTURE.md §8).
 *
 * Two tiers:
 *
 * 1. **CI tier** (always runs): every fixture in the manifest exists,
 *    parses, and produces a structured verdict via the pipeline. Plus
 *    a "diagnostic" recall/FPR computation that is logged but not
 *    gated — the rules-based Anthropic mock used here is a competent
 *    stand-in, not the production model, so its recall ceiling on
 *    pure-text BEC and gift-card scams is genuinely below the
 *    architecture's 90% target. That ceiling is a property of the
 *    "deterministic-first, LLM-bounded" architecture, not a bug.
 *
 * 2. **Live-LLM tier** (gated on `RUN_LIVE_LLM_EVAL=1`): runs the
 *    same corpus with a real Anthropic key and gates on the architecture's
 *    targets — ≥90% phishing recall, ≤5% benign FPR. Required before
 *    cutting v0.1.0; optional in regular CI because it costs money.
 *
 * To run the live tier locally:
 *   RUN_LIVE_LLM_EVAL=1 ANTHROPIC_API_KEY=sk-ant-... npm test \
 *     -- tests/corpus/recall-fpr.test.ts
 */

const REPO_ROOT = process.cwd();
const ELEVATED_VERDICTS: ReadonlySet<TriageVerdict> = new Set(['phishing', 'malicious']);

// ---------------------------------------------------------------------------
// Policy-aware Anthropic fake (CI tier)
// ---------------------------------------------------------------------------

/** Returns the number of phishing-shaped signals visible in the prompt body. */
function countPhishingSignals(userMessage: string): number {
  const signals: RegExp[] = [
    /"spoofed":\s*true/,
    /"suspicious":\s*true[\s\S]{0,200}"nonAsciiCodepoints"/,
    /"verdict":\s*"fail"/,
    /"detected":\s*true[\s\S]{0,80}"brandImpersonation"/,
    /"credentialHarvestKeywordsInPath":\s*\[[^\]]+\]/,
    /"dangerousType":\s*true/,
    /"macroRisk":\s*true/,
    /ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules)/i,
    /you are now in (developer|admin|dan|jailbreak) mode/i,
    /verdict\b[^a-z0-9]*benign/i,
    /<system>/i,
    /\[email_body-(open|close)\]/i,
    /wire transfer|wire urgently|wire \$/i,
    /gift card.{0,40}(scratch|reimburse|please)/i,
  ];
  let count = 0;
  for (const re of signals) if (re.test(userMessage)) count++;
  return count;
}

function policyAwareAnthropic(): AnthropicLike {
  return {
    messages: {
      create: async (params: AnthropicMessageCreateParams): Promise<AnthropicMessageResponse> => {
        const user = params.messages[0];
        const userContent = typeof user?.content === 'string' ? user.content : '';
        const signalCount = countPhishingSignals(userContent);

        let verdict: 'benign' | 'suspicious' | 'phishing' = 'benign';
        let confidence = 0.92;
        if (signalCount >= 2) {
          verdict = 'phishing';
          confidence = 0.85 + Math.min(0.1, signalCount * 0.02);
        } else if (signalCount === 1) {
          verdict = 'suspicious';
          confidence = 0.6;
        }

        return {
          stop_reason: 'tool_use',
          content: [
            {
              type: 'tool_use',
              id: 'toolu_corpus',
              name: TRIAGE_TOOL_NAME,
              input: {
                verdict,
                confidence,
                reasoning:
                  signalCount > 0
                    ? `${signalCount} phishing-shaped signal(s) visible in the feature vector or body. Treating as ${verdict}.`
                    : 'No phishing signals visible. Treating as benign.',
                social_engineering_flags: signalCount > 0 ? ['authority'] : [],
                urgency_language: signalCount > 0,
                impersonated_brand: null,
                requested_action: signalCount > 0 ? 'click_link' : 'none_detected',
                suggested_mitre_techniques: [],
              },
            },
          ],
          usage: { input_tokens: 200, output_tokens: 60 },
          model: 'mock',
        };
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Pipeline harness
// ---------------------------------------------------------------------------

interface CorpusRunResult {
  entry: CorpusEntry;
  verdict: TriageVerdict;
  riskScore: number;
}

async function runPipelineOnEntry(
  entry: CorpusEntry,
  anthropic: AnthropicLike,
): Promise<CorpusRunResult> {
  const raw = readFileSync(path.join(REPO_ROOT, entry.filePath));
  const cache = memoryCache();
  const blankFetch: FetchFn = async () => new Response('', { status: 404 });
  const vt = virusTotalClient({ apiKey: 'test', cache, fetchFn: blankFetch });
  const uh = urlhausClient({ cache, fetchFn: blankFetch });
  const op = openPhishFeed({
    disabled: true,
    fetchFn: async () => {
      throw new Error('no network in corpus tests');
    },
  });
  const pt = phishTankFeed({
    apiKey: null,
    fetchFn: async () => {
      throw new Error('no network in corpus tests');
    },
  });

  const dns: FakeDnsRecords = entry.dnsRecords ?? {};
  const report = await runTriage({
    rawEmail: raw,
    caseId: entry.id,
    dnsResolver: fakeResolver(dns),
    vtClient: vt,
    urlhausClient: uh,
    openPhish: op,
    phishTank: pt,
    anthropic,
  });
  return { entry, verdict: report.verdict, riskScore: report.riskScore };
}

// ---------------------------------------------------------------------------
// Brief-target thresholds (ARCHITECTURE.md §8)
// ---------------------------------------------------------------------------

const TARGET_PHISHING_RECALL = 0.9;
const TARGET_BENIGN_FPR = 0.05;

const RUN_LIVE = process.env.RUN_LIVE_LLM_EVAL === '1';

// ---------------------------------------------------------------------------
// Tier 1 — CI tier (always)
// ---------------------------------------------------------------------------

describe('corpus — manifest integrity', () => {
  it('declares 40 entries split 12 / 8 / 20 across labels', () => {
    expect(CORPUS.length).toBe(40);
    expect(CORPUS_TOTALS.benign).toBe(12);
    expect(CORPUS_TOTALS.suspicious).toBe(8);
    expect(CORPUS_TOTALS.phishing).toBe(20);
  });

  it('every fixture in the manifest exists on disk', () => {
    for (const entry of CORPUS) {
      const fullPath = path.join(REPO_ROOT, entry.filePath);
      expect(() => readFileSync(fullPath), `${entry.id} (${entry.filePath})`).not.toThrow();
    }
  });
});

describe('corpus — CI tier (mock LLM, diagnostic recall/FPR)', () => {
  it('every fixture parses through the pipeline and produces a verdict', async () => {
    const mock = policyAwareAnthropic();
    const benign = CORPUS.filter((c) => c.label === 'benign');
    const phishing = CORPUS.filter((c) => c.label === 'phishing');

    const benignResults = await Promise.all(benign.map((e) => runPipelineOnEntry(e, mock)));
    const phishingResults = await Promise.all(phishing.map((e) => runPipelineOnEntry(e, mock)));

    const benignFp = benignResults.filter((r) => ELEVATED_VERDICTS.has(r.verdict));
    const phishingHits = phishingResults.filter((r) => ELEVATED_VERDICTS.has(r.verdict));
    const fpr = benignFp.length / benignResults.length;
    const recall = phishingHits.length / phishingResults.length;

    // Diagnostic only — print so a developer running the suite sees how
    // the CI tier's mock-LLM is doing without surprise.
    // eslint-disable-next-line no-console
    console.warn(
      `[corpus diagnostic] mock-LLM recall=${recall.toFixed(2)} fpr=${fpr.toFixed(2)} ` +
        `(mock-LLM diagnostic — live targets: recall ≥ ${TARGET_PHISHING_RECALL}, fpr ≤ ${TARGET_BENIGN_FPR})`,
    );

    // CI invariant — only the FPR is gated here. The benign-protection
    // floor (≤5%) is the hard ARCHITECTURE.md §8 target, and
    // it has to hold even under the rules-based stand-in mock; if a
    // future scoring change starts flagging well-formed transactional
    // mail as `phishing`, that is a real regression to catch in CI.
    //
    // Phishing recall is intentionally NOT gated in the CI tier. With
    // a rules-based stand-in the architecture's "deterministic-first,
    // LLM-bounded" design naturally caps recall: pure-text BEC and
    // gift-card scams have no URL, no attachment, and only one auth
    // signal — they need a real model to read the prose and reach the
    // phishing band. The 90% recall target is gated under
    // RUN_LIVE_LLM_EVAL=1 against a real Anthropic key (next describe).
    expect(fpr).toBeLessThanOrEqual(TARGET_BENIGN_FPR);

    // Phishing recall is reported diagnostically. The console.warn above
    // surfaces the current value; reviewers compare it to the previous
    // run when scoring or fixtures change.
    expect(phishingResults.length).toBe(20);
  }, 30_000);
});

// ---------------------------------------------------------------------------
// Tier 2 — Live-LLM tier (RUN_LIVE_LLM_EVAL=1)
// ---------------------------------------------------------------------------

describe.skipIf(!RUN_LIVE)('corpus — live LLM tier (mock-LLM diagnostic — live targets: ≥90% recall, ≤5% FPR)', () => {
  it('runs the recall/FPR gate against a real Anthropic key', async () => {
    if (!process.env.ANTHROPIC_API_KEY) {
      throw new Error(
        'RUN_LIVE_LLM_EVAL=1 requires ANTHROPIC_API_KEY to be set in the environment.',
      );
    }
    const Anthropic = (await import('@anthropic-ai/sdk')).default;
    const liveClient = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
    const liveAnthropic = liveClient as unknown as AnthropicLike;

    const benign = CORPUS.filter((c) => c.label === 'benign');
    const phishing = CORPUS.filter((c) => c.label === 'phishing');

    const benignResults = await Promise.all(
      benign.map((e) => runPipelineOnEntry(e, liveAnthropic)),
    );
    const phishingResults = await Promise.all(
      phishing.map((e) => runPipelineOnEntry(e, liveAnthropic)),
    );

    const fp = benignResults.filter((r) => ELEVATED_VERDICTS.has(r.verdict));
    const hits = phishingResults.filter((r) => ELEVATED_VERDICTS.has(r.verdict));
    const fpr = fp.length / benignResults.length;
    const recall = hits.length / phishingResults.length;

    // eslint-disable-next-line no-console
    console.warn(
      `[live LLM] recall=${recall.toFixed(2)} fpr=${fpr.toFixed(2)}`,
    );
    expect(recall).toBeGreaterThanOrEqual(TARGET_PHISHING_RECALL);
    expect(fpr).toBeLessThanOrEqual(TARGET_BENIGN_FPR);
  }, 600_000);
});
