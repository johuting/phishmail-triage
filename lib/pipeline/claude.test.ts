import { describe, expect, it, vi } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';
import type { AuthResult } from '@/lib/types/email';

import { buildFeatureVector } from './featureVector';
import {
  DEFAULT_FALLBACK_MODEL,
  DEFAULT_PRIMARY_MODEL,
  runLlmTriage,
  TRIAGE_TOOL_NAME,
  type AnthropicLike,
  type AnthropicMessageResponse,
} from './claude';
import { getTriagePrompt } from './promptVersion';

function emptyAuth(): AuthResult {
  return {
    spf: { verdict: 'none', returnPathDomain: null, sendingIp: null, record: null, reason: '' },
    dkim: { verdict: 'none', signatures: [] },
    dmarc: {
      verdict: 'none',
      policy: null,
      subdomainPolicy: null,
      percentage: null,
      spfAligned: false,
      dkimAligned: false,
      alignmentMode: { spf: 'relaxed', dkim: 'relaxed' },
      fromDomain: null,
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

async function minimalVector() {
  const parsed = await parseEmail(
    [
      'From: a@sender.example',
      'To: b@receiver.example',
      'Subject: Test',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Click https://example.com to verify.',
      '',
    ].join('\r\n'),
  );
  return buildFeatureVector({ caseId: null, parsed, auth: emptyAuth(), urls: [], attachments: [] });
}

function toolUseResponse(input: Record<string, unknown>): AnthropicMessageResponse {
  return {
    stop_reason: 'tool_use',
    content: [
      { type: 'tool_use', id: 'toolu_123', name: TRIAGE_TOOL_NAME, input },
    ],
    usage: { input_tokens: 500, output_tokens: 75 },
    model: DEFAULT_PRIMARY_MODEL,
  };
}

function proseResponse(text: string): AnthropicMessageResponse {
  return {
    stop_reason: 'end_turn',
    content: [{ type: 'text', text }],
    usage: { input_tokens: 400, output_tokens: 40 },
    model: DEFAULT_PRIMARY_MODEL,
  };
}

describe('runLlmTriage — happy path', () => {
  it('parses a tool_use response into an LlmAssessment', async () => {
    const anthropic: AnthropicLike = {
      messages: {
        create: vi.fn(async () =>
          toolUseResponse({
            verdict: 'phishing',
            confidence: 0.9,
            reasoning: 'Display-name spoofing plus failing SPF/DKIM/DMARC.',
            social_engineering_flags: ['urgency', 'authority'],
            urgency_language: true,
            impersonated_brand: 'Microsoft',
            requested_action: 'click_link',
            suggested_mitre_techniques: ['T1566.002'],
          }),
        ),
      },
    };
    const featureVector = await minimalVector();
    const result = await runLlmTriage({
      featureVector,
      prompt: getTriagePrompt(),
      anthropic,
    });
    expect(result.verdict).toBe('phishing');
    expect(result.confidence).toBe(0.9);
    expect(result.socialEngineeringFlags).toEqual(['urgency', 'authority']);
    expect(result.urgencyLanguage).toBe(true);
    expect(result.impersonatedBrand).toBe('Microsoft');
    expect(result.requestedAction).toBe('click_link');
    expect(result.suggestedMitreTechniques).toEqual(['T1566.002']);
    expect(result.llmFailure).toBe(false);
    expect(result.inputTokens).toBe(500);
    expect(result.outputTokens).toBe(75);
  });

  it('forces the submit_triage_assessment tool on every call', async () => {
    const create = vi.fn(async () =>
      toolUseResponse({
        verdict: 'benign',
        confidence: 0.95,
        reasoning: 'Clean.',
        social_engineering_flags: [],
        urgency_language: false,
        impersonated_brand: null,
        requested_action: 'none_detected',
      }),
    );
    const anthropic: AnthropicLike = { messages: { create } };
    const featureVector = await minimalVector();
    await runLlmTriage({ featureVector, prompt: getTriagePrompt(), anthropic });
    expect(create).toHaveBeenCalled();
    const firstCall = create.mock.calls[0];
    expect(firstCall).toBeDefined();
    const [params] = firstCall as unknown as [{ tool_choice?: { name?: string }; tools?: Array<{ name?: string }> }];
    expect(params.tool_choice?.name).toBe(TRIAGE_TOOL_NAME);
    expect(params.tools?.[0]?.name).toBe(TRIAGE_TOOL_NAME);
  });

  it('uses the Haiku fallback model when useFallback=true', async () => {
    const create = vi.fn(async () =>
      toolUseResponse({
        verdict: 'suspicious',
        confidence: 0.6,
        reasoning: 'Ambiguous.',
        social_engineering_flags: [],
        urgency_language: false,
        impersonated_brand: null,
        requested_action: 'none_detected',
      }),
    );
    const anthropic: AnthropicLike = { messages: { create } };
    const featureVector = await minimalVector();
    await runLlmTriage({
      featureVector,
      prompt: getTriagePrompt(),
      anthropic,
      useFallback: true,
    });
    expect(create).toHaveBeenCalled();
    const firstCall = create.mock.calls[0];
    expect(firstCall).toBeDefined();
    const [params] = firstCall as unknown as [{ model: string }];
    expect(params.model).toBe(DEFAULT_FALLBACK_MODEL);
  });
});

describe('runLlmTriage — degraded paths', () => {
  it('retries once with a stronger reminder when the first response is prose', async () => {
    const create = vi
      .fn()
      .mockResolvedValueOnce(proseResponse('I cannot help with that.'))
      .mockResolvedValueOnce(
        toolUseResponse({
          verdict: 'phishing',
          confidence: 0.85,
          reasoning: 'Retry succeeded.',
          social_engineering_flags: ['urgency'],
          urgency_language: true,
          impersonated_brand: null,
          requested_action: 'click_link',
        }),
      );
    const anthropic: AnthropicLike = { messages: { create } };
    const featureVector = await minimalVector();
    const result = await runLlmTriage({ featureVector, prompt: getTriagePrompt(), anthropic });
    expect(result.verdict).toBe('phishing');
    expect(result.llmFailure).toBe(false);
    expect(create).toHaveBeenCalledTimes(2);
  });

  it('returns a templated fallback with llmFailure=true after two prose responses', async () => {
    const anthropic: AnthropicLike = {
      messages: {
        create: vi.fn(async () => proseResponse('Sorry, I cannot comply.')),
      },
    };
    const featureVector = await minimalVector();
    const result = await runLlmTriage({ featureVector, prompt: getTriagePrompt(), anthropic });
    expect(result.llmFailure).toBe(true);
    expect(result.verdict).toBe('suspicious');
    expect(result.confidence).toBe(0.5);
    expect(result.reasoning).toMatch(/templated fallback|pending human review/i);
  });

  it('returns the templated fallback when the SDK throws on every attempt', async () => {
    const anthropic: AnthropicLike = {
      messages: {
        create: vi.fn(async () => {
          throw new Error('network timeout');
        }),
      },
    };
    const featureVector = await minimalVector();
    const result = await runLlmTriage({ featureVector, prompt: getTriagePrompt(), anthropic });
    expect(result.llmFailure).toBe(true);
  });

  it('rejects malformed tool inputs and falls back to templated', async () => {
    const anthropic: AnthropicLike = {
      messages: {
        create: vi.fn(async () =>
          toolUseResponse({
            verdict: 'not-a-real-verdict',
            confidence: 2,
            reasoning: 'bad',
            social_engineering_flags: [],
            urgency_language: false,
            impersonated_brand: null,
            requested_action: 'none_detected',
          }),
        ),
      },
    };
    const featureVector = await minimalVector();
    const result = await runLlmTriage({ featureVector, prompt: getTriagePrompt(), anthropic });
    expect(result.llmFailure).toBe(true);
  });
});
