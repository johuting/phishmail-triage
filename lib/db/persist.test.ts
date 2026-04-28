import { describe, expect, it, vi } from 'vitest';

import type { TriageReport } from '@/lib/types/report';

import { persistCase, type AuditEvent } from './persist';

function fakeClient(opts: {
  casesError?: string;
  indicatorsError?: string;
  llmError?: string;
  auditError?: string;
}) {
  const inserts: Record<string, unknown[]> = {
    cases: [],
    indicators: [],
    llm_calls: [],
    audit_log: [],
  };

  const insertFn = (table: string, rows: unknown) => {
    inserts[table]?.push(rows);
    const err =
      table === 'cases'
        ? opts.casesError
        : table === 'indicators'
          ? opts.indicatorsError
          : table === 'llm_calls'
            ? opts.llmError
            : opts.auditError;
    if (err) {
      // For .select().single() (cases) the error surfaces on .single()
      if (table === 'cases') {
        return {
          select: () => ({ single: async () => ({ data: null, error: { message: err } }) }),
        };
      }
      return Promise.resolve({ data: null, error: { message: err } });
    }
    if (table === 'cases') {
      return {
        select: () => ({ single: async () => ({ data: { id: 'case-1' }, error: null }) }),
      };
    }
    return Promise.resolve({ data: rows, error: null });
  };

  const client = {
    from: vi.fn((table: string) => ({ insert: vi.fn((rows: unknown) => insertFn(table, rows)) })),
  };
  return { client, inserts };
}

function dummyReport(): TriageReport {
  return {
    caseId: 'case-1',
    verdict: 'phishing',
    riskScore: 80,
    confidence: 0.85,
    summary: 'Situation: ... Result: phishing.',
    indicators: {
      urls: [{ type: 'url', value: 'https://evil.example/login', defanged: 'hxxps://evil[.]example/login' }],
      domains: [{ type: 'domain', value: 'evil.example', defanged: 'evil[.]example' }],
      ips: [{ type: 'ipv4', value: '203.0.113.7', defanged: '203[.]0[.]113[.]7' }],
      hashes: [{ type: 'sha256', value: 'a'.repeat(64), defanged: 'a'.repeat(64) }],
      emails: [{ type: 'email', value: 'attacker@evil.example', defanged: 'attacker[@]evil[.]example' }],
    },
    mitreTechniques: ['T1566.002'],
    recommendedActions: ['Block sender at the tenant level.'],
    huntQueries: { sentinelKql: 'union ...', defenderKql: 'EmailEvents ...' },
    rawFindings: {
      auth: {
        spf: { verdict: 'fail', returnPathDomain: 'evil.example', sendingIp: '203.0.113.7', record: null, reason: '' },
        dkim: { verdict: 'fail', signatures: [] },
        dmarc: {
          verdict: 'fail',
          policy: 'reject',
          subdomainPolicy: null,
          percentage: null,
          spfAligned: false,
          dkimAligned: false,
          alignmentMode: { spf: 'relaxed', dkim: 'relaxed' },
          fromDomain: 'evil.example',
          reason: '',
        },
        displayNameSpoof: {
          spoofed: true,
          matchedBrand: 'Microsoft',
          legitimateDomains: ['microsoft.com'],
          actualDomain: 'evil.example',
        },
        homoglyph: {
          suspicious: false,
          fromDomain: null,
          punycode: null,
          normalised: null,
          nonAsciiCodepoints: [],
        },
      },
      urlReputation: [
        {
          canonical: 'https://evil.example/login',
          defanged: 'hxxps://evil[.]example/login',
          virustotal: null,
          urlhaus: null,
          openphishHit: false,
          phishtankHit: false,
          phishtankTarget: null,
        },
      ],
      attachments: [],
      llm: {
        verdict: 'phishing',
        confidence: 0.92,
        reasoning: 'Display-name spoof + failing SPF/DKIM/DMARC.',
        socialEngineeringFlags: ['authority'],
        urgencyLanguage: true,
        impersonatedBrand: 'Microsoft',
        requestedAction: 'click_link',
        suggestedMitreTechniques: ['T1566.002'],
        llmFailure: false,
        model: 'claude-sonnet-4-6',
        inputTokens: 600,
        outputTokens: 80,
      },
      score: {
        contributions: [],
        raw: { auth: 0, headers: 0, urls: 0, attachments: 0, llm: 0 },
        capped: { auth: 0, headers: 0, urls: 0, attachments: 0, llm: 0 },
        total: 80,
        verdict: 'phishing',
      },
    },
    disclaimers: [],
    generatedAt: '2026-04-19T14:00:00.000Z',
    toolVersion: '0.1.0-alpha.0',
    promptVersion: '0'.repeat(64),
  };
}

describe('persistCase', () => {
  it('inserts cases, indicators, llm_calls, and audit_log on the happy path', async () => {
    const { client, inserts } = fakeClient({});
    const audit: AuditEvent[] = [
      { source: 'virustotal', latencyMs: 150, cacheHit: false, statusCode: 200 },
    ];
    const result = await persistCase({
      client: client as unknown as Parameters<typeof persistCase>[0]['client'],
      organisationId: 'org-1',
      submittedBy: 'user-1',
      inputHash: 'h'.repeat(64),
      processingMs: 1234,
      report: dummyReport(),
      auditEvents: audit,
    });

    expect(result.persisted).toBe(true);
    expect(result.partialFailure).toBe(false);
    expect(result.errors).toEqual([]);
    expect(client.from).toHaveBeenCalledWith('cases');
    expect(client.from).toHaveBeenCalledWith('indicators');
    expect(client.from).toHaveBeenCalledWith('llm_calls');
    expect(client.from).toHaveBeenCalledWith('audit_log');

    // Indicators flatten across all 5 IOC categories.
    const indicatorRows = inserts.indicators ?? [];
    expect(indicatorRows.length).toBe(1);
    const indicatorBatch = indicatorRows[0] as Array<Record<string, unknown>>;
    expect(indicatorBatch.length).toBe(5);
    const types = indicatorBatch.map((r) => r.type);
    expect(types).toEqual(expect.arrayContaining(['url', 'domain', 'ipv4', 'sha256', 'email']));
  });

  it('returns persisted=false when the cases insert fails and skips downstream inserts', async () => {
    const { client, inserts } = fakeClient({ casesError: 'duplicate input_hash' });
    const result = await persistCase({
      client: client as unknown as Parameters<typeof persistCase>[0]['client'],
      organisationId: 'org-1',
      submittedBy: 'user-1',
      inputHash: 'h'.repeat(64),
      processingMs: 1234,
      report: dummyReport(),
    });
    expect(result.persisted).toBe(false);
    expect(result.partialFailure).toBe(false);
    expect(result.errors[0]).toMatch(/cases insert failed/);
    expect((inserts.indicators ?? []).length).toBe(0);
    expect((inserts.llm_calls ?? []).length).toBe(0);
  });

  it('returns partialFailure=true when a downstream insert fails after cases succeeds', async () => {
    const { client } = fakeClient({ indicatorsError: 'foreign key violation' });
    const result = await persistCase({
      client: client as unknown as Parameters<typeof persistCase>[0]['client'],
      organisationId: 'org-1',
      submittedBy: 'user-1',
      inputHash: 'h'.repeat(64),
      processingMs: 1234,
      report: dummyReport(),
    });
    expect(result.persisted).toBe(true);
    expect(result.partialFailure).toBe(true);
    expect(result.errors[0]).toMatch(/indicators insert failed/);
  });

  it('omits the audit_log insert when no audit events are supplied', async () => {
    const { client, inserts } = fakeClient({});
    await persistCase({
      client: client as unknown as Parameters<typeof persistCase>[0]['client'],
      organisationId: 'org-1',
      submittedBy: null,
      inputHash: 'h'.repeat(64),
      processingMs: 1234,
      report: dummyReport(),
    });
    expect(inserts.audit_log).toEqual([]);
  });
});
