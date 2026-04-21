import { describe, expect, it } from 'vitest';

import { parseEmail } from '@/lib/parsers/parseEmail';
import type { DkimResult, SpfResult } from '@/lib/types/email';

import { evaluateDmarc } from './auth';
import { fakeResolver } from './dns';

const CRLF = '\r\n';

function eml(lines: string[]): string {
  return lines.join(CRLF);
}

function basicEmail(fromDomain: string): string {
  return eml([
    'Return-Path: <user@' + fromDomain + '>',
    'Received: from mail.' + fromDomain + ' (mail.' + fromDomain + ' [203.0.113.2])',
    '\tby mx.example.com (Postfix) with ESMTPS id ABC;',
    '\tFri, 19 Apr 2026 14:00:00 +0000',
    'From: User <user@' + fromDomain + '>',
    'To: <soc@example.com>',
    'Subject: DMARC test',
    'Date: Fri, 19 Apr 2026 14:00:00 +0000',
    '',
    'Body.',
    '',
  ]);
}

function passingSpf(domain: string): SpfResult {
  return {
    verdict: 'pass',
    returnPathDomain: domain,
    sendingIp: '203.0.113.2',
    record: `v=spf1 ip4:203.0.113.2 -all`,
    reason: 'permitted sender',
  };
}

function failingSpf(domain: string): SpfResult {
  return {
    verdict: 'fail',
    returnPathDomain: domain,
    sendingIp: '203.0.113.2',
    record: null,
    reason: 'not permitted',
  };
}

function passingAlignedDkim(domain: string): DkimResult {
  return {
    verdict: 'pass',
    signatures: [
      {
        signingDomain: domain,
        selector: 'test',
        status: 'pass',
        alignedWithFrom: true,
        reason: 'signature verified',
      },
    ],
  };
}

function noDkim(): DkimResult {
  return { verdict: 'none', signatures: [] };
}

describe('evaluateDmarc', () => {
  it('returns pass when SPF is aligned + passed against a p=quarantine record', async () => {
    const parsed = await parseEmail(basicEmail('aligned.example'));
    const resolver = fakeResolver({
      '_dmarc.aligned.example': { TXT: [['v=DMARC1; p=quarantine; pct=100']] },
    });
    const result = await evaluateDmarc(parsed, passingSpf('aligned.example'), noDkim(), resolver);
    expect(result.verdict).toBe('pass');
    expect(result.policy).toBe('quarantine');
    expect(result.percentage).toBe(100);
    expect(result.spfAligned).toBe(true);
  });

  it('returns pass when DKIM passes with d= aligned even if SPF fails', async () => {
    const parsed = await parseEmail(basicEmail('dkim-only.example'));
    const resolver = fakeResolver({
      '_dmarc.dkim-only.example': { TXT: [['v=DMARC1; p=reject']] },
    });
    const result = await evaluateDmarc(
      parsed,
      failingSpf('dkim-only.example'),
      passingAlignedDkim('dkim-only.example'),
      resolver,
    );
    expect(result.verdict).toBe('pass');
    expect(result.dkimAligned).toBe(true);
    expect(result.policy).toBe('reject');
  });

  it('returns fail when neither SPF nor DKIM is aligned + passed', async () => {
    const parsed = await parseEmail(basicEmail('fail.example'));
    const resolver = fakeResolver({
      '_dmarc.fail.example': { TXT: [['v=DMARC1; p=reject']] },
    });
    const result = await evaluateDmarc(parsed, failingSpf('fail.example'), noDkim(), resolver);
    expect(result.verdict).toBe('fail');
    expect(result.policy).toBe('reject');
    expect(result.spfAligned).toBe(false);
    expect(result.dkimAligned).toBe(false);
  });

  it('returns none with a reason when the From domain has no DMARC record', async () => {
    const parsed = await parseEmail(basicEmail('no-record.example'));
    const resolver = fakeResolver({}); // no _dmarc.*
    const result = await evaluateDmarc(
      parsed,
      passingSpf('no-record.example'),
      noDkim(),
      resolver,
    );
    expect(result.verdict).toBe('none');
    expect(result.policy).toBeNull();
    expect(result.reason).toMatch(/DMARC/i);
  });

  it('returns none when the From header is missing', async () => {
    const parsed = await parseEmail(
      eml([
        'To: <soc@example.com>',
        'Subject: no from',
        'Date: Fri, 19 Apr 2026 14:00:00 +0000',
        '',
        'Body.',
        '',
      ]),
    );
    const resolver = fakeResolver({});
    const result = await evaluateDmarc(
      parsed,
      passingSpf('whatever.example'),
      noDkim(),
      resolver,
    );
    expect(result.verdict).toBe('none');
    expect(result.fromDomain).toBeNull();
  });

  it('treats relaxed alignment as aligned when Return-Path is on the same organisational domain', async () => {
    const raw = eml([
      'Return-Path: <bounces@mail.example.com>',
      'Received: from mail.mail.example.com (mail.mail.example.com [203.0.113.9])',
      '\tby mx.example.com with ESMTPS id ABC;',
      '\tFri, 19 Apr 2026 14:00:00 +0000',
      'From: User <user@example.com>',
      'To: <soc@example.com>',
      'Subject: relaxed',
      'Date: Fri, 19 Apr 2026 14:00:00 +0000',
      '',
      'Body.',
      '',
    ]);
    const parsed = await parseEmail(raw);
    const resolver = fakeResolver({
      '_dmarc.example.com': { TXT: [['v=DMARC1; p=none; adkim=r; aspf=r']] },
    });
    const result = await evaluateDmarc(
      parsed,
      passingSpf('mail.example.com'),
      noDkim(),
      resolver,
    );
    // Return-Path mail.example.com vs From example.com → relaxed-aligned
    expect(result.spfAligned).toBe(true);
    expect(result.verdict).toBe('pass');
  });
});
