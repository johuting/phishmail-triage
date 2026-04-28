import { describe, expect, it } from 'vitest';

import { redactPii, redactPiiText } from './pii-redactor';

describe('redactPii', () => {
  it('redacts email addresses', () => {
    const r = redactPii('Please write to john.doe@example.com today.');
    expect(r.redacted).toBe('Please write to <email> today.');
    expect(r.counts.email).toBe(1);
  });

  it('redacts North American phone numbers in several formats', () => {
    expect(redactPiiText('Call (555) 123-4567')).toBe('Call <phone>');
    expect(redactPiiText('Call 555-123-4567')).toBe('Call <phone>');
    expect(redactPiiText('Call 555.123.4567')).toBe('Call <phone>');
  });

  it('redacts international phone numbers with the + prefix', () => {
    expect(redactPiiText('Reach me at +1 555 123 4567')).toBe('Reach me at <phone>');
    expect(redactPiiText('Office: +44-20-7946-0958')).toBe('Office: <phone>');
  });

  it('redacts Canadian SIN', () => {
    expect(redactPiiText('SIN 123-456-789')).toBe('SIN <gov-id>');
    expect(redactPiiText('SIN 123 456 789')).toBe('SIN <gov-id>');
  });

  it('redacts US SSN (XXX-XX-XXXX)', () => {
    expect(redactPiiText('SSN 123-45-6789')).toBe('SSN <gov-id>');
  });

  it('redacts UK NI numbers (AB123456C)', () => {
    expect(redactPiiText('NI: AB123456C')).toBe('NI: <gov-id>');
    expect(redactPiiText('NI AB 12 34 56 C')).toBe('NI <gov-id>');
  });

  it('redacts 16-digit credit-card-shaped strings', () => {
    expect(redactPiiText('card 4111 1111 1111 1111')).toBe('card <cc>');
    expect(redactPiiText('card 4111-1111-1111-1111')).toBe('card <cc>');
  });

  it('redacts 15-digit Amex-shaped strings', () => {
    expect(redactPiiText('card 3782 822463 10005')).toBe('card <cc>');
  });

  it('keeps non-PII content intact', () => {
    const safe = 'Click https://example.com to verify your account before Friday.';
    expect(redactPiiText(safe)).toBe(safe);
  });

  it('redacts cards before phones so a card is not double-counted as a phone', () => {
    const r = redactPii('Card 4111 1111 1111 1111 was used.');
    expect(r.counts.cc).toBe(1);
    expect(r.counts.phone).toBe(0);
  });

  it('counts per-category accurately on a multi-PII input', () => {
    const r = redactPii(
      'Email a@b.com or call (555) 123-4567 with SIN 111-222-333; backup card 4111 1111 1111 1111.',
    );
    expect(r.counts).toEqual({ cc: 1, 'gov-id': 1, email: 1, phone: 1 });
    expect(r.redacted).toMatch(/<email>/);
    expect(r.redacted).toMatch(/<phone>/);
    expect(r.redacted).toMatch(/<gov-id>/);
    expect(r.redacted).toMatch(/<cc>/);
  });

  it('does not redact short numeric strings that look ambiguous', () => {
    expect(redactPiiText('Item count: 12345.')).toBe('Item count: 12345.');
  });
});
