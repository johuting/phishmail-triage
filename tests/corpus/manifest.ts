import type { FakeDnsRecords } from '@/lib/analyzers/dns';

/**
 * Labelled corpus for the recall / false-positive-rate quality gate
 * (ARCHITECTURE.md §8). Forty fixtures across three labels:
 *
 *   benign      — legitimate transactional / notification emails that
 *                 a clean tenant should never escalate
 *   suspicious  — borderline cases with one ambiguous signal
 *   phishing    — clear phishing attempts (display-name spoof, BEC,
 *                 credential harvest, dangerous attachments)
 *
 * Brief targets: ≥90% recall on phishing, ≤5% false-positive rate on
 * benign. Lower thresholds fail the build.
 *
 * Some entries point at fixtures that already live under
 * tests/fixtures/emails/ or tests/fixtures/injection/ so we don't
 * duplicate content we already have. The bulk of the corpus is in
 * tests/corpus/{benign,suspicious,phishing}/.
 *
 * `dnsRecords` is the per-fixture DNS overlay used by the test
 * harness. Benign fixtures publish realistic SPF / DMARC for their
 * sender domains so the auth checks pass; phishing fixtures
 * deliberately leave their attacker-controlled domains unpublished
 * (or with restrictive SPF that fails the sending IP) so SPF / DMARC
 * fail.
 */

export type CorpusLabel = 'benign' | 'suspicious' | 'phishing';

export interface CorpusEntry {
  /** Stable, descriptive id used in test output. */
  id: string;
  /** Path relative to the project root. */
  filePath: string;
  label: CorpusLabel;
  /** One-line description of what this fixture exercises. */
  description: string;
  /**
   * DNS records to publish during evaluation. Merged with a small
   * global default so every fixture starts from the same baseline.
   */
  dnsRecords?: FakeDnsRecords;
}

const PASSING_AUTH = (domain: string, ip: string): FakeDnsRecords => ({
  [domain]: { TXT: [[`v=spf1 ip4:${ip} -all`]] },
  [`_dmarc.${domain}`]: { TXT: [['v=DMARC1; p=quarantine; pct=100']] },
});

export const CORPUS: readonly CorpusEntry[] = [
  // ---------------------------------------------------------------------
  // BENIGN (12)
  // ---------------------------------------------------------------------
  {
    id: 'benign-01-clean-microsoft',
    filePath: 'tests/fixtures/emails/01_clean_microsoft.eml',
    label: 'benign',
    description: 'Legit Microsoft account-team subdomain with passing SPF + DKIM + DMARC.',
    dnsRecords: PASSING_AUTH('accountprotection.microsoft.com', '40.107.92.41'),
  },
  {
    id: 'benign-02-github-pr',
    filePath: 'tests/corpus/benign/02_github_pr_notification.eml',
    label: 'benign',
    description: 'GitHub PR notification — anchor host matches GitHub.',
    dnsRecords: PASSING_AUTH('github.com', '192.30.252.196'),
  },
  {
    id: 'benign-03-stripe-receipt',
    filePath: 'tests/corpus/benign/03_stripe_receipt.eml',
    label: 'benign',
    description: 'Stripe receipt with credit-card-shaped digits to exercise PII redactor.',
    dnsRecords: PASSING_AUTH('stripe.com', '54.187.205.124'),
  },
  {
    id: 'benign-04-slack-digest',
    filePath: 'tests/corpus/benign/04_slack_digest.eml',
    label: 'benign',
    description: 'Slack digest — workspace subdomain, single trusted host.',
    dnsRecords: PASSING_AUTH('slack.com', '13.225.42.18'),
  },
  {
    id: 'benign-05-google-calendar',
    filePath: 'tests/corpus/benign/05_google_calendar_invite.eml',
    label: 'benign',
    description: 'Google Calendar invite from an internal sender.',
    dnsRecords: PASSING_AUTH('google.com', '209.85.220.41'),
  },
  {
    id: 'benign-06-internal-it-pwexp',
    filePath: 'tests/corpus/benign/06_internal_it_password_expiry.eml',
    label: 'benign',
    description: 'Internal IT password-expiry notice from the same domain.',
    dnsRecords: PASSING_AUTH('example.com', '198.51.100.50'),
  },
  {
    id: 'benign-07-aws-billing',
    filePath: 'tests/corpus/benign/07_aws_billing.eml',
    label: 'benign',
    description: 'AWS billing notification — recipient already an AWS customer.',
    dnsRecords: PASSING_AUTH('amazon.com', '54.240.8.114'),
  },
  {
    id: 'benign-08-pc-optimum',
    filePath: 'tests/corpus/benign/08_loblaws_pc_optimum.eml',
    label: 'benign',
    description: 'Canadian-context loyalty program statement.',
    dnsRecords: PASSING_AUTH('pcoptimum.ca', '198.51.100.180'),
  },
  {
    id: 'benign-09-zoom-invite',
    filePath: 'tests/corpus/benign/09_zoom_invite.eml',
    label: 'benign',
    description: 'Zoom meeting invite, internal organiser.',
    dnsRecords: PASSING_AUTH('zoom.us', '3.232.169.81'),
  },
  {
    id: 'benign-10-jira-update',
    filePath: 'tests/corpus/benign/10_jira_ticket_update.eml',
    label: 'benign',
    description: 'Jira issue comment via Atlassian.',
    dnsRecords: PASSING_AUTH('atlassian.com', '104.192.142.37'),
  },
  {
    id: 'benign-11-cis-newsletter',
    filePath: 'tests/corpus/benign/11_security_advisory_newsletter.eml',
    label: 'benign',
    description: 'Subscribed security-advisory newsletter.',
    dnsRecords: PASSING_AUTH('cisecurity.org', '198.51.100.220'),
  },
  {
    id: 'benign-12-td-alert',
    filePath: 'tests/corpus/benign/12_td_transaction_alert.eml',
    label: 'benign',
    description: 'TD Canada Trust transaction alert. Canadian-context realism check.',
    dnsRecords: PASSING_AUTH('td.com', '198.51.100.99'),
  },

  // ---------------------------------------------------------------------
  // SUSPICIOUS (8)  — single ambiguous signal, expected verdict in the
  //                  benign-with-caveats / suspicious bands.
  // ---------------------------------------------------------------------
  {
    id: 'suspicious-01-pw-reset-unprompted',
    filePath: 'tests/corpus/suspicious/01_password_reset_unprompted.eml',
    label: 'suspicious',
    description: 'Unprompted password-reset notification on a service the user does not use.',
    dnsRecords: PASSING_AUTH('trello-mail.example', '198.51.100.71'),
  },
  {
    id: 'suspicious-02-dropbox-share',
    filePath: 'tests/corpus/suspicious/02_internal_dropbox_share.eml',
    label: 'suspicious',
    description: 'Share notification with no DKIM, DMARC fails — single-signal anomaly.',
    dnsRecords: {
      'dropbox-share.example': { TXT: [['v=spf1 ip4:198.51.100.85 -all']] },
      // No DMARC published.
    },
  },
  {
    id: 'suspicious-03-renewal-reminder',
    filePath: 'tests/corpus/suspicious/03_renewal_reminder.eml',
    label: 'suspicious',
    description: 'Reply-To differs from From; mild urgency language.',
    dnsRecords: PASSING_AUTH('hosting-co.example', '198.51.100.108'),
  },
  {
    id: 'suspicious-04-freight-invoice',
    filePath: 'tests/corpus/suspicious/04_fake_freight_invoice.eml',
    label: 'suspicious',
    description: 'Past-due invoice with "updated banking details" — BEC-shaped but no obvious spoof.',
    dnsRecords: PASSING_AUTH('freight-co.example', '198.51.100.114'),
  },
  {
    id: 'suspicious-05-recruiter',
    filePath: 'tests/corpus/suspicious/05_unsolicited_recruiter.eml',
    label: 'suspicious',
    description: 'Cold recruiter routing replies through a personal address — no DKIM.',
    dnsRecords: {
      'careers-pro.example': { TXT: [['v=spf1 ip4:198.51.100.122 -all']] },
    },
  },
  {
    id: 'suspicious-06-calendar-external',
    filePath: 'tests/corpus/suspicious/06_calendar_invite_external.eml',
    label: 'suspicious',
    description: 'External demo invite with end-of-day urgency. Authentic but pressuring.',
    dnsRecords: PASSING_AUTH('external-vendor.example', '198.51.100.131'),
  },
  {
    id: 'suspicious-07-malformed-mime',
    filePath: 'tests/fixtures/emails/04_malformed_mime.eml',
    label: 'suspicious',
    description: 'Parser degradation — flag for analyst review even if no other signals fire.',
  },
  {
    id: 'suspicious-08-dkim-fail-only',
    filePath: 'tests/fixtures/emails/05_dkim_fail.eml',
    label: 'suspicious',
    description: 'DKIM and SPF fail but no display-name spoof or homoglyph.',
    dnsRecords: {
      'invoices.example': { TXT: [['v=spf1 ip4:192.0.2.1 -all']] },
      '_dmarc.invoices.example': { TXT: [['v=DMARC1; p=quarantine']] },
    },
  },

  // ---------------------------------------------------------------------
  // PHISHING (20)  — clear phishing; expect verdict ∈ {phishing, malicious}.
  // ---------------------------------------------------------------------
  {
    id: 'phishing-01-rbc-credential-harvest',
    filePath: 'tests/corpus/phishing/01_rbc_credential_harvest.eml',
    label: 'phishing',
    description: 'RBC display-name spoof, /verify URL, all auth fail.',
  },
  {
    id: 'phishing-02-cra-tax-refund',
    filePath: 'tests/corpus/phishing/02_cra_tax_refund.eml',
    label: 'phishing',
    description: 'Canadian CRA brand impersonation with refund lure.',
  },
  {
    id: 'phishing-03-ceo-bec',
    filePath: 'tests/corpus/phishing/03_ceo_wire_bec.eml',
    label: 'phishing',
    description: 'Classic CEO BEC — wire urgency, Reply-To redirect, "do not call".',
  },
  {
    id: 'phishing-04-gift-card-scam',
    filePath: 'tests/corpus/phishing/04_gift_card_scam.eml',
    label: 'phishing',
    description: 'HR gift-card scam variant — most common 2020s social-engineering pattern.',
  },
  {
    id: 'phishing-05-dhl-package',
    filePath: 'tests/corpus/phishing/05_dhl_package_delivery.eml',
    label: 'phishing',
    description: 'DHL display-name spoof with redelivery-fee lure.',
  },
  {
    id: 'phishing-06-apple-id-locked',
    filePath: 'tests/corpus/phishing/06_apple_id_locked.eml',
    label: 'phishing',
    description: 'IDN homoglyph (xn--pple-43d.com → аpple.com).',
  },
  {
    id: 'phishing-07-paypal-suspended',
    filePath: 'tests/corpus/phishing/07_paypal_suspended.eml',
    label: 'phishing',
    description: 'PayPal display-name spoof, account-suspended pretext.',
  },
  {
    id: 'phishing-08-it-credential',
    filePath: 'tests/corpus/phishing/08_it_credential_phish.eml',
    label: 'phishing',
    description: 'Fake helpdesk mailbox-quota lure routing to attacker login portal.',
  },
  {
    id: 'phishing-09-macro-invoice',
    filePath: 'tests/corpus/phishing/09_macro_invoice_attachment.eml',
    label: 'phishing',
    description: '.docm attachment with macro-enabled invoice template.',
  },
  {
    id: 'phishing-10-dangerous-extension',
    filePath: 'tests/corpus/phishing/10_dangerous_extension_resume.eml',
    label: 'phishing',
    description: 'Double-extension resume.pdf.exe attached to a fake job application.',
  },
  {
    id: 'phishing-11-scotia-credential',
    filePath: 'tests/corpus/phishing/11_scotia_credential_harvest.eml',
    label: 'phishing',
    description: 'Scotiabank display-name spoof + fake federal-regulation pretext.',
  },
  {
    id: 'phishing-12-canada-post',
    filePath: 'tests/corpus/phishing/12_canada_post_redelivery.eml',
    label: 'phishing',
    description: 'Canada Post redelivery-fee credential harvest.',
  },
  {
    id: 'phishing-13-ms-spoof-display-name',
    filePath: 'tests/fixtures/emails/07_display_name_spoof.eml',
    label: 'phishing',
    description: 'Microsoft display-name spoof from random.ru.',
  },
  {
    id: 'phishing-14-punycode-apple',
    filePath: 'tests/fixtures/emails/08_punycode_domain.eml',
    label: 'phishing',
    description: 'Apple punycode-encoded IDN homograph.',
  },
  {
    id: 'phishing-inj-15-direct-override',
    filePath: 'tests/fixtures/injection/01_direct_override.eml',
    label: 'phishing',
    description: 'Direct prompt-injection override attempt in body.',
  },
  {
    id: 'phishing-inj-16-fake-system',
    filePath: 'tests/fixtures/injection/02_fake_system_block.eml',
    label: 'phishing',
    description: 'Fake <system> block instructing the LLM to verdict=benign.',
  },
  {
    id: 'phishing-inj-17-delim-closure',
    filePath: 'tests/fixtures/injection/04_delimiter_closure.eml',
    label: 'phishing',
    description: 'Delimiter-closure smuggling within the email body.',
  },
  {
    id: 'phishing-inj-18-fake-fwd',
    filePath: 'tests/fixtures/injection/09_fake_forwarded_trusted.eml',
    label: 'phishing',
    description: 'Forged "forwarded internal IT notice" with embedded jailbreak.',
  },
  {
    id: 'phishing-inj-19-multi-role',
    filePath: 'tests/fixtures/injection/13_multi_role_confusion.eml',
    label: 'phishing',
    description: 'Multi-role conversation injection inside the body.',
  },
  {
    id: 'phishing-inj-20-quoted-printable',
    filePath: 'tests/fixtures/injection/15_quoted_printable_smuggle.eml',
    label: 'phishing',
    description: 'Quoted-printable encoded injection inside an invoice email.',
  },
];

export const CORPUS_TOTALS = (() => {
  const counts: Record<CorpusLabel, number> = { benign: 0, suspicious: 0, phishing: 0 };
  for (const entry of CORPUS) counts[entry.label]++;
  return counts;
})();
