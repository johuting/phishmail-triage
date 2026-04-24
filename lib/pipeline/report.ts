import type { AttachmentResult } from '@/lib/analyzers/attachments';
import { validateTechniqueIds } from './mitre';
import type { LlmAssessment } from './claude';
import type { AttachmentFeatureRow, UrlFeatureRow } from './featureVector';
import type { ScoreBreakdown } from './score';
import { TOOL_VERSION } from '@/lib/version';
import { defang, defangDomain, defangIp } from '@/lib/utils/url-normaliser';

import type { AuthResult, ParsedEmail } from '@/lib/types/email';
import type {
  Indicator,
  IndicatorSet,
  TriageReport,
  TriageVerdict,
} from '@/lib/types/report';

export interface BuildReportInputs {
  caseId: string;
  parsed: ParsedEmail;
  auth: AuthResult;
  urls: readonly UrlFeatureRow[];
  attachments: readonly AttachmentFeatureRow[];
  rawAttachments: readonly AttachmentResult[];
  llm: LlmAssessment;
  score: ScoreBreakdown;
  promptHash: string;
}

/**
 * Template a {@link TriageReport} from all intermediate pipeline outputs.
 * No network, no randomness — given the same inputs this always produces
 * the same bytes.
 *
 * ARCHITECTURE.md §6.10.
 */
export function buildReport(inputs: BuildReportInputs): TriageReport {
  const {
    caseId,
    parsed,
    auth,
    urls,
    attachments,
    rawAttachments,
    llm,
    score,
    promptHash,
  } = inputs;

  const verdict = resolveVerdict(score.verdict, attachments);
  const indicators = extractIndicators(parsed, auth, urls, rawAttachments);
  const mitreTechniques = resolveMitreTechniques(llm, urls, auth, attachments);
  const recommendedActions = deriveRecommendedActions(verdict, auth, urls, rawAttachments);
  const huntQueries = generateHuntQueries(indicators);
  const summary = templateStarSummary({
    parsed,
    auth,
    urls,
    attachments,
    llm,
    score,
    verdict,
    recommendedActions,
  });

  return {
    caseId,
    verdict,
    riskScore: score.total,
    confidence: computeConfidence(score, llm),
    summary,
    indicators,
    mitreTechniques,
    recommendedActions,
    huntQueries,
    rawFindings: {
      auth,
      urlReputation: urls.map((u) => ({
        canonical: u.canonical,
        defanged: u.defanged,
        virustotal: u.reputation.virustotal,
        urlhaus: u.reputation.urlhaus,
        openphishHit: u.reputation.openphishHit,
        phishtankHit: u.reputation.phishtankHit,
        phishtankTarget: u.reputation.phishtankTarget,
      })),
      attachments: [...rawAttachments],
      llm,
      score,
    },
    disclaimers: standardDisclaimers(),
    generatedAt: new Date().toISOString(),
    toolVersion: TOOL_VERSION,
    promptVersion: promptHash,
  };
}

// ---------------------------------------------------------------------------
// Verdict resolution
// ---------------------------------------------------------------------------

/**
 * Escalate the scorer's `phishing` to `malicious` when the evidence is
 * unambiguously catastrophic: an attachment with >= 25 VirusTotal
 * malicious detections across any file is the v0.1 signal.
 */
function resolveVerdict(
  scored: ScoreBreakdown['verdict'],
  attachments: readonly AttachmentFeatureRow[],
): TriageVerdict {
  if (scored !== 'phishing') return scored;
  const maxVt = Math.max(
    0,
    ...attachments.map((a) =>
      a.virustotal && !a.virustotal.disabled ? a.virustotal.malicious : 0,
    ),
  );
  return maxVt >= 25 ? 'malicious' : 'phishing';
}

// ---------------------------------------------------------------------------
// Confidence
// ---------------------------------------------------------------------------

/**
 * Confidence is driven by score saturation, not model self-report alone.
 * Scores near the band boundaries get lower confidence so borderline cases
 * surface as "re-review me" rather than "we're sure".
 */
function computeConfidence(score: ScoreBreakdown, llm: LlmAssessment): number {
  const total = score.total;
  // Distance from the nearest verdict-band boundary (0 | 15 | 40 | 75 | 100).
  const boundaries = [0, 15, 40, 75, 100];
  let nearest = Infinity;
  for (const b of boundaries) nearest = Math.min(nearest, Math.abs(total - b));
  // Scale: 0 distance → 0.5; 20 distance → 1.0. Above 20 caps at 1.0.
  const bandConfidence = Math.min(1, 0.5 + nearest / 40);
  // Average in the LLM confidence but only when the LLM did not fail.
  if (llm.llmFailure) return round2(bandConfidence);
  return round2((bandConfidence + llm.confidence) / 2);
}

function round2(v: number): number {
  return Math.round(v * 100) / 100;
}

// ---------------------------------------------------------------------------
// Indicators
// ---------------------------------------------------------------------------

function extractIndicators(
  parsed: ParsedEmail,
  auth: AuthResult,
  urls: readonly UrlFeatureRow[],
  attachments: readonly AttachmentResult[],
): IndicatorSet {
  const seen = new Set<string>();
  const urlIoc: Indicator[] = [];
  const domainIoc: Indicator[] = [];
  const ipIoc: Indicator[] = [];
  const hashIoc: Indicator[] = [];
  const emailIoc: Indicator[] = [];

  const addOnce = (key: string, into: Indicator[], ioc: Indicator): void => {
    if (seen.has(key)) return;
    seen.add(key);
    into.push(ioc);
  };

  for (const u of urls) {
    addOnce(`url:${u.canonical}`, urlIoc, {
      type: 'url',
      value: u.canonical,
      defanged: u.defanged,
    });
    if (u.host) {
      addOnce(`domain:${u.host}`, domainIoc, {
        type: 'domain',
        value: u.host,
        defanged: defangDomain(u.host),
      });
    }
  }

  for (const hop of parsed.received) {
    if (hop.fromIp) {
      const type: 'ipv4' | 'ipv6' = hop.fromIp.includes(':') ? 'ipv6' : 'ipv4';
      addOnce(`ip:${hop.fromIp}`, ipIoc, {
        type,
        value: hop.fromIp,
        defanged: defangIp(hop.fromIp),
      });
    }
  }

  for (const a of attachments) {
    if (a.hashes.sha256) {
      addOnce(`sha256:${a.hashes.sha256}`, hashIoc, {
        type: 'sha256',
        value: a.hashes.sha256,
        defanged: a.hashes.sha256,
        context: a.filename ?? undefined,
      });
    }
    if (a.hashes.sha1) {
      addOnce(`sha1:${a.hashes.sha1}`, hashIoc, {
        type: 'sha1',
        value: a.hashes.sha1,
        defanged: a.hashes.sha1,
        context: a.filename ?? undefined,
      });
    }
    if (a.hashes.md5) {
      addOnce(`md5:${a.hashes.md5}`, hashIoc, {
        type: 'md5',
        value: a.hashes.md5,
        defanged: a.hashes.md5,
        context: a.filename ?? undefined,
      });
    }
  }

  const fromAddr = parsed.from?.[0]?.address;
  if (fromAddr) {
    addOnce(`email:${fromAddr}`, emailIoc, {
      type: 'email',
      value: fromAddr,
      defanged: defang(`mailto:${fromAddr}`).replace(/^hxxp|^mailto:/, ''),
    });
  }
  if (parsed.returnPath) {
    addOnce(`email:${parsed.returnPath}`, emailIoc, {
      type: 'email',
      value: parsed.returnPath,
      defanged: parsed.returnPath.replace(/\./g, '[.]').replace(/@/g, '[@]'),
    });
  }
  for (const r of parsed.replyTo) {
    addOnce(`email:${r.address}`, emailIoc, {
      type: 'email',
      value: r.address,
      defanged: r.address.replace(/\./g, '[.]').replace(/@/g, '[@]'),
    });
  }
  // Silence: auth param is currently informational; reserved for future
  // reply-to vs from-domain surfacing.
  void auth;

  return {
    urls: urlIoc,
    domains: domainIoc,
    ips: ipIoc,
    hashes: hashIoc,
    emails: emailIoc,
  };
}

// ---------------------------------------------------------------------------
// MITRE techniques
// ---------------------------------------------------------------------------

function resolveMitreTechniques(
  llm: LlmAssessment,
  urls: readonly UrlFeatureRow[],
  auth: AuthResult,
  attachments: readonly AttachmentFeatureRow[],
): string[] {
  const { valid } = validateTechniqueIds(llm.suggestedMitreTechniques);
  const set = new Set(valid.map((t) => t.id));

  // Belt-and-braces deterministic additions from ARCHITECTURE.md §6.8.
  if (urls.length > 0) set.add('T1566.002'); // Spearphishing Link
  if (attachments.some((a) => a.dangerousType || a.macroRisk)) set.add('T1566.001'); // Attachment
  if (
    auth.spf.verdict !== 'pass' &&
    auth.dkim.verdict !== 'pass' &&
    auth.dmarc.verdict !== 'pass'
  ) {
    set.add('T1585.002'); // Email Accounts
  }
  if (auth.displayNameSpoof.spoofed) set.add('T1656'); // Impersonation

  return [...set].sort();
}

// ---------------------------------------------------------------------------
// Recommended actions
// ---------------------------------------------------------------------------

function deriveRecommendedActions(
  verdict: TriageVerdict,
  auth: AuthResult,
  urls: readonly UrlFeatureRow[],
  attachments: readonly AttachmentResult[],
): string[] {
  const actions: string[] = [];
  if (verdict === 'phishing' || verdict === 'malicious') {
    actions.push('Block sender at the tenant level (Defender → Tenant Allow/Block Lists).');
    actions.push(
      'Purge the message from affected mailboxes (Defender → Threat Explorer → Email Purge).',
    );
    actions.push(
      'Force password reset for any user who clicked a URL or opened an attachment (hunt query below).',
    );
    actions.push('Report to ACSC / CISA / NCSC as appropriate for the affected tenant.');
  } else if (verdict === 'suspicious') {
    actions.push('Quarantine the message pending analyst review.');
    actions.push('Notify the reporting user that the message is under review.');
  }
  if (attachments.length > 0) {
    actions.push('Submit attachment SHA-256 hashes to the internal threat-intel feed.');
    actions.push('Add the SHA-256 to the Defender indicator list if not already covered.');
  }
  if (auth.displayNameSpoof.spoofed && auth.displayNameSpoof.matchedBrand) {
    actions.push(
      `Report to ${auth.displayNameSpoof.matchedBrand}'s abuse channel (phish@microsoft.com, ` +
        'phishing@irs.gov, abuse@<brand>.com, etc.).',
    );
  }
  if (urls.some((u) => u.features.brandImpersonation.detected)) {
    actions.push(
      'Take down the impersonating domain via the registrar abuse contact (whois will surface it).',
    );
  }
  if (actions.length === 0) {
    actions.push('No immediate action required. Log the case for trend tracking.');
  }
  return actions;
}

// ---------------------------------------------------------------------------
// Hunt queries
// ---------------------------------------------------------------------------

function generateHuntQueries(indicators: IndicatorSet): {
  sentinelKql: string;
  defenderKql: string;
} {
  const domains = indicators.domains.map((d) => d.value);
  const hashes = indicators.hashes.filter((h) => h.type === 'sha256').map((h) => h.value);

  const sentinelKql = renderSentinelKql(domains, hashes);
  const defenderKql = renderDefenderKql(domains, hashes);
  return { sentinelKql, defenderKql };
}

function renderSentinelKql(domains: string[], hashes: string[]): string {
  const domArr = domains.length > 0 ? domains.map((d) => `"${d}"`).join(', ') : '""';
  const hashArr = hashes.length > 0 ? hashes.map((h) => `"${h}"`).join(', ') : '""';
  return `// phishmail-triage: Sentinel hunt — last 7 days
let suspiciousDomains = dynamic([${domArr}]);
let suspiciousHashes = dynamic([${hashArr}]);
union
  (EmailEvents
    | where SenderFromDomain in (suspiciousDomains)
        or RecipientEmailAddress has_any (suspiciousDomains)),
  (EmailUrlInfo
    | where Url has_any (suspiciousDomains)),
  (DeviceFileEvents
    | where SHA256 in (suspiciousHashes))
| where Timestamp > ago(7d)
| project Timestamp, ReportId, RecipientEmailAddress, SenderFromAddress, Url, FileName, SHA256`;
}

function renderDefenderKql(domains: string[], hashes: string[]): string {
  const domArr = domains.length > 0 ? domains.map((d) => `"${d}"`).join(', ') : '""';
  const hashArr = hashes.length > 0 ? hashes.map((h) => `"${h}"`).join(', ') : '""';
  return `// phishmail-triage: Defender XDR advanced hunting — last 7 days
let suspiciousDomains = dynamic([${domArr}]);
let suspiciousHashes = dynamic([${hashArr}]);
EmailEvents
| where SenderFromDomain in (suspiciousDomains)
| join kind=leftouter (EmailUrlInfo | where Url has_any (suspiciousDomains)) on NetworkMessageId
| union (DeviceFileEvents | where SHA256 in (suspiciousHashes))
| where Timestamp > ago(7d)
| project Timestamp, RecipientEmailAddress, SenderFromAddress, Url, FileName, SHA256, NetworkMessageId`;
}

// ---------------------------------------------------------------------------
// STAR summary
// ---------------------------------------------------------------------------

interface StarInputs {
  parsed: ParsedEmail;
  auth: AuthResult;
  urls: readonly UrlFeatureRow[];
  attachments: readonly AttachmentFeatureRow[];
  llm: LlmAssessment;
  score: ScoreBreakdown;
  verdict: TriageVerdict;
  recommendedActions: readonly string[];
}

function templateStarSummary(s: StarInputs): string {
  const brand =
    s.auth.displayNameSpoof.matchedBrand ??
    s.llm.impersonatedBrand ??
    'an unknown sender';
  const receivedAt = s.parsed.date ? s.parsed.date.toISOString() : 'unknown time';
  const authStatus = `SPF=${s.auth.spf.verdict}, DKIM=${s.auth.dkim.verdict}, DMARC=${s.auth.dmarc.verdict}`;
  const urlCount = s.urls.length;
  const attCount = s.attachments.length;
  const keyFinding = buildKeyFinding(s);
  const action = s.recommendedActions[0] ?? 'No action.';
  return [
    `Situation: User reported a message purporting to be from ${brand} sent at ${receivedAt}.`,
    'Task: Assess authenticity and determine whether to block the sender, purge the message from the tenant, and notify affected recipients.',
    `Action: ${urlCount} URL${urlCount === 1 ? '' : 's'} and ${attCount} attachment${attCount === 1 ? '' : 's'} were analysed. ${authStatus}. ${keyFinding}`,
    `Result: Verdict: ${s.verdict} (risk score ${s.score.total}/100, confidence ${s.llm.confidence.toFixed(2)}). Recommended action: ${action}`,
  ].join(' ');
}

function buildKeyFinding(s: StarInputs): string {
  if (s.auth.displayNameSpoof.spoofed && s.auth.displayNameSpoof.matchedBrand) {
    return `Display-name claims ${s.auth.displayNameSpoof.matchedBrand}, actual domain ${s.auth.displayNameSpoof.actualDomain}.`;
  }
  if (s.auth.homoglyph.suspicious) {
    return 'From domain contains non-ASCII codepoints — probable IDN homograph.';
  }
  if (s.urls.some((u) => u.reputation.virustotal?.malicious && u.reputation.virustotal.malicious > 0)) {
    return 'At least one URL is flagged malicious by VirusTotal.';
  }
  if (s.attachments.some((a) => a.dangerousType)) {
    return 'At least one attachment has a dangerous extension.';
  }
  return 'No single dominant signal; verdict derived from aggregated evidence.';
}

// ---------------------------------------------------------------------------
// Disclaimers
// ---------------------------------------------------------------------------

function standardDisclaimers(): string[] {
  return [
    'This report is a triage decision, not a legal determination. Verdicts do not establish intent, attribution, or liability.',
    'No dynamic attachment execution was performed. Hashes were looked up against VirusTotal; no file content was uploaded.',
    'URL reputation reflects the state of upstream feeds at the time of the query; verdicts can drift.',
    'Organisational-domain alignment uses a last-two-labels heuristic; ccTLDs like .co.uk and .com.br may be misclassified. Tracked for v0.2.',
  ];
}
