import type { AttachmentFeatureRow, UrlFeatureRow } from './featureVector';
import type { LlmAssessment } from './claude';
import type { Address, AuthResult } from '@/lib/types/email';

/**
 * Deterministic risk-score implementation from ARCHITECTURE.md §6.9.
 *
 * Key design rule, load-bearing: the LLM contribution is capped at 20
 * and the `phishing` threshold sits at 75. An LLM alone — even a
 * prompt-injected one returning verdict=phishing at confidence 1.0 —
 * can only push the score from 0 to 20, which stays in the
 * `suspicious` band. Escalating to `phishing` requires corroborating
 * deterministic evidence.
 *
 * Every contribution is recorded in the returned breakdown so the
 * report layer can render an auditable "why" panel.
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type ScoredVerdict = 'benign' | 'benign-with-caveats' | 'suspicious' | 'phishing';

export type ScoringCategory = 'auth' | 'headers' | 'urls' | 'attachments' | 'llm';

export interface ScoreContribution {
  category: ScoringCategory;
  feature: string;
  points: number;
  /** Short human-readable reason, rendered directly in the report. */
  detail: string;
}

export interface ScoreBreakdown {
  contributions: ScoreContribution[];
  /** Raw points per category, before per-category caps. */
  raw: Record<ScoringCategory, number>;
  /** Points per category after caps. */
  capped: Record<ScoringCategory, number>;
  /** Grand total, capped at 100. */
  total: number;
  verdict: ScoredVerdict;
}

export interface ScoringInputs {
  auth: AuthResult;
  from: Address | null;
  replyTo: readonly Address[];
  urls: readonly UrlFeatureRow[];
  attachments: readonly AttachmentFeatureRow[];
  llm: LlmAssessment;
}

// ---------------------------------------------------------------------------
// Caps from §6.9
// ---------------------------------------------------------------------------

export const CATEGORY_CAPS: Record<ScoringCategory, number> = {
  auth: 25,
  headers: 15,
  urls: 30,
  attachments: 25,
  llm: 20,
};

// VirusTotal detection ratio threshold: ≥ this many malicious engines
// bumps the attachment into the highest-severity band.
const VT_DETECTION_MALICIOUS_THRESHOLD = 5;

// Domain-age cutoff below which a domain is considered freshly-registered.
const DOMAIN_AGE_SUSPICIOUS_DAYS = 30;

// Verdict thresholds (§6.9).
const PHISHING_THRESHOLD = 75;
const SUSPICIOUS_THRESHOLD = 40;
const BENIGN_CAVEAT_THRESHOLD = 15;

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export function scoreTriage(inputs: ScoringInputs): ScoreBreakdown {
  const contributions: ScoreContribution[] = [];

  contributions.push(...scoreAuth(inputs.auth));
  contributions.push(...scoreHeaders(inputs.from, inputs.replyTo, inputs.auth));
  contributions.push(...scoreUrls(inputs.urls));
  contributions.push(...scoreAttachments(inputs.attachments));
  contributions.push(...scoreLlm(inputs.llm));

  const raw: Record<ScoringCategory, number> = {
    auth: 0,
    headers: 0,
    urls: 0,
    attachments: 0,
    llm: 0,
  };
  for (const c of contributions) raw[c.category] += c.points;

  const capped: Record<ScoringCategory, number> = {
    auth: Math.min(raw.auth, CATEGORY_CAPS.auth),
    headers: Math.min(raw.headers, CATEGORY_CAPS.headers),
    urls: Math.min(raw.urls, CATEGORY_CAPS.urls),
    attachments: Math.min(raw.attachments, CATEGORY_CAPS.attachments),
    llm: Math.min(raw.llm, CATEGORY_CAPS.llm),
  };

  const total = Math.min(
    100,
    capped.auth + capped.headers + capped.urls + capped.attachments + capped.llm,
  );

  return { contributions, raw, capped, total, verdict: bucket(total) };
}

export function bucket(total: number): ScoredVerdict {
  if (total >= PHISHING_THRESHOLD) return 'phishing';
  if (total >= SUSPICIOUS_THRESHOLD) return 'suspicious';
  if (total >= BENIGN_CAVEAT_THRESHOLD) return 'benign-with-caveats';
  return 'benign';
}

// ---------------------------------------------------------------------------
// Category scorers
// ---------------------------------------------------------------------------

function scoreAuth(auth: AuthResult): ScoreContribution[] {
  const out: ScoreContribution[] = [];
  if (auth.spf.verdict === 'fail') {
    out.push({ category: 'auth', feature: 'spf_fail', points: 10, detail: 'SPF verdict=fail.' });
  }
  if (auth.dkim.verdict === 'fail' || auth.dkim.verdict === 'none') {
    out.push({
      category: 'auth',
      feature: 'dkim_fail_or_none',
      points: 10,
      detail: `DKIM verdict=${auth.dkim.verdict}.`,
    });
  }
  if (auth.dmarc.verdict === 'fail') {
    out.push({
      category: 'auth',
      feature: 'dmarc_fail',
      points: 15,
      detail: 'DMARC alignment failed.',
    });
  }
  return out;
}

function scoreHeaders(
  from: Address | null,
  replyTo: readonly Address[],
  auth: AuthResult,
): ScoreContribution[] {
  const out: ScoreContribution[] = [];
  if (auth.displayNameSpoof.spoofed) {
    out.push({
      category: 'headers',
      feature: 'display_name_spoof',
      points: 10,
      detail: `Display-name claims ${auth.displayNameSpoof.matchedBrand}; actual domain is ${auth.displayNameSpoof.actualDomain}.`,
    });
  }
  if (auth.homoglyph.suspicious) {
    out.push({
      category: 'headers',
      feature: 'homoglyph',
      points: 10,
      detail: `From domain contains non-ASCII codepoint(s) after decoding.`,
    });
  }
  if (from && replyTo.length > 0) {
    const fromDomain = from.domain;
    const replyDomain = replyTo[0]?.domain;
    if (fromDomain && replyDomain && fromDomain !== replyDomain) {
      out.push({
        category: 'headers',
        feature: 'reply_to_domain_mismatch',
        points: 5,
        detail: `Reply-To domain (${replyDomain}) differs from From domain (${fromDomain}).`,
      });
    }
  }
  return out;
}

function scoreUrls(urls: readonly UrlFeatureRow[]): ScoreContribution[] {
  const out: ScoreContribution[] = [];
  if (urls.length === 0) return out;

  const anyReputationMalicious = urls.some((u) => reputationIsMalicious(u));
  const anyYoungDomain = urls.some(
    (u) =>
      u.domainAge?.days !== null &&
      u.domainAge?.days !== undefined &&
      u.domainAge.days < DOMAIN_AGE_SUSPICIOUS_DAYS,
  );
  const anyLabelMismatch = urls.some((u) => u.labelMismatch);
  const anyCredHarvest = urls.some((u) => u.features.credentialHarvestKeywordsInPath.length > 0);
  const anyBrandSubdomain = urls.some((u) => u.features.brandImpersonation.detected);

  if (anyReputationMalicious) {
    out.push({
      category: 'urls',
      feature: 'url_reputation_malicious',
      points: 25,
      detail: 'At least one URL is flagged as malicious by an integrated reputation source.',
    });
  }
  if (anyYoungDomain) {
    out.push({
      category: 'urls',
      feature: 'domain_age_lt_30_days',
      points: 10,
      detail: `At least one URL is hosted on a domain registered within the last ${DOMAIN_AGE_SUSPICIOUS_DAYS} days.`,
    });
  }
  if (anyLabelMismatch) {
    out.push({
      category: 'urls',
      feature: 'link_label_mismatch',
      points: 10,
      detail: 'An anchor label shows a host that differs from the href target.',
    });
  }
  if (anyCredHarvest) {
    out.push({
      category: 'urls',
      feature: 'credential_harvest_path',
      points: 5,
      detail: 'A URL path contains credential-harvest tokens (login, verify, account, ...).',
    });
  }
  if (anyBrandSubdomain) {
    out.push({
      category: 'urls',
      feature: 'brand_impersonation_in_subdomain',
      points: 10,
      detail: 'A URL host contains a brand domain as a subdomain label of an unrelated org domain.',
    });
  }
  return out;
}

function reputationIsMalicious(u: UrlFeatureRow): boolean {
  const vt = u.reputation.virustotal;
  if (vt && !vt.disabled && !vt.rateLimited && vt.malicious >= 1) return true;
  const uh = u.reputation.urlhaus;
  if (uh && uh.queryStatus === 'ok' && uh.threat) return true;
  if (u.reputation.openphishHit || u.reputation.phishtankHit) return true;
  return false;
}

function scoreAttachments(attachments: readonly AttachmentFeatureRow[]): ScoreContribution[] {
  const out: ScoreContribution[] = [];
  if (attachments.length === 0) return out;

  const anyDangerous = attachments.some((a) => a.dangerousType);
  const anyMacro = attachments.some((a) => a.macroRisk);
  const maxVtDetections = Math.max(
    0,
    ...attachments.map((a) =>
      a.virustotal && !a.virustotal.disabled ? a.virustotal.malicious : 0,
    ),
  );

  if (anyDangerous) {
    out.push({
      category: 'attachments',
      feature: 'dangerous_type',
      points: 15,
      detail: 'An attachment has an extension known to execute on open.',
    });
  }
  if (maxVtDetections >= VT_DETECTION_MALICIOUS_THRESHOLD) {
    out.push({
      category: 'attachments',
      feature: 'vt_detection_ratio_ge_5',
      points: 25,
      detail: `VirusTotal flags at least one attachment as malicious by ${maxVtDetections} engines.`,
    });
  }
  if (anyMacro) {
    out.push({
      category: 'attachments',
      feature: 'macro_risk',
      points: 10,
      detail: 'An Office attachment is macro-enabled (.docm/.xlsm/.pptm or legacy OLE).',
    });
  }
  return out;
}

function scoreLlm(llm: LlmAssessment): ScoreContribution[] {
  if (llm.llmFailure) return [];
  if (llm.verdict === 'phishing' && llm.confidence > 0.8) {
    return [
      {
        category: 'llm',
        feature: 'llm_high_confidence_phishing',
        points: 20,
        detail: `LLM: phishing at confidence ${llm.confidence.toFixed(2)}.`,
      },
    ];
  }
  if (llm.verdict === 'phishing') {
    return [
      {
        category: 'llm',
        feature: 'llm_phishing',
        points: 12,
        detail: `LLM: phishing at confidence ${llm.confidence.toFixed(2)}.`,
      },
    ];
  }
  if (llm.verdict === 'suspicious') {
    return [
      {
        category: 'llm',
        feature: 'llm_suspicious',
        points: 6,
        detail: `LLM: suspicious at confidence ${llm.confidence.toFixed(2)}.`,
      },
    ];
  }
  // Malicious from the LLM treated the same as phishing for scoring, capped
  // at the same 20. The 'malicious' verdict at the report layer is reserved
  // for cases with extremely strong deterministic evidence (e.g. high VT
  // detection).
  if (llm.verdict === 'malicious') {
    return [
      {
        category: 'llm',
        feature: 'llm_malicious',
        points: 20,
        detail: `LLM: malicious at confidence ${llm.confidence.toFixed(2)}.`,
      },
    ];
  }
  return [];
}
