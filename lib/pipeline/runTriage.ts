import { randomUUID } from 'node:crypto';

import {
  analyseAttachment,
  enrichWithVirusTotal,
  type AttachmentResult,
} from '@/lib/analyzers/attachments';
import {
  detectDisplayNameSpoof,
  detectHomoglyph,
  evaluateDmarc,
  evaluateSpf,
  verifyDkim,
} from '@/lib/analyzers/auth';
import type { DnsResolveFn } from '@/lib/analyzers/dns';
import { computeUrlFeatures, resolveDomainAge, type WhoisLookupFn } from '@/lib/analyzers/url-features';
import { extractUrls } from '@/lib/analyzers/urls';
import { parseEmail } from '@/lib/parsers/parseEmail';
import type { OpenPhishFeed } from '@/lib/reputation/openphish';
import type { PhishTankFeed } from '@/lib/reputation/phishtank';
import type { UrlhausClient } from '@/lib/reputation/urlhaus';
import type { VirusTotalClient } from '@/lib/reputation/virustotal';

import type { AnthropicLike } from './claude';
import { runLlmTriage } from './claude';
import { buildFeatureVector, type AttachmentFeatureRow, type UrlFeatureRow } from './featureVector';
import { getTriagePrompt } from './promptVersion';
import { buildReport } from './report';
import { scoreTriage } from './score';

import type { AuthResult } from '@/lib/types/email';
import type { TriageReport } from '@/lib/types/report';

/**
 * End-to-end pipeline: .eml in, TriageReport out.
 *
 *   parse → auth (spf/dkim/dmarc/displayname/homoglyph)
 *         → urls (extract → features → reputation → whois age)
 *         → attachments (hash → magic → dangerous → VT)
 *         → feature vector
 *         → LLM tool-use (with Haiku fallback)
 *         → deterministic score
 *         → templated report (STAR + KQL + IOCs + MITRE)
 *
 * Every external dependency is injected so tests never touch live DNS,
 * VT, URLhaus, OpenPhish, PhishTank, Anthropic, or WHOIS.
 */

export interface RunTriageInputs {
  rawEmail: string | Buffer;
  caseId?: string;
  dnsResolver: DnsResolveFn;
  vtClient: VirusTotalClient;
  urlhausClient: UrlhausClient;
  openPhish: OpenPhishFeed;
  phishTank: PhishTankFeed;
  anthropic: AnthropicLike;
  whoisLookup?: WhoisLookupFn;
  /** When true, the LLM call goes straight to the Haiku fallback model. */
  useFallbackModel?: boolean;
}

export async function runTriage(inputs: RunTriageInputs): Promise<TriageReport> {
  const caseId = inputs.caseId ?? randomUUID();
  const parsed = await parseEmail(inputs.rawEmail);

  // ---- authentication (§6.3) ------------------------------------------
  const spf = await evaluateSpf(parsed, inputs.dnsResolver);
  const dkim = await verifyDkim(parsed, inputs.dnsResolver);
  const dmarc = await evaluateDmarc(parsed, spf, dkim, inputs.dnsResolver);
  const displayNameSpoof = detectDisplayNameSpoof(parsed);
  const homoglyph = detectHomoglyph(parsed);
  const auth: AuthResult = { spf, dkim, dmarc, displayNameSpoof, homoglyph };

  // ---- URLs + features + reputation (§6.4) ----------------------------
  const extracted = extractUrls(parsed);
  const urls: UrlFeatureRow[] = await Promise.all(
    extracted.map(async (u): Promise<UrlFeatureRow> => {
      const features = computeUrlFeatures(u);
      const [virustotal, urlhaus, openphishHit, phishTankResult, domainAge] = await Promise.all([
        inputs.vtClient.lookupUrl(u.canonical),
        inputs.urlhausClient.lookupUrl(u.canonical),
        inputs.openPhish.isKnownPhish(u.canonical),
        inputs.phishTank.lookup(u.canonical),
        inputs.whoisLookup
          ? resolveDomainAge(u.host, inputs.whoisLookup)
          : Promise.resolve(null),
      ]);
      return {
        canonical: u.canonical,
        defanged: u.defanged,
        scheme: u.scheme,
        host: u.host,
        path: u.path,
        sources: u.sources,
        labels: u.labels,
        labelMismatch: u.labelMismatch,
        redirectorChainLength: features.redirectorChainLength,
        features,
        domainAge,
        reputation: {
          virustotal,
          urlhaus,
          openphishHit,
          phishtankHit: phishTankResult.hit,
          phishtankTarget: phishTankResult.entry?.target ?? null,
        },
      };
    }),
  );

  // ---- attachments (§6.5) ---------------------------------------------
  const rawAttachmentResults: AttachmentResult[] = [];
  for (const a of parsed.attachments) {
    const base = analyseAttachment(a);
    const enriched = await enrichWithVirusTotal(base, inputs.vtClient);
    rawAttachmentResults.push(enriched);
  }
  const attachments: AttachmentFeatureRow[] = rawAttachmentResults.map((a) => ({
    filename: a.filename,
    size: a.size,
    declaredContentType: a.declaredContentType,
    hashes: a.hashes,
    magic: a.magic,
    dangerousType: a.dangerousType,
    dangerCategory: a.dangerCategory,
    macroRisk: a.macroRisk,
    passwordProtectedArchive: a.passwordProtectedArchive,
    virustotal: a.virustotal ?? null,
  }));

  // ---- feature vector (§6.6) ------------------------------------------
  const featureVector = buildFeatureVector({
    caseId,
    parsed,
    auth,
    urls,
    attachments,
  });

  // ---- LLM content analysis (§6.7) ------------------------------------
  const prompt = getTriagePrompt();
  const llm = await runLlmTriage({
    featureVector,
    prompt,
    anthropic: inputs.anthropic,
    useFallback: inputs.useFallbackModel ?? false,
  });

  // ---- scoring (§6.9) -------------------------------------------------
  const score = scoreTriage({
    auth,
    from: parsed.from?.[0] ?? null,
    replyTo: parsed.replyTo,
    urls,
    attachments,
    llm,
  });

  // ---- report generation (§6.10) --------------------------------------
  return buildReport({
    caseId,
    parsed,
    auth,
    urls,
    attachments,
    rawAttachments: rawAttachmentResults,
    llm,
    score,
    promptHash: prompt.hash,
  });
}
