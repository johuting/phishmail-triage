import type { AttachmentResult } from '@/lib/analyzers/attachments';
import type { UrlhausVerdict } from '@/lib/reputation/urlhaus';
import type { VirusTotalVerdict } from '@/lib/reputation/virustotal';
import type { LlmAssessment } from '@/lib/pipeline/claude';
import type { ScoreBreakdown } from '@/lib/pipeline/score';

import type { AuthResult } from './email';

/**
 * Top-level report handed back to the UI and persisted in Supabase.
 * Shape is the canonical output of the pipeline; see ARCHITECTURE.md §6.10.
 */
export type TriageVerdict = 'benign' | 'benign-with-caveats' | 'suspicious' | 'phishing' | 'malicious';

export type IndicatorType = 'url' | 'domain' | 'ipv4' | 'ipv6' | 'sha256' | 'sha1' | 'md5' | 'email';

export interface Indicator {
  type: IndicatorType;
  value: string;
  defanged: string;
  context?: string;
}

export interface IndicatorSet {
  urls: Indicator[];
  domains: Indicator[];
  ips: Indicator[];
  hashes: Indicator[];
  emails: Indicator[];
}

export interface HuntQueries {
  sentinelKql: string;
  defenderKql: string;
}

export interface RawFindings {
  auth: AuthResult;
  urlReputation: Array<{
    canonical: string;
    defanged: string;
    virustotal: VirusTotalVerdict | null;
    urlhaus: UrlhausVerdict | null;
    openphishHit: boolean;
    phishtankHit: boolean;
    phishtankTarget: string | null;
  }>;
  attachments: AttachmentResult[];
  llm: LlmAssessment;
  score: ScoreBreakdown;
}

export interface TriageReport {
  caseId: string;
  verdict: TriageVerdict;
  riskScore: number;
  /** 0-1, always derived from deterministic coverage + LLM confidence. */
  confidence: number;
  /** STAR-structured, analyst voice, templated (never LLM-generated). */
  summary: string;
  indicators: IndicatorSet;
  mitreTechniques: string[];
  recommendedActions: string[];
  huntQueries: HuntQueries;
  rawFindings: RawFindings;
  disclaimers: string[];
  /** ISO 8601 UTC. */
  generatedAt: string;
  toolVersion: string;
  /** SHA-256 of the triage.v1.md prompt used for this case. */
  promptVersion: string;
}
