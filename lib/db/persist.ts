import 'server-only';

import type { SupabaseClient } from '@supabase/supabase-js';

import type { TriageReport } from '@/lib/types/report';

/**
 * Persistence layer for a completed triage run.
 *
 * Writes a `cases` row, every IOC into `indicators`, the LLM call into
 * `llm_calls`, and any audit events into `audit_log`. ARCHITECTURE.md
 * §6.11.
 *
 * Transaction policy: Supabase's PostgREST has no native multi-table
 * transaction, so we issue inserts sequentially and surface partial-
 * failure via {@link PersistResult.partialFailure}. The `cases` row
 * goes first; if it fails, nothing else is attempted and the caller
 * must surface a banner saying "case not persisted" so analysts don't
 * close a ticket assuming history was saved when it wasn't. A v0.2
 * migration moves this into a single PL/pgSQL function for proper
 * atomicity.
 */

export interface AuditEvent {
  source: string;
  requestUrl?: string;
  statusCode?: number;
  latencyMs?: number;
  cacheHit?: boolean;
  notes?: string;
}

export interface PersistInputs {
  client: SupabaseClient;
  /** Tenant scope. Required because cases.organisation_id is non-nullable. */
  organisationId: string;
  /** Authenticated user UUID, or null for anonymous /api/triage submissions. */
  submittedBy: string | null;
  /** SHA-256 of the raw .eml bytes, used for dedupe in §6.1. */
  inputHash: string;
  /** End-to-end pipeline elapsed time. */
  processingMs: number;
  /** The pipeline output, ready to render. */
  report: TriageReport;
  /** External-API audit events captured during the run. */
  auditEvents?: AuditEvent[];
}

export interface PersistResult {
  caseId: string;
  persisted: boolean;
  /** True when the cases row succeeded but a downstream insert failed. */
  partialFailure: boolean;
  errors: string[];
}

export async function persistCase(inputs: PersistInputs): Promise<PersistResult> {
  const { client, organisationId, submittedBy, inputHash, processingMs, report } = inputs;
  const auditEvents = inputs.auditEvents ?? [];

  const errors: string[] = [];

  // ---- 1. cases (the parent row; nothing downstream attempts if this fails)
  const casesInsert = await client
    .from('cases')
    .insert({
      id: report.caseId,
      organisation_id: organisationId,
      submitted_by: submittedBy,
      input_hash: inputHash,
      subject: report.rawFindings.auth.dmarc.fromDomain
        ? safeSubject(report)
        : safeSubject(report),
      from_address: report.rawFindings.auth.displayNameSpoof.actualDomain
        ? `unknown@${report.rawFindings.auth.displayNameSpoof.actualDomain}`
        : null,
      from_domain: report.rawFindings.auth.dmarc.fromDomain,
      to_address: null,
      received_at: extractReceivedAt(report),
      verdict: report.verdict,
      confidence: report.confidence,
      risk_score: report.riskScore,
      summary: report.summary,
      mitre_techniques: report.mitreTechniques,
      processing_ms: processingMs,
      tool_version: report.toolVersion,
      prompt_version: report.promptVersion,
      report_json: report,
      redacted: false,
    })
    .select('id')
    .single();

  if (casesInsert.error) {
    errors.push(`cases insert failed: ${casesInsert.error.message}`);
    return {
      caseId: report.caseId,
      persisted: false,
      partialFailure: false,
      errors,
    };
  }

  // ---- 2. indicators (one row per IOC across all categories)
  const indicatorRows = flattenIndicators(report).map((ioc) => ({
    case_id: report.caseId,
    type: ioc.type,
    value: ioc.value,
    defanged: ioc.defanged,
    reputation: ioc.reputation ?? null,
  }));
  if (indicatorRows.length > 0) {
    const r = await client.from('indicators').insert(indicatorRows);
    if (r.error) errors.push(`indicators insert failed: ${r.error.message}`);
  }

  // ---- 3. llm_calls (one row, even when llmFailure=true)
  const llm = report.rawFindings.llm;
  const llmInsert = await client.from('llm_calls').insert({
    case_id: report.caseId,
    model: llm.model,
    system_prompt_hash: report.promptVersion,
    input_tokens: llm.inputTokens,
    output_tokens: llm.outputTokens,
    tool_calls: {
      verdict: llm.verdict,
      confidence: llm.confidence,
      reasoning: llm.reasoning,
      requestedAction: llm.requestedAction,
      socialEngineeringFlags: llm.socialEngineeringFlags,
      impersonatedBrand: llm.impersonatedBrand,
      llmFailure: llm.llmFailure,
    },
    raw_response: llm.reasoning,
  });
  if (llmInsert.error) errors.push(`llm_calls insert failed: ${llmInsert.error.message}`);

  // ---- 4. audit_log (optional; one row per external API call)
  if (auditEvents.length > 0) {
    const auditRows = auditEvents.map((e) => ({
      case_id: report.caseId,
      source: e.source,
      request_url: e.requestUrl ?? null,
      status_code: e.statusCode ?? null,
      latency_ms: e.latencyMs ?? null,
      cache_hit: e.cacheHit ?? false,
      notes: e.notes ?? null,
    }));
    const r = await client.from('audit_log').insert(auditRows);
    if (r.error) errors.push(`audit_log insert failed: ${r.error.message}`);
  }

  return {
    caseId: report.caseId,
    persisted: true,
    partialFailure: errors.length > 0,
    errors,
  };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

interface FlatIndicator {
  type: 'url' | 'domain' | 'ipv4' | 'ipv6' | 'sha256' | 'sha1' | 'md5' | 'email';
  value: string;
  defanged: string;
  reputation?: Record<string, unknown> | null;
}

function flattenIndicators(report: TriageReport): FlatIndicator[] {
  const out: FlatIndicator[] = [];
  for (const u of report.indicators.urls) {
    const repBlock = report.rawFindings.urlReputation.find((r) => r.canonical === u.value);
    out.push({
      type: 'url',
      value: u.value,
      defanged: u.defanged,
      reputation: repBlock
        ? {
            virustotal: repBlock.virustotal,
            urlhaus: repBlock.urlhaus,
            openphishHit: repBlock.openphishHit,
            phishtankHit: repBlock.phishtankHit,
          }
        : null,
    });
  }
  for (const d of report.indicators.domains) {
    out.push({ type: 'domain', value: d.value, defanged: d.defanged });
  }
  for (const ip of report.indicators.ips) {
    out.push({ type: ip.type === 'ipv6' ? 'ipv6' : 'ipv4', value: ip.value, defanged: ip.defanged });
  }
  for (const h of report.indicators.hashes) {
    if (h.type === 'sha256' || h.type === 'sha1' || h.type === 'md5') {
      out.push({ type: h.type, value: h.value, defanged: h.defanged });
    }
  }
  for (const e of report.indicators.emails) {
    out.push({ type: 'email', value: e.value, defanged: e.defanged });
  }
  return out;
}

function safeSubject(report: TriageReport): string | null {
  // The subject lives in raw findings as part of the LLM input but isn't
  // surfaced on TriageReport — we prefer storing the verdict and indicators.
  // For now, store null and add the dedicated subject column in v0.2.
  void report;
  return null;
}

function extractReceivedAt(report: TriageReport): string | null {
  // generatedAt is the report timestamp, not the received timestamp; pulling
  // received_at from the raw findings is a v0.2 enrichment.
  void report;
  return null;
}
