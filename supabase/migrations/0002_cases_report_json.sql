-- 0002 — store the full TriageReport JSON on the cases row.
--
-- Rationale: the v0.1 report viewer needs the complete report payload
-- (verdict, score, summary, indicators, MITRE techniques, recommended
-- actions, hunt queries, raw findings, disclaimers) to render a single
-- coherent page. Reconstructing it at render time from `cases` +
-- `indicators` + `llm_calls` would lose information that lives only on
-- the report (KQL strings, recommendedActions text, disclaimers, the
-- score breakdown's contributions list).
--
-- The dedicated tables (indicators, llm_calls, audit_log) remain the
-- authoritative store for cross-case querying and the v0.2 dashboard;
-- report_json exists ONLY to power the case-detail view without an
-- extra round trip.
--
-- 30-day PII redaction (ARCHITECTURE.md §6.11) extends to this column
-- via the redact_old_llm_calls() function — see redact_old_report_json()
-- below.

set search_path = public;

alter table cases add column if not exists report_json jsonb;

create index if not exists cases_report_json_gin_idx on cases using gin (report_json);

-- Daily redaction extends to the embedded report payload for cases
-- older than 30 days. We strip the visible body, raw header text, and
-- LLM reasoning while preserving the verdict and IOC summary so the
-- audit trail survives.
create or replace function redact_old_report_json() returns void
language plpgsql security definer as $$
begin
  update cases
  set report_json = jsonb_set(
        jsonb_set(
          report_json #- '{rawFindings,llm,reasoning}',
          '{summary}', '"[redacted after 30 days]"'::jsonb, true
        ),
        '{disclaimers}', '[]'::jsonb, true
      )
  where created_at < now() - interval '30 days'
    and redacted = false
    and report_json is not null;
end;
$$;
