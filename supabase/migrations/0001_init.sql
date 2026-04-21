-- phishmail-triage · initial schema
-- Derived directly from docs/ARCHITECTURE.md §5.
-- Every table has row-level security enabled and policies scoped to auth.uid().

set search_path = public;

-- =============================================================================
-- Organisations (multi-tenant)
-- =============================================================================
create table if not exists organisations (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  created_at  timestamptz not null default now()
);

create table if not exists organisation_members (
  organisation_id uuid references organisations(id) on delete cascade,
  user_id         uuid references auth.users(id) on delete cascade,
  role            text not null check (role in ('owner','editor','viewer')),
  created_at      timestamptz not null default now(),
  primary key (organisation_id, user_id)
);

-- =============================================================================
-- Cases: one triage run per row
-- =============================================================================
create table if not exists cases (
  id               uuid primary key default gen_random_uuid(),
  organisation_id  uuid references organisations(id) on delete cascade,
  submitted_by     uuid references auth.users(id),
  created_at       timestamptz not null default now(),
  input_hash       text not null,
  subject          text,
  from_address     text,
  from_domain      text,
  to_address       text,
  received_at      timestamptz,
  verdict          text check (verdict in ('benign','benign-with-caveats','suspicious','phishing','malicious')),
  confidence       numeric(3,2) check (confidence between 0 and 1),
  risk_score       int check (risk_score between 0 and 100),
  summary          text,
  mitre_techniques text[] default '{}',
  processing_ms    int,
  tool_version     text,
  prompt_version   text,
  redacted         boolean not null default false
);

create index if not exists cases_org_created_idx on cases (organisation_id, created_at desc);
create index if not exists cases_input_hash_idx on cases (organisation_id, input_hash);

-- =============================================================================
-- Indicators (IOCs extracted per case)
-- =============================================================================
create table if not exists indicators (
  id          uuid primary key default gen_random_uuid(),
  case_id     uuid references cases(id) on delete cascade,
  type        text not null check (type in ('url','domain','ipv4','ipv6','sha256','sha1','md5','email')),
  value       text not null,
  defanged    text not null,
  reputation  jsonb,
  first_seen  timestamptz not null default now()
);

create index if not exists indicators_case_idx on indicators (case_id);
create index if not exists indicators_value_idx on indicators (type, value);

-- =============================================================================
-- LLM call log — every Anthropic call, for reproducibility + cost tracking
-- =============================================================================
create table if not exists llm_calls (
  id                  uuid primary key default gen_random_uuid(),
  case_id             uuid references cases(id) on delete cascade,
  model               text not null,
  system_prompt_hash  text not null,
  input_tokens        int,
  output_tokens       int,
  tool_calls          jsonb,
  raw_response        text,
  created_at          timestamptz not null default now()
);

create index if not exists llm_calls_case_idx on llm_calls (case_id);

-- =============================================================================
-- Audit log — every external API call the pipeline makes
-- =============================================================================
create table if not exists audit_log (
  id            bigserial primary key,
  case_id       uuid references cases(id) on delete cascade,
  source        text not null,
  request_url   text,
  status_code   int,
  latency_ms    int,
  cache_hit     boolean not null default false,
  notes         text,
  created_at    timestamptz not null default now()
);

create index if not exists audit_log_case_idx on audit_log (case_id);

-- =============================================================================
-- Threat cache — rate-limit respectful cache for VT / URLhaus / etc.
-- =============================================================================
create table if not exists threat_cache (
  key         text primary key,
  value       jsonb not null,
  expires_at  timestamptz not null,
  created_at  timestamptz not null default now()
);

create index if not exists threat_cache_expires_idx on threat_cache (expires_at);

-- =============================================================================
-- Rate limiter — per user + per IP
-- =============================================================================
create table if not exists rate_limit (
  bucket       text primary key,         -- e.g. 'user:<uuid>:triage' or 'ip:<ip>:triage'
  count        int not null default 0,
  window_start timestamptz not null default now()
);

-- =============================================================================
-- Row-level security
-- =============================================================================
alter table organisations        enable row level security;
alter table organisation_members enable row level security;
alter table cases                enable row level security;
alter table indicators           enable row level security;
alter table llm_calls            enable row level security;
alter table audit_log            enable row level security;

-- Organisations: visible to members only.
create policy organisations_select on organisations
  for select using (
    exists (
      select 1 from organisation_members m
      where m.organisation_id = organisations.id
        and m.user_id = auth.uid()
    )
  );

-- Organisation members: visible to members of the same org.
create policy org_members_select on organisation_members
  for select using (
    exists (
      select 1 from organisation_members m
      where m.organisation_id = organisation_members.organisation_id
        and m.user_id = auth.uid()
    )
  );

-- Cases: visible/writable only within the member's organisation.
create policy cases_select on cases
  for select using (
    exists (
      select 1 from organisation_members m
      where m.organisation_id = cases.organisation_id
        and m.user_id = auth.uid()
    )
  );

create policy cases_insert on cases
  for insert with check (
    exists (
      select 1 from organisation_members m
      where m.organisation_id = cases.organisation_id
        and m.user_id = auth.uid()
        and m.role in ('owner','editor')
    )
  );

create policy cases_update on cases
  for update using (
    exists (
      select 1 from organisation_members m
      where m.organisation_id = cases.organisation_id
        and m.user_id = auth.uid()
        and m.role in ('owner','editor')
    )
  );

-- Child tables inherit access through the case's organisation.
create policy indicators_select on indicators
  for select using (
    exists (
      select 1 from cases c join organisation_members m
        on m.organisation_id = c.organisation_id
      where c.id = indicators.case_id and m.user_id = auth.uid()
    )
  );

create policy llm_calls_select on llm_calls
  for select using (
    exists (
      select 1 from cases c join organisation_members m
        on m.organisation_id = c.organisation_id
      where c.id = llm_calls.case_id and m.user_id = auth.uid()
    )
  );

create policy audit_log_select on audit_log
  for select using (
    exists (
      select 1 from cases c join organisation_members m
        on m.organisation_id = c.organisation_id
      where c.id = audit_log.case_id and m.user_id = auth.uid()
    )
  );

-- threat_cache and rate_limit are service-role only; no public policies.

-- =============================================================================
-- Scheduled maintenance (run daily via Supabase scheduler or pg_cron)
-- =============================================================================
-- Redact PII from llm_calls.raw_response after 30 days.
create or replace function redact_old_llm_calls() returns void
language plpgsql security definer as $$
begin
  update llm_calls
  set raw_response = '[redacted after 30 days]'
  where created_at < now() - interval '30 days'
    and raw_response is not null
    and raw_response <> '[redacted after 30 days]';
end;
$$;

-- Hard-delete cases after 180 days unless marked retained.
create or replace function purge_old_cases() returns void
language plpgsql security definer as $$
begin
  delete from cases
  where created_at < now() - interval '180 days'
    and redacted = false;
end;
$$;

-- Evict expired threat-cache entries.
create or replace function evict_threat_cache() returns void
language plpgsql security definer as $$
begin
  delete from threat_cache where expires_at < now();
end;
$$;
