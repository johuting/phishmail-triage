-- 0003 — atomic rate-limit upsert via SQL function.
--
-- Called from lib/db/rate-limit.ts and the /api/triage route handler.
-- Implements ARCHITECTURE.md §7.5 (anonymous 10/hour per IP,
-- authenticated 100/hour per user) without a race window between the
-- "check current count" and "increment" steps that an application-side
-- implementation would have.
--
-- The function does the entire window-roll-or-increment in a single
-- INSERT ... ON CONFLICT statement and returns the post-increment count
-- so the caller can distinguish "allowed" from "would-have-exceeded".

set search_path = public;

create or replace function check_rate_limit(
  p_bucket text,
  p_limit int,
  p_window_seconds int
)
returns table(allowed boolean, count int, retry_after_seconds int)
language plpgsql security definer as $$
declare
  v_now timestamptz := now();
  v_count int;
  v_window_start timestamptz;
  v_window_age interval;
begin
  v_window_age := make_interval(secs => p_window_seconds);

  insert into rate_limit (bucket, count, window_start)
    values (p_bucket, 1, v_now)
  on conflict (bucket) do update set
    count = case
      when rate_limit.window_start < v_now - v_window_age then 1
      else rate_limit.count + 1
    end,
    window_start = case
      when rate_limit.window_start < v_now - v_window_age then v_now
      else rate_limit.window_start
    end
  returning rate_limit.count, rate_limit.window_start
    into v_count, v_window_start;

  return query select
    v_count <= p_limit,
    v_count,
    case
      when v_count <= p_limit then 0
      else extract(epoch from (v_window_start + v_window_age - v_now))::int
    end;
end;
$$;

-- Service role only — public callers reach this through the /api/triage
-- handler, which uses the service-role client.
revoke all on function check_rate_limit(text, int, int) from public;
grant execute on function check_rate_limit(text, int, int) to service_role;
