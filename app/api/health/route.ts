import { existsSync, statSync } from 'node:fs';
import path from 'node:path';

import { NextResponse } from 'next/server';

import { TOOL_VERSION } from '@/lib/version';
import { serviceRoleClient } from '@/lib/db/supabase';

/**
 * Operational health probe (ARCHITECTURE.md §9, "Observability").
 *
 *   GET /api/health
 *
 * Returns 200 always — the JSON body says what's actually working. This
 * shape is consumed by Vercel's deployment health check, an upstream
 * monitor (UptimeRobot / Pingdom), and a future status-page widget.
 *
 * Status semantics:
 *   ok        — every dependency reachable + configured
 *   degraded  — at least one optional dependency is down or unconfigured
 *               but the pipeline can still complete a triage with
 *               graceful fallbacks (templated LLM, disabled VT, etc.)
 *   down      — Supabase is unreachable; persistence and auth are off,
 *               but /api/triage anonymous still works
 */

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

interface CheckResult {
  ok: boolean;
  configured?: boolean;
  latencyMs?: number;
  ageSeconds?: number;
  message?: string;
}

interface HealthResponse {
  status: 'ok' | 'degraded' | 'down';
  toolVersion: string;
  generatedAt: string;
  checks: {
    supabase: CheckResult;
    anthropic: CheckResult;
    openPhishFeed: CheckResult;
    phishTankFeed: CheckResult;
  };
}

export async function GET(): Promise<NextResponse<HealthResponse>> {
  const checks = {
    supabase: await checkSupabase(),
    anthropic: checkAnthropic(),
    openPhishFeed: checkFeed('/tmp/openphish-feed.txt'),
    phishTankFeed: checkFeed('/tmp/phishtank-feed.json'),
  };

  let status: HealthResponse['status'] = 'ok';
  if (!checks.supabase.ok) status = 'down';
  else if (
    !checks.anthropic.ok ||
    !checks.openPhishFeed.ok ||
    !checks.phishTankFeed.ok
  ) {
    status = 'degraded';
  }

  return NextResponse.json(
    {
      status,
      toolVersion: TOOL_VERSION,
      generatedAt: new Date().toISOString(),
      checks,
    },
    { status: 200 },
  );
}

async function checkSupabase(): Promise<CheckResult> {
  if (!process.env.NEXT_PUBLIC_SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    return { ok: false, configured: false, message: 'Supabase env vars not set.' };
  }
  const start = Date.now();
  try {
    const client = serviceRoleClient();
    // Cheapest possible query: head against `cases` with a count.
    const { error } = await client
      .from('cases')
      .select('id', { count: 'exact', head: true });
    if (error) {
      return {
        ok: false,
        configured: true,
        latencyMs: Date.now() - start,
        message: error.message,
      };
    }
    return { ok: true, configured: true, latencyMs: Date.now() - start };
  } catch (err) {
    return {
      ok: false,
      configured: true,
      latencyMs: Date.now() - start,
      message: (err as Error).message,
    };
  }
}

function checkAnthropic(): CheckResult {
  // We don't poke Anthropic on health checks — that costs money and counts
  // against the budget. Configuration presence is the gate; an actual
  // /messages call only happens during a triage run.
  const configured = Boolean(process.env.ANTHROPIC_API_KEY);
  return {
    ok: configured,
    configured,
    message: configured ? undefined : 'ANTHROPIC_API_KEY is not set.',
  };
}

function checkFeed(filePath: string): CheckResult {
  // The reputation feeds (OpenPhish, PhishTank) refresh into /tmp on a
  // schedule. A missing file is "feed never fetched on this instance" —
  // valid on a freshly-warmed serverless function. A stale file (>2h)
  // is degraded.
  const TWO_HOURS = 2 * 60 * 60;
  if (!existsSync(filePath)) {
    return {
      ok: false,
      configured: true,
      message: `Feed file ${path.basename(filePath)} has not been fetched yet.`,
    };
  }
  try {
    const stat = statSync(filePath);
    const ageSeconds = Math.floor((Date.now() - stat.mtimeMs) / 1000);
    return {
      ok: ageSeconds <= TWO_HOURS,
      configured: true,
      ageSeconds,
      message: ageSeconds > TWO_HOURS ? 'Feed is older than 2 hours.' : undefined,
    };
  } catch (err) {
    return { ok: false, configured: true, message: (err as Error).message };
  }
}
