import { createHash } from 'node:crypto';

import { cookies } from 'next/headers';
import { NextResponse, type NextRequest } from 'next/server';

import { checkRateLimit, RATE_LIMITS } from '@/lib/db/rate-limit';
import { persistCase } from '@/lib/db/persist';
import { serverComponentClient, serviceRoleClient } from '@/lib/db/supabase';
import { runTriage } from '@/lib/pipeline/runTriage';
import { wireProductionDeps } from '@/lib/pipeline/wireProduction';

/**
 * REST counterpart of the /analyze Server Action. Same pipeline, same
 * persistence policy, JSON in / JSON out — for CLI integrations and
 * Power Automate / Logic Apps webhooks.
 *
 * Body shape (one or the other):
 *   { "rawEml": "From: ...\r\n..." }       // raw .eml as a UTF-8 string
 *   { "rawEmlBase64": "Rnt9..." }          // base64-encoded bytes
 *
 * Rate limits (ARCHITECTURE.md §7.5):
 *   anonymous       10/hour per remote IP
 *   authenticated  100/hour per user UUID
 *
 * 5 MB cap matches the upload form. Failing-CLOSED on rate-limit excess
 * (429); failing-OPEN on a Supabase outage so reachability of the
 * endpoint is not a Supabase availability hostage.
 */

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const MAX_BYTES = 5 * 1024 * 1024;

interface TriageRequestBody {
  rawEml?: string;
  rawEmlBase64?: string;
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const start = Date.now();

  // ---- decode body ----------------------------------------------------
  let body: TriageRequestBody;
  try {
    body = (await req.json()) as TriageRequestBody;
  } catch {
    return errorResponse(400, 'Invalid JSON body.');
  }

  const raw = await decodeRaw(body);
  if (raw instanceof NextResponse) return raw;

  // ---- identify caller (auth or anonymous) ----------------------------
  let userId: string | null = null;
  let organisationId: string | null = null;
  try {
    const sb = serverComponentClient(
      cookies() as unknown as Parameters<typeof serverComponentClient>[0],
    );
    const {
      data: { user },
    } = await sb.auth.getUser();
    if (user) {
      userId = user.id;
      const { data: m } = await sb
        .from('organisation_members')
        .select('organisation_id')
        .eq('user_id', user.id)
        .limit(1)
        .maybeSingle();
      organisationId = m?.organisation_id ?? null;
    }
  } catch {
    // Auth resolution failed — proceed as anonymous, will be rate-limited.
  }

  // ---- rate limit -----------------------------------------------------
  const ip = clientIp(req);
  const bucket = userId ? `triage:user:${userId}` : `triage:anon:${ip}`;
  const limit = userId ? RATE_LIMITS.AUTH_PER_HOUR : RATE_LIMITS.ANON_PER_HOUR;

  let rateError: string | null = null;
  try {
    const decision = await checkRateLimit({
      client: serviceRoleClient(),
      bucket,
      limit,
    });
    if (!decision.allowed) {
      return new NextResponse(
        JSON.stringify({
          error: 'rate_limit_exceeded',
          limit,
          windowSeconds: 3600,
          retryAfterSeconds: decision.retryAfterSeconds,
        }),
        {
          status: 429,
          headers: {
            'content-type': 'application/json',
            'retry-after': String(decision.retryAfterSeconds || 3600),
          },
        },
      );
    }
    if (decision.errored) rateError = decision.error;
  } catch (err) {
    rateError = (err as Error).message;
  }

  // ---- run pipeline ---------------------------------------------------
  const deps = wireProductionDeps();
  const inputHashSource = typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw;
  const inputHash = createHash('sha256').update(inputHashSource).digest('hex');

  const report = await runTriage({
    rawEmail: raw,
    dnsResolver: deps.dnsResolver,
    vtClient: deps.vtClient,
    urlhausClient: deps.urlhausClient,
    openPhish: deps.openPhish,
    phishTank: deps.phishTank,
    anthropic: deps.anthropic,
    whoisLookup: deps.whoisLookup,
  });

  // ---- persist (auth'd users only) -----------------------------------
  if (userId && organisationId) {
    try {
      await persistCase({
        client: serviceRoleClient(),
        organisationId,
        submittedBy: userId,
        inputHash,
        processingMs: Date.now() - start,
        report,
      });
    } catch (err) {
      console.warn('[/api/triage] persistCase threw:', (err as Error).message);
    }
  }

  return NextResponse.json({
    report,
    diagnostics: {
      rateLimitErrored: rateError !== null,
      rateLimitError: rateError,
      processingMs: Date.now() - start,
    },
  });
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function decodeRaw(body: TriageRequestBody): Promise<Buffer | string | NextResponse> {
  if (typeof body.rawEml === 'string' && body.rawEml.length > 0) {
    if (Buffer.byteLength(body.rawEml, 'utf8') > MAX_BYTES) {
      return errorResponse(413, 'rawEml exceeds 5 MB.');
    }
    return body.rawEml;
  }
  if (typeof body.rawEmlBase64 === 'string' && body.rawEmlBase64.length > 0) {
    let buf: Buffer;
    try {
      buf = Buffer.from(body.rawEmlBase64, 'base64');
    } catch {
      return errorResponse(400, 'rawEmlBase64 is not valid base64.');
    }
    if (buf.length > MAX_BYTES) return errorResponse(413, 'Decoded .eml exceeds 5 MB.');
    return buf;
  }
  return errorResponse(400, 'Provide either `rawEml` (string) or `rawEmlBase64` (string).');
}

function clientIp(req: NextRequest): string {
  // Vercel sets x-forwarded-for and x-real-ip; honour the leftmost value.
  const xff = req.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0]?.trim() || 'unknown';
  return req.headers.get('x-real-ip') || 'unknown';
}

function errorResponse(status: number, message: string): NextResponse {
  return NextResponse.json({ error: message }, { status });
}
