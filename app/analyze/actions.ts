'use server';

import { createHash } from 'node:crypto';

import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';

import { persistCase } from '@/lib/db/persist';
import { serverComponentClient, serviceRoleClient } from '@/lib/db/supabase';
import { runTriage } from '@/lib/pipeline/runTriage';
import { wireProductionDeps } from '@/lib/pipeline/wireProduction';

const MAX_BYTES = 5 * 1024 * 1024;

export async function analyzeAction(formData: FormData): Promise<void> {
  const start = Date.now();

  const file = formData.get('emlFile');
  const text = formData.get('emlText');

  let raw: Buffer | string | null = null;
  if (file instanceof File && file.size > 0) {
    if (file.size > MAX_BYTES) {
      redirect('/analyze?error=' + encodeURIComponent('Upload exceeds 5 MB.'));
    }
    raw = Buffer.from(await file.arrayBuffer());
  } else if (typeof text === 'string' && text.trim().length > 0) {
    if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) {
      redirect('/analyze?error=' + encodeURIComponent('Pasted source exceeds 5 MB.'));
    }
    raw = text;
  }

  if (!raw) {
    redirect('/analyze?error=' + encodeURIComponent('No .eml file or text was provided.'));
  }

  // ---- auth: anonymous submissions bounce to /login --------------------
  let userId: string | null = null;
  let organisationId: string | null = null;
  try {
    const sb = serverComponentClient(
      cookies() as unknown as Parameters<typeof serverComponentClient>[0],
    );
    const {
      data: { user },
    } = await sb.auth.getUser();
    if (!user) redirect('/login?next=/analyze');
    userId = user.id;

    const { data: membership } = await sb
      .from('organisation_members')
      .select('organisation_id')
      .eq('user_id', user.id)
      .limit(1)
      .maybeSingle();
    organisationId = membership?.organisation_id ?? null;
  } catch {
    redirect('/login?error=supabase-not-configured&next=/analyze');
  }

  if (!organisationId) {
    redirect(
      '/analyze?error=' +
        encodeURIComponent(
          'No organisation membership for this user. See SETUP.md to seed an organisation.',
        ),
    );
  }

  // ---- run the pipeline ------------------------------------------------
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

  // ---- persist (best-effort; report is still rendered if this fails) ---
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
    // Persistence failed but the report is good. Surface via query param so
    // /report/[id] can show a banner; for now log + continue.
    console.warn('[analyzeAction] persistCase threw:', (err as Error).message);
  }

  redirect(`/report/${report.caseId}`);
}
