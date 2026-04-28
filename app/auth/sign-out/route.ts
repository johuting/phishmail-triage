import { cookies } from 'next/headers';
import { NextResponse, type NextRequest } from 'next/server';

import { serverComponentClient } from '@/lib/db/supabase';

export async function POST(req: NextRequest) {
  try {
    const sb = serverComponentClient(
      cookies() as unknown as Parameters<typeof serverComponentClient>[0],
    );
    await sb.auth.signOut();
  } catch {
    // Already signed out / Supabase not configured — fall through to redirect.
  }
  return NextResponse.redirect(new URL('/', req.url));
}
