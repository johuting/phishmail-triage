import { cookies } from 'next/headers';
import { NextResponse, type NextRequest } from 'next/server';

import { serverComponentClient } from '@/lib/db/supabase';

/**
 * Magic-link callback. Supabase appends `?code=...` to the URL we passed
 * as `emailRedirectTo`; we exchange that for a session and drop the user
 * back where they were trying to go.
 */
export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const code = url.searchParams.get('code');
  const next = url.searchParams.get('next') || '/analyze';

  if (!code) {
    const loginUrl = new URL('/login', req.url);
    loginUrl.searchParams.set('error', 'missing-code');
    return NextResponse.redirect(loginUrl);
  }

  try {
    const sb = serverComponentClient(
      cookies() as unknown as Parameters<typeof serverComponentClient>[0],
    );
    const { error } = await sb.auth.exchangeCodeForSession(code);
    if (error) {
      const loginUrl = new URL('/login', req.url);
      loginUrl.searchParams.set('error', encodeURIComponent(error.message));
      return NextResponse.redirect(loginUrl);
    }
  } catch {
    const loginUrl = new URL('/login', req.url);
    loginUrl.searchParams.set('error', 'callback-failed');
    return NextResponse.redirect(loginUrl);
  }

  return NextResponse.redirect(new URL(next, req.url));
}
