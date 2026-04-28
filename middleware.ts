import { createServerClient, type CookieOptions } from '@supabase/ssr';
import { NextResponse, type NextRequest } from 'next/server';

/**
 * Route guard for /dashboard and /report (ARCHITECTURE.md §4 + §6.11).
 * Resolves the Supabase session from the request cookies; unauthenticated
 * users hitting protected routes are redirected to /login with a `next`
 * parameter so they land back on their intended page after sign-in.
 */
export async function middleware(req: NextRequest) {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  if (!url || !anonKey) {
    // Without Supabase configured, fail closed for protected routes
    // rather than serving the page with no auth.
    const loginUrl = new URL('/login', req.url);
    loginUrl.searchParams.set('error', 'supabase-not-configured');
    return NextResponse.redirect(loginUrl);
  }

  const res = NextResponse.next();
  const supabase = createServerClient(url, anonKey, {
    cookies: {
      get: (name: string) => req.cookies.get(name)?.value,
      set: (name: string, value: string, options: CookieOptions) => {
        res.cookies.set({ name, value, ...options });
      },
      remove: (name: string, options: CookieOptions) => {
        res.cookies.set({ name, value: '', ...options, maxAge: 0 });
      },
    },
  });

  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    const loginUrl = new URL('/login', req.url);
    loginUrl.searchParams.set('next', req.nextUrl.pathname + req.nextUrl.search);
    return NextResponse.redirect(loginUrl);
  }

  return res;
}

export const config = {
  /**
   * Matched paths. /report/* needs auth so anonymous /api/triage callers
   * can't read another tenant's persisted case. /dashboard is reserved
   * for the v0.2 case-list view but is gated now to avoid a leaky route
   * later.
   */
  matcher: ['/dashboard/:path*', '/report/:path*'],
};
