import { createServerClient, type CookieOptions } from '@supabase/ssr';
import { createClient as createBrowserClient } from '@supabase/supabase-js';

import 'server-only';

/**
 * Supabase client wiring.
 *
 * Three flavours (ARCHITECTURE.md §6.11):
 *
 *   serviceRoleClient()   — server-only. Service-role key. Full access; used
 *                           by persistence and the rate-limit upsert. Never
 *                           exposed to the browser.
 *   serverComponentClient() — server-only. Anon key + cookie session for
 *                           Row-Level-Security-aware reads in RSC pages.
 *   browserClient()        — client-side. Anon key. Used for the magic-link
 *                           sign-in flow only — every other write goes
 *                           through a Server Action.
 *
 * The `import 'server-only'` directive makes Next.js refuse to bundle this
 * file into a Client Component; the lint rule documented in
 * ARCHITECTURE.md §7.7 is enforced at the bundler.
 */

const REQUIRED_PUBLIC_VARS = ['NEXT_PUBLIC_SUPABASE_URL', 'NEXT_PUBLIC_SUPABASE_ANON_KEY'] as const;
const REQUIRED_SERVICE_VARS = [...REQUIRED_PUBLIC_VARS, 'SUPABASE_SERVICE_ROLE_KEY'] as const;

function requireEnv(keys: readonly string[]): Record<string, string> {
  const missing: string[] = [];
  const out: Record<string, string> = {};
  for (const k of keys) {
    const v = process.env[k];
    if (!v) missing.push(k);
    else out[k] = v;
  }
  if (missing.length > 0) {
    throw new Error(
      `phishmail-triage: missing required env var(s): ${missing.join(', ')}. ` +
        `Copy .env.example to .env.local and fill in the Supabase values from ` +
        `your project's dashboard (Project Settings → API).`,
    );
  }
  return out;
}

export interface ServerComponentCookies {
  get(name: string): { value: string } | undefined;
  set(name: string, value: string, options: CookieOptions): void;
  remove(name: string, options: CookieOptions): void;
}

/**
 * Build an RLS-aware Supabase client for a Server Component or Server
 * Action. The caller supplies the cookie store (typically Next's
 * `cookies()`) so this module stays Next-version-agnostic.
 */
export function serverComponentClient(cookieStore: ServerComponentCookies) {
  const env = requireEnv(REQUIRED_PUBLIC_VARS);
  return createServerClient(env.NEXT_PUBLIC_SUPABASE_URL!, env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {
    cookies: {
      get: (name: string) => cookieStore.get(name)?.value,
      set: (name: string, value: string, options: CookieOptions) => {
        try {
          cookieStore.set(name, value, options);
        } catch {
          // RSC contexts can't set cookies — middleware refreshes them on
          // the next response. Silent ignore is the documented pattern.
        }
      },
      remove: (name: string, options: CookieOptions) => {
        try {
          cookieStore.remove(name, options);
        } catch {
          /* see above */
        }
      },
    },
  });
}

/**
 * Service-role client. Pure server. Bypasses RLS, so EVERY caller MUST
 * already have authenticated and authorised the request — typically via
 * the cookie session on a Server Action that called
 * {@link serverComponentClient} first to verify the user.
 */
export function serviceRoleClient() {
  const env = requireEnv(REQUIRED_SERVICE_VARS);
  return createBrowserClient(env.NEXT_PUBLIC_SUPABASE_URL!, env.SUPABASE_SERVICE_ROLE_KEY!, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
}

export const __testing__ = {
  requireEnv,
};
