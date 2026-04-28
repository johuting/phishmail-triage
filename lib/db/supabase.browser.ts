import { createBrowserClient } from '@supabase/ssr';

/**
 * Browser-only Supabase client for the magic-link sign-in flow.
 *
 * Anon key — never the service-role key. Imported only by Client
 * Components ('use client'). The server-side counterpart lives in
 * lib/db/supabase.ts and is gated by `import 'server-only'`.
 */
export function browserClient() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  if (!url || !anonKey) {
    throw new Error(
      'phishmail-triage: NEXT_PUBLIC_SUPABASE_URL or NEXT_PUBLIC_SUPABASE_ANON_KEY is missing. ' +
        'Copy .env.example to .env.local and fill in the Supabase values.',
    );
  }
  return createBrowserClient(url, anonKey);
}
