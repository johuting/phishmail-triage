import { test, expect } from '@playwright/test';

/**
 * Smoke e2e — hits every route the deployed site exposes and asserts the
 * page renders the right structural elements. Does NOT submit the form
 * end-to-end through Supabase / Anthropic / the reputation feeds; the
 * full submit→verdict round-trip is covered by the unit and integration
 * tests under tests/pipeline/, lib/pipeline/, and lib/analyzers/. The
 * full live pipeline e2e (against a real Supabase test branch) lands
 * in v0.2 once the Supabase preview-branch hook is wired in CI.
 */

test.describe('public surface', () => {
  test('home page renders the hero, the CTA buttons, and the dev-preview banner', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByRole('heading', { level: 1 })).toContainText(
      /phishing email triage/i,
    );
    await expect(page.getByRole('link', { name: /analyse an email/i })).toBeVisible();
    await expect(page.getByRole('link', { name: /read the architecture/i })).toBeVisible();
    await expect(page.getByText(/development preview/i)).toBeVisible();
  });

  test('header navigation lists Analyse / Architecture / Source', async ({ page }) => {
    await page.goto('/');
    const nav = page.locator('header nav');
    await expect(nav.getByRole('link', { name: 'Analyse' })).toBeVisible();
    await expect(nav.getByRole('link', { name: 'Architecture' })).toBeVisible();
    await expect(nav.getByRole('link', { name: 'Source' })).toBeVisible();
  });

  test('/analyze renders the upload form and the paste textarea', async ({ page }) => {
    await page.goto('/analyze');
    await expect(page.getByRole('heading', { name: /analyse a reported email/i })).toBeVisible();
    await expect(page.locator('input[type="file"][name="emlFile"]')).toBeVisible();
    await expect(page.locator('textarea[name="emlText"]')).toBeVisible();
    await expect(page.getByRole('button', { name: /analyse/i })).toBeVisible();
  });

  test('/limitations renders the markdown content from LIMITATIONS.md', async ({ page }) => {
    await page.goto('/limitations');
    await expect(page.getByRole('heading', { name: 'Limitations' })).toBeVisible();
    await expect(page.getByRole('heading', { name: /no dynamic attachment execution/i })).toBeVisible();
    await expect(page.getByRole('heading', { name: /no live url rendering/i })).toBeVisible();
  });

  test('/docs/architecture renders ARCHITECTURE.md', async ({ page }) => {
    await page.goto('/docs/architecture');
    await expect(
      page.getByRole('heading', { name: /phishing email triage analyser/i }),
    ).toBeVisible();
    await expect(page.getByRole('heading', { name: /design principles/i })).toBeVisible();
  });

  test('/login renders the email field and the magic-link button', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await expect(page.locator('input[type="email"]')).toBeVisible();
    await expect(page.getByRole('button', { name: /send magic link/i })).toBeVisible();
  });
});

test.describe('health endpoint', () => {
  test('/api/health returns 200 with the documented JSON shape', async ({ request }) => {
    const res = await request.get('/api/health');
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body).toHaveProperty('status');
    expect(['ok', 'degraded', 'down']).toContain(body.status);
    expect(body).toHaveProperty('toolVersion');
    expect(body).toHaveProperty('checks.supabase');
    expect(body).toHaveProperty('checks.anthropic');
    expect(body).toHaveProperty('checks.openPhishFeed');
    expect(body).toHaveProperty('checks.phishTankFeed');
  });
});

test.describe('protected routes', () => {
  // Without Supabase env vars, the middleware fails CLOSED and redirects
  // to /login with a configuration error. With Supabase configured, the
  // same redirect path runs but with a session-resolution result. Either
  // way the test asserts that an unauthenticated visit lands on /login.
  test('/dashboard redirects unauthenticated users to /login', async ({ page }) => {
    await page.goto('/dashboard');
    await expect(page).toHaveURL(/\/login/);
  });

  test('/report/{id} redirects unauthenticated users to /login', async ({ page }) => {
    await page.goto('/report/01234567-89ab-cdef-0123-456789abcdef');
    await expect(page).toHaveURL(/\/login/);
  });
});

test.describe('/api/triage validation', () => {
  test('rejects a body with neither rawEml nor rawEmlBase64', async ({ request }) => {
    const res = await request.post('/api/triage', {
      data: {},
      headers: { 'content-type': 'application/json' },
    });
    expect(res.status()).toBe(400);
    const body = await res.json();
    expect(body.error).toMatch(/rawEml/);
  });

  test('rejects invalid JSON', async ({ request }) => {
    const res = await request.post('/api/triage', {
      data: 'not json at all',
      headers: { 'content-type': 'application/json' },
    });
    expect(res.status()).toBe(400);
  });
});
