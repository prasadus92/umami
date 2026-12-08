import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { getAuth } from '@/lib/auth-server';
import { GET, POST } from './route';

vi.mock('@/lib/auth-server', () => {
  const handler = vi.fn(async () => new Response(null, { status: 302 }));
  return { getAuth: () => ({ handler }) };
});

const handler = vi.mocked(getAuth().handler);

beforeEach(() => {
  handler.mockClear();
  vi.stubEnv('SSO_ISSUER', 'https://idp.example.com');
  vi.stubEnv('SSO_CLIENT_ID', 'umami');
  vi.stubEnv('SSO_CLIENT_SECRET', 'secret');
  vi.stubEnv('CLOUD_MODE', '');
  vi.stubEnv('basePath', '');
});

afterEach(() => {
  vi.unstubAllEnvs();
});

test('serves the SSO sign-in and callback', async () => {
  await POST(new Request('http://localhost/api/auth/sign-in/sso', { method: 'POST' }));
  await GET(new Request('http://localhost/api/auth/sso/callback/oidc?code=c&state=s'));

  expect(handler).toHaveBeenCalledTimes(2);
});

test('does not serve any other Better Auth endpoint', async () => {
  for (const path of [
    '/api/auth/sign-in/email',
    '/api/auth/sign-up/email',
    '/api/auth/get-session',
    '/api/auth/sso/register',
    '/api/auth/sso/callback/other',
    '/api/auth/umami/session',
  ]) {
    const response = await POST(new Request(`http://localhost${path}`, { method: 'POST' }));

    expect(response.status, path).toBe(404);
  }

  expect(handler).not.toHaveBeenCalled();
});

test('serves nothing when SSO is off', async () => {
  vi.stubEnv('SSO_CLIENT_SECRET', '');

  const response = await POST(
    new Request('http://localhost/api/auth/sign-in/sso', { method: 'POST' }),
  );

  expect(response.status).toBe(404);
  expect(handler).not.toHaveBeenCalled();
});

test('restores the base path that Next.js strips', async () => {
  vi.stubEnv('basePath', '/analytics');

  await GET(new Request('http://localhost/api/auth/sso/callback/oidc?code=c&state=s'));

  const [request] = handler.mock.calls[0] as unknown as [Request];
  expect(new URL(request.url).pathname).toBe('/analytics/api/auth/sso/callback/oidc');
});
