import { getAuth } from '@/lib/auth-server';
import { notFound } from '@/lib/response';
import { isSsoEnabled, SSO_PROVIDER_ID } from '@/lib/sso';

// Only the SSO sign-in flow is served by Better Auth. Everything else goes through Umami's routes.
const SSO_PATHS = ['/api/auth/sign-in/sso', `/api/auth/sso/callback/${SSO_PROVIDER_ID}`];

async function handler(request: Request) {
  const url = new URL(request.url);

  if (!isSsoEnabled() || !SSO_PATHS.includes(url.pathname)) {
    return notFound();
  }

  // Next.js strips the base path, and Better Auth needs it to build the callback URL.
  url.pathname = `${process.env.basePath || ''}${url.pathname}`;

  return getAuth().handler(new Request(url, request));
}

export { handler as GET, handler as POST };
