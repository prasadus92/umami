import { sso } from '@better-auth/sso';
import { type BetterAuthPlugin, betterAuth } from 'better-auth';
import { prismaAdapter } from 'better-auth/adapters/prisma';
import { createAuthEndpoint } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import { bearer } from 'better-auth/plugins';
import debug from 'debug';
import { z } from 'zod';
import { AUTH_SESSION_TTL } from '@/lib/constants';
import { secret, uuid } from '@/lib/crypto';
import prisma from '@/lib/prisma';
import { getSsoProvider, isSsoEnabled, resolveSsoUser } from '@/lib/sso';

const log = debug('umami:auth-server');

const BETTER_AUTH = 'better-auth';
const BASE_PATH = process.env.basePath || '';

// Umami checks passwords and 2FA itself, then calls this to issue the session.
const umamiSession = {
  id: 'umami-session',
  endpoints: {
    createUmamiSession: createAuthEndpoint(
      '/umami/session',
      {
        method: 'POST',
        body: z.object({
          userId: z.string(),
          twoFactorSetup: z.boolean().optional(),
          dontRememberMe: z.boolean().optional(),
        }),
      },
      async ctx => {
        const { userId, twoFactorSetup = false, dontRememberMe = false } = ctx.body;
        const { internalAdapter } = ctx.context;

        const user = await internalAdapter.findUserById(userId);
        const session = await internalAdapter.createSession(userId, dontRememberMe, {
          twoFactorSetup,
        });

        await setSessionCookie(ctx, { session, user }, dontRememberMe);

        return ctx.json({ token: session.token });
      },
    ),
  },
} satisfies BetterAuthPlugin;

function createAuth() {
  const ssoProvider = isSsoEnabled() ? getSsoProvider() : null;

  return betterAuth({
    secret: secret(),
    basePath: `${BASE_PATH}/api/auth`,
    // Better Auth only fetches OIDC discovery from trusted origins.
    trustedOrigins: ssoProvider ? [new URL(ssoProvider.oidcConfig.discoveryEndpoint).origin] : [],
    database: prismaAdapter(prisma.client, { provider: 'postgresql', transaction: true }),
    user: {
      modelName: 'user',
      fields: {
        name: 'username',
        image: 'logoUrl',
      },
      additionalFields: {
        role: { type: 'string', input: false },
        password: { type: 'string', input: false, returned: false },
      },
    },
    session: {
      // "session" is the analytics visitor table.
      modelName: 'authSession',
      expiresIn: AUTH_SESSION_TTL,
      disableSessionRefresh: true,
      additionalFields: {
        twoFactorSetup: { type: 'boolean', required: false, input: false },
      },
    },
    onAPIError: {
      errorURL: `${BASE_PATH}/login`,
    },
    advanced: {
      cookiePrefix: 'umami',
      trustedProxyHeaders: true,
      useSecureCookies: process.env.COOKIE_SECURE
        ? !['0', 'false'].includes(process.env.COOKIE_SECURE)
        : (process.env.CLOUD_URL || '').startsWith('https://'),
      database: {
        generateId: () => uuid(),
      },
    },
    plugins: [
      bearer(),
      umamiSession,
      ...(ssoProvider ? [sso({ defaultSSO: [ssoProvider], resolveUser: resolveSsoUser })] : []),
    ],
  });
}

let auth: ReturnType<typeof createAuth>;

// Created on first use, so importing this module needs no APP_SECRET or database.
export function getAuth() {
  auth ??= globalThis[BETTER_AUTH] || createAuth();

  if (process.env.NODE_ENV !== 'production') {
    globalThis[BETTER_AUTH] = auth;
  }

  return auth;
}

export async function getSession(request: Request) {
  return getAuth()
    .api.getSession({ headers: request.headers })
    .catch(e => {
      log(e);
      return null;
    });
}

export async function createSession(
  request: Request,
  userId: string,
  options: { twoFactorSetup?: boolean; dontRememberMe?: boolean } = {},
) {
  const { headers, response } = await getAuth().api.createUmamiSession({
    body: { userId, ...options },
    headers: request.headers,
    returnHeaders: true,
  });

  return { token: response.token, headers };
}

export async function endSession(request: Request) {
  const { headers } = await getAuth().api.signOut({
    headers: request.headers,
    returnHeaders: true,
  });

  return headers;
}

export async function endUserSessions(userId: string) {
  const { internalAdapter } = await getAuth().$context;

  await internalAdapter.deleteUserSessions(userId);
}
