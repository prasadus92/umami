import type {
  SSOUserResolution,
  SSOUserResolutionContext,
  SSOUserResolutionInput,
} from '@better-auth/sso';
import { ROLES } from '@/lib/constants';
import { getRandomChars } from '@/lib/generate';
import { hashPassword } from '@/lib/password';

export const SSO_PROVIDER_ID = 'oidc';

const USER_ROLES: string[] = [ROLES.admin, ROLES.user, ROLES.viewOnly];

function getList(value = '') {
  return value
    .split(/[\s,]+/)
    .map(item => item.trim().toLowerCase())
    .filter(Boolean);
}

export function isSsoEnabled() {
  const { CLOUD_MODE, SSO_ISSUER, SSO_CLIENT_ID, SSO_CLIENT_SECRET } = process.env;

  return !CLOUD_MODE && !!SSO_ISSUER && !!SSO_CLIENT_ID && !!SSO_CLIENT_SECRET;
}

export function getSsoName() {
  return process.env.SSO_NAME || 'SSO';
}

export function getSsoProvider() {
  const issuer = process.env.SSO_ISSUER.replace(/\/+$/, '');
  const scopes = getList(process.env.SSO_SCOPES);

  return {
    providerId: SSO_PROVIDER_ID,
    domain: getList(process.env.SSO_ALLOWED_DOMAINS)[0] || new URL(issuer).hostname,
    oidcConfig: {
      issuer,
      discoveryEndpoint:
        process.env.SSO_DISCOVERY_URL || `${issuer}/.well-known/openid-configuration`,
      clientId: process.env.SSO_CLIENT_ID,
      clientSecret: process.env.SSO_CLIENT_SECRET,
      scopes: scopes.length ? scopes : ['openid', 'profile', 'email'],
      pkce: true,
    },
  };
}

// Some providers, such as Cloudflare Access and Microsoft Entra, never send email_verified. SSO_TRUST_EMAIL is for an
// admin who vouches for every email their provider issues.
function isEmailVerified(input: SSOUserResolutionInput) {
  if (process.env.SSO_TRUST_EMAIL) {
    return true;
  }

  if (input.protocol !== 'oidc') {
    return false;
  }

  return [input.verifiedIdTokenClaims.email_verified, input.providerClaims.email_verified].some(
    value => value === true || value === 'true',
  );
}

// Runs inside Better Auth's sign-in transaction. Its user model maps `name` to Umami's username.
export async function resolveSsoUser(
  input: SSOUserResolutionInput,
  { database }: SSOUserResolutionContext,
): Promise<SSOUserResolution> {
  const { providerId, accountKey, providerUser } = input;

  const account = await database.findOne<{ userId: string }>({
    model: 'account',
    where: [
      { field: 'providerId', value: providerId },
      { field: 'accountId', value: accountKey.accountId },
    ],
  });

  if (account) {
    return { action: 'link', userId: account.userId, profile: 'preserve' };
  }

  const email = isEmailVerified(input) ? String(providerUser.email ?? '').toLowerCase() : '';

  if (!email) {
    return { action: 'reject', code: 'sso-email-not-verified' };
  }

  // Admins set emails and usernames, so a match on either is theirs to vouch for.
  const user =
    (await database.findOne<{ id: string }>({
      model: 'user',
      where: [{ field: 'email', value: email }],
    })) ??
    (await database.findOne<{ id: string }>({
      model: 'user',
      where: [{ field: 'name', value: email }],
    }));

  if (user) {
    return { action: 'link', userId: user.id, profile: 'preserve' };
  }

  const domain = email.split('@')[1];

  if (!process.env.SSO_AUTO_CREATE || !getList(process.env.SSO_ALLOWED_DOMAINS).includes(domain)) {
    return { action: 'reject', code: 'sso-user-not-found' };
  }

  const role = process.env.SSO_DEFAULT_ROLE;

  const created = await database.create<Record<string, unknown>, { id: string }>({
    model: 'user',
    data: {
      name: email,
      email,
      emailVerified: true,
      role: USER_ROLES.includes(role) ? role : ROLES.viewOnly,
      password: hashPassword(getRandomChars(32)),
      createdAt: new Date(),
      updatedAt: new Date(),
    },
  });

  return { action: 'link', userId: created.id, profile: 'preserve' };
}
