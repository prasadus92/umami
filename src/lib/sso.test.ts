import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { getSsoProvider, isSsoEnabled, resolveSsoUser } from './sso';

vi.mock('@/lib/password', () => ({ hashPassword: () => 'unusable-hash' }));

type Row = Record<string, any>;

function createDatabase({ accounts = [], users = [] }: { accounts?: Row[]; users?: Row[] }) {
  const matches = (row: Row, where: { field: string; value: unknown }[]) =>
    where.every(({ field, value }) => row[field] === value);

  return {
    findOne: vi.fn(async ({ model, where }) => {
      const rows = model === 'account' ? accounts : users;
      return rows.find(row => matches(row, where)) ?? null;
    }),
    create: vi.fn(async ({ data }) => ({ id: 'new-user', ...data })),
  };
}

function resolve(database: ReturnType<typeof createDatabase>, claims: Row, accountId = 'sub-1') {
  return resolveSsoUser(
    {
      protocol: 'oidc',
      providerId: 'oidc',
      accountKey: { issuer: 'https://idp.example.com', accountId },
      verifiedIdTokenClaims: claims,
      providerClaims: {},
      providerUser: { email: claims.email, emailVerified: false, name: '' },
    } as any,
    { database: database as any },
  );
}

beforeEach(() => {
  vi.stubEnv('SSO_ISSUER', 'https://idp.example.com/');
  vi.stubEnv('SSO_CLIENT_ID', 'umami');
  vi.stubEnv('SSO_CLIENT_SECRET', 'secret');
  vi.stubEnv('CLOUD_MODE', '');
  vi.stubEnv('SSO_AUTO_CREATE', '');
  vi.stubEnv('SSO_ALLOWED_DOMAINS', '');
  vi.stubEnv('SSO_DEFAULT_ROLE', '');
  vi.stubEnv('SSO_TRUST_EMAIL', '');
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('config', () => {
  test('is on only with an issuer, client id and secret', () => {
    expect(isSsoEnabled()).toBe(true);

    vi.stubEnv('SSO_CLIENT_SECRET', '');
    expect(isSsoEnabled()).toBe(false);
  });

  test('is off in cloud mode', () => {
    vi.stubEnv('CLOUD_MODE', '1');

    expect(isSsoEnabled()).toBe(false);
  });

  test('derives discovery from the issuer unless a discovery URL is set', () => {
    expect(getSsoProvider().oidcConfig.discoveryEndpoint).toBe(
      'https://idp.example.com/.well-known/openid-configuration',
    );

    vi.stubEnv(
      'SSO_DISCOVERY_URL',
      'https://idp.example.com/realms/x/.well-known/openid-configuration',
    );
    expect(getSsoProvider().oidcConfig.discoveryEndpoint).toBe(
      'https://idp.example.com/realms/x/.well-known/openid-configuration',
    );
  });

  test('requests openid, profile and email unless scopes are set', () => {
    expect(getSsoProvider().oidcConfig.scopes).toEqual(['openid', 'profile', 'email']);

    vi.stubEnv('SSO_SCOPES', 'openid email groups');
    expect(getSsoProvider().oidcConfig.scopes).toEqual(['openid', 'email', 'groups']);
  });
});

describe('resolveSsoUser', () => {
  test('signs a linked account in as its user, whatever the email says now', async () => {
    const database = createDatabase({
      accounts: [{ providerId: 'oidc', accountId: 'sub-1', userId: 'user-1' }],
    });

    await expect(
      resolve(database, { email: 'other@example.com', email_verified: false }),
    ).resolves.toEqual({
      action: 'link',
      userId: 'user-1',
      profile: 'preserve',
    });
  });

  test('refuses an email the provider has not verified', async () => {
    const database = createDatabase({ users: [{ id: 'user-1', email: 'bob@example.com' }] });

    await expect(resolve(database, { email: 'bob@example.com' })).resolves.toEqual({
      action: 'reject',
      code: 'sso-email-not-verified',
    });
  });

  test('accepts email_verified sent as a string', async () => {
    const database = createDatabase({ users: [{ id: 'user-1', email: 'bob@example.com' }] });

    await expect(
      resolve(database, { email: 'bob@example.com', email_verified: 'true' }),
    ).resolves.toMatchObject({
      action: 'link',
      userId: 'user-1',
    });
  });

  test('trusts an unverified email when the admin sets SSO_TRUST_EMAIL', async () => {
    vi.stubEnv('SSO_TRUST_EMAIL', '1');
    const database = createDatabase({ users: [{ id: 'user-1', email: 'bob@example.com' }] });

    await expect(resolve(database, { email: 'bob@example.com' })).resolves.toMatchObject({
      action: 'link',
      userId: 'user-1',
    });
  });

  test('links the user whose email matches, ignoring case', async () => {
    const database = createDatabase({ users: [{ id: 'user-1', email: 'bob@example.com' }] });

    await expect(
      resolve(database, { email: 'Bob@Example.com', email_verified: true }),
    ).resolves.toMatchObject({
      action: 'link',
      userId: 'user-1',
    });
  });

  test('links the user whose username is the email', async () => {
    const database = createDatabase({
      users: [{ id: 'user-2', name: 'bob@example.com', email: null }],
    });

    await expect(
      resolve(database, { email: 'bob@example.com', email_verified: true }),
    ).resolves.toMatchObject({
      action: 'link',
      userId: 'user-2',
    });
  });

  test('refuses an unknown user when auto-create is off', async () => {
    vi.stubEnv('SSO_ALLOWED_DOMAINS', 'example.com');
    const database = createDatabase({});

    await expect(
      resolve(database, { email: 'new@example.com', email_verified: true }),
    ).resolves.toEqual({
      action: 'reject',
      code: 'sso-user-not-found',
    });
    expect(database.create).not.toHaveBeenCalled();
  });

  test('auto-creates only inside the allowed domains', async () => {
    vi.stubEnv('SSO_AUTO_CREATE', '1');
    vi.stubEnv('SSO_ALLOWED_DOMAINS', 'example.com, example.org');
    const database = createDatabase({});

    await expect(
      resolve(database, { email: 'eve@evil.test', email_verified: true }),
    ).resolves.toMatchObject({
      action: 'reject',
    });
    expect(database.create).not.toHaveBeenCalled();

    await expect(
      resolve(database, { email: 'New@Example.org', email_verified: true }),
    ).resolves.toMatchObject({
      action: 'link',
      userId: 'new-user',
    });
    expect(database.create).toHaveBeenCalledWith(
      expect.objectContaining({
        model: 'user',
        data: expect.objectContaining({
          name: 'new@example.org',
          email: 'new@example.org',
          role: 'view-only',
          password: 'unusable-hash',
        }),
      }),
    );
  });

  test('refuses auto-create when no domains are allowed', async () => {
    vi.stubEnv('SSO_AUTO_CREATE', '1');
    const database = createDatabase({});

    await expect(
      resolve(database, { email: 'new@example.com', email_verified: true }),
    ).resolves.toMatchObject({
      action: 'reject',
    });
  });

  test('uses SSO_DEFAULT_ROLE for new users and ignores roles that do not exist', async () => {
    vi.stubEnv('SSO_AUTO_CREATE', '1');
    vi.stubEnv('SSO_ALLOWED_DOMAINS', 'example.com');

    vi.stubEnv('SSO_DEFAULT_ROLE', 'user');
    let database = createDatabase({});
    await resolve(database, { email: 'a@example.com', email_verified: true });
    expect(database.create.mock.calls[0][0].data.role).toBe('user');

    vi.stubEnv('SSO_DEFAULT_ROLE', 'team-owner');
    database = createDatabase({});
    await resolve(database, { email: 'b@example.com', email_verified: true });
    expect(database.create.mock.calls[0][0].data.role).toBe('view-only');
  });
});
