import { beforeEach, expect, test, vi } from 'vitest';
import { endUserSessions } from '@/lib/auth-server';
import { parseRequest } from '@/lib/request';
import { getUser, getUserByEmail, updateUser } from '@/queries/prisma';
import { POST } from './route';

vi.mock('@/lib/auth-server', () => ({ endUserSessions: vi.fn() }));
vi.mock('@/lib/password', () => ({ hashPassword: (value: string) => `hashed:${value}` }));
vi.mock('@/lib/request', () => ({ parseRequest: vi.fn() }));
vi.mock('@/permissions', () => ({
  canDeleteUser: vi.fn(),
  canUpdateUser: vi.fn().mockResolvedValue(true),
  canViewUser: vi.fn(),
}));
vi.mock('@/queries/prisma', () => ({
  deleteUser: vi.fn(),
  getUser: vi.fn(),
  getUserByEmail: vi.fn(),
  getUserByUsername: vi.fn(),
  updateUser: vi.fn(async (_id: string, data: any) => data),
}));

function postAs(user: { id: string; isAdmin: boolean }, body: Record<string, any>) {
  vi.mocked(parseRequest).mockResolvedValue({ auth: { user }, body, error: null } as any);

  return POST(new Request('http://localhost/api/users/user-1', { method: 'POST' }), {
    params: Promise.resolve({ userId: 'user-1' }),
  });
}

beforeEach(() => {
  vi.mocked(updateUser).mockClear();
  vi.mocked(endUserSessions).mockClear();
  vi.mocked(getUser).mockResolvedValue({ id: 'user-1', username: 'user' } as any);
});

// A user changing their own password must prove they know the current one, which only
// /api/me/password checks. Otherwise a stolen session becomes a permanent account takeover.
test('a user cannot set their own password through the user-management endpoint', async () => {
  const response = await postAs({ id: 'user-1', isAdmin: false }, { password: 'new-password' });

  expect(response.status).toBe(200);
  expect(updateUser).toHaveBeenCalledWith('user-1', {});
  expect(endUserSessions).not.toHaveBeenCalled();
});

test('an admin can still set a user password', async () => {
  await postAs({ id: 'admin-1', isAdmin: true }, { password: 'new-password' });

  expect(updateUser).toHaveBeenCalledWith('user-1', { password: 'hashed:new-password' });
});

test('an admin setting a password signs the user out everywhere', async () => {
  await postAs({ id: 'admin-1', isAdmin: true }, { password: 'new-password' });

  expect(endUserSessions).toHaveBeenCalledWith('user-1');
});

test('changing only the role keeps the user signed in', async () => {
  await postAs({ id: 'admin-1', isAdmin: true }, { role: 'view-only' });

  expect(endUserSessions).not.toHaveBeenCalled();
});

// Single sign-on links accounts by email, so setting one must stay with admins.
test('a user cannot set their own email', async () => {
  await postAs({ id: 'user-1', isAdmin: false }, { email: 'boss@example.com' });

  expect(updateUser).toHaveBeenCalledWith('user-1', {});
});

test('an admin sets a lowercase email and can clear it', async () => {
  vi.mocked(getUserByEmail).mockResolvedValue(null);

  await postAs({ id: 'admin-1', isAdmin: true }, { email: 'Bob@Example.com' });
  expect(updateUser).toHaveBeenLastCalledWith('user-1', { email: 'bob@example.com' });

  await postAs({ id: 'admin-1', isAdmin: true }, { email: '' });
  expect(updateUser).toHaveBeenLastCalledWith('user-1', { email: null });
});

test('an email already used by another user is refused', async () => {
  vi.mocked(getUserByEmail).mockResolvedValue({ id: 'user-2' } as any);

  const response = await postAs({ id: 'admin-1', isAdmin: true }, { email: 'taken@example.com' });

  expect(response.status).toBe(400);
  expect(updateUser).not.toHaveBeenCalled();
});
