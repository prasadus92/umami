import { beforeEach, expect, test, vi } from 'vitest';
import { createSession, endUserSessions } from '@/lib/auth-server';
import { checkPassword, hashPassword } from '@/lib/password';
import { parseRequest } from '@/lib/request';
import { getUser, updateUser } from '@/queries/prisma/user';
import { POST } from './route';

vi.mock('@/lib/request', () => ({
  parseRequest: vi.fn(),
}));

vi.mock('@/queries/prisma/user', () => ({
  getUser: vi.fn(),
  updateUser: vi.fn(),
}));

vi.mock('@/lib/auth-server', () => ({
  createSession: vi.fn(),
  endUserSessions: vi.fn(),
}));

vi.mock('@/lib/password', () => ({
  checkPassword: vi.fn(),
  hashPassword: vi.fn(),
}));

const parseRequestMock = vi.mocked(parseRequest);
const getUserMock = vi.mocked(getUser);
const updateUserMock = vi.mocked(updateUser);
const checkPasswordMock = vi.mocked(checkPassword);
const hashPasswordMock = vi.mocked(hashPassword);
const createSessionMock = vi.mocked(createSession);
const endUserSessionsMock = vi.mocked(endUserSessions);

beforeEach(() => {
  parseRequestMock.mockReset();
  getUserMock.mockReset();
  updateUserMock.mockReset();
  checkPasswordMock.mockReset();
  hashPasswordMock.mockReset();
  createSessionMock.mockReset();
  endUserSessionsMock.mockReset();
});

function mockSuccessfulChange() {
  parseRequestMock.mockResolvedValue({
    auth: { user: { id: 'admin-user' } },
    body: { currentPassword: 'umami', newPassword: 'new-password' },
    error: undefined,
  } as any);
  getUserMock.mockResolvedValue({
    id: 'admin-user',
    role: 'admin',
    password: 'seeded-password',
  } as any);
  checkPasswordMock.mockReturnValue(true);
  hashPasswordMock.mockReturnValue('new-password-hash');
  updateUserMock.mockResolvedValue({ id: 'admin-user' } as any);
  createSessionMock.mockResolvedValue({
    token: 'new-session-token',
    headers: new Headers({ 'set-cookie': 'umami.session_token=signed; HttpOnly' }),
  });
}

function changePassword() {
  return POST(new Request('http://localhost/api/me/password', { method: 'POST' }));
}

test('POST ends every session and keeps the user signed in with a new one', async () => {
  // Changing the password ends every existing session, including the one used here.
  mockSuccessfulChange();

  const response = await changePassword();

  expect(endUserSessionsMock).toHaveBeenCalledWith('admin-user');
  expect(createSessionMock).toHaveBeenCalledWith(expect.any(Request), 'admin-user');
  expect(endUserSessionsMock.mock.invocationCallOrder[0]).toBeLessThan(
    createSessionMock.mock.invocationCallOrder[0],
  );
  expect(response.headers.get('set-cookie')).toContain('umami.session_token=signed');
  await expect(response.json()).resolves.toMatchObject({
    id: 'admin-user',
    token: 'new-session-token',
  });
});

test('POST does not issue a session when the current password is wrong', async () => {
  mockSuccessfulChange();
  checkPasswordMock.mockReturnValue(false);

  const response = await changePassword();

  expect(response.status).toBe(400);
  expect(endUserSessionsMock).not.toHaveBeenCalled();
  expect(createSessionMock).not.toHaveBeenCalled();
  expect(updateUserMock).not.toHaveBeenCalled();
});

// The user can be deleted after the request was authenticated.
test('POST returns 404 when the user no longer exists', async () => {
  parseRequestMock.mockResolvedValue({
    auth: { user: { id: 'deleted-user' } },
    body: { currentPassword: 'old-password', newPassword: 'new-password' },
    error: undefined,
  } as any);
  getUserMock.mockResolvedValue(null);

  const response = await POST(new Request('http://localhost/api/me/password', { method: 'POST' }));

  expect(response.status).toBe(404);
  expect(updateUserMock).not.toHaveBeenCalled();
});
