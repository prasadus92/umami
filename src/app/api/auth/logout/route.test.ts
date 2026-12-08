import { beforeEach, expect, test, vi } from 'vitest';
import { endSession } from '@/lib/auth-server';
import { parseRequest } from '@/lib/request';
import { POST } from './route';

vi.mock('@/lib/auth-server', () => ({
  endSession: vi.fn(),
}));

vi.mock('@/lib/request', () => ({
  parseRequest: vi.fn(),
}));

const endSessionMock = vi.mocked(endSession);
const parseRequestMock = vi.mocked(parseRequest);

beforeEach(() => {
  endSessionMock.mockReset();
  parseRequestMock.mockReset();
});

test('POST ends the session and clears its cookie', async () => {
  parseRequestMock.mockResolvedValue({ auth: { user: { id: 'user-1' } }, error: undefined } as any);
  endSessionMock.mockResolvedValue(
    new Headers({ 'set-cookie': 'umami.session_token=; Max-Age=0' }),
  );

  const request = new Request('http://localhost/api/auth/logout', { method: 'POST' });
  const response = await POST(request);

  expect(endSessionMock).toHaveBeenCalledWith(request);
  expect(response.headers.get('set-cookie')).toContain('Max-Age=0');
  expect(response.status).toBe(200);
});

test('POST does not end a session when auth fails', async () => {
  parseRequestMock.mockResolvedValue({
    auth: null,
    error: () => new Response(null, { status: 401 }),
  } as any);

  const response = await POST(new Request('http://localhost/api/auth/logout', { method: 'POST' }));

  expect(endSessionMock).not.toHaveBeenCalled();
  expect(response.status).toBe(401);
});
