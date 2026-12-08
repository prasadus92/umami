import { beforeEach, expect, test, vi } from 'vitest';
import { render, screen, userEvent, waitFor } from '@/test/render';
import { LoginForm } from './LoginForm';

const mockPost = vi.fn();

vi.mock('@/components/hooks', async () => {
  const actual = await vi.importActual<typeof import('@/components/hooks')>('@/components/hooks');

  return {
    ...actual,
    useApi: () => ({ post: mockPost }),
    useUpdateQuery: () => ({ mutateAsync: vi.fn(), error: null }),
  };
});

beforeEach(() => {
  mockPost.mockReset();
});

test('shows no single sign-on button when SSO is off', async () => {
  render(<LoginForm />);

  expect(await screen.findByRole('button', { name: 'Login' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Sign in with/ })).not.toBeInTheDocument();
});

test('starts single sign-on with the configured provider', async () => {
  mockPost.mockResolvedValue({ url: 'https://idp.example.com/authorize?state=s' });
  const assign = vi.spyOn(window, 'location', 'get').mockReturnValue({ href: '' } as Location);

  render(<LoginForm ssoName="Google" />);
  await userEvent.click(await screen.findByRole('button', { name: 'Sign in with Google' }));

  await waitFor(() =>
    expect(mockPost).toHaveBeenCalledWith('/auth/sign-in/sso', {
      providerId: 'oidc',
      callbackURL: '/',
      errorCallbackURL: '/login',
    }),
  );
  assign.mockRestore();
});

test('explains why single sign-on was refused', async () => {
  render(<LoginForm ssoName="Google" />, { route: '/login?error=sso-user-not-found' });

  expect(
    await screen.findByText(
      'No account matches this sign-in. Ask an admin to add your email to your account.',
    ),
  ).toBeInTheDocument();
});
