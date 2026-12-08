import type { Metadata } from 'next';
import { getSsoName, isSsoEnabled } from '@/lib/sso';
import { LoginPage } from './LoginPage';

export const dynamic = 'force-dynamic';

export default async function () {
  if (process.env.DISABLE_LOGIN || process.env.CLOUD_MODE) {
    return null;
  }

  return <LoginPage ssoName={isSsoEnabled() ? getSsoName() : undefined} />;
}

export const metadata: Metadata = {
  title: 'Login',
};
