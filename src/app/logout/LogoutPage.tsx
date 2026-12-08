'use client';
import { useRouter } from 'next/navigation';
import { useEffect } from 'react';
import { useApi } from '@/components/hooks';
import { setUser } from '@/store/app';

export function LogoutPage() {
  const router = useRouter();
  const { post } = useApi();

  useEffect(() => {
    async function logout() {
      try {
        await post('/auth/logout');
      } catch {
        // The local logout below must still happen if the server call fails.
      } finally {
        setUser(null);
        window.location.href = `${process.env.basePath || ''}/login`;
      }
    }

    logout();
  }, [router, post]);

  return null;
}
