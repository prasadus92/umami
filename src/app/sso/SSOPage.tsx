'use client';
import { Loading } from '@umami/react-zen';
import { useRouter, useSearchParams } from 'next/navigation';
import { useEffect } from 'react';
import { useApi } from '@/components/hooks';

function isSafeRedirectUrl(url: string): boolean {
  // Must start with a single slash (relative path)
  // Block protocol handlers (javascript:, data:, etc.) and protocol-relative URLs (//)
  return url.startsWith('/') && !url.startsWith('//') && !url.includes(':');
}

export function SSOPage() {
  const router = useRouter();
  const { post } = useApi();
  const search = useSearchParams();
  const url = search.get('url');
  const token = search.get('token');

  useEffect(() => {
    if (url && token) {
      if (!isSafeRedirectUrl(url)) {
        router.push('/');
        return;
      }

      post('/auth/sso', {}, { authorization: `Bearer ${token}` })
        .then(() => router.push(url))
        .catch(() => router.push('/login'));
    }
  }, [router, post, url, token]);

  return <Loading placement="absolute" />;
}
