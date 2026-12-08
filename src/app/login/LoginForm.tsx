import {
  Button,
  Column,
  Form,
  FormButtons,
  FormField,
  FormSubmitButton,
  Heading,
  Icon,
  PasswordField,
  TextField,
} from '@umami/react-zen';
import { useRouter, useSearchParams } from 'next/navigation';
import { useApi, useMessages, useUpdateQuery } from '@/components/hooks';
import { Logo } from '@/components/svg';
import { consumeReturnUrl } from '@/lib/return-url';
import { SSO_PROVIDER_ID } from '@/lib/sso';
import { setUser } from '@/store/app';

export function LoginForm({ ssoName }: { ssoName?: string }) {
  const { t, labels, getErrorMessage } = useMessages();
  const router = useRouter();
  const search = useSearchParams();
  const { post } = useApi();
  const { mutateAsync, error } = useUpdateQuery('/auth/login');
  const ssoError = search.get('error');

  const handleSubmit = async (data: any) => {
    await mutateAsync(data, {
      onSuccess: async (response: any) => {
        if (response.requiresTwoFactor) {
          sessionStorage.setItem('umami.partial-token', response.partialToken);
          router.push('/login/two-factor');
          return;
        }
        setUser(response.user);
        router.push(consumeReturnUrl() ?? '/');
      },
    });
  };

  const handleSso = async () => {
    const basePath = process.env.basePath || '';
    const { url } = await post('/auth/sign-in/sso', {
      providerId: SSO_PROVIDER_ID,
      callbackURL: `${basePath}/`,
      errorCallbackURL: `${basePath}/login`,
    });

    window.location.href = url;
  };

  return (
    <Column justifyContent="center" alignItems="center" gap="6">
      <Icon size="lg">
        <Logo />
      </Icon>
      <Heading>umami</Heading>
      <Form
        onSubmit={handleSubmit}
        error={getErrorMessage(
          error ?? (ssoError ? Object.assign(new Error(ssoError), { code: ssoError }) : undefined),
        )}
        defaultValues={{ username: '', password: '' }}
        style={{ minWidth: 300 }}
      >
        <FormField
          label={t(labels.username)}
          data-test="input-username"
          name="username"
          rules={{ required: t(labels.required) }}
        >
          <TextField autoComplete="username" autoFocus />
        </FormField>

        <FormField
          label={t(labels.password)}
          data-test="input-password"
          name="password"
          rules={{ required: t(labels.required) }}
        >
          <PasswordField autoComplete="current-password" />
        </FormField>
        <FormButtons>
          <FormSubmitButton data-test="button-submit" style={{ flex: 1 }} disabled={false}>
            {t(labels.login)}
          </FormSubmitButton>
        </FormButtons>
        {ssoName && (
          <Button data-test="button-sso" type="button" onClick={handleSso}>
            {t(labels.signInWith, { name: ssoName })}
          </Button>
        )}
      </Form>
    </Column>
  );
}
