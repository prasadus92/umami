import { createSession } from '@/lib/auth-server';
import { parseRequest } from '@/lib/request';
import { json } from '@/lib/response';

export async function POST(request: Request) {
  const { auth, error } = await parseRequest(request);

  if (error) {
    return error();
  }

  const { token, headers } = await createSession(request, auth.user.id, { dontRememberMe: true });

  return json({ user: auth.user, token }, headers);
}
