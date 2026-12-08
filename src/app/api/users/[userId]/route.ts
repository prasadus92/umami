import { z } from 'zod';
import { endUserSessions } from '@/lib/auth-server';
import { hashPassword } from '@/lib/password';
import { parseRequest } from '@/lib/request';
import { badRequest, json, notFound, ok, unauthorized } from '@/lib/response';
import { userRoleParam } from '@/lib/schema';
import { canDeleteUser, canUpdateUser, canViewUser } from '@/permissions';
import {
  deleteUser,
  getUser,
  getUserByEmail,
  getUserByUsername,
  updateUser,
} from '@/queries/prisma';

export async function GET(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  const { auth, error } = await parseRequest(request);

  if (error) {
    return error();
  }

  const { userId } = await params;

  if (!(await canViewUser(auth, userId))) {
    return unauthorized();
  }

  const user = await getUser(userId);

  return json(user);
}

export async function POST(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  const schema = z.object({
    username: z.string().max(255).optional(),
    password: z.string().min(8).max(255).optional(),
    role: userRoleParam.optional(),
    email: z.union([z.email().max(320), z.literal('')]).optional(),
  });

  const { auth, body, error } = await parseRequest(request, schema);

  if (error) {
    return error();
  }

  const { userId } = await params;

  if (!(await canUpdateUser(auth, userId))) {
    return unauthorized();
  }

  const { username, password, role, email } = body;

  const user = await getUser(userId);

  if (!user) {
    return notFound();
  }

  const data: any = {};

  // Only admin can change these fields. Users change their own password through
  // /api/me/password, which requires the current password.
  if (password && auth.user.isAdmin) {
    data.password = hashPassword(password);
  }

  if (role && auth.user.isAdmin) {
    data.role = role;
  }

  if (username && auth.user.isAdmin) {
    data.username = username.toLowerCase();
  }

  // Single sign-on links an account by this email, so only an admin sets it.
  if (email !== undefined && auth.user.isAdmin) {
    data.email = email ? email.toLowerCase() : null;
  }

  // Check when username changes
  if (data.username && user.username !== data.username) {
    const existingUser = await getUserByUsername(data.username);

    if (existingUser && existingUser.id !== userId) {
      return badRequest({ message: 'User already exists' });
    }
  }

  if (data.email && user.email !== data.email) {
    const existingUser = await getUserByEmail(data.email, { showDeleted: true });

    if (existingUser && existingUser.id !== userId) {
      return badRequest({ message: 'Email already in use' });
    }
  }

  const updated = await updateUser(userId, data);

  if (data.password) {
    await endUserSessions(userId);
  }

  return json(updated);
}

export async function DELETE(
  request: Request,
  { params }: { params: Promise<{ userId: string }> },
) {
  const { auth, error } = await parseRequest(request);

  if (error) {
    return error();
  }

  const { userId } = await params;

  if (!(await canDeleteUser(auth))) {
    return unauthorized();
  }

  if (userId === auth.user.id) {
    return badRequest({ message: 'You cannot delete yourself.' });
  }

  await deleteUser(userId);

  return ok();
}
