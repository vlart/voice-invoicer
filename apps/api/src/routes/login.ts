import { createHash, randomBytes } from 'node:crypto';
import { verify } from '@node-rs/argon2';
import type { FastifyInstance } from 'fastify';
import type { createDatabase } from '../database.js';
import { hashPassword } from '../auth/password.js';
import { credentialsBodySchema, normalizeEmail, publicUserSelect, userResponseSchema } from '../auth/contracts.js';
import type { Credentials } from '../auth/contracts.js';

const cookieName = 'voiceinvoice_session';
const lifetimeSeconds = 7 * 24 * 60 * 60;
const validToken = (token: string | undefined): token is string => typeof token === 'string' && /^[0-9a-f]{64}$/.test(token);
const hashToken = (token: string) => createHash('sha256').update(token).digest('hex');

export async function registerSessionRoutes(app: FastifyInstance, database: ReturnType<typeof createDatabase>, secureCookies: boolean) {
  const dummyHash = await hashPassword(randomBytes(32).toString('hex'));
  const cookieOptions = { httpOnly: true, sameSite: 'lax', secure: secureCookies, path: '/' } as const;

  app.addHook('onRequest', async (_request, reply) => {
    reply.header('Cache-Control', 'no-store');
  });

  app.post<{ Body: Credentials }>('/api/v1/auth/login', {
    bodyLimit: 8 * 1024,
    preValidation: async (request) => normalizeEmail(request),
    schema: {
      body: {
        ...credentialsBodySchema,
        properties: { ...credentialsBodySchema.properties, password: { type: 'string', minLength: 1, maxLength: 128 } },
      },
      response: { 200: userResponseSchema },
    },
  }, async (request, reply) => {
    const user = await database.user.findUnique({ where: { email: request.body.email } });
    const matches = await verify(user?.passwordHash ?? dummyHash, request.body.password);
    if (!user || !matches) {
      return reply.code(401).send({ error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password', details: [] } });
    }

    const token = randomBytes(32).toString('hex');
    const previousToken = request.cookies[cookieName];
    const expiresAt = new Date(Date.now() + lifetimeSeconds * 1000);
    await database.$transaction(async (tx) => {
      if (validToken(previousToken)) {
        await tx.session.deleteMany({ where: { tokenHash: hashToken(previousToken), userId: user.id } });
      }
      await tx.session.create({ data: { tokenHash: hashToken(token), userId: user.id, expiresAt } });
    });
    reply.setCookie(cookieName, token, { ...cookieOptions, maxAge: lifetimeSeconds });
    return { user: { id: user.id, email: user.email, createdAt: user.createdAt } };
  });

  app.post('/api/v1/auth/logout', { bodyLimit: 1024 }, async (request, reply) => {
    const token = request.cookies[cookieName];
    if (validToken(token)) {
      await database.session.deleteMany({ where: { tokenHash: hashToken(token) } });
    }
    reply.clearCookie(cookieName, cookieOptions);
    return reply.code(204).send();
  });

  app.get<{ Querystring: Record<string, never> }>('/api/v1/auth/me', {
    schema: {
      querystring: { type: 'object', additionalProperties: false, properties: {} },
      response: { 200: userResponseSchema },
    },
  }, async (request, reply) => {
    const token = request.cookies[cookieName];
    const session = validToken(token) ? await database.session.findUnique({
      where: { tokenHash: hashToken(token) },
      select: { expiresAt: true, user: { select: publicUserSelect } },
    }) : null;
    if (!session || session.expiresAt.getTime() <= Date.now()) {
      if (token !== undefined) reply.clearCookie(cookieName, cookieOptions);
      return reply.code(401).send({ error: { code: 'UNAUTHENTICATED', message: 'Authentication required', details: [] } });
    }
    return { user: session.user };
  });
}
