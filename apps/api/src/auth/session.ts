import type { FastifyInstance } from 'fastify';
import { createHash } from 'node:crypto';
import type { createDatabase } from '../database.js';
import { publicUserSelect } from './contracts.js';

export const cookieName = 'voiceinvoice_session';
export const validToken = (token: string | undefined): token is string => typeof token === 'string' && /^[0-9a-f]{64}$/.test(token);
export const hashToken = (token: string) => createHash('sha256').update(token).digest('hex');

export async function getSessionUser(database: ReturnType<typeof createDatabase>, token: string | undefined) {
  if (!validToken(token)) return null;
  const session = await database.session.findUnique({
    where: { tokenHash: hashToken(token) },
    select: { expiresAt: true, user: { select: publicUserSelect } },
  });
  return session && session.expiresAt.getTime() > Date.now() ? session.user : null;
}

declare module 'fastify' {
  interface FastifyRequest {
    authenticatedUserId: string | null;
  }
}

export function protectWithSession(app: FastifyInstance, database: ReturnType<typeof createDatabase>) {
  app.decorateRequest('authenticatedUserId', null);
  app.addHook('onRequest', async (request, reply) => {
    const user = await getSessionUser(database, request.cookies[cookieName]);
    if (!user) {
      return reply.code(401).send({ error: { code: 'UNAUTHENTICATED', message: 'Authentication required', details: [] } });
    }
    request.authenticatedUserId = user.id;
    reply.header('Cache-Control', 'no-store');
  });
}
