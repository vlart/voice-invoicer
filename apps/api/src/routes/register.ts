import { hashPassword } from '../auth/password.js';
import { credentialsBodySchema, normalizeEmail, publicUserSelect, userResponseSchema } from '../auth/contracts.js';
import type { Credentials } from '../auth/contracts.js';
import type { FastifyInstance } from 'fastify';
import type { createDatabase } from '../database.js';
import { Prisma } from '../generated/prisma/client.js';

export function registerRegistrationRoute(app: FastifyInstance, database: ReturnType<typeof createDatabase>) {
  app.post<{ Body: Credentials }>('/api/v1/auth/register', {
    bodyLimit: 8 * 1024,
    preValidation: async (request) => normalizeEmail(request),
    schema: { body: credentialsBodySchema, response: { 201: userResponseSchema } },
  }, async (request, reply) => {
    const passwordHash = await hashPassword(request.body.password);
    try {
      const user = await database.user.create({
        data: { email: request.body.email, passwordHash },
        select: publicUserSelect,
      });
      return reply.code(201).send({ user });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        return reply.code(409).send({
          error: { code: 'EMAIL_ALREADY_EXISTS', message: 'Email is already registered', details: [] },
        });
      }
      throw error;
    }
  });
}
