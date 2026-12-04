import type { FastifyInstance } from 'fastify';
import type { createDatabase } from '../database.js';
import { cookieName, getSessionUser } from '../auth/session.js';

declare module 'fastify' {
  interface FastifyRequest {
    customerOwnerId: string | null;
  }
}

type CustomerInput = { name: string; email?: string; phone?: string };

const customerSelect = { id: true, name: true, email: true, phone: true, createdAt: true } as const;

const customerSchema = {
  type: 'object', additionalProperties: false,
  required: ['id', 'name', 'email', 'phone', 'createdAt'],
  properties: {
    id: { type: 'string', format: 'uuid' }, name: { type: 'string' },
    email: { type: ['string', 'null'] }, phone: { type: ['string', 'null'] },
    createdAt: { type: 'string', format: 'date-time' },
  },
};

export async function registerCustomerRoutes(app: FastifyInstance, database: ReturnType<typeof createDatabase>) {
  app.decorateRequest('customerOwnerId', null);
  app.addHook('onRequest', async (request, reply) => {
    const user = await getSessionUser(database, request.cookies[cookieName]);
    if (!user) {
      return reply.code(401).send({ error: { code: 'UNAUTHENTICATED', message: 'Authentication required', details: [] } });
    }
    request.customerOwnerId = user.id;
    reply.header('Cache-Control', 'no-store');
  });

  app.get<{ Querystring: { limit?: string; cursor?: string } }>('/api/v1/customers', {
    schema: {
      querystring: {
        type: 'object', additionalProperties: false,
        properties: {
          limit: { type: 'string', pattern: '^(100|[1-9][0-9]?)$' },
          cursor: { type: 'string', format: 'uuid' },
        },
      },
      response: {
        200: {
          type: 'object', additionalProperties: false, required: ['customers', 'nextCursor'],
          properties: {
            customers: { type: 'array', items: customerSchema },
            nextCursor: { type: ['string', 'null'], format: 'uuid' },
          },
        },
      },
    },
  }, async (request) => {
    const limit = Number(request.query.limit ?? '20');
    const rows = await database.customer.findMany({
      where: {
        ownerId: request.customerOwnerId!,
        ...(request.query.cursor ? { id: { gt: request.query.cursor } } : {}),
      },
      orderBy: { id: 'asc' },
      take: limit + 1,
      select: customerSelect,
    });
    const customers = rows.slice(0, limit);
    return {
      customers,
      nextCursor: rows.length > limit ? customers[customers.length - 1]!.id : null,
    };
  });

  app.post<{ Body: CustomerInput }>('/api/v1/customers', {
    bodyLimit: 8 * 1024,
    preValidation: async (request) => {
      const body = request.body;
      if (!body) return;
      if (typeof body.name === 'string') body.name = body.name.trim();
      if (typeof body.email === 'string') body.email = body.email.trim().toLowerCase();
      if (typeof body.phone === 'string') body.phone = body.phone.trim();
    },
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['name'],
        properties: {
          name: { type: 'string', minLength: 1, maxLength: 200 },
          email: { type: 'string', format: 'email', maxLength: 254 },
          phone: { type: 'string', minLength: 1, maxLength: 40 },
        },
      },
      response: {
        201: {
          type: 'object', additionalProperties: false, required: ['customer'],
          properties: {
            customer: customerSchema,
          },
        },
      },
    },
  }, async (request, reply) => {
    const customer = await database.customer.create({
      data: {
        ownerId: request.customerOwnerId!, name: request.body.name,
        email: request.body.email, phone: request.body.phone,
      },
      select: customerSelect,
    });
    return reply.code(201).send({ customer });
  });
}
