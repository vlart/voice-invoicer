import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { FastifyError } from 'fastify';
import type { createDatabase } from './database.js';
import { registerRegistrationRoute } from './routes/register.js';
import { registerSessionRoutes } from './routes/login.js';
import { registerInvoiceRoutes } from './routes/invoices.js';
import { registerCustomerRoutes } from './routes/customers.js';
import { configureCsrf } from './auth/csrf.js';

export function buildApp({ logger = true, database, secureCookies = true, appOrigin = 'http://127.0.0.1:3000' }: {
  logger?: boolean;
  secureCookies?: boolean;
  appOrigin?: string;
  database?: ReturnType<typeof createDatabase>;
} = {}) {
  const app = Fastify({
    logger: logger ? { redact: ['req.headers.cookie', 'req.headers.authorization', 'res.headers["set-cookie"]'] } : false,
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false } },
  });

  configureCsrf(app, appOrigin);

  app.setNotFoundHandler((_request, reply) => {
    return reply.code(404).send({
      error: { code: 'NOT_FOUND', message: 'Route not found', details: [] },
    });
  });

  app.setErrorHandler<FastifyError>((error, request, reply) => {
    const statusCode = error.statusCode;
    if (statusCode !== undefined && Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 500) {
      const code = error.validation ? 'VALIDATION_ERROR' : statusCode === 400 ? 'BAD_REQUEST' : 'REQUEST_ERROR';
      const message = error.validation ? 'Request validation failed' : statusCode === 400 ? 'Invalid request' : 'Request could not be processed';
      return reply.code(statusCode).send({ error: { code, message, details: [] } });
    }

    // Database error messages can contain query arguments, including hashes.
    request.log.error({ errorType: error.name }, 'Unhandled request error');
    return reply.code(500).send({
      error: { code: 'INTERNAL_ERROR', message: 'Internal server error', details: [] },
    });
  });

  app.get('/health', async () => ({ status: 'ok' }));
  if (database) {
    app.register(cookie);
    registerRegistrationRoute(app, database);
    app.register(async (auth) => registerSessionRoutes(auth, database, secureCookies));
    app.register(async (customers) => registerCustomerRoutes(customers, database));
    app.register(async (invoices) => registerInvoiceRoutes(invoices, database));
  }

  return app;
}
