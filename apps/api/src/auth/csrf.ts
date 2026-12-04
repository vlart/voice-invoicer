import type { FastifyInstance } from 'fastify';

export function configureCsrf(app: FastifyInstance, appOrigin: string) {
  const parsed = new URL(appOrigin);
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== appOrigin) {
    throw new Error('APP_ORIGIN must be a canonical http(s) origin without a path');
  }
  app.addHook('onRequest', async (request, reply) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(request.method)) return;
    if (request.headers.origin !== appOrigin || request.headers['sec-fetch-site'] === 'cross-site') {
      return reply.header('Cache-Control', 'no-store').code(403).send({
        error: { code: 'CSRF_REJECTED', message: 'Request origin is not allowed', details: [] },
      });
    }
  });
}
