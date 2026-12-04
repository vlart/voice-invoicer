import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';

let app: ReturnType<typeof buildApp>;

beforeEach(() => {
  app = buildApp({ logger: false });
});

afterEach(async () => {
  await app.close();
});

describe('HTTP API', () => {
  it('returns a JSON health response', async () => {
    const response = await app.inject({ method: 'GET', url: '/health' });
    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('application/json');
    expect(response.json()).toEqual({ status: 'ok' });
  });

  it('returns a consistent 404 without reflecting the URL', async () => {
    const response = await app.inject({ method: 'GET', url: '/missing?token=private-value' });
    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual({
      error: { code: 'NOT_FOUND', message: 'Route not found', details: [] },
    });
  });

  it.each([undefined, 503])('hides internal error details (statusCode %s)', async (statusCode) => {
    app.get('/test-error', async () => {
      throw Object.assign(new Error('private database credentials'), { statusCode });
    });
    const response = await app.inject({ method: 'GET', url: '/test-error' });
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({
      error: { code: 'INTERNAL_ERROR', message: 'Internal server error', details: [] },
    });
  });

  it('validates external JSON at runtime before the handler runs', async () => {
    let handlerCalled = false;
    app.post('/test-validation', {
      schema: {
        body: { type: 'object', required: ['name'], properties: { name: { type: 'string' } } },
      },
    }, async () => {
      handlerCalled = true;
      return { ok: true };
    });
    const response = await app.inject({ method: 'POST', url: '/test-validation', headers: { origin: 'http://127.0.0.1:3000' }, payload: {} });
    expect(response.statusCode).toBe(400);
    expect(handlerCalled).toBe(false);
    expect(response.json()).toEqual({
      error: { code: 'VALIDATION_ERROR', message: 'Request validation failed', details: [] },
    });
  });

  it('normalizes malformed JSON errors', async () => {
    app.post('/test-body', async () => ({ ok: true }));
    const response = await app.inject({
      method: 'POST', url: '/test-body',
      headers: { origin: 'http://127.0.0.1:3000', 'content-type': 'application/json' }, payload: '{"private":"unfinished',
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({
      error: { code: 'BAD_REQUEST', message: 'Invalid request', details: [] },
    });
  });

  it('preserves a framework 4xx status with a safe error body', async () => {
    app.post('/test-body', async () => ({ ok: true }));
    const response = await app.inject({
      method: 'POST', url: '/test-body',
      headers: { origin: 'http://127.0.0.1:3000', 'content-type': 'application/x-unsupported' }, payload: 'private-value',
    });
    expect(response.statusCode).toBe(415);
    expect(response.json()).toEqual({
      error: { code: 'REQUEST_ERROR', message: 'Request could not be processed', details: [] },
    });
  });
});

const trustedOrigin = 'http://127.0.0.1:3000';

it.each(['POST', 'PUT', 'PATCH', 'DELETE'] as const)('protects %s before the handler executes', async (method) => {
  let calls = 0;
  app.route({ method, url: '/test-mutation', handler: async () => { calls++; return { ok: true }; } });
  const rejected = await app.inject({ method, url: '/test-mutation' });
  expect(rejected.statusCode).toBe(403);
  expect(calls).toBe(0);
  const allowed = await app.inject({ method, url: '/test-mutation', headers: { origin: trustedOrigin } });
  expect(allowed.statusCode).toBe(200);
  expect(calls).toBe(1);
});

it.each([
  undefined, '', 'null', 'https://attacker.example',
  'http://127.0.0.1:3000.attacker.example',
  'http://127.0.0.1:3001', 'http://localhost:3000',
])('rejects an untrusted source origin %# without reflecting it', async (origin) => {
  const response = await app.inject({ method: 'POST', url: '/any-path', headers: origin === undefined ? {} : { origin } });
  expect(response.statusCode).toBe(403);
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.json()).toEqual({ error: { code: 'CSRF_REJECTED', message: 'Request origin is not allowed', details: [] } });
});

it('does not trust forwarded host, Host or Referer in place of Origin', async () => {
  const response = await app.inject({ method: 'POST', url: '/any-path', headers: {
    host: '127.0.0.1:3000', 'x-forwarded-host': '127.0.0.1:3000', referer: trustedOrigin + '/form', origin: 'https://attacker.example',
  } });
  expect(response.statusCode).toBe(403);
});

it('rejects cross-site Fetch Metadata even with an allowed Origin', async () => {
  expect((await app.inject({ method: 'POST', url: '/any-path', headers: { origin: trustedOrigin, 'sec-fetch-site': 'cross-site' } })).statusCode).toBe(403);
});

it('checks origin before parsing malformed JSON', async () => {
  const response = await app.inject({ method: 'POST', url: '/any-path', headers: { 'content-type': 'application/json' }, payload: '{broken' });
  expect(response.statusCode).toBe(403);
});

it.each(['null', 'https://trusted.example/path', 'https://trusted.example/', 'https://user:pass@trusted.example'])('rejects unsafe APP_ORIGIN configuration %#', async (appOrigin) => {
  expect(() => buildApp({ logger: false, appOrigin })).toThrow();
});
