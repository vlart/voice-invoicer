import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { verify } from '@node-rs/argon2';
import { buildApp } from '../src/app.js';
import type { InjectOptions } from 'fastify';
import pg from 'pg';
import { createDatabase } from '../src/database.js';

const sourceUrl = new URL(process.env.DATABASE_URL ?? '');
if (!['127.0.0.1', 'localhost'].includes(sourceUrl.hostname) || sourceUrl.pathname !== '/voiceinvoice') {
  throw new Error('Database tests require the local voiceinvoice database');
}
const testName = `voiceinvoice_test_${randomBytes(8).toString('hex')}`;
const testUrl = new URL(sourceUrl);
testUrl.pathname = `/${testName}`;
const adminUrl = new URL(sourceUrl);
adminUrl.pathname = '/postgres';
const admin = new pg.Client({ connectionString: adminUrl.toString() });
let database: ReturnType<typeof createDatabase> | undefined;
let created = false;
let app: ReturnType<typeof buildApp> | undefined;

const trustedOrigin = 'http://127.0.0.1:3000';
function inject(options: InjectOptions) {
  return app!.inject({ ...options, headers: { origin: trustedOrigin, ...options.headers } });
}

beforeAll(async () => {
  await admin.connect();
  await admin.query(`CREATE DATABASE "${testName}"`);
  created = true;
  // Apply committed SQL to a genuinely empty database; never reset the development DB.
  execFileSync(process.execPath, ['node_modules/prisma/build/index.js', 'migrate', 'deploy'], {
    env: { ...process.env, DATABASE_URL: testUrl.toString() },
    stdio: 'pipe',
    timeout: 30_000,
  });
  database = createDatabase(testUrl.toString());
  app = buildApp({ logger: false, database, secureCookies: false });
}, 40_000);

afterAll(async () => {
  try {
    await app?.close();
    await database?.$disconnect();
  } finally {
    try {
      if (created) await admin.query(`DROP DATABASE "${testName}" WITH (FORCE)`);
    } finally {
      await admin.end();
    }
  }
});

it('applies the migration to an empty database', async () => {
  expect(await database!.user.count()).toBe(0);
});

it('creates and reads User with database-generated UUID and timestamp', async () => {
  const user = await database!.user.create({
    data: { email: 'migration-check@example.test', passwordHash: 'test-only-placeholder-not-a-real-password-hash' },
    select: { id: true, email: true, createdAt: true },
  });
  expect(user.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  expect(user.createdAt).toBeInstanceOf(Date);
  expect(await database!.user.findUnique({ where: { email: user.email }, select: { id: true } })).toEqual({ id: user.id });
});

it('rejects a duplicate email with the database unique constraint', async () => {
  const data = { email: 'unique-check@example.test', passwordHash: 'test-only-placeholder-not-a-real-password-hash' };
  await database!.user.create({ data });
  await expect(database!.user.create({ data })).rejects.toMatchObject({ code: 'P2002' });
});

const examplePassword = '  long example passphrase  ';

it('registers a normalized email and stores only a salted Argon2id hash', async () => {
  const response = await inject({
    method: 'POST', url: '/api/v1/auth/register',
    payload: { email: ' Registration@Example.Test ', password: examplePassword },
  });
  expect(response.statusCode).toBe(201);
  expect(response.headers['set-cookie']).toBeUndefined();
  const body = response.json();
  expect(Object.keys(body)).toEqual(['user']);
  expect(Object.keys(body.user).sort()).toEqual(['createdAt', 'email', 'id']);
  expect(body.user.email).toBe('registration@example.test');
  expect(Number.isNaN(Date.parse(body.user.createdAt))).toBe(false);
  const stored = await database!.user.findUniqueOrThrow({ where: { id: body.user.id } });
  expect(stored.passwordHash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
  expect(await verify(stored.passwordHash, examplePassword)).toBe(true);
  expect(await verify(stored.passwordHash, examplePassword.trim())).toBe(false);
  expect(await verify(stored.passwordHash, 'different incorrect password')).toBe(false);
  expect(response.body).not.toContain(stored.passwordHash);
  expect(response.body).not.toContain(examplePassword);
});

it('uses distinct salts for identical passwords', async () => {
  for (const email of ['salt-one@example.test', 'salt-two@example.test']) {
    const response = await inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email, password: examplePassword } });
    expect(response.statusCode).toBe(201);
  }
  const first = await database!.user.findUniqueOrThrow({ where: { email: 'salt-one@example.test' } });
  const second = await database!.user.findUniqueOrThrow({ where: { email: 'salt-two@example.test' } });
  expect(first.passwordHash).not.toBe(second.passwordHash);
});

it.each([
  { email: 'not-an-email', password: examplePassword },
  { email: 'broken@', password: examplePassword },
  { email: 'x'.repeat(250) + '@example.test', password: examplePassword },
  { email: 123, password: examplePassword },
  { email: 'invalid-body@example.test', password: 123456789012345 },
  { email: 'invalid-body@example.test', password: 'short' },
  { email: 'invalid-body@example.test', password: 'x'.repeat(129) },
  { email: 'invalid-body@example.test', password: '🔐'.repeat(129) },
  { email: 'invalid-body@example.test' },
  { password: examplePassword },
  { email: 'invalid-body@example.test', password: examplePassword, passwordHash: 'injected' },
  null,
])('rejects invalid registration input %# before writing to the database', async (payload) => {
  const before = await database!.user.count();
  const response = await inject({ method: 'POST', url: '/api/v1/auth/register', headers: { 'content-type': 'application/json' }, payload: JSON.stringify(payload) });
  expect(response.statusCode).toBe(400);
  expect(response.json()).toEqual({ error: { code: 'VALIDATION_ERROR', message: 'Request validation failed', details: [] } });
  expect(await database!.user.count()).toBe(before);
});

it('accepts a password at the minimum Unicode length', async () => {
  const password = '🔐'.repeat(15);
  const response = await inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email: 'unicode@example.test', password } });
  expect(response.statusCode).toBe(201);
  const stored = await database!.user.findUniqueOrThrow({ where: { email: 'unicode@example.test' } });
  expect(await verify(stored.passwordHash, password)).toBe(true);
});

it('handles concurrent registrations of the same normalized email as 201 and 409', async () => {
  const responses = await Promise.all([' Race@Example.Test ', 'race@example.test'].map((email) => inject({
    method: 'POST', url: '/api/v1/auth/register', payload: { email, password: examplePassword },
  })));
  expect(responses.map((response) => response.statusCode).sort()).toEqual([201, 409]);
  expect(responses.find((response) => response.statusCode === 409)!.json()).toEqual({
    error: { code: 'EMAIL_ALREADY_EXISTS', message: 'Email is already registered', details: [] },
  });
  expect(await database!.user.count({ where: { email: 'race@example.test' } })).toBe(1);
});

it('rejects oversized registration bodies', async () => {
  const response = await inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email: 'large@example.test', password: 'x'.repeat(9000) } });
  expect(response.statusCode).toBe(413);
  expect(response.json().error.code).toBe('REQUEST_ERROR');
});

it('does not expose database errors or credentials in response or error logs', async () => {
  const marker = 'private-query-and-password-data';
  const createSpy = vi.spyOn(database!.user, 'create').mockRejectedValueOnce(new Error(marker));
  const logSpy = vi.spyOn(app!.log, 'error');
  try {
    const response = await inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email: 'failure@example.test', password: examplePassword } });
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error', details: [] } });
    expect(logSpy).toHaveBeenCalledWith({ errorType: 'Error' }, 'Unhandled request error');
    expect(JSON.stringify(logSpy.mock.calls)).not.toContain(marker);
    expect(JSON.stringify(logSpy.mock.calls)).not.toContain(examplePassword);
    expect(await database!.user.count({ where: { email: 'failure@example.test' } })).toBe(0);
  } finally {
    createSpy.mockRestore();
    logSpy.mockRestore();
  }
});

function readSessionCookie(response: { headers: { 'set-cookie'?: string | string[] } }) {
  expect(typeof response.headers['set-cookie']).toBe('string');
  return String(response.headers['set-cookie']).split(';')[0]!;
}

async function createAccount(email: string) {
  const response = await inject({ method: 'POST', url: '/api/v1/auth/register', payload: { email, password: examplePassword } });
  expect(response.statusCode).toBe(201);
  return response.json().user as { id: string; email: string; createdAt: string };
}

function login(email: string, password = examplePassword, cookie?: string) {
  return inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email, password }, headers: cookie ? { cookie } : {} });
}

it('logs in with a protected cookie and persists only the SHA-256 token hash', async () => {
  const user = await createAccount('session-success@example.test');
  const response = await login(' Session-Success@Example.Test ');
  expect(response.statusCode).toBe(200);
  expect(response.json()).toEqual({ user });
  expect(response.headers['cache-control']).toBe('no-store');
  const header = String(response.headers['set-cookie']);
  expect(header).toContain('HttpOnly');
  expect(header).toContain('SameSite=Lax');
  expect(header).toContain('Path=/');
  expect(header).toContain('Max-Age=604800');
  expect(header).not.toContain('Domain=');
  expect(header).not.toContain('Secure');
  const cookie = readSessionCookie(response);
  const token = cookie.slice(cookie.indexOf('=') + 1);
  expect(token).toMatch(/^[0-9a-f]{64}$/);
  const tokenHash = createHash('sha256').update(token).digest('hex');
  const stored = await database!.session.findUniqueOrThrow({ where: { tokenHash } });
  expect(stored.tokenHash).not.toBe(token);
  expect(stored.userId).toBe(user.id);
  expect(stored.expiresAt.getTime()).toBeGreaterThan(Date.now() + 6 * 24 * 60 * 60 * 1000);
  expect(response.body).not.toContain(token);
  expect(response.body).not.toContain(tokenHash);
  const me = await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } });
  expect(me.statusCode).toBe(200);
  expect(me.headers['cache-control']).toBe('no-store');
  expect(me.json()).toEqual({ user });
});

it('returns the same 401 for an unknown email and an incorrect password without creating sessions', async () => {
  await createAccount('wrong-password@example.test');
  const before = await database!.session.count();
  const wrong = await login('wrong-password@example.test', 'incorrect password');
  const unknown = await login('unknown-account@example.test', 'incorrect password');
  for (const response of [wrong, unknown]) {
    expect(response.statusCode).toBe(401);
    expect(response.headers['set-cookie']).toBeUndefined();
    expect(response.json()).toEqual({ error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password', details: [] } });
  }
  expect(await database!.session.count()).toBe(before);
});

it.each([
  { email: 'bad', password: examplePassword },
  { email: 'valid@example.test', password: 123 },
  { email: 'valid@example.test', password: '' },
  { email: 'valid@example.test', password: 'x'.repeat(129) },
  { email: 'valid@example.test', password: examplePassword, userId: 'claimed-owner' },
])('rejects malformed login input %# without creating sessions', async (payload) => {
  const before = await database!.session.count();
  const response = await inject({ method: 'POST', url: '/api/v1/auth/login', payload });
  expect(response.statusCode).toBe(400);
  expect(await database!.session.count()).toBe(before);
});

it.each([undefined, 'voiceinvoice_session=malformed', `voiceinvoice_session=${'0'.repeat(64)}`])('rejects absent or invalid session cookies %#', async (cookie) => {
  const response = await inject({ method: 'GET', url: '/api/v1/auth/me', headers: cookie ? { cookie } : {} });
  expect(response.statusCode).toBe(401);
  expect(response.json()).toEqual({ error: { code: 'UNAUTHENTICATED', message: 'Authentication required', details: [] } });
});

it('rejects expired sessions based on server-side expiry and clears the cookie', async () => {
  const user = await createAccount('expired-session@example.test');
  const cookie = readSessionCookie(await login(user.email));
  await database!.session.updateMany({ where: { userId: user.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
  const response = await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } });
  expect(response.statusCode).toBe(401);
  expect(String(response.headers['set-cookie'])).toContain('Expires=Thu, 01 Jan 1970');
});

it('rotates an existing same-user session atomically on login', async () => {
  const user = await createAccount('rotated-session@example.test');
  const oldCookie = readSessionCookie(await login(user.email));
  const newCookie = readSessionCookie(await login(user.email, examplePassword, oldCookie));
  expect(newCookie).not.toBe(oldCookie);
  expect(await database!.session.count({ where: { userId: user.id } })).toBe(1);
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: oldCookie } })).statusCode).toBe(401);
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: newCookie } })).json()).toEqual({ user });
});

it('keeps two users isolated and ignores attempts to claim another user identity', async () => {
  const userA = await createAccount('isolated-a@example.test');
  const userB = await createAccount('isolated-b@example.test');
  const cookieA = readSessionCookie(await login(userA.email));
  const cookieB = readSessionCookie(await login(userB.email, examplePassword, cookieA));
  expect(cookieA).not.toBe(cookieB);
  for (const [cookie, user] of [[cookieA, userA], [cookieB, userB]] as const) {
    expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } })).json()).toEqual({ user });
  }
  expect((await inject({ method: 'GET', url: `/api/v1/auth/me?userId=${userB.id}`, headers: { cookie: cookieA } })).statusCode).toBe(400);
});

it('retains sessions across application instances using the same database', async () => {
  const user = await createAccount('persistent-session@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const restartedApp = buildApp({ logger: false, database, secureCookies: false });
  try {
    const response = await restartedApp.inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ user });
  } finally {
    await restartedApp.close();
  }
});

it('sets Secure for production cookie configuration', async () => {
  const user = await createAccount('secure-session@example.test');
  const productionApp = buildApp({ logger: false, database, secureCookies: true });
  try {
    const response = await productionApp.inject({ method: 'POST', headers: { origin: trustedOrigin }, url: '/api/v1/auth/login', payload: { email: user.email, password: examplePassword } });
    expect(response.statusCode).toBe(200);
    expect(String(response.headers['set-cookie'])).toContain('Secure');
  } finally {
    await productionApp.close();
  }
});

it('denies access when a session has been removed from the database', async () => {
  const user = await createAccount('removed-session@example.test');
  const cookie = readSessionCookie(await login(user.email));
  await database!.session.deleteMany({ where: { userId: user.id } });
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } })).statusCode).toBe(401);
});

it('logs out only the presented session, clears the cookie and rejects a copied token', async () => {
  const userA = await createAccount('logout-a@example.test');
  const userB = await createAccount('logout-b@example.test');
  const cookieA = readSessionCookie(await login(userA.email));
  const otherCookieA = readSessionCookie(await login(userA.email));
  const cookieB = readSessionCookie(await login(userB.email));
  const response = await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie: cookieA } });
  expect(response.statusCode).toBe(204);
  expect(response.body).toBe('');
  expect(response.headers['cache-control']).toBe('no-store');
  const cleared = String(response.headers['set-cookie']);
  expect(cleared).toContain('voiceinvoice_session=;');
  expect(cleared).toContain('Expires=Thu, 01 Jan 1970');
  expect(cleared).toContain('Path=/');
  expect(cleared).toContain('HttpOnly');
  expect(cleared).toContain('SameSite=Lax');
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: cookieA } })).statusCode).toBe(401);
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: otherCookieA } })).json()).toEqual({ user: userA });
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: cookieB } })).json()).toEqual({ user: userB });
  expect(await database!.session.count({ where: { userId: userA.id } })).toBe(1);
  expect((await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie: cookieA } })).statusCode).toBe(204);
});

it.each([undefined, 'voiceinvoice_session=malformed', `voiceinvoice_session=${'0'.repeat(64)}`])('allows idempotent logout without a valid session %#', async (cookie) => {
  const before = await database!.session.count();
  const response = await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: cookie ? { cookie } : {} });
  expect(response.statusCode).toBe(204);
  expect(await database!.session.count()).toBe(before);
});

it('cleans up an expired session on logout', async () => {
  const user = await createAccount('logout-expired@example.test');
  const cookie = readSessionCookie(await login(user.email));
  await database!.session.updateMany({ where: { userId: user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie } })).statusCode).toBe(204);
  expect(await database!.session.count({ where: { userId: user.id } })).toBe(0);
});

it('does not permit logout via GET', async () => {
  const user = await createAccount('get-logout@example.test');
  const cookie = readSessionCookie(await login(user.email));
  expect((await inject({ method: 'GET', url: '/api/v1/auth/logout', headers: { cookie } })).statusCode).toBe(404);
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } })).statusCode).toBe(200);
});

it('does not report successful logout if revocation in the database failed', async () => {
  const user = await createAccount('failed-logout@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const spy = vi.spyOn(database!.session, 'deleteMany').mockRejectedValueOnce(new Error('private database failure'));
  try {
    const response = await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie } });
    expect(response.statusCode).toBe(500);
    expect(response.headers['set-cookie']).toBeUndefined();
    expect(response.body).not.toContain('private database failure');
    expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } })).statusCode).toBe(200);
  } finally {
    spy.mockRestore();
  }
});

it('blocks forged register/login/logout requests without changing users or sessions', async () => {
  const user = await createAccount('csrf-account@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const usersBefore = await database!.user.count();
  const sessionsBefore = await database!.session.count();
  for (const path of ['register', 'login', 'logout']) {
    for (const headers of [{ cookie }, { cookie, origin: 'https://attacker.example' }, { cookie, origin: trustedOrigin, 'sec-fetch-site': 'cross-site' }]) {
      const response = await app!.inject({ method: 'POST', url: `/api/v1/auth/${path}`, headers, payload: path === 'logout' ? undefined : { email: 'csrf-unwanted@example.test', password: examplePassword } });
      expect(response.statusCode).toBe(403);
      expect(response.headers['set-cookie']).toBeUndefined();
    }
  }
  expect(await database!.user.count()).toBe(usersBefore);
  expect(await database!.session.count()).toBe(sessionsBefore);
  expect((await inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie } })).json()).toEqual({ user });
});

it('clears production cookies with Secure on logout', async () => {
  const user = await createAccount('secure-logout@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const productionApp = buildApp({ logger: false, database, secureCookies: true });
  try {
    const response = await productionApp.inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { origin: trustedOrigin, cookie } });
    expect(response.statusCode).toBe(204);
    expect(String(response.headers['set-cookie'])).toContain('Secure');
  } finally {
    await productionApp.close();
  }
});

it('creates normalized customers belonging to the authenticated owner', async () => {
  const userA = await createAccount('customer-owner-a@example.test');
  const userB = await createAccount('customer-owner-b@example.test');
  const cookieA = readSessionCookie(await login(userA.email));
  const cookieB = readSessionCookie(await login(userB.email));
  for (const [cookie, owner] of [[cookieA, userA], [cookieB, userB]] as const) {
    const response = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie }, payload: {
      name: '  Customer name  ', email: ' Contact@Example.Test ', phone: ' +373 600 00 000 ',
    } });
    expect(response.statusCode).toBe(201);
    expect(response.headers['cache-control']).toBe('no-store');
    const customer = response.json().customer;
    expect(customer).toMatchObject({ name: 'Customer name', email: 'contact@example.test', phone: '+373 600 00 000' });
    expect(Object.keys(customer).sort()).toEqual(['createdAt', 'email', 'id', 'name', 'phone']);
    expect(Number.isNaN(Date.parse(customer.createdAt))).toBe(false);
    const stored = await database!.customer.findUniqueOrThrow({ where: { id: customer.id } });
    expect(stored.ownerId).toBe(owner.id);
  }
  expect(await database!.customer.count({ where: { ownerId: userA.id } })).toBe(1);
  expect(await database!.customer.count({ where: { ownerId: userB.id } })).toBe(1);
});

it('creates a customer with name only and null optional contacts', async () => {
  const user = await createAccount('minimal-customer@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const response = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie }, payload: { name: 'Only name' } });
  expect(response.statusCode).toBe(201);
  expect(response.json().customer).toMatchObject({ name: 'Only name', email: null, phone: null });
});

it.each([
  {}, { name: '' }, { name: '  ' }, { name: 'x'.repeat(201) }, { name: 123 },
  { name: 'Customer', email: 'not-email' }, { name: 'Customer', email: '' },
  { name: 'Customer', phone: '  ' }, { name: 'Customer', phone: 'x'.repeat(41) },
  { name: 'Customer', ownerId: '00000000-0000-0000-0000-000000000001' },
])('rejects invalid customer input or a claimed owner %# without writing data', async (payload) => {
  const user = await createAccount(`invalid-customer-${Math.random().toString(16).slice(2)}@example.test`);
  const cookie = readSessionCookie(await login(user.email));
  const before = await database!.customer.count();
  const response = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie }, payload });
  expect(response.statusCode).toBe(400);
  expect(response.json().error.code).toBe('VALIDATION_ERROR');
  expect(await database!.customer.count()).toBe(before);
});

it('rejects anonymous, expired and revoked sessions before customer validation', async () => {
  const user = await createAccount('customer-session@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const before = await database!.customer.count();
  const absent = await inject({ method: 'POST', url: '/api/v1/customers', payload: {} });
  expect(absent.statusCode).toBe(401);
  await database!.session.updateMany({ where: { userId: user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie }, payload: { name: 'Forbidden' } })).statusCode).toBe(401);
  const newCookie = readSessionCookie(await login(user.email));
  await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie: newCookie } });
  expect((await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie: newCookie }, payload: { name: 'Forbidden' } })).statusCode).toBe(401);
  expect(await database!.customer.count()).toBe(before);
});

it('blocks customer creation from a foreign origin without touching data', async () => {
  const user = await createAccount('customer-csrf@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const before = await database!.customer.count();
  const response = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie, origin: 'https://attacker.example' }, payload: { name: 'Forbidden' } });
  expect(response.statusCode).toBe(403);
  expect(await database!.customer.count()).toBe(before);
});

it('enforces the Customer owner foreign key in PostgreSQL', async () => {
  await expect(database!.customer.create({ data: { ownerId: '00000000-0000-0000-0000-000000000000', name: 'Missing owner' } })).rejects.toMatchObject({ code: 'P2003' });
});

it('returns an empty list for a new owner without exposing existing customers', async () => {
  const user = await createAccount('empty-customer-list@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const response = await inject({ method: 'GET', url: '/api/v1/customers', headers: { cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.json()).toEqual({ customers: [], nextCursor: null });
});

it('isolates two owners across lists and cursor boundaries, including a foreign cursor', async () => {
  const userA = await createAccount('list-owner-a@example.test');
  const userB = await createAccount('list-owner-b@example.test');
  const cookieA = readSessionCookie(await login(userA.email));
  const cookieB = readSessionCookie(await login(userB.email));
  const ids = Array.from({ length: 5 }, (_, i) => `30000000-0000-4000-8000-${(i + 1).toString(16).padStart(12, '0')}`);
  await database!.customer.createMany({ data: ids.map((id, i) => ({
    id, ownerId: i % 2 === 0 ? userA.id : userB.id, name: i % 2 === 0 ? 'Owner A customer' : 'Private B customer',
  })) });
  const list = async (cookie: string, query = '') => {
    const response = await inject({ method: 'GET', url: '/api/v1/customers' + query, headers: { cookie } });
    expect(response.statusCode).toBe(200);
    expect(Object.keys(response.json()).sort()).toEqual(['customers', 'nextCursor']);
    return response.json() as { customers: { id: string }[]; nextCursor: string | null };
  };
  const allA = await list(cookieA);
  const allB = await list(cookieB);
  expect(allA.customers.map(c => c.id)).toEqual([ids[0], ids[2], ids[4]]);
  expect(allB.customers.map(c => c.id)).toEqual([ids[1], ids[3]]);
  expect(JSON.stringify(allA)).not.toContain('Private B customer');
  expect(Object.keys(allA.customers[0]!).sort()).toEqual(['createdAt', 'email', 'id', 'name', 'phone']);
  let cursor: string | null = null;
  const visited: string[] = [];
  for (let page = 0; page < 3; page++) {
    const result = await list(cookieA, '?limit=1' + (cursor ? `&cursor=${cursor}` : ''));
    expect(result.customers).toHaveLength(1);
    visited.push(result.customers[0]!.id);
    cursor = result.nextCursor;
  }
  expect(visited).toEqual([ids[0], ids[2], ids[4]]);
  expect(cursor).toBeNull();
  expect((await list(cookieA, `?cursor=${ids[1]}`)).customers.map(c => c.id)).toEqual([ids[2], ids[4]]);
  expect(await list(cookieA, '?cursor=ffffffff-ffff-4fff-bfff-ffffffffffff')).toEqual({ customers: [], nextCursor: null });
  expect((await inject({ method: 'GET', url: `/api/v1/customers?ownerId=${userA.id}`, headers: { cookie: cookieB } })).statusCode).toBe(400);
});

it('bounds response size with a default of 20 and maximum limit of 100', async () => {
  const user = await createAccount('bounded-customer-list@example.test');
  const cookie = readSessionCookie(await login(user.email));
  const ids = Array.from({ length: 105 }, (_, i) => `40000000-0000-4000-8000-${(i + 1).toString(16).padStart(12, '0')}`);
  await database!.customer.createMany({ data: ids.map(id => ({ id, ownerId: user.id, name: 'Pagination fixture' })) });
  const first = await inject({ method: 'GET', url: '/api/v1/customers', headers: { cookie } });
  expect(first.json().customers).toHaveLength(20);
  expect(first.json().nextCursor).toBe(ids[19]);
  const max = await inject({ method: 'GET', url: '/api/v1/customers?limit=100', headers: { cookie } });
  expect(max.json().customers).toHaveLength(100);
  expect(max.json().nextCursor).toBe(ids[99]);
  const last = await inject({ method: 'GET', url: `/api/v1/customers?limit=5&cursor=${ids[99]}`, headers: { cookie } });
  expect(last.json().customers.map((c: { id: string }) => c.id)).toEqual(ids.slice(100));
  expect(last.json().nextCursor).toBeNull();
});

it.each([
  'limit=0', 'limit=101', 'limit=-1', 'limit=1.5', 'limit=abc', 'limit=01', 'limit=',
  'limit=1&limit=2', 'cursor=not-a-uuid', 'cursor=', 'ownerId=claimed-owner', 'unexpected=value',
])('rejects invalid pagination or ownership query %#', async (query) => {
  const user = await createAccount(`list-invalid-${randomBytes(4).toString('hex')}@example.test`);
  const cookie = readSessionCookie(await login(user.email));
  const response = await inject({ method: 'GET', url: '/api/v1/customers?' + query, headers: { cookie } });
  expect(response.statusCode).toBe(400);
  expect(response.json().error.code).toBe('VALIDATION_ERROR');
});

it('rejects anonymous, forged, expired and revoked sessions for customer lists', async () => {
  expect((await inject({ method: 'GET', url: '/api/v1/customers' })).statusCode).toBe(401);
  expect((await inject({ method: 'GET', url: '/api/v1/customers', headers: { cookie: 'voiceinvoice_session=' + '0'.repeat(64) } })).statusCode).toBe(401);
  const user = await createAccount('list-session-check@example.test');
  const cookie = readSessionCookie(await login(user.email));
  await database!.session.updateMany({ where: { userId: user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'GET', url: '/api/v1/customers', headers: { cookie } })).statusCode).toBe(401);
  const revokedCookie = readSessionCookie(await login(user.email));
  await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie: revokedCookie } });
  expect((await inject({ method: 'GET', url: '/api/v1/customers', headers: { cookie: revokedCookie } })).statusCode).toBe(401);
});


async function draftContext(label: string) {
  const user = await createAccount(`draft-${label}-${randomBytes(4).toString('hex')}@example.test`);
  const cookie = readSessionCookie(await login(user.email));
  const response = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie }, payload: { name: 'Invoice customer' } });
  expect(response.statusCode).toBe(201);
  return { user, cookie, customerId: response.json().customer.id as string };
}

function draftInput(customerId: string) {
  return { customerId, currency: 'EUR', lines: [
    { description: '  Work  ', quantity: 3, unitPriceMinor: '1234' },
    { description: 'Material', quantity: 2, unitPriceMinor: '250' },
  ] };
}
function draftLine(patch: Record<string, unknown> = {}) {
  return { description: 'Work', quantity: 1, unitPriceMinor: '100', ...patch };
}

it.each(['MDL', 'EUR', 'USD'])('creates an atomic draft in %s with server-calculated string amounts', async currency => {
  const context = await draftContext(currency.toLowerCase());
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: { ...draftInput(context.customerId), currency } });
  expect(response.statusCode).toBe(201);
  expect(response.headers['cache-control']).toBe('no-store');
  const invoice = response.json().invoice;
  expect(Object.keys(invoice).sort()).toEqual(['createdAt', 'currency', 'customerId', 'id', 'lines', 'status', 'totalMinor']);
  expect(invoice).toMatchObject({ customerId: context.customerId, currency, status: 'draft', totalMinor: '4202' });
  expect(invoice.lines.map((line: { position: number; description: string; lineTotalMinor: string }) => [line.position, line.description, line.lineTotalMinor])).toEqual([[0, 'Work', '3702'], [1, 'Material', '500']]);
  expect(invoice.lines[0].unitPriceMinor).toBe('1234');
  const stored = await database!.invoice.findUniqueOrThrow({ where: { id: invoice.id }, include: { lines: { orderBy: { position: 'asc' } } } });
  expect(stored.ownerId).toBe(context.user.id);
  expect(stored.totalMinor).toBe(4202n);
  expect(stored.lines.map(line => line.lineTotalMinor)).toEqual([3702n, 500n]);
});

it('preserves amounts beyond Number.MAX_SAFE_INTEGER exactly', async () => {
  const context = await draftContext('precision');
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: {
    customerId: context.customerId, currency: 'EUR', lines: [draftLine({ unitPriceMinor: '9007199254740993' }), draftLine({ unitPriceMinor: '1' })],
  } });
  expect(response.statusCode).toBe(201);
  expect(response.json().invoice.totalMinor).toBe('9007199254740994');
  const stored = await database!.invoice.findUniqueOrThrow({ where: { id: response.json().invoice.id } });
  expect(stored.totalMinor).toBe(9007199254740994n);
});

it('accepts the exact PostgreSQL BIGINT maximum without rounding', async () => {
  const context = await draftContext('max');
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: {
    customerId: context.customerId, currency: 'USD', lines: [draftLine({ unitPriceMinor: '9223372036854775807' })],
  } });
  expect(response.statusCode).toBe(201);
  expect(response.json().invoice.totalMinor).toBe('9223372036854775807');
});

it('accepts 100 zero-price lines and the maximum integer quantity', async () => {
  const context = await draftContext('zero');
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: {
    customerId: context.customerId, currency: 'MDL', lines: Array.from({ length: 100 }, () => draftLine({ quantity: 1000000, unitPriceMinor: '0' })),
  } });
  expect(response.statusCode).toBe(201);
  expect(response.json().invoice.totalMinor).toBe('0');
  expect(response.json().invoice.lines).toHaveLength(100);
  expect(response.json().invoice.lines[99].position).toBe(99);
});

it.each([
  { lines: [draftLine({ unitPriceMinor: 100 })] },
  { lines: [draftLine({ unitPriceMinor: '0.1' })] },
  { lines: [draftLine({ unitPriceMinor: '-1' })] },
  { lines: [draftLine({ unitPriceMinor: '01' })] },
  { lines: [draftLine({ unitPriceMinor: '1e2' })] },
  { lines: [draftLine({ unitPriceMinor: '10' + String.fromCharCode(10) })] },
  { lines: [draftLine({ unitPriceMinor: '99999999999999999999' })] },
  { lines: [draftLine({ quantity: 0 })] },
  { lines: [draftLine({ quantity: 1.5 })] },
  { lines: [draftLine({ quantity: '2' })] },
  { lines: [draftLine({ quantity: 1000001 })] },
  { lines: [draftLine({ description: '  ' })] },
  { lines: [draftLine({ description: 'x'.repeat(501) })] },
  { lines: [{ description: 'Missing price', quantity: 1 }] },
  { lines: [{ description: 'Missing quantity', unitPriceMinor: '100' }] },
  { lines: [] }, { lines: Array.from({ length: 101 }, () => draftLine()) },
  { currency: 'GBP' }, { currency: 'eur' }, { currency: null },
  { totalMinor: '1' }, { ownerId: 'claimed-owner' }, { status: 'paid' },
  { lines: [draftLine({ lineTotalMinor: '1' })] },
])('rejects invalid or forged draft fields %# without partial writes', async patch => {
  const context = await draftContext('invalid');
  const invoices = await database!.invoice.count();
  const lines = await database!.invoiceLine.count();
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: { ...draftInput(context.customerId), ...patch } });
  expect(response.statusCode).toBe(400);
  expect(response.json().error.code).toBe('VALIDATION_ERROR');
  expect(await database!.invoice.count()).toBe(invoices);
  expect(await database!.invoiceLine.count()).toBe(lines);
});

it.each([
  { lines: [draftLine({ unitPriceMinor: '9223372036854775808' })] },
  { lines: [draftLine({ unitPriceMinor: '9223372036854775807', quantity: 2 })] },
  { lines: [draftLine({ unitPriceMinor: '9223372036854775807' }), draftLine({ unitPriceMinor: '1' })] },
])('rejects price, product or sum overflow %# before saving', async ({ lines }) => {
  const context = await draftContext('overflow');
  const before = await database!.invoice.count();
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: { customerId: context.customerId, currency: 'EUR', lines } });
  expect(response.statusCode).toBe(422);
  expect(response.json().error.code).toBe('AMOUNT_LIMIT_EXCEEDED');
  expect(await database!.invoice.count()).toBe(before);
});

it('returns the same 404 for another owners customer and an absent customer', async () => {
  const owner = await draftContext('owner');
  const other = await draftContext('other');
  const before = await database!.invoice.count();
  for (const customerId of [owner.customerId, '00000000-0000-0000-0000-000000000000']) {
    const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: other.cookie }, payload: draftInput(customerId) });
    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual({ error: { code: 'CUSTOMER_NOT_FOUND', message: 'Customer not found', details: [] } });
  }
  expect(await database!.invoice.count()).toBe(before);
});

it('enforces the same customer owner in PostgreSQL independently of API checks', async () => {
  const owner = await draftContext('fk-a');
  const other = await createAccount('invoice-fk-other@example.test');
  await expect(database!.invoice.create({ data: { ownerId: other.id, customerId: owner.customerId, currency: 'EUR', totalMinor: 0n } })).rejects.toMatchObject({ code: 'P2003' });
});

it('rejects anonymous, expired, revoked and CSRF draft requests without writing invoices', async () => {
  const context = await draftContext('session');
  const payload = draftInput(context.customerId);
  const before = await database!.invoice.count();
  expect((await inject({ method: 'POST', url: '/api/v1/invoices', payload })).statusCode).toBe(401);
  expect((await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie, origin: 'https://attacker.example' }, payload })).statusCode).toBe(403);
  await database!.session.updateMany({ where: { userId: context.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload })).statusCode).toBe(401);
  const cookie = readSessionCookie(await login(context.user.email));
  await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie } });
  expect((await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie }, payload })).statusCode).toBe(401);
  expect(await database!.invoice.count()).toBe(before);
});

it('rolls back the invoice and all lines if a database constraint rejects a line', async () => {
  const context = await draftContext('rollback');
  const beforeInvoices = await database!.invoice.count();
  const beforeLines = await database!.invoiceLine.count();
  await database!.$executeRaw`ALTER TABLE "InvoiceLine" ADD CONSTRAINT "g4_test_line_failure" CHECK ("description" <> 'rollback probe')`;
  try {
    const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: {
      customerId: context.customerId, currency: 'EUR', lines: [draftLine(), draftLine({ description: 'rollback probe' })],
    } });
    expect(response.statusCode).toBe(500);
    expect(response.json().error.code).toBe('INTERNAL_ERROR');
    expect(await database!.invoice.count()).toBe(beforeInvoices);
    expect(await database!.invoiceLine.count()).toBe(beforeLines);
  } finally {
    await database!.$executeRaw`ALTER TABLE "InvoiceLine" DROP CONSTRAINT "g4_test_line_failure"`;
  }
});

it('keeps stored line arithmetic valid even for direct database writes', async () => {
  const context = await draftContext('db-check');
  const response = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: draftInput(context.customerId) });
  expect(response.statusCode).toBe(201);
  const line = response.json().invoice.lines[0];
  await expect(database!.invoiceLine.update({ where: { id: line.id }, data: { lineTotalMinor: 1n } })).rejects.toThrow();
  const stored = await database!.invoiceLine.findUniqueOrThrow({ where: { id: line.id } });
  expect(stored.lineTotalMinor).toBe(3702n);
});

it.each(['MDL', 'EUR', 'USD'])('reads the owners saved %s draft with the same public response as creation', async currency => {
  const context = await draftContext('read-' + currency.toLowerCase());
  const created = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: { ...draftInput(context.customerId), currency } });
  expect(created.statusCode).toBe(201);
  const response = await inject({ method: 'GET', url: `/api/v1/invoices/${created.json().invoice.id}`, headers: { cookie: context.cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.json()).toEqual(created.json());
  expect(Object.keys(response.json().invoice).sort()).toEqual(['createdAt', 'currency', 'customerId', 'id', 'lines', 'status', 'totalMinor']);
  expect(Object.keys(response.json().invoice.lines[0]).sort()).toEqual(['description', 'id', 'lineTotalMinor', 'position', 'quantity', 'unitPriceMinor']);
});

it('returns identical 404 responses for foreign and absent invoices in both owner directions', async () => {
  const a = await draftContext('read-owner-a');
  const b = await draftContext('read-owner-b');
  const createdA = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: a.cookie }, payload: draftInput(a.customerId) });
  const createdB = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: b.cookie }, payload: draftInput(b.customerId) });
  const idA = createdA.json().invoice.id as string;
  const idB = createdB.json().invoice.id as string;
  const attempts = [[b.cookie, idA], [a.cookie, idB], [a.cookie, '00000000-0000-0000-0000-000000000000']];
  for (const [cookie, id] of attempts) {
    const response = await inject({ method: 'GET', url: `/api/v1/invoices/${id}`, headers: { cookie } });
    expect(response.statusCode).toBe(404);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toEqual({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
  }
});

it('reads lines by persisted position rather than insertion order', async () => {
  const context = await draftContext('read-order');
  const invoice = await database!.invoice.create({ data: {
    ownerId: context.user.id, customerId: context.customerId, currency: 'EUR', totalMinor: 600n,
    lines: { create: [
      { description: 'Third', position: 2, quantity: 1, unitPriceMinor: 300n, lineTotalMinor: 300n },
      { description: 'First', position: 0, quantity: 1, unitPriceMinor: 100n, lineTotalMinor: 100n },
      { description: 'Second', position: 1, quantity: 1, unitPriceMinor: 200n, lineTotalMinor: 200n },
    ] },
  } });
  const response = await inject({ method: 'GET', url: `/api/v1/invoices/${invoice.id}`, headers: { cookie: context.cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.json().invoice.lines.map((line: { position: number; description: string }) => [line.position, line.description])).toEqual([[0, 'First'], [1, 'Second'], [2, 'Third']]);
  expect(response.json().invoice.totalMinor).toBe('600');
});

it.each(['9007199254740993', '9223372036854775807'])('reads large monetary strings %s without precision loss', async unitPriceMinor => {
  const context = await draftContext('read-bigint');
  const created = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: {
    customerId: context.customerId, currency: 'MDL', lines: [draftLine({ unitPriceMinor })],
  } });
  expect(created.statusCode).toBe(201);
  const response = await inject({ method: 'GET', url: `/api/v1/invoices/${created.json().invoice.id}`, headers: { cookie: context.cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.json().invoice.totalMinor).toBe(unitPriceMinor);
  expect(response.json().invoice.lines[0].unitPriceMinor).toBe(unitPriceMinor);
  expect(response.json().invoice.lines[0].lineTotalMinor).toBe(unitPriceMinor);
});

it('rejects absent, forged, expired and revoked sessions before reading an invoice', async () => {
  const context = await draftContext('read-session');
  const created = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: draftInput(context.customerId) });
  const url = `/api/v1/invoices/${created.json().invoice.id}`;
  expect((await inject({ method: 'GET', url })).statusCode).toBe(401);
  expect((await inject({ method: 'GET', url, headers: { cookie: 'voiceinvoice_session=' + '0'.repeat(64) } })).statusCode).toBe(401);
  await database!.session.updateMany({ where: { userId: context.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'GET', url, headers: { cookie: context.cookie } })).statusCode).toBe(401);
  const revoked = readSessionCookie(await login(context.user.email));
  await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie: revoked } });
  expect((await inject({ method: 'GET', url, headers: { cookie: revoked } })).statusCode).toBe(401);
});

it.each(['not-a-uuid', '%27%20OR%201%3D1--'])('rejects invalid invoice path id %#', async id => {
  const context = await draftContext('read-invalid-id');
  const response = await inject({ method: 'GET', url: `/api/v1/invoices/${id}`, headers: { cookie: context.cookie } });
  expect(response.statusCode).toBe(400);
  expect(response.json().error.code).toBe('VALIDATION_ERROR');
});

it.each(['ownerId=claimed-owner', 'include=owner'])('rejects ownership or data-expansion query %#', async query => {
  const context = await draftContext('read-query');
  const created = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: draftInput(context.customerId) });
  const response = await inject({ method: 'GET', url: `/api/v1/invoices/${created.json().invoice.id}?${query}`, headers: { cookie: context.cookie } });
  expect(response.statusCode).toBe(400);
  expect(response.json().error.code).toBe('VALIDATION_ERROR');
});
