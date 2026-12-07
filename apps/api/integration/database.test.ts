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
  expect(Object.keys(invoice).sort()).toEqual(['createdAt', 'currency', 'customerId', 'finalizedAt', 'id', 'lines', 'number', 'status', 'totalMinor']);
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
  expect(Object.keys(response.json().invoice).sort()).toEqual(['createdAt', 'currency', 'customerId', 'finalizedAt', 'id', 'lines', 'number', 'status', 'totalMinor']);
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


async function editableDraft(label: string) {
  const context = await draftContext(label);
  const created = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: context.cookie }, payload: draftInput(context.customerId) });
  expect(created.statusCode).toBe(201);
  return { ...context, original: created.json().invoice, url: `/api/v1/invoices/${created.json().invoice.id}` };
}

async function storedDraft(id: string) {
  return database!.invoice.findUniqueOrThrow({ where: { id }, include: { lines: { orderBy: { position: 'asc' } } } });
}

it.each(['MDL', 'EUR', 'USD'])('replaces a draft in %s, recalculates exact amounts and persists the GET result', async currency => {
  const c = await editableDraft('edit-' + currency);
  const customer = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie: c.cookie }, payload: { name: 'Replacement customer' } });
  const response = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: {
    customerId: customer.json().customer.id, currency, lines: [
      { description: '  Exact work  ', quantity: 1, unitPriceMinor: '9007199254740993' },
      { description: 'Extra', quantity: 3, unitPriceMinor: '2' },
      { description: 'Free', quantity: 1000000, unitPriceMinor: '0' },
    ],
  } });
  expect(response.statusCode).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  const invoice = response.json().invoice;
  expect(invoice).toMatchObject({ id: c.original.id, createdAt: c.original.createdAt, status: 'draft', customerId: customer.json().customer.id, currency, totalMinor: '9007199254740999' });
  expect(invoice.lines.map((l: { position: number; description: string; lineTotalMinor: string }) => [l.position, l.description, l.lineTotalMinor])).toEqual([[0, 'Exact work', '9007199254740993'], [1, 'Extra', '6'], [2, 'Free', '0']]);
  expect(await database!.invoiceLine.count({ where: { id: { in: c.original.lines.map((l: { id: string }) => l.id) } } })).toBe(0);
  const stored = await storedDraft(c.original.id);
  expect(stored.ownerId).toBe(c.user.id);
  expect(stored.totalMinor).toBe(9007199254740999n);
  expect(stored.lines.reduce((sum, l) => sum + l.lineTotalMinor, 0n)).toBe(stored.totalMinor);
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.json()).toEqual(response.json());
});

it('adds and removes draft lines across repeated saves including BIGINT max and zero', async () => {
  const c = await editableDraft('edit-boundaries');
  for (const lines of [
    Array.from({ length: 100 }, () => draftLine({ unitPriceMinor: '0' })),
    [draftLine({ unitPriceMinor: '9223372036854775807' })],
    [draftLine({ unitPriceMinor: '0' })],
  ]) {
    const response = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: { ...draftInput(c.customerId), lines } });
    expect(response.statusCode).toBe(200);
    expect(response.json().invoice.lines).toHaveLength(lines.length);
    expect(response.json().invoice.totalMinor).toBe(lines[0]!.unitPriceMinor);
    expect((await storedDraft(c.original.id)).lines).toHaveLength(lines.length);
  }
});

it('hides foreign invoices in both directions and rejects foreign or absent customers without changes', async () => {
  const a = await editableDraft('edit-owner-a');
  const b = await editableDraft('edit-owner-b');
  const beforeA = await storedDraft(a.original.id);
  const beforeB = await storedDraft(b.original.id);
  let absent;
  for (const [actor, url] of [[a, b.url], [b, a.url], [a, '/api/v1/invoices/00000000-0000-4000-8000-000000000000']] as const) {
    const response = await inject({ method: 'PATCH', url, headers: { cookie: actor.cookie }, payload: draftInput(actor.customerId) });
    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
    expect(response.headers['cache-control']).toBe('no-store');
  }
  for (const customerId of [b.customerId, '00000000-0000-4000-8000-000000000000']) {
    const response = await inject({ method: 'PATCH', url: a.url, headers: { cookie: a.cookie }, payload: draftInput(customerId) });
    expect(response.statusCode).toBe(404);
    if (absent) expect(response.json()).toEqual(absent);
    absent = response.json();
    expect(response.json().error.code).toBe('CUSTOMER_NOT_FOUND');
  }
  expect(await storedDraft(a.original.id)).toEqual(beforeA);
  expect(await storedDraft(b.original.id)).toEqual(beforeB);
});

it.each(['sent', 'paid'] as const)('rejects editing a %s invoice without changing it', async status => {
  const c = await editableDraft('edit-status-' + status);
  await database!.invoice.update({ where: { id: c.original.id }, data: { status } });
  const before = await storedDraft(c.original.id);
  const response = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: draftInput(c.customerId) });
  expect(response.statusCode).toBe(409);
  expect(response.json().error.code).toBe('INVOICE_NOT_EDITABLE');
  expect(await storedDraft(c.original.id)).toEqual(before);
});

it('rejects invalid edit bodies, paths and queries, preserving the original', async () => {
  const c = await editableDraft('edit-invalid');
  const before = await storedDraft(c.original.id);
  for (const patch of [
    { lines: [] }, { lines: Array.from({ length: 101 }, () => draftLine()) },
    ...['0.1', '01', '1e2', '-1', '1\n', '99999999999999999999', 100].map(unitPriceMinor => ({ lines: [draftLine({ unitPriceMinor })] })),
    ...[0, 1.5, '2', 1000001].map(quantity => ({ lines: [draftLine({ quantity })] })),
    { lines: [draftLine({ description: '  ' })] }, { lines: [draftLine({ lineTotalMinor: '1' })] },
    { ownerId: c.user.id }, { totalMinor: '1' }, { status: 'paid' }, { number: '1' },
    { currency: 'GBP' }, { customerId: 'invalid' },
    { customerId: undefined }, { currency: undefined }, { lines: undefined },
  ]) {
    const response = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: { ...draftInput(c.customerId), ...patch } });
    expect(response.statusCode).toBe(400);
  }
  for (const url of ['/api/v1/invoices/invalid', c.url + '?ownerId=' + c.user.id, c.url + '?extra=1']) {
    expect((await inject({ method: 'PATCH', url, headers: { cookie: c.cookie }, payload: draftInput(c.customerId) })).statusCode).toBe(400);
  }
  expect(await storedDraft(c.original.id)).toEqual(before);
});

it('rejects price, product and sum overflow during editing without changing stored lines', async () => {
  const c = await editableDraft('edit-overflow');
  const before = await storedDraft(c.original.id);
  for (const lines of [
    [draftLine({ unitPriceMinor: '9223372036854775808' })],
    [draftLine({ quantity: 2, unitPriceMinor: '9223372036854775807' })],
    [draftLine({ unitPriceMinor: '9223372036854775807' }), draftLine({ unitPriceMinor: '1' })],
  ]) {
    const response = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: { ...draftInput(c.customerId), lines } });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('AMOUNT_LIMIT_EXCEEDED');
    expect(await storedDraft(c.original.id)).toEqual(before);
  }
});

it('requires a valid session and trusted Origin before editing', async () => {
  const c = await editableDraft('edit-session');
  const before = await storedDraft(c.original.id);
  const payload = draftInput(c.customerId);
  for (const cookie of [undefined, 'voiceinvoice_session=' + '0'.repeat(64)]) {
    expect((await inject({ method: 'PATCH', url: c.url, headers: cookie ? { cookie } : {}, payload })).statusCode).toBe(401);
  }
  for (const origin of [undefined, 'null', 'https://attacker.example']) {
    expect((await app!.inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie, ...(origin ? { origin } : {}) }, payload })).statusCode).toBe(403);
  }
  expect((await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie, 'sec-fetch-site': 'cross-site' }, payload })).statusCode).toBe(403);
  await database!.session.updateMany({ where: { userId: c.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload })).statusCode).toBe(401);
  const cookie = readSessionCookie(await login(c.user.email));
  await database!.session.deleteMany({ where: { userId: c.user.id } });
  expect((await inject({ method: 'PATCH', url: c.url, headers: { cookie }, payload })).statusCode).toBe(401);
  expect(await storedDraft(c.original.id)).toEqual(before);
});

it('rolls back deleted lines, customer, currency and totals if replacement insertion fails', async () => {
  const c = await editableDraft('edit-rollback');
  const customer = await inject({ method: 'POST', url: '/api/v1/customers', headers: { cookie: c.cookie }, payload: { name: 'Rollback customer' } });
  const before = await storedDraft(c.original.id);
  const count = await database!.invoiceLine.count();
  await database!.$executeRaw`ALTER TABLE "InvoiceLine" ADD CONSTRAINT "g5_test_line_failure" CHECK ("description" <> 'rollback probe')`;
  try {
    const response = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: {
      customerId: customer.json().customer.id, currency: 'USD', lines: [draftLine(), draftLine({ description: 'rollback probe' })],
    } });
    expect(response.statusCode).toBe(500);
    expect(response.json().error.code).toBe('INTERNAL_ERROR');
    expect(await storedDraft(c.original.id)).toEqual(before);
    expect(await database!.invoiceLine.count()).toBe(count);
  } finally {
    await database!.$executeRaw`ALTER TABLE "InvoiceLine" DROP CONSTRAINT "g5_test_line_failure"`;
  }
});

it('serializes simultaneous edits so persisted contents match one complete successful save', async () => {
  const c = await editableDraft('edit-parallel');
  const payloads = [
    { ...draftInput(c.customerId), currency: 'MDL', lines: [draftLine({ description: 'First', quantity: 2 })] },
    { ...draftInput(c.customerId), currency: 'USD', lines: [draftLine({ description: 'Second', unitPriceMinor: '9007199254740993' }), draftLine({ description: 'Extra', unitPriceMinor: '1' })] },
  ];
  const responses = await Promise.all(payloads.map(payload => inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload })));
  expect(responses.map(r => r.statusCode)).toEqual([200, 200]);
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(responses.map(r => r.json())).toContainEqual(read.json());
  const stored = await storedDraft(c.original.id);
  expect(stored.lines.reduce((sum, l) => sum + l.lineTotalMinor, 0n)).toBe(stored.totalMinor);
});


async function invoiceSequence(ownerId: string) {
  return (await database!.user.findUniqueOrThrow({ where: { id: ownerId }, select: { invoiceSequence: true } })).invoiceSequence;
}

it('finalizes the saved edited contents, exposes number/time on GET and rejects later changes and repetition', async () => {
  const c = await editableDraft('finalize');
  expect(c.original).toMatchObject({ number: null, finalizedAt: null });
  const edited = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: {
    ...draftInput(c.customerId), lines: [draftLine({ unitPriceMinor: '9007199254740993' }), draftLine({ quantity: 3, unitPriceMinor: '2' })],
  } });
  expect(edited.statusCode).toBe(200);
  const before = await storedDraft(c.original.id);
  const response = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  const invoice = response.json().invoice;
  expect(invoice).toEqual({ ...edited.json().invoice, number: 'INV-000001', finalizedAt: expect.any(String) });
  expect(Number.isNaN(Date.parse(invoice.finalizedAt))).toBe(false);
  expect(invoice.totalMinor).toBe('9007199254740999');
  const after = await storedDraft(c.original.id);
  expect(after).toEqual({ ...before, number: 'INV-000001', finalizedAt: new Date(invoice.finalizedAt) });
  expect(await invoiceSequence(c.user.id)).toBe(1n);
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.json()).toEqual(response.json());
  const repeated = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie }, payload: {} });
  expect(repeated.statusCode).toBe(409);
  expect(repeated.json().error.code).toBe('INVOICE_ALREADY_FINALIZED');
  const patch = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: { ...draftInput(c.customerId), currency: 'USD' } });
  expect(patch.statusCode).toBe(409);
  expect(patch.json().error.code).toBe('INVOICE_NOT_EDITABLE');
  expect(await storedDraft(c.original.id)).toEqual(after);
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('allocates distinct numbers to parallel invoices of one owner and starts independently for another', async () => {
  const a = await editableDraft('numbers-a');
  const b = await editableDraft('numbers-b');
  const another = await inject({ method: 'POST', url: '/api/v1/invoices', headers: { cookie: a.cookie }, payload: draftInput(a.customerId) });
  expect(another.statusCode).toBe(201);
  const responses = await Promise.all([a.url, '/api/v1/invoices/' + another.json().invoice.id].map(url => inject({ method: 'POST', url: url + '/finalize', headers: { cookie: a.cookie }, payload: {} })));
  expect(responses.map(r => r.statusCode)).toEqual([200, 200]);
  expect(responses.map(r => r.json().invoice.number).sort()).toEqual(['INV-000001', 'INV-000002']);
  expect(await invoiceSequence(a.user.id)).toBe(2n);
  const independent = await inject({ method: 'POST', url: b.url + '/finalize', headers: { cookie: b.cookie } });
  expect(independent.statusCode).toBe(200);
  expect(independent.json().invoice.number).toBe('INV-000001');
  expect(await invoiceSequence(b.user.id)).toBe(1n);
  // The database enforces uniqueness even if the API is bypassed.
  const winner = responses.find(r => r.json().invoice.number === 'INV-000002')!.json().invoice;
  await expect(database!.invoice.update({ where: { id: winner.id }, data: { number: 'INV-000001' } })).rejects.toMatchObject({ code: 'P2002' });
});

it('finalizes the same invoice only once under parallel requests', async () => {
  const c = await editableDraft('double-finalize');
  const responses = await Promise.all([1, 2].map(() => inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } })));
  expect(responses.map(r => r.statusCode).sort()).toEqual([200, 409]);
  expect(responses.find(r => r.statusCode === 409)!.json().error.code).toBe('INVOICE_ALREADY_FINALIZED');
  expect(responses.find(r => r.statusCode === 200)!.json().invoice.number).toBe('INV-000001');
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('serializes editing and finalization of one invoice without modifying finalized contents', async () => {
  const c = await editableDraft('edit-finalize-race');
  const [patch, finalized] = await Promise.all([
    inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: { ...draftInput(c.customerId), currency: 'USD', lines: [draftLine({ quantity: 7, unitPriceMinor: '123' })] } }),
    inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } }),
  ]);
  expect(finalized.statusCode).toBe(200);
  expect([200, 409]).toContain(patch.statusCode);
  const expected = patch.statusCode === 200 ? patch.json().invoice : c.original;
  expect(finalized.json().invoice).toEqual({ ...expected, number: 'INV-000001', finalizedAt: expect.any(String) });
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.json()).toEqual(finalized.json());
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('returns identical foreign/absent 404s for finalization in both owner directions without allocating numbers', async () => {
  const a = await editableDraft('finalize-owner-a');
  const b = await editableDraft('finalize-owner-b');
  const beforeA = await storedDraft(a.original.id);
  const beforeB = await storedDraft(b.original.id);
  for (const [actor, url] of [[a, b.url], [b, a.url], [a, '/api/v1/invoices/00000000-0000-4000-8000-000000000000']] as const) {
    const response = await inject({ method: 'POST', url: url + '/finalize', headers: { cookie: actor.cookie } });
    expect(response.statusCode).toBe(404);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toEqual({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
  }
  expect(await storedDraft(a.original.id)).toEqual(beforeA);
  expect(await storedDraft(b.original.id)).toEqual(beforeB);
  expect(await invoiceSequence(a.user.id)).toBe(0n);
  expect(await invoiceSequence(b.user.id)).toBe(0n);
});

it('rejects finalization with invalid input, session or Origin without changing invoice/counter', async () => {
  const c = await editableDraft('finalize-validation');
  const before = await storedDraft(c.original.id);
  for (const payload of [{ number: 'INV-000001' }, { ownerId: c.user.id }, { finalizedAt: new Date().toISOString() }, { totalMinor: '0' }, { status: 'paid' }, { lines: [] }, null, []]) {
    expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie, 'content-type': 'application/json' }, payload: JSON.stringify(payload) })).statusCode).toBe(400);
  }
  for (const url of [c.url + '/finalize?ownerId=' + c.user.id, c.url + '/finalize?extra=1', '/api/v1/invoices/invalid/finalize']) {
    expect((await inject({ method: 'POST', url, headers: { cookie: c.cookie } })).statusCode).toBe(400);
  }
  for (const cookie of [undefined, 'voiceinvoice_session=' + '0'.repeat(64)]) {
    expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: cookie ? { cookie } : {} })).statusCode).toBe(401);
  }
  for (const origin of [undefined, 'null', 'https://attacker.example']) {
    expect((await app!.inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie, ...(origin ? { origin } : {}) } })).statusCode).toBe(403);
  }
  expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie, 'sec-fetch-site': 'cross-site' } })).statusCode).toBe(403);
  await database!.session.updateMany({ where: { userId: c.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } })).statusCode).toBe(401);
  const cookie = readSessionCookie(await login(c.user.email));
  await database!.session.deleteMany({ where: { userId: c.user.id } });
  expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie } })).statusCode).toBe(401);
  expect(await storedDraft(c.original.id)).toEqual(before);
  expect(await invoiceSequence(c.user.id)).toBe(0n);
});

it.each(['sent', 'paid'] as const)('rejects finalization in %s status without allocating a number', async status => {
  const c = await editableDraft('finalize-status-' + status);
  await database!.invoice.update({ where: { id: c.original.id }, data: { status } });
  const before = await storedDraft(c.original.id);
  const response = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(409);
  expect(response.json().error.code).toBe('INVOICE_NOT_FINALIZABLE');
  expect(await storedDraft(c.original.id)).toEqual(before);
  expect(await invoiceSequence(c.user.id)).toBe(0n);
});

it('rejects finalization of an empty invoice', async () => {
  const c = await editableDraft('finalize-empty');
  await database!.invoiceLine.deleteMany({ where: { invoiceId: c.original.id } });
  const response = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(409);
  expect(response.json().error.code).toBe('INVOICE_NOT_FINALIZABLE');
  expect(await invoiceSequence(c.user.id)).toBe(0n);
});

it('rolls back the allocated counter and invoice fields when finalization fails to save', async () => {
  const c = await editableDraft('finalize-rollback');
  const before = await storedDraft(c.original.id);
  await database!.$executeRaw`ALTER TABLE "Invoice" ADD CONSTRAINT "g5_test_finalize_failure" CHECK ("number" IS NULL) NOT VALID`;
  try {
    const response = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
    expect(response.statusCode).toBe(500);
    expect(response.json().error.code).toBe('INTERNAL_ERROR');
    expect(await storedDraft(c.original.id)).toEqual(before);
    expect(await invoiceSequence(c.user.id)).toBe(0n);
  } finally {
    await database!.$executeRaw`ALTER TABLE "Invoice" DROP CONSTRAINT "g5_test_finalize_failure"`;
  }
  const retry = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(retry.statusCode).toBe(200);
  expect(retry.json().invoice.number).toBe('INV-000001');
});

it('enforces paired number/finalizedAt and a nonnegative counter in PostgreSQL', async () => {
  const c = await editableDraft('finalize-constraints');
  await expect(database!.invoice.update({ where: { id: c.original.id }, data: { number: 'INV-000001' } })).rejects.toThrow();
  await expect(database!.invoice.update({ where: { id: c.original.id }, data: { finalizedAt: new Date() } })).rejects.toThrow();
  await expect(database!.user.update({ where: { id: c.user.id }, data: { invoiceSequence: -1n } })).rejects.toThrow();
  expect(await invoiceSequence(c.user.id)).toBe(0n);
});

async function finalizedDraft(label: string) {
  const c = await editableDraft(label);
  const response = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(200);
  return { ...c, finalized: response.json().invoice };
}

it.each(['MDL', 'EUR', 'USD'])('marks a finalized %s draft as sent, preserves exact contents and rejects repetition/editing', async currency => {
  const c = await editableDraft('send-' + currency);
  const edited = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: {
    customerId: c.customerId, currency, lines: [
      draftLine({ unitPriceMinor: '9007199254740993' }),
      draftLine({ quantity: 3, unitPriceMinor: '2' }),
      draftLine({ unitPriceMinor: '0' }),
    ],
  } });
  expect(edited.statusCode).toBe(200);
  const finalized = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(finalized.statusCode).toBe(200);
  const before = await storedDraft(c.original.id);
  const response = await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.json()).toEqual({ invoice: { ...finalized.json().invoice, status: 'sent' } });
  expect(response.json().invoice.totalMinor).toBe('9007199254740999');
  const after = { ...before, status: 'sent' };
  expect(await storedDraft(c.original.id)).toEqual(after);
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.statusCode).toBe(200);
  expect(read.json()).toEqual(response.json());
  const repeated = await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie }, payload: {} });
  expect(repeated.statusCode).toBe(409);
  expect(repeated.json()).toEqual({ error: { code: 'INVOICE_ALREADY_SENT', message: 'Invoice is already sent', details: [] } });
  const patch = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: draftInput(c.customerId) });
  expect(patch.statusCode).toBe(409);
  expect(patch.json().error.code).toBe('INVOICE_NOT_EDITABLE');
  const refinalized = await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } });
  expect(refinalized.statusCode).toBe(409);
  expect(await storedDraft(c.original.id)).toEqual(after);
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('rejects unfinalized drafts and paid invoices without modifying them', async () => {
  const c = await editableDraft('send-invalid-state');
  for (const state of ['draft', 'paid-unfinalized', 'paid-finalized']) {
    if (state === 'paid-unfinalized') {
      await database!.invoice.update({ where: { id: c.original.id }, data: { status: 'paid' } });
    } else if (state === 'paid-finalized') {
      await database!.invoice.update({ where: { id: c.original.id }, data: { status: 'draft' } });
      expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } })).statusCode).toBe(200);
      await database!.invoice.update({ where: { id: c.original.id }, data: { status: 'paid' } });
    }
    const before = await storedDraft(c.original.id);
    const response = await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie }, payload: {} });
    expect(response.statusCode).toBe(409);
    expect(response.json()).toEqual({ error: { code: 'INVOICE_NOT_SENDABLE', message: 'Invoice cannot be marked as sent', details: [] } });
    expect(await storedDraft(c.original.id)).toEqual(before);
    const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
    expect(read.statusCode).toBe(200);
    expect(read.json().invoice.status).toBe(before.status);
  }
});

it('returns identical foreign/absent mark-sent 404s in both owner directions', async () => {
  const a = await finalizedDraft('send-owner-a');
  const b = await finalizedDraft('send-owner-b');
  expect((await inject({ method: 'POST', url: b.url + '/mark-sent', headers: { cookie: b.cookie } })).statusCode).toBe(200);
  const before = await Promise.all([a, b].map(c => storedDraft(c.original.id)));
  for (const [actor, target] of [[a, b], [b, a]]) {
    const foreign = await inject({ method: 'POST', url: target!.url + '/mark-sent', headers: { cookie: actor!.cookie } });
    const absent = await inject({ method: 'POST', url: '/api/v1/invoices/00000000-0000-0000-0000-000000000000/mark-sent', headers: { cookie: actor!.cookie } });
    expect(foreign.statusCode).toBe(404);
    expect(absent.statusCode).toBe(404);
    expect(foreign.json()).toEqual(absent.json());
    expect(foreign.json()).toEqual({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
  }
  expect(await Promise.all([a, b].map(c => storedDraft(c.original.id)))).toEqual(before);
});

it('rejects mark-sent invalid input, sessions and CSRF without changing contents', async () => {
  const c = await finalizedDraft('send-validation');
  const before = await storedDraft(c.original.id);
  for (const payload of [{ ownerId: c.user.id }, { status: 'sent' }, { totalMinor: '0' }, { number: 'INV-000002' }, { finalizedAt: null }, { lines: [] }, null, [], 'sent']) {
    expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie, 'content-type': 'application/json' }, payload: JSON.stringify(payload) })).statusCode).toBe(400);
  }
  for (const url of [c.url + '/mark-sent?ownerId=' + c.user.id, c.url + '/mark-sent?extra=1', '/api/v1/invoices/invalid/mark-sent']) {
    expect((await inject({ method: 'POST', url, headers: { cookie: c.cookie } })).statusCode).toBe(400);
  }
  for (const cookie of [undefined, 'voiceinvoice_session=malformed', 'voiceinvoice_session=' + '0'.repeat(64)]) {
    expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: cookie ? { cookie } : {} })).statusCode).toBe(401);
  }
  for (const origin of [undefined, 'null', 'https://attacker.example']) {
    expect((await app!.inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie, ...(origin ? { origin } : {}) } })).statusCode).toBe(403);
  }
  expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie, 'sec-fetch-site': 'cross-site' } })).statusCode).toBe(403);
  expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie, 'content-type': 'application/json' }, payload: '{' })).statusCode).toBe(400);
  await database!.session.updateMany({ where: { userId: c.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } })).statusCode).toBe(401);
  const cookie = readSessionCookie(await login(c.user.email));
  await database!.session.deleteMany({ where: { userId: c.user.id } });
  expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie } })).statusCode).toBe(401);
  expect(await storedDraft(c.original.id)).toEqual(before);
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('marks one invoice sent only once under parallel requests', async () => {
  const c = await finalizedDraft('send-parallel');
  const before = await storedDraft(c.original.id);
  const responses = await Promise.all([1, 2].map(() => inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } })));
  expect(responses.map(r => r.statusCode).sort()).toEqual([200, 409]);
  expect(responses.find(r => r.statusCode === 409)!.json().error.code).toBe('INVOICE_ALREADY_SENT');
  expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'sent' });
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('serializes mark-sent with finalization without sending an unfinalized invoice', async () => {
  const c = await editableDraft('send-finalize-race');
  const [sent, finalized] = await Promise.all([
    inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } }),
    inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } }),
  ]);
  expect(finalized.statusCode).toBe(200);
  expect([200, 409]).toContain(sent.statusCode);
  if (sent.statusCode === 409) expect(sent.json().error.code).toBe('INVOICE_NOT_SENDABLE');
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.json().invoice).toEqual({ ...finalized.json().invoice, status: sent.statusCode === 200 ? 'sent' : 'draft' });
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('waits on the same Invoice row lock as PATCH and finalize', async () => {
  const c = await finalizedDraft('send-shared-lock');
  const before = await storedDraft(c.original.id);
  const blocker = new pg.Client({ connectionString: testUrl.toString() });
  await blocker.connect();
  let requests: ReturnType<typeof inject>[] = [];
  try {
    await blocker.query('BEGIN');
    await blocker.query('SELECT id FROM "Invoice" WHERE id = $1 FOR UPDATE', [c.original.id]);
    requests = [
      inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } }),
      inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } }),
      inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: draftInput(c.customerId) }),
    ];
    // Start the lazy inject promises while the independent connection holds the row.
    const running = requests.map(r => r.then(result => result));
    let waiting = 0;
    for (let attempt = 0; attempt < 100; attempt++) {
      const result = await admin.query(`SELECT count(*)::int AS count FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock' AND query LIKE '%FOR UPDATE%'`, [testName]);
      waiting = result.rows[0].count;
      if (waiting === 3) break;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    expect(waiting).toBe(3);
    expect(await storedDraft(c.original.id)).toEqual(before);
    await blocker.query('ROLLBACK');
    const responses = await Promise.all(running);
    expect(responses.map(r => r.statusCode)).toEqual([200, 409, 409]);
    expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'sent' });
  } finally {
    await blocker.query('ROLLBACK');
    await blocker.end();
    await Promise.all(requests);
  }
});

it('rolls back a failed mark-sent write and allows a later retry', async () => {
  const c = await finalizedDraft('send-rollback');
  const before = await storedDraft(c.original.id);
  await database!.$executeRaw`ALTER TABLE "Invoice" ADD CONSTRAINT "g6_test_send_failure" CHECK ("status" <> 'sent') NOT VALID`;
  try {
    const response = await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } });
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error', details: [] } });
    expect(await storedDraft(c.original.id)).toEqual(before);
    expect(await invoiceSequence(c.user.id)).toBe(1n);
  } finally {
    await database!.$executeRaw`ALTER TABLE "Invoice" DROP CONSTRAINT "g6_test_send_failure"`;
  }
  expect((await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie }, payload: {} })).statusCode).toBe(200);
  expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'sent' });
});

async function sentInvoice(label: string) {
  const c = await finalizedDraft(label);
  const response = await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(200);
  return { ...c, sent: response.json().invoice };
}

it.each(['MDL', 'EUR', 'USD'])('marks a sent %s invoice paid with exact contents, repeat and GET preserved', async currency => {
  const c = await editableDraft('pay-' + currency);
  expect((await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: {
    customerId: c.customerId, currency, lines: [
      draftLine({ unitPriceMinor: '9007199254740993' }),
      draftLine({ quantity: 3, unitPriceMinor: '2' }), draftLine({ unitPriceMinor: '0' }),
    ],
  } })).statusCode).toBe(200);
  expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } })).statusCode).toBe(200);
  const sent = await inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } });
  expect(sent.statusCode).toBe(200);
  const before = await storedDraft(c.original.id);
  const paid = await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } });
  expect(paid.statusCode).toBe(200);
  expect(paid.headers['cache-control']).toBe('no-store');
  expect(paid.json()).toEqual({ invoice: { ...sent.json().invoice, status: 'paid' } });
  expect(paid.json().invoice.totalMinor).toBe('9007199254740999');
  const repeated = await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie }, payload: {} });
  expect(repeated.statusCode).toBe(200);
  expect(repeated.json()).toEqual(paid.json());
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.statusCode).toBe(200);
  expect(read.json()).toEqual(paid.json());
  for (const action of ['/mark-sent', '/finalize']) {
    expect((await inject({ method: 'POST', url: c.url + action, headers: { cookie: c.cookie } })).statusCode).toBe(409);
  }
  const patch = await inject({ method: 'PATCH', url: c.url, headers: { cookie: c.cookie }, payload: draftInput(c.customerId) });
  expect(patch.statusCode).toBe(409);
  expect(patch.json().error.code).toBe('INVOICE_NOT_EDITABLE');
  expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'paid' });
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('rejects mark-paid for drafts both before and after finalization', async () => {
  const c = await editableDraft('pay-draft');
  for (const finalized of [false, true]) {
    if (finalized) expect((await inject({ method: 'POST', url: c.url + '/finalize', headers: { cookie: c.cookie } })).statusCode).toBe(200);
    const before = await storedDraft(c.original.id);
    const response = await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie }, payload: {} });
    expect(response.statusCode).toBe(409);
    expect(response.json()).toEqual({ error: { code: 'INVOICE_NOT_PAYABLE', message: 'Invoice cannot be marked as paid', details: [] } });
    expect(await storedDraft(c.original.id)).toEqual(before);
    expect(await invoiceSequence(c.user.id)).toBe(finalized ? 1n : 0n);
  }
});

it('returns identical foreign/absent mark-paid 404s in both owner directions including paid repeats', async () => {
  const a = await sentInvoice('pay-owner-a');
  const b = await sentInvoice('pay-owner-b');
  expect((await inject({ method: 'POST', url: b.url + '/mark-paid', headers: { cookie: b.cookie } })).statusCode).toBe(200);
  const before = await Promise.all([a, b].map(c => storedDraft(c.original.id)));
  for (const [actor, target] of [[a, b], [b, a]]) {
    const foreign = await inject({ method: 'POST', url: target!.url + '/mark-paid', headers: { cookie: actor!.cookie } });
    const absent = await inject({ method: 'POST', url: '/api/v1/invoices/00000000-0000-0000-0000-000000000000/mark-paid', headers: { cookie: actor!.cookie } });
    expect(foreign.statusCode).toBe(404);
    expect(absent.statusCode).toBe(404);
    expect(foreign.json()).toEqual(absent.json());
    expect(foreign.json()).toEqual({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
  }
  expect(await Promise.all([a, b].map(c => storedDraft(c.original.id)))).toEqual(before);
});

it('rejects mark-paid invalid input, sessions and CSRF without modifying the invoice', async () => {
  const c = await sentInvoice('pay-validation');
  const before = await storedDraft(c.original.id);
  for (const payload of [{ ownerId: c.user.id }, { status: 'paid' }, { paidAt: new Date().toISOString() }, { totalMinor: '0' }, { number: 'INV-000002' }, { finalizedAt: null }, { lines: [] }, null, [], 'paid']) {
    expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie, 'content-type': 'application/json' }, payload: JSON.stringify(payload) })).statusCode).toBe(400);
  }
  for (const url of [c.url + '/mark-paid?ownerId=' + c.user.id, c.url + '/mark-paid?extra=1', '/api/v1/invoices/invalid/mark-paid']) {
    expect((await inject({ method: 'POST', url, headers: { cookie: c.cookie } })).statusCode).toBe(400);
  }
  for (const cookie of [undefined, 'voiceinvoice_session=malformed', 'voiceinvoice_session=' + '0'.repeat(64)]) {
    expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: cookie ? { cookie } : {} })).statusCode).toBe(401);
  }
  for (const origin of [undefined, 'null', 'https://attacker.example']) {
    expect((await app!.inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie, ...(origin ? { origin } : {}) } })).statusCode).toBe(403);
  }
  expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie, 'sec-fetch-site': 'cross-site' } })).statusCode).toBe(403);
  expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie, 'content-type': 'application/json' }, payload: '{' })).statusCode).toBe(400);
  expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie, 'content-type': 'application/json' }, payload: JSON.stringify({ extra: 'x'.repeat(1024) }) })).statusCode).toBe(413);
  await database!.session.updateMany({ where: { userId: c.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } })).statusCode).toBe(401);
  const cookie = readSessionCookie(await login(c.user.email));
  await database!.session.deleteMany({ where: { userId: c.user.id } });
  expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie } })).statusCode).toBe(401);
  expect(await storedDraft(c.original.id)).toEqual(before);
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('returns the same paid invoice for parallel mark-paid requests', async () => {
  const c = await sentInvoice('pay-parallel');
  const before = await storedDraft(c.original.id);
  const responses = await Promise.all([1, 2].map(() => inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } })));
  expect(responses.map(r => r.statusCode)).toEqual([200, 200]);
  expect(responses[0]!.json()).toEqual({ invoice: { ...c.sent, status: 'paid' } });
  expect(responses[1]!.json()).toEqual(responses[0]!.json());
  expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'paid' });
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('returns a paid repeat without issuing any invoice UPDATE', async () => {
  const c = await sentInvoice('pay-no-update');
  const paid = await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } });
  expect(paid.statusCode).toBe(200);
  const before = await storedDraft(c.original.id);
  // Existing paid rows are allowed, but any UPDATE of one (even a no-op) would fail.
  await database!.$executeRaw`ALTER TABLE "Invoice" ADD CONSTRAINT "g6_test_paid_no_update" CHECK ("status" <> 'paid') NOT VALID`;
  try {
    const repeated = await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie }, payload: {} });
    expect(repeated.statusCode).toBe(200);
    expect(repeated.json()).toEqual(paid.json());
    expect(await storedDraft(c.original.id)).toEqual(before);
  } finally {
    await database!.$executeRaw`ALTER TABLE "Invoice" DROP CONSTRAINT "g6_test_paid_no_update"`;
  }
});

it('serializes mark-paid with mark-sent without skipping the sent transition', async () => {
  const c = await finalizedDraft('pay-send-race');
  const [paid, sent] = await Promise.all([
    inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } }),
    inject({ method: 'POST', url: c.url + '/mark-sent', headers: { cookie: c.cookie } }),
  ]);
  expect(sent.statusCode).toBe(200);
  expect([200, 409]).toContain(paid.statusCode);
  if (paid.statusCode === 409) expect(paid.json().error.code).toBe('INVOICE_NOT_PAYABLE');
  const read = await inject({ method: 'GET', url: c.url, headers: { cookie: c.cookie } });
  expect(read.json().invoice).toEqual({ ...sent.json().invoice, status: paid.statusCode === 200 ? 'paid' : 'sent' });
  expect(await invoiceSequence(c.user.id)).toBe(1n);
});

it('waits for the common Invoice lock before checking the mark-paid state', async () => {
  const c = await finalizedDraft('pay-lock');
  const before = await storedDraft(c.original.id);
  const blocker = new pg.Client({ connectionString: testUrl.toString() });
  await blocker.connect();
  let running: Promise<Awaited<ReturnType<typeof inject>>> | undefined;
  try {
    await blocker.query('BEGIN');
    await blocker.query('SELECT id FROM "Invoice" WHERE id = $1 FOR UPDATE', [c.original.id]);
    running = inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } }).then(r => r);
    let waiting = 0;
    for (let attempt = 0; attempt < 100; attempt++) {
      const result = await admin.query(`SELECT count(*)::int AS count FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock' AND query LIKE '%FOR UPDATE%'`, [testName]);
      waiting = result.rows[0].count;
      if (waiting === 1) break;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    expect(waiting).toBe(1);
    expect(await storedDraft(c.original.id)).toEqual(before);
    // Simulate the committed mark-sent while mark-paid is waiting: it must see sent.
    await blocker.query('UPDATE "Invoice" SET status = $1 WHERE id = $2', ['sent', c.original.id]);
    await blocker.query('COMMIT');
    const response = await running;
    expect(response.statusCode).toBe(200);
    expect(response.json().invoice).toEqual({ ...c.finalized, status: 'paid' });
    expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'paid' });
  } finally {
    await blocker.query('ROLLBACK');
    await blocker.end();
    await running;
  }
});

it('rolls back failed mark-paid writes and allows a later retry', async () => {
  const c = await sentInvoice('pay-rollback');
  const before = await storedDraft(c.original.id);
  await database!.$executeRaw`ALTER TABLE "Invoice" ADD CONSTRAINT "g6_test_pay_failure" CHECK ("status" <> 'paid') NOT VALID`;
  try {
    const response = await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } });
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error', details: [] } });
    expect(await storedDraft(c.original.id)).toEqual(before);
    expect(await invoiceSequence(c.user.id)).toBe(1n);
  } finally {
    await database!.$executeRaw`ALTER TABLE "Invoice" DROP CONSTRAINT "g6_test_pay_failure"`;
  }
  expect((await inject({ method: 'POST', url: c.url + '/mark-paid', headers: { cookie: c.cookie } })).statusCode).toBe(200);
  expect(await storedDraft(c.original.id)).toEqual({ ...before, status: 'paid' });
});

it('returns an empty private invoice page without requiring Origin', async () => {
  const c = await draftContext('list-empty');
  const response = await app!.inject({ method: 'GET', url: '/api/v1/invoices', headers: { cookie: c.cookie } });
  expect(response.statusCode).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.json()).toEqual({ invoices: [], nextCursor: null });
});

it('isolates invoice pages in both owner directions with interleaved IDs and foreign/absent cursors', async () => {
  const a = await draftContext('list-owner-a');
  const b = await draftContext('list-owner-b');
  const ids = Array.from({ length: 8 }, (_, i) => `70000000-0000-4000-8000-${((i + 1) * 2).toString(16).padStart(12, '0')}`);
  const statuses = ['draft', 'draft', 'sent', 'paid', 'paid', 'sent', 'draft', 'draft'] as const;
  const currencies = ['MDL', 'EUR', 'USD'] as const;
  const amounts = [0n, 1n, 9007199254740993n, 9223372036854775807n];
  for (const [i, id] of ids.entries()) {
    const c = i % 2 === 0 ? a : b;
    const finalized = i >= 2;
    await database!.invoice.create({ data: {
      id, ownerId: c.user.id, customerId: c.customerId, status: statuses[i], currency: currencies[i % 3],
      totalMinor: amounts[i % 4]!, createdAt: new Date(Date.UTC(2026, 11, 5, 0, 0, 8 - i)),
      ...(finalized ? { number: `INV-${String(i + 1).padStart(6, '0')}`, finalizedAt: new Date('2026-12-05T00:00:00.000Z') } : {}),
      lines: { create: [{ position: 0, description: 'Private line content ' + c.user.id, quantity: 1, unitPriceMinor: amounts[i % 4]!, lineTotalMinor: amounts[i % 4]! }] },
    } });
  }
  const before = await Promise.all(ids.map(id => storedDraft(id)));
  for (const [c, parity] of [[a, 0], [b, 1]] as const) {
    const ownIds = ids.filter((_, i) => i % 2 === parity);
    const summaries = [];
    for (const id of ownIds) {
      const detail = await inject({ method: 'GET', url: '/api/v1/invoices/' + id, headers: { cookie: c.cookie } });
      expect(detail.statusCode).toBe(200);
      const { lines, ...summary } = detail.json().invoice;
      summaries.push(summary);
    }
    const all = await inject({ method: 'GET', url: '/api/v1/invoices', headers: { cookie: c.cookie } });
    expect(all.statusCode).toBe(200);
    expect(all.json()).toEqual({ invoices: summaries, nextCursor: null });
    expect(Object.keys(all.json().invoices[0]).sort()).toEqual(['createdAt', 'currency', 'customerId', 'finalizedAt', 'id', 'number', 'status', 'totalMinor']);
    expect(all.body).not.toContain('Private line content');
    expect(all.body).not.toContain(c.user.id);
    let cursor: string | null = null;
    const visited: string[] = [];
    for (let page = 0; page < ownIds.length; page++) {
      const response = await inject({ method: 'GET', url: '/api/v1/invoices?limit=1' + (cursor ? '&cursor=' + cursor : ''), headers: { cookie: c.cookie } });
      expect(response.statusCode).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.json().invoices).toEqual([summaries[page]]);
      cursor = response.json().nextCursor;
      expect(cursor).toBe(page < ownIds.length - 1 ? ownIds[page] : null);
      visited.push(response.json().invoices[0].id);
    }
    expect(visited).toEqual(ownIds);
    for (const boundary of [ids[parity === 0 ? 1 : 2]!, '70000000-0000-4000-8000-000000000005']) {
      const page = await inject({ method: 'GET', url: '/api/v1/invoices?limit=2&cursor=' + boundary, headers: { cookie: c.cookie } });
      const remaining = summaries.filter(s => s.id > boundary);
      expect(page.statusCode).toBe(200);
      expect(page.json()).toEqual({ invoices: remaining.slice(0, 2), nextCursor: remaining.length > 2 ? remaining[1].id : null });
    }
    const beyond = await inject({ method: 'GET', url: '/api/v1/invoices?cursor=ffffffff-ffff-4fff-bfff-ffffffffffff', headers: { cookie: c.cookie } });
    expect(beyond.statusCode).toBe(200);
    expect(beyond.json()).toEqual({ invoices: [], nextCursor: null });
  }
  expect(await Promise.all(ids.map(id => storedDraft(id)))).toEqual(before);
});

it('bounds invoice pages by default20/max100 and ends exactly at the last row', async () => {
  const c = await draftContext('list-bounds');
  const ids = Array.from({ length: 105 }, (_, i) => `80000000-0000-4000-8000-${(i + 1).toString(16).padStart(12, '0')}`);
  await database!.invoice.createMany({ data: ids.map(id => ({ id, ownerId: c.user.id, customerId: c.customerId, currency: 'MDL', totalMinor: 0n })) });
  for (const [query, expectedIds, nextCursor] of [
    ['', ids.slice(0, 20), ids[19]],
    ['?limit=100', ids.slice(0, 100), ids[99]],
    ['?limit=5&cursor=' + ids[99], ids.slice(100), null],
    ['?limit=100&cursor=' + ids[99], ids.slice(100), null],
    ['?limit=1&cursor=' + ids[103], ids.slice(104), null],
    ['?limit=1&cursor=' + ids[104], [], null],
  ] as const) {
    const response = await inject({ method: 'GET', url: '/api/v1/invoices' + query, headers: { cookie: c.cookie } });
    expect(response.statusCode).toBe(200);
    expect(response.json().invoices.map((i: { id: string }) => i.id)).toEqual(expectedIds);
    expect(response.json().nextCursor).toBe(nextCursor);
  }
});

it('continues invoice pagination after the cursor row has been deleted', async () => {
  const c = await draftContext('list-deleted-cursor');
  const ids = ['90000000-0000-4000-8000-000000000001', '90000000-0000-4000-8000-000000000002'];
  await database!.invoice.createMany({ data: ids.map(id => ({ id, ownerId: c.user.id, customerId: c.customerId, currency: 'USD', totalMinor: 0n })) });
  const first = await inject({ method: 'GET', url: '/api/v1/invoices?limit=1', headers: { cookie: c.cookie } });
  expect(first.statusCode).toBe(200);
  expect(first.json().nextCursor).toBe(ids[0]);
  await database!.invoice.delete({ where: { id: ids[0] } });
  const next = await inject({ method: 'GET', url: '/api/v1/invoices?limit=1&cursor=' + first.json().nextCursor, headers: { cookie: c.cookie } });
  expect(next.statusCode).toBe(200);
  expect(next.json().invoices.map((i: { id: string }) => i.id)).toEqual([ids[1]]);
  expect(next.json().nextCursor).toBeNull();
});

it('rejects invalid invoice pagination and all unrecognized query fields', async () => {
  const c = await draftContext('list-validation');
  for (const query of [
    'limit=0', 'limit=101', 'limit=1000', 'limit=-1', 'limit=1.5', 'limit=1e2', 'limit=abc', 'limit=01', 'limit=',
    'limit=%201', 'limit=%2B1', 'limit=1%0A', 'limit=1&limit=2', 'limit[]=1',
    'cursor=not-a-uuid', 'cursor=', 'cursor=00000000-0000-0000-0000-000000000001&cursor=00000000-0000-0000-0000-000000000002',
    'ownerId=' + c.user.id, 'status=paid', 'customerId=' + c.customerId, 'sort=createdAt', 'unexpected=value',
  ]) {
    const response = await inject({ method: 'GET', url: '/api/v1/invoices?' + query, headers: { cookie: c.cookie } });
    expect(response.statusCode, query).toBe(400);
    expect(response.json().error.code).toBe('VALIDATION_ERROR');
    expect(response.headers['cache-control']).toBe('no-store');
  }
});

it('rejects absent, malformed, forged, expired and revoked sessions before invoice list validation', async () => {
  for (const cookie of [undefined, 'voiceinvoice_session=malformed', 'voiceinvoice_session=' + '0'.repeat(64)]) {
    const response = await app!.inject({ method: 'GET', url: '/api/v1/invoices?ownerId=claimed-owner', headers: cookie ? { cookie } : {} });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('UNAUTHENTICATED');
  }
  const c = await draftContext('list-session');
  await database!.session.updateMany({ where: { userId: c.user.id }, data: { expiresAt: new Date(0) } });
  expect((await inject({ method: 'GET', url: '/api/v1/invoices', headers: { cookie: c.cookie } })).statusCode).toBe(401);
  const cookie = readSessionCookie(await login(c.user.email));
  expect((await inject({ method: 'POST', url: '/api/v1/auth/logout', headers: { cookie } })).statusCode).toBe(204);
  expect((await inject({ method: 'GET', url: '/api/v1/invoices', headers: { cookie } })).statusCode).toBe(401);
});

it('applies the owner/id invoice pagination index on the empty test database', async () => {
  const rows = await database!.$queryRaw<{ indexdef: string }[]>`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'Invoice' AND indexname = 'Invoice_ownerId_id_idx'`;
  expect(rows).toHaveLength(1);
  expect(rows[0]!.indexdef).toContain('("ownerId", id)');
});
