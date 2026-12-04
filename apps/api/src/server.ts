import { buildApp } from './app.js';
import { createDatabase } from './database.js';

const connectionString = process.env.DATABASE_URL;
if (!connectionString) throw new Error('DATABASE_URL is required; run db:setup first');
const appOrigin = process.env.APP_ORIGIN;
if (!appOrigin) throw new Error('APP_ORIGIN is required; see .env.example');
if (process.env.NODE_ENV === 'production' && !appOrigin.startsWith('https://')) {
  throw new Error('APP_ORIGIN must use HTTPS in production');
}
const database = createDatabase(connectionString);
const app = buildApp({ database, appOrigin, secureCookies: process.env.NODE_ENV === 'production' });
app.addHook('onClose', async () => database.$disconnect());
const port = Number(process.env.PORT ?? '3000');

try {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer between 1 and 65535');
  }
  await app.listen({ port, host: '127.0.0.1' });
} catch (error) {
  app.log.error('API startup failed; check PORT, DATABASE_URL and local services');
  await app.close();
  process.exitCode = 1;
}

async function shutdown() {
  try {
    await app.close();
  } catch (error) {
    app.log.error('API shutdown failed');
    process.exitCode = 1;
  }
}

process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
