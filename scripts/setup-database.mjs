import { mkdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const root = new URL('../', import.meta.url);
mkdirSync(new URL('.data/postgres/', root), { recursive: true });
const password = randomBytes(32).toString('hex');
const content = [
  'APP_ORIGIN=http://127.0.0.1:3000',
  'POSTGRES_PORT=5433',
  `POSTGRES_PASSWORD=${password}`,
  `DATABASE_URL=postgresql://voiceinvoice:${password}@127.0.0.1:5433/voiceinvoice?schema=public`,
  '',
].join('\n');
try {
  writeFileSync(new URL('.env', root), content, { flag: 'wx', mode: 0o600 });
  console.log('Created local .env and .data/postgres. Credentials were not printed.');
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
  console.log('Existing .env preserved. Data directory is ready.');
}
