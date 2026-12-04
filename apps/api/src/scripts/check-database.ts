import { createDatabase } from '../database.js';

const connectionString = process.env.DATABASE_URL;
if (!connectionString) throw new Error('DATABASE_URL is required');

const database = createDatabase(connectionString);
try {
  const users = await database.user.count();
  console.log(`Prisma connection OK. User table is available; rows: ${users}.`);
} finally {
  await database.$disconnect();
}
