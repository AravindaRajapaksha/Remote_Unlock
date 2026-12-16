import fs from 'node:fs';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';

/**
 * Development-only local PostgreSQL server powered by PGlite TCP socket server.
 * Allows running real PostgreSQL + Prisma locally when Docker is not installed.
 * Production deployments must use standard PostgreSQL (see docker-compose.yml).
 */
async function main(): Promise<void> {
  const port = Number(process.env.DEV_PG_PORT ?? 5432);
  const dataDir = path.resolve(process.cwd(), '.dev-pgdata');
  fs.mkdirSync(dataDir, { recursive: true });

  const db = new PGlite(dataDir);
  await db.waitReady;

  const server = new PGLiteSocketServer({
    db,
    host: '127.0.0.1',
    port,
  });

  await server.start();
  console.log('=== PhoneKey Local Development PostgreSQL (PGlite TCP) ===');
  console.log(`Listening on 127.0.0.1:${port}`);
  console.log(`DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:${port}/postgres?schema=public&sslmode=disable&connection_limit=1`);
  console.log('Press Ctrl+C to stop cleanly.');

  const shutdown = async () => {
    console.log('\nStopping local dev PostgreSQL...');
    await server.stop();
    await db.close();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

main().catch((err: unknown) => {
  console.error('Failed to start local development PostgreSQL:', err);
  process.exit(1);
});
