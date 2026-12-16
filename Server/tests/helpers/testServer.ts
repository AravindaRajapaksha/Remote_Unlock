import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';
import { createPhoneKeyServer, type PhoneKeyServerInstance } from '../../src/app.js';

export interface TestHarness {
  baseUrl: string;
  wsUrl: string;
  server: PhoneKeyServerInstance;
  teardown: () => Promise<void>;
}

async function getFreeTcpPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

export async function createTestHarness(
  configOverrides: Partial<Record<string, string | number>> = {},
): Promise<TestHarness> {
  const db = new PGlite();
  await db.waitReady;

  const migrationPath = path.resolve(
    process.cwd(),
    'prisma/migrations/20261216000000_init/migration.sql',
  );
  const migrationSql = fs.readFileSync(migrationPath, 'utf8');
  await db.exec(migrationSql);

  const pgPort = await getFreeTcpPort();
  const pgServer = new PGLiteSocketServer({ db, host: '127.0.0.1', port: pgPort });
  await pgServer.start();

  const databaseUrl = `postgresql://postgres:postgres@127.0.0.1:${pgPort}/postgres?schema=public&sslmode=disable&connection_limit=1`;

  const server = createPhoneKeyServer({
    configOverrides: {
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: 0,
      DATABASE_URL: databaseUrl,
      LOG_LEVEL: 'silent',
      RATE_LIMIT_MAX_REQUESTS: 500,
      AUTH_RATE_LIMIT_MAX_REQUESTS: 200,
      ...configOverrides,
    },
  });

  const bound = await server.start();
  const baseUrl = `http://${bound.host}:${bound.port}`;
  const wsUrl = `ws://${bound.host}:${bound.port}/ws`;

  return {
    baseUrl,
    wsUrl,
    server,
    teardown: async () => {
      await server.stop();
      await pgServer.stop();
      await db.close();
    },
  };
}
