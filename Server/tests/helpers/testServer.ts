import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PrismaClient } from '@prisma/client';
import { createPhoneKeyServer, type PhoneKeyServerInstance } from '../../src/app.js';

export interface TestHarness {
  baseUrl: string;
  wsUrl: string;
  server: PhoneKeyServerInstance;
  teardown: () => Promise<void>;
}

/**
 * Applies the real Prisma SQLite migration SQL directly to a fresh temporary SQLite database
 * so every integration test validates our exact production migration schema without Docker.
 */
export async function applySqliteMigrationSql(prisma: PrismaClient): Promise<void> {
  const migrationPath = path.resolve(
    process.cwd(),
    'prisma/migrations/20261216000000_init/migration.sql',
  );
  const rawSql = fs.readFileSync(migrationPath, 'utf8');
  const statements = rawSql
    .split(';')
    .map((s) =>
      s
        .split('\n')
        .filter((line) => !line.trim().startsWith('--'))
        .join('\n')
        .trim(),
    )
    .filter((s) => s.length > 0);

  for (const statement of statements) {
    await prisma.$executeRawUnsafe(statement);
  }
}

export async function createTestHarness(
  configOverrides: Partial<Record<string, string | number>> = {},
): Promise<TestHarness> {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-sqlite-test-'));
  const dbPath = path.join(tempDir, `test-${crypto.randomBytes(6).toString('hex')}.db`);
  const databaseUrl = `file:${dbPath.replace(/\\/g, '/')}`;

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

  await server.prisma.$connect();
  await applySqliteMigrationSql(server.prisma);

  const bound = await server.start();
  const baseUrl = `http://${bound.host}:${bound.port}`;
  const wsUrl = `ws://${bound.host}:${bound.port}/ws`;

  return {
    baseUrl,
    wsUrl,
    server,
    teardown: async () => {
      await server.stop();
      try {
        fs.rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // Ignore Windows transient file-handle release race on temp cleanup
      }
    },
  };
}
