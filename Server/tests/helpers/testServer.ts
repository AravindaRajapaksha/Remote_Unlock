import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PrismaClient } from '@prisma/client';
import { createPhoneKeyServer, type PhoneKeyServerInstance } from '../../src/app.js';

export interface TestHarness {
  baseUrl: string;
  wsUrl: string;
  port: number;
  dbPath: string;
  tempDir: string;
  server: PhoneKeyServerInstance;
  teardown: () => Promise<void>;
}

/**
 * Applies all Prisma SQLite migrations in chronological order to a fresh temporary SQLite
 * database so every integration test validates our exact production migration schema without Docker.
 */
export async function applySqliteMigrationSql(prisma: PrismaClient): Promise<void> {
  const migrationsRoot = path.resolve(process.cwd(), 'prisma/migrations');
  const migrationDirs = fs
    .readdirSync(migrationsRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  for (const dir of migrationDirs) {
    const migrationPath = path.join(migrationsRoot, dir, 'migration.sql');
    if (!fs.existsSync(migrationPath)) continue;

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
}

export async function createTestHarness(
  configOverrides: Partial<Record<string, string | number | boolean>> = {},
  options?: { existingDbPath?: string; skipMigrations?: boolean },
): Promise<TestHarness> {
  const tempDir = options?.existingDbPath
    ? path.dirname(options.existingDbPath)
    : fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-sqlite-test-'));
  const dbPath =
    options?.existingDbPath ??
    path.join(tempDir, `test-${crypto.randomBytes(6).toString('hex')}.db`);
  const databaseUrl = `file:${dbPath.replace(/\\/g, '/')}`;

  const server = createPhoneKeyServer({
    allowTestEphemeralDb: true,
    configOverrides: {
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: 0,
      DATABASE_URL: databaseUrl,
      LOG_LEVEL: 'silent',
      RATE_LIMIT_MAX_REQUESTS: 500,
      AUTH_RATE_LIMIT_MAX_REQUESTS: 200,
      REGISTRATION_RATE_LIMIT_MAX_REQUESTS: 100,
      DEVICE_RATE_LIMIT_MAX_REQUESTS: 300,
      ...configOverrides,
    },
  });

  await server.prisma.$connect();
  if (!options?.skipMigrations) {
    await applySqliteMigrationSql(server.prisma);
  }

  const bound = await server.start();
  const httpScheme = server.isDirectTls ? 'https' : 'http';
  const wsScheme = server.isDirectTls ? 'wss' : 'ws';
  const baseUrl = `${httpScheme}://${bound.host}:${bound.port}`;
  const wsUrl = `${wsScheme}://${bound.host}:${bound.port}/ws`;

  return {
    baseUrl,
    wsUrl,
    port: bound.port,
    dbPath,
    tempDir,
    server,
    teardown: async () => {
      await server.stop();
      if (!options?.existingDbPath) {
        try {
          fs.rmSync(tempDir, { recursive: true, force: true });
        } catch {
          // Ignore Windows transient file-handle release race on temp cleanup
        }
      }
    },
  };
}
