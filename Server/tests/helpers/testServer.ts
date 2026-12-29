import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { PrismaClient } from '@prisma/client';
import { createPhoneKeyServer, type PhoneKeyServerInstance } from '../../src/app.js';

// WHATWG Fetch standard "bad ports" rejected by Node/undici fetch().
// On Windows hosts with expanded dynamic ephemeral ranges (e.g. 1024..15000),
// OS-assigned port 0 can land on one of these ports and cause flaky fetch failures.
const WHATWG_FETCH_BAD_PORTS = new Set<number>([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79,
  87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137,
  139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532,
  540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723,
  2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669,
  6697, 10080,
]);

async function allocateFetchSafePort(host: string): Promise<number> {
  const heldSockets: net.Server[] = [];
  try {
    for (let attempt = 0; attempt < 25; attempt++) {
      const probe = net.createServer();
      const port = await new Promise<number>((resolve, reject) => {
        probe.once('error', reject);
        probe.listen(0, host, () => {
          const addr = probe.address();
          if (typeof addr === 'object' && addr && addr.port > 0) {
            resolve(addr.port);
          } else {
            reject(new Error('Failed to resolve ephemeral test port.'));
          }
        });
      });

      if (!WHATWG_FETCH_BAD_PORTS.has(port)) {
        await new Promise<void>((resolve) => probe.close(() => resolve()));
        return port;
      }

      // Hold the bad port briefly so the OS allocates a distinct port on the next attempt.
      heldSockets.push(probe);
    }
    throw new Error('Could not allocate a WHATWG Fetch-safe ephemeral port after 25 attempts.');
  } finally {
    await Promise.all(
      heldSockets.map((s) => new Promise<void>((resolve) => s.close(() => resolve()))),
    );
  }
}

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

  const explicitPort =
    typeof configOverrides.PORT === 'number' && configOverrides.PORT > 0
      ? configOverrides.PORT
      : undefined;
  const bindHost =
    typeof configOverrides.LOCAL_BIND_ADDRESS === 'string' &&
    configOverrides.LOCAL_BIND_ADDRESS.length > 0
      ? configOverrides.LOCAL_BIND_ADDRESS
      : typeof configOverrides.HOST === 'string' && configOverrides.HOST.length > 0
        ? configOverrides.HOST
        : '127.0.0.1';

  let server: PhoneKeyServerInstance | null = null;
  let bound: { host: string; port: number } | null = null;
  let migrationsApplied = Boolean(options?.skipMigrations);

  for (let attempt = 0; attempt < 5; attempt++) {
    const port = explicitPort ?? (await allocateFetchSafePort(bindHost));
    const candidate = createPhoneKeyServer({
      allowTestEphemeralDb: true,
      configOverrides: {
        NODE_ENV: 'test',
        HOST: '127.0.0.1',
        DATABASE_URL: databaseUrl,
        LOG_LEVEL: 'silent',
        RATE_LIMIT_MAX_REQUESTS: 500,
        AUTH_RATE_LIMIT_MAX_REQUESTS: 200,
        REGISTRATION_RATE_LIMIT_MAX_REQUESTS: 100,
        DEVICE_RATE_LIMIT_MAX_REQUESTS: 300,
        ...configOverrides,
        PORT: port,
      },
    });

    await candidate.prisma.$connect();
    if (!migrationsApplied) {
      await applySqliteMigrationSql(candidate.prisma);
      migrationsApplied = true;
    }

    try {
      bound = await candidate.start();
      server = candidate;
      break;
    } catch (err) {
      await candidate.stop().catch(() => undefined);
      const code = (err as NodeJS.ErrnoException)?.code;
      if (explicitPort !== undefined || code !== 'EADDRINUSE' || attempt === 4) {
        throw err;
      }
    }
  }

  if (!server || !bound) {
    throw new Error('Failed to start test server harness.');
  }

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
