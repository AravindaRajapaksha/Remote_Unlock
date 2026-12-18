import fs from 'node:fs';
import path from 'node:path';
import { PrismaClient } from '@prisma/client';

/**
 * Resolves a Prisma file-based SQLite URL (e.g. file:./phonekey.db or file:/var/lib/phonekey/phonekey.db)
 * to its concrete filesystem path, following Prisma's convention of resolving relative paths from prisma/.
 */
export function resolveSqliteFilePath(databaseUrl: string): string | null {
  if (!databaseUrl.startsWith('file:')) {
    return null;
  }

  const rawFilePath = databaseUrl.slice('file:'.length).split('?')[0] ?? '';
  if (!rawFilePath || rawFilePath === ':memory:') {
    return null;
  }

  return path.isAbsolute(rawFilePath)
    ? path.resolve(rawFilePath)
    : path.resolve(process.cwd(), 'prisma', rawFilePath);
}

/**
 * Ensures parent directories exist for file-based SQLite URLs.
 */
export function ensureSqliteDirectoryExists(databaseUrl: string): void {
  const resolved = resolveSqliteFilePath(databaseUrl);
  if (!resolved) {
    return;
  }
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
}

export function createPrismaClient(databaseUrl?: string): PrismaClient {
  const effectiveUrl = databaseUrl ?? process.env.DATABASE_URL ?? 'file:./phonekey.db';
  ensureSqliteDirectoryExists(effectiveUrl);

  return new PrismaClient({
    datasources: { db: { url: effectiveUrl } },
    log: process.env.NODE_ENV === 'development' ? ['warn', 'error'] : ['error'],
  });
}

/**
 * Applies recommended SQLite concurrency and integrity pragmas after connecting:
 * - WAL journal mode for safe concurrent reads/writes
 * - busy_timeout to handle short concurrent write bursts (e.g. replay races) cleanly
 * - foreign_keys = ON to enforce relational integrity and cascading revocations
 * - synchronous = FULL (production crash durability) or NORMAL (local development)
 */
export async function configureSqlitePragmas(
  prisma: PrismaClient,
  synchronousMode: 'NORMAL' | 'FULL' = 'NORMAL',
): Promise<void> {
  await prisma.$queryRawUnsafe('PRAGMA journal_mode = WAL;');
  await prisma.$queryRawUnsafe('PRAGMA busy_timeout = 5000;');
  await prisma.$executeRawUnsafe('PRAGMA foreign_keys = ON;');
  await prisma.$executeRawUnsafe(
    synchronousMode === 'FULL' ? 'PRAGMA synchronous = FULL;' : 'PRAGMA synchronous = NORMAL;',
  );
}
