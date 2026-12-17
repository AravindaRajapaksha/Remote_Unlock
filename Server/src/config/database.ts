import fs from 'node:fs';
import path from 'node:path';
import { PrismaClient } from '@prisma/client';

/**
 * Ensures parent directories exist for file-based SQLite URLs (e.g. file:./phonekey.db
 * or file:../data/phonekey.db, resolved relative to prisma/schema.prisma per Prisma conventions).
 */
export function ensureSqliteDirectoryExists(databaseUrl: string): void {
  if (!databaseUrl.startsWith('file:')) {
    return;
  }

  const rawFilePath = databaseUrl.slice('file:'.length).split('?')[0] ?? '';
  if (!rawFilePath || rawFilePath === ':memory:') {
    return;
  }

  const resolved = path.isAbsolute(rawFilePath)
    ? rawFilePath
    : path.resolve(process.cwd(), 'prisma', rawFilePath);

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
 */
export async function configureSqlitePragmas(prisma: PrismaClient): Promise<void> {
  await prisma.$queryRawUnsafe('PRAGMA journal_mode = WAL;');
  await prisma.$queryRawUnsafe('PRAGMA busy_timeout = 5000;');
  await prisma.$executeRawUnsafe('PRAGMA foreign_keys = ON;');
  await prisma.$executeRawUnsafe('PRAGMA synchronous = NORMAL;');
}
