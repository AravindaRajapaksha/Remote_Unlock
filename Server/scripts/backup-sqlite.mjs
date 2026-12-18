#!/usr/bin/env node
/**
 * Creates a consistent, timestamped SQLite backup using SQLite's online `VACUUM INTO`
 * statement (WAL-safe, atomic snapshot) plus a SHA-256 checksum manifest.
 *
 * Usage:
 *   node scripts/backup-sqlite.mjs [backup-directory]
 *
 * Respects DATABASE_URL from .env / environment.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PrismaClient } from '@prisma/client';
import dotenv from 'dotenv';

dotenv.config();

const backupDir = path.resolve(process.argv[2] ?? './backups');
const databaseUrl = process.env.DATABASE_URL ?? 'file:./phonekey.db';

if (!databaseUrl.startsWith('file:')) {
  console.error('[FAIL] backup-sqlite.mjs only supports file: SQLite DATABASE_URL values.');
  process.exit(1);
}

fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });

const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const destFile = path.join(backupDir, `phonekey-backup-${stamp}.db`);
const escapedDest = destFile.replace(/'/g, "''");

const prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });

try {
  await prisma.$connect();
  await prisma.$executeRawUnsafe(`VACUUM INTO '${escapedDest}';`);
  await prisma.$disconnect();

  const fileBytes = fs.readFileSync(destFile);
  const sha256 = crypto.createHash('sha256').update(fileBytes).digest('hex');
  const checksumPath = `${destFile}.sha256`;
  fs.writeFileSync(checksumPath, `${sha256}  ${path.basename(destFile)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  try {
    fs.chmodSync(destFile, 0o600);
  } catch {
    // chmod is a best-effort no-op on Windows NTFS
  }

  console.log(`[OK] Consistent SQLite backup created: ${destFile}`);
  console.log(`[OK] Size: ${fileBytes.length} bytes | SHA-256: ${sha256}`);
  console.log(`[OK] Checksum file: ${checksumPath}`);
} catch (err) {
  console.error('[FAIL] SQLite backup failed:', err);
  try {
    await prisma.$disconnect();
  } catch {
    // ignore
  }
  process.exit(1);
}
