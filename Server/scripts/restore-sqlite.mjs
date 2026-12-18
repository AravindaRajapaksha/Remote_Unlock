#!/usr/bin/env node
/**
 * Safely restores a PhoneKey SQLite backup after verifying its SHA-256 checksum (if present)
 * and saving a pre-restore safety copy of the existing database.
 *
 * IMPORTANT: Stop the PhoneKey Server process BEFORE running restore-sqlite.mjs!
 *
 * Usage:
 *   node scripts/restore-sqlite.mjs <path-to-backup.db> [--force]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

const backupArg = process.argv[2];
const forceFlag = process.argv.includes('--force');

if (!backupArg) {
  console.error('Usage: node scripts/restore-sqlite.mjs <path-to-backup.db> [--force]');
  process.exit(1);
}

const backupFile = path.resolve(backupArg);
if (!fs.existsSync(backupFile)) {
  console.error(`[FAIL] Backup file not found: ${backupFile}`);
  process.exit(1);
}

const checksumFile = `${backupFile}.sha256`;
const backupBytes = fs.readFileSync(backupFile);
const actualSha256 = crypto.createHash('sha256').update(backupBytes).digest('hex');

if (fs.existsSync(checksumFile)) {
  const expectedLine = fs.readFileSync(checksumFile, 'utf8').trim();
  const expectedSha256 = expectedLine.split(/\s+/)[0]?.toLowerCase() ?? '';
  if (expectedSha256 !== actualSha256.toLowerCase()) {
    console.error('[FAIL] Backup SHA-256 checksum mismatch! Aborting restore.');
    console.error(`  Expected: ${expectedSha256}`);
    console.error(`  Actual  : ${actualSha256}`);
    process.exit(1);
  }
  console.log(`[OK] Verified backup SHA-256 checksum: ${actualSha256}`);
} else if (!forceFlag) {
  console.error(
    `[FAIL] No checksum manifest (${checksumFile}) found. Re-run with --force only if you trust this backup file.`,
  );
  process.exit(1);
}

const databaseUrl = process.env.DATABASE_URL ?? 'file:./phonekey.db';
if (!databaseUrl.startsWith('file:')) {
  console.error('[FAIL] restore-sqlite.mjs only supports file: SQLite DATABASE_URL values.');
  process.exit(1);
}

const rawPath = databaseUrl.slice('file:'.length).split('?')[0] ?? '';
const targetDb = path.isAbsolute(rawPath)
  ? path.resolve(rawPath)
  : path.resolve(process.cwd(), 'prisma', rawPath);

fs.mkdirSync(path.dirname(targetDb), { recursive: true });

if (fs.existsSync(targetDb)) {
  const safetyCopy = `${targetDb}.pre-restore-${Date.now()}.bak`;
  fs.copyFileSync(targetDb, safetyCopy);
  console.log(`[OK] Saved pre-restore safety backup to: ${safetyCopy}`);
}

// Remove stale WAL/SHM sidecar files before copying restored snapshot
for (const suffix of ['-wal', '-shm']) {
  const sidecar = `${targetDb}${suffix}`;
  if (fs.existsSync(sidecar)) {
    fs.unlinkSync(sidecar);
  }
}

fs.copyFileSync(backupFile, targetDb);
try {
  fs.chmodSync(targetDb, 0o600);
} catch {
  // Best-effort on Windows
}

console.log(`[OK] Restored SQLite database to: ${targetDb}`);
console.log('[NEXT] Run "npx prisma migrate deploy" and restart the PhoneKey server service.');
