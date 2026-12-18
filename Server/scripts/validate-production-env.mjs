#!/usr/bin/env node
/**
 * Validates a PhoneKey Server production environment file BEFORE starting the service.
 * Usage: node scripts/validate-production-env.mjs [path/to/.env]
 */
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

const targetArg = process.argv[2];
let loadedVars = { ...process.env };

if (targetArg) {
  const envPath = path.resolve(targetArg);
  if (!fs.existsSync(envPath)) {
    console.error(`[FAIL] Environment file not found: ${envPath}`);
    process.exit(1);
  }
  const parsed = dotenv.parse(fs.readFileSync(envPath, 'utf8'));
  loadedVars = { ...loadedVars, ...parsed };
}

const errors = [];
const warnings = [];

const nodeEnv = (loadedVars.NODE_ENV ?? '').trim();
if (nodeEnv !== 'production') {
  errors.push(`NODE_ENV must be 'production' (found '${nodeEnv || '(empty)'}').`);
}

const requireHttps = (loadedVars.REQUIRE_HTTPS ?? 'true').trim().toLowerCase();
if (!['true', '1', 'yes', 'on'].includes(requireHttps)) {
  errors.push('REQUIRE_HTTPS must be true in production.');
}

const allowLoopback = (loadedVars.ALLOW_INSECURE_LOOPBACK_HTTP ?? 'false').trim().toLowerCase();
if (!['false', '0', 'no', 'off', ''].includes(allowLoopback)) {
  errors.push('ALLOW_INSECURE_LOOPBACK_HTTP must be false in production.');
}

const detailedHealth = (loadedVars.EXPOSE_DETAILED_HEALTH ?? 'false').trim().toLowerCase();
if (!['false', '0', 'no', 'off', ''].includes(detailedHealth)) {
  errors.push('EXPOSE_DETAILED_HEALTH must be false in production.');
}

const trustProxy = Number(loadedVars.TRUST_PROXY_HOPS ?? '0');
const hasTlsCert = Boolean((loadedVars.TLS_CERT_PATH ?? '').trim());
const hasTlsKey = Boolean((loadedVars.TLS_KEY_PATH ?? '').trim());
if (hasTlsCert !== hasTlsKey) {
  errors.push('TLS_CERT_PATH and TLS_KEY_PATH must both be set or both be empty.');
}
if (!hasTlsCert && (!Number.isInteger(trustProxy) || trustProxy < 1)) {
  errors.push('Set TRUST_PROXY_HOPS>=1 behind Caddy/Nginx OR provide TLS_CERT_PATH + TLS_KEY_PATH.');
}

const secret = (loadedVars.REGISTRATION_ENROLLMENT_SECRET ?? '').trim();
const weakPatterns = ['changeme', 'replace', 'example', 'generate_with', 'default', 'password', '123456'];
if (secret.length < 32) {
  errors.push('REGISTRATION_ENROLLMENT_SECRET must be set and at least 32 characters long.');
} else if (weakPatterns.some((p) => secret.toLowerCase().includes(p)) || new Set(secret).size < 10) {
  errors.push('REGISTRATION_ENROLLMENT_SECRET appears weak or still contains a placeholder string.');
}

const dbUrl = (loadedVars.DATABASE_URL ?? '').trim();
if (!dbUrl.startsWith('file:')) {
  warnings.push('DATABASE_URL is not a file: SQLite URL; verify Prisma provider compatibility.');
} else {
  const filePart = dbUrl.slice('file:'.length).split('?')[0] ?? '';
  if (!filePart || filePart === ':memory:' || filePart.startsWith('/tmp/') || filePart.startsWith('/var/tmp/')) {
    errors.push(`DATABASE_URL '${dbUrl}' points to an ephemeral or in-memory location.`);
  }
}

const host = (loadedVars.HOST ?? '127.0.0.1').trim();
if (!hasTlsCert && (host === '0.0.0.0' || host === '::')) {
  warnings.push(
    `HOST is '${host}' without direct TLS. Bind HOST=127.0.0.1 when running behind a local reverse proxy (Caddy/Nginx).`,
  );
}

const diagToken = (loadedVars.HEALTH_DIAGNOSTICS_TOKEN ?? '').trim();
if (diagToken && (diagToken.length < 24 || weakPatterns.some((p) => diagToken.toLowerCase().includes(p)))) {
  errors.push('HEALTH_DIAGNOSTICS_TOKEN is weak or still contains a placeholder string.');
}

if (warnings.length > 0) {
  console.warn('[WARN] Configuration warnings:');
  for (const w of warnings) console.warn(`  - ${w}`);
}

if (errors.length > 0) {
  console.error('[FAIL] Production environment validation failed:');
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log('[OK] PhoneKey production environment configuration passed all fail-closed safety checks.');
