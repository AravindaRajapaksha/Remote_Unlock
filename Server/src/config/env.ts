import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';
import { z } from 'zod';
import { isPrivateLanOrLoopbackIp } from '../network/lanNetworkInfo.js';

dotenv.config();

export type DeploymentMode = 'usb_development' | 'local_wifi' | 'public_internet';

const booleanFlagSchema = z
  .union([z.boolean(), z.string()])
  .transform((val) => {
    if (typeof val === 'boolean') return val;
    const normalized = val.trim().toLowerCase();
    if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
    if (['false', '0', 'no', 'off', ''].includes(normalized)) return false;
    throw new Error(`Invalid boolean value '${val}'`);
  });

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  DEPLOYMENT_MODE: z.enum(['usb_development', 'local_wifi', 'public_internet']).optional(),
  HOST: z.string().min(1).optional(),
  PORT: z.coerce.number().int().min(0).max(65535).default(8443),
  DATABASE_URL: z.string().min(1).default('file:./phonekey.db'),
  CORS_ALLOWED_ORIGINS: z.string().default(''),
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),

  // Transport & Production Hardening (Phase 08)
  REQUIRE_HTTPS: booleanFlagSchema.optional(),
  ALLOW_INSECURE_LOOPBACK_HTTP: booleanFlagSchema.optional(),
  EXPOSE_DETAILED_HEALTH: booleanFlagSchema.optional(),
  TLS_CERT_PATH: z.string().trim().optional().default(''),
  TLS_KEY_PATH: z.string().trim().optional().default(''),
  SQLITE_SYNCHRONOUS: z.enum(['NORMAL', 'FULL']).optional(),

  // Self-Hosted Local Wi-Fi Mode (Phase 08A)
  LOCAL_TLS_DIR: z.string().trim().min(1).default('./data/local-tls'),
  LOCAL_BIND_ADDRESS: z.string().trim().optional().default(''),
  ENABLE_LAN_DISCOVERY: booleanFlagSchema.optional(),
  LOCAL_DISCOVERY_PORT: z.coerce.number().int().min(0).max(65535).default(45843),
  LOCAL_MDNS_ENABLED: booleanFlagSchema.optional(),
  LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN: booleanFlagSchema.optional(),

  // Enrollment & Diagnostics Authorization Secrets (never commit real values)
  REGISTRATION_ENROLLMENT_SECRET: z.string().trim().optional().default(''),
  ALLOW_BOOTSTRAP_SECRET_FOR_EXISTING_OWNER: booleanFlagSchema.optional().default(true),
  HEALTH_DIAGNOSTICS_TOKEN: z.string().trim().optional().default(''),
  ENROLLMENT_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(900).default(300),

  // Security & Session Lifetimes (seconds)
  DEVICE_SESSION_TTL_SECONDS: z.coerce.number().int().min(60).max(86400).default(900),
  LOGIN_CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(15).max(300).default(60),
  PAIRING_SESSION_TTL_SECONDS: z.coerce.number().int().min(30).max(600).default(180),
  AUTH_SESSION_TTL_SECONDS: z.coerce.number().int().min(15).max(120).default(60),
  POP_TIMESTAMP_SKEW_SECONDS: z.coerce.number().int().min(30).max(600).default(300),

  // Rate Limits & DoS Protections
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(3600000).default(60000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(10).max(10000).default(120),
  AUTH_RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(5).max(5000).default(30),
  REGISTRATION_RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(2).max(1000).default(10),
  DEVICE_RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(10).max(5000).default(60),

  // WebSocket Protections
  MAX_WS_CONNECTIONS: z.coerce.number().int().min(10).max(10000).default(500),
  MAX_WS_CONNECTIONS_PER_IP: z.coerce.number().int().min(1).max(500).default(15),
  MAX_WS_MESSAGE_BYTES: z.coerce.number().int().min(1024).max(65536).default(8192),
  WS_AUTH_TIMEOUT_MS: z.coerce.number().int().min(1000).max(30000).default(5000),
  WS_HEARTBEAT_INTERVAL_MS: z.coerce.number().int().min(5000).max(120000).default(25000),
  WS_STALE_TIMEOUT_MS: z.coerce.number().int().min(10000).max(300000).default(60000),
  WS_MAX_MESSAGES_PER_WINDOW: z.coerce.number().int().min(10).max(5000).default(60),
  WS_MAX_AUTH_REQUESTS_PER_WINDOW: z.coerce.number().int().min(2).max(500).default(12),

  // Maintenance & Log Retention
  CLEANUP_INTERVAL_MS: z.coerce.number().int().min(5000).max(3600000).default(60000),
  ACTIVITY_RETENTION_DAYS: z.coerce.number().int().min(1).max(365).default(30),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
});

type RawAppConfig = z.infer<typeof envSchema>;

export interface AppConfig extends Omit<
  RawAppConfig,
  | 'DEPLOYMENT_MODE'
  | 'HOST'
  | 'REQUIRE_HTTPS'
  | 'ALLOW_INSECURE_LOOPBACK_HTTP'
  | 'EXPOSE_DETAILED_HEALTH'
  | 'SQLITE_SYNCHRONOUS'
  | 'ENABLE_LAN_DISCOVERY'
  | 'LOCAL_MDNS_ENABLED'
  | 'LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN'
> {
  DEPLOYMENT_MODE: DeploymentMode;
  HOST: string;
  REQUIRE_HTTPS: boolean;
  ALLOW_INSECURE_LOOPBACK_HTTP: boolean;
  EXPOSE_DETAILED_HEALTH: boolean;
  SQLITE_SYNCHRONOUS: 'NORMAL' | 'FULL';
  ENABLE_LAN_DISCOVERY: boolean;
  LOCAL_MDNS_ENABLED: boolean;
  LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN: boolean;
}

const WEAK_SECRET_PATTERNS = [
  'changeme',
  'replace-me',
  'replace_with',
  'example',
  'your-secret',
  'your_secret',
  'default',
  'password',
  'phonekey-dev',
  '12345678',
];

export function isWeakOrPlaceholderSecret(secret: string): boolean {
  const trimmed = secret.trim();
  if (trimmed.length < 32) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  if (WEAK_SECRET_PATTERNS.some((pattern) => lower.includes(pattern))) {
    return true;
  }
  // Reject trivially repetitive strings (low unique character entropy)
  const uniqueChars = new Set(trimmed).size;
  return uniqueChars < 10;
}

export function isEphemeralSqlitePath(databaseUrl: string): boolean {
  if (!databaseUrl.startsWith('file:')) {
    return false;
  }
  const rawFilePath = databaseUrl.slice('file:'.length).split('?')[0] ?? '';
  if (!rawFilePath || rawFilePath === ':memory:') {
    return true;
  }
  const resolved = path.isAbsolute(rawFilePath)
    ? path.resolve(rawFilePath)
    : path.resolve(process.cwd(), 'prisma', rawFilePath);

  const normalized = resolved.replace(/\\/g, '/').toLowerCase();
  const osTmp = path.resolve(os.tmpdir()).replace(/\\/g, '/').toLowerCase();

  if (
    normalized === '/tmp' ||
    normalized.startsWith('/tmp/') ||
    normalized.startsWith('/var/tmp/') ||
    normalized.startsWith('/dev/shm/') ||
    normalized === osTmp ||
    normalized.startsWith(`${osTmp}/`)
  ) {
    return true;
  }
  return false;
}

export function validateConfigSafety(
  config: AppConfig,
  options?: { allowTestEphemeralDb?: boolean },
): void {
  const errors: string[] = [];
  const hasCert = Boolean(config.TLS_CERT_PATH);
  const hasKey = Boolean(config.TLS_KEY_PATH);

  if (hasCert !== hasKey) {
    errors.push('TLS_CERT_PATH and TLS_KEY_PATH must either both be set or both be omitted.');
  }

  if (hasCert && hasKey) {
    if (!fs.existsSync(config.TLS_CERT_PATH)) {
      errors.push(`TLS_CERT_PATH does not exist: ${config.TLS_CERT_PATH}`);
    }
    if (!fs.existsSync(config.TLS_KEY_PATH)) {
      errors.push(`TLS_KEY_PATH does not exist: ${config.TLS_KEY_PATH}`);
    }
  }

  if (config.HEALTH_DIAGNOSTICS_TOKEN && config.HEALTH_DIAGNOSTICS_TOKEN.length < 24) {
    errors.push('HEALTH_DIAGNOSTICS_TOKEN must be at least 24 characters when configured.');
  }

  if (config.DEPLOYMENT_MODE === 'local_wifi') {
    if (!config.REQUIRE_HTTPS) {
      errors.push('REQUIRE_HTTPS cannot be false in DEPLOYMENT_MODE=local_wifi; LAN traffic must always use HTTPS/WSS.');
    }
    if (config.ALLOW_INSECURE_LOOPBACK_HTTP) {
      errors.push('ALLOW_INSECURE_LOOPBACK_HTTP must be false in DEPLOYMENT_MODE=local_wifi.');
    }
    const allowedBind =
      config.HOST === '0.0.0.0' ||
      config.HOST === '::' ||
      isPrivateLanOrLoopbackIp(config.HOST);
    if (!allowedBind) {
      errors.push(
        `HOST '${config.HOST}' is not a valid local/private LAN bind address for DEPLOYMENT_MODE=local_wifi (use 0.0.0.0 or a private RFC 1918 IP).`,
      );
    }
    if (
      config.REGISTRATION_ENROLLMENT_SECRET &&
      isWeakOrPlaceholderSecret(config.REGISTRATION_ENROLLMENT_SECRET)
    ) {
      errors.push(
        'REGISTRATION_ENROLLMENT_SECRET is too weak or contains a placeholder value (minimum 32 high-entropy characters required).',
      );
    }
  } else if (config.NODE_ENV === 'production' || config.DEPLOYMENT_MODE === 'public_internet') {
    if (!config.REQUIRE_HTTPS) {
      errors.push('REQUIRE_HTTPS cannot be false in NODE_ENV=production.');
    }
    if (config.ALLOW_INSECURE_LOOPBACK_HTTP) {
      errors.push('ALLOW_INSECURE_LOOPBACK_HTTP must be false in NODE_ENV=production.');
    }
    if (config.EXPOSE_DETAILED_HEALTH) {
      errors.push(
        'EXPOSE_DETAILED_HEALTH must be false in NODE_ENV=production; use authenticated /api/v1/health/details instead.',
      );
    }
    if (!hasCert && config.TRUST_PROXY_HOPS < 1) {
      errors.push(
        'In NODE_ENV=production, configure either TRUST_PROXY_HOPS>=1 (behind a TLS-terminating reverse proxy like Caddy/Nginx) or both TLS_CERT_PATH and TLS_KEY_PATH.',
      );
    }
    if (!config.REGISTRATION_ENROLLMENT_SECRET) {
      errors.push(
        'REGISTRATION_ENROLLMENT_SECRET is mandatory in NODE_ENV=production to prevent unauthorized public device registration and owner takeover.',
      );
    } else if (isWeakOrPlaceholderSecret(config.REGISTRATION_ENROLLMENT_SECRET)) {
      errors.push(
        'REGISTRATION_ENROLLMENT_SECRET is too weak or contains a placeholder value (minimum 32 high-entropy characters required; run scripts/generate-secrets.mjs).',
      );
    }
    if (!options?.allowTestEphemeralDb && isEphemeralSqlitePath(config.DATABASE_URL)) {
      errors.push(
        'DATABASE_URL points to an ephemeral or in-memory SQLite path. Production deployments must store SQLite on a persistent filesystem.',
      );
    }
  }

  if (errors.length > 0) {
    throw new Error(`Invalid PhoneKey Server configuration:\n - ${errors.join('\n - ')}`);
  }
}

export function loadConfig(
  overrides: Partial<Record<string, string | number | boolean>> = {},
  options?: { allowTestEphemeralDb?: boolean },
): AppConfig {
  const merged = {
    ...process.env,
    ...Object.fromEntries(
      Object.entries(overrides).map(([k, v]) => [k, v === undefined ? undefined : String(v)]),
    ),
  };
  const parsed = envSchema.parse(merged);
  const deploymentMode: DeploymentMode =
    parsed.DEPLOYMENT_MODE ??
    (parsed.NODE_ENV === 'production' ? 'public_internet' : 'usb_development');
  const isPublicProd =
    deploymentMode === 'public_internet' ||
    (parsed.NODE_ENV === 'production' && deploymentMode !== 'local_wifi');
  const isLocalWifi = deploymentMode === 'local_wifi';

  const resolvedHost =
    isLocalWifi
      ? parsed.LOCAL_BIND_ADDRESS || parsed.HOST || '0.0.0.0'
      : parsed.HOST || '127.0.0.1';

  const config: AppConfig = {
    ...parsed,
    DEPLOYMENT_MODE: deploymentMode,
    HOST: resolvedHost,
    REQUIRE_HTTPS: parsed.REQUIRE_HTTPS ?? (isPublicProd || isLocalWifi),
    ALLOW_INSECURE_LOOPBACK_HTTP:
      parsed.ALLOW_INSECURE_LOOPBACK_HTTP ?? (!isPublicProd && !isLocalWifi),
    EXPOSE_DETAILED_HEALTH: parsed.EXPOSE_DETAILED_HEALTH ?? !isPublicProd,
    SQLITE_SYNCHRONOUS: parsed.SQLITE_SYNCHRONOUS ?? (isPublicProd ? 'FULL' : 'NORMAL'),
    ENABLE_LAN_DISCOVERY: parsed.ENABLE_LAN_DISCOVERY ?? isLocalWifi,
    LOCAL_MDNS_ENABLED: parsed.LOCAL_MDNS_ENABLED ?? isLocalWifi,
    LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN: parsed.LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN ?? isLocalWifi,
  };

  validateConfigSafety(config, options);
  return config;
}
