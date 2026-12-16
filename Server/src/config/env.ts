import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65535).default(8443),
  DATABASE_URL: z
    .string()
    .min(1)
    .default('postgresql://phonekey:change_me_local_dev_only@127.0.0.1:5432/phonekey?schema=public'),
  CORS_ALLOWED_ORIGINS: z.string().default(''),
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),

  DEVICE_SESSION_TTL_SECONDS: z.coerce.number().int().min(60).max(86400).default(900),
  LOGIN_CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(15).max(300).default(60),
  PAIRING_SESSION_TTL_SECONDS: z.coerce.number().int().min(30).max(600).default(180),
  AUTH_SESSION_TTL_SECONDS: z.coerce.number().int().min(15).max(120).default(60),
  POP_TIMESTAMP_SKEW_SECONDS: z.coerce.number().int().min(30).max(600).default(300),

  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(3600000).default(60000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(10).max(10000).default(120),
  AUTH_RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(5).max(5000).default(30),

  MAX_WS_CONNECTIONS: z.coerce.number().int().min(10).max(10000).default(500),
  MAX_WS_MESSAGE_BYTES: z.coerce.number().int().min(1024).max(65536).default(8192),
  WS_AUTH_TIMEOUT_MS: z.coerce.number().int().min(1000).max(30000).default(5000),
  WS_HEARTBEAT_INTERVAL_MS: z.coerce.number().int().min(5000).max(120000).default(25000),
  WS_STALE_TIMEOUT_MS: z.coerce.number().int().min(10000).max(300000).default(60000),

  CLEANUP_INTERVAL_MS: z.coerce.number().int().min(5000).max(3600000).default(60000),
  ACTIVITY_RETENTION_DAYS: z.coerce.number().int().min(1).max(365).default(30),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
});

export type AppConfig = z.infer<typeof envSchema>;

export function loadConfig(overrides: Partial<Record<string, string | number>> = {}): AppConfig {
  const merged = {
    ...process.env,
    ...Object.fromEntries(
      Object.entries(overrides).map(([k, v]) => [k, v === undefined ? undefined : String(v)]),
    ),
  };
  return envSchema.parse(merged);
}
