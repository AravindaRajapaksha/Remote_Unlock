import type { Request } from 'express';
import rateLimit from 'express-rate-limit';
import type { AppConfig } from '../config/env.js';

export function createApiRateLimiter(config: AppConfig) {
  return rateLimit({
    windowMs: config.RATE_LIMIT_WINDOW_MS,
    max: config.RATE_LIMIT_MAX_REQUESTS,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: {
        code: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many requests. Please slow down and retry shortly.',
      },
    },
  });
}

export function createAuthRateLimiter(config: AppConfig) {
  return rateLimit({
    windowMs: config.RATE_LIMIT_WINDOW_MS,
    max: config.AUTH_RATE_LIMIT_MAX_REQUESTS,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: {
        code: 'AUTH_RATE_LIMIT_EXCEEDED',
        message: 'Too many authentication or pairing attempts. Please retry later.',
      },
    },
  });
}

export function createRegistrationRateLimiter(config: AppConfig) {
  return rateLimit({
    windowMs: config.RATE_LIMIT_WINDOW_MS,
    max: config.REGISTRATION_RATE_LIMIT_MAX_REQUESTS,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: {
        code: 'REGISTRATION_RATE_LIMIT_EXCEEDED',
        message: 'Too many device registration attempts from this IP. Please retry later.',
      },
    },
  });
}

/**
 * Authenticated-device rate limiter applied AFTER requireDeviceAuth so compromised or
 * misbehaving devices behind shared NAT/CGNAT cannot abuse endpoints beyond per-device budgets.
 */
export function createAuthenticatedDeviceRateLimiter(config: AppConfig) {
  return rateLimit({
    windowMs: config.RATE_LIMIT_WINDOW_MS,
    max: config.DEVICE_RATE_LIMIT_MAX_REQUESTS,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req: Request): string =>
      req.authContext?.device.deviceId ?? req.ip ?? 'unknown-client',
    message: {
      error: {
        code: 'DEVICE_RATE_LIMIT_EXCEEDED',
        message: 'Too many requests for this authenticated device. Please retry shortly.',
      },
    },
  });
}
