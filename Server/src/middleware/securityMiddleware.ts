import tls from 'node:tls';
import type { NextFunction, Request, Response } from 'express';
import type { AppConfig } from '../config/env.js';
import { isLoopbackIp, isPrivateLanOrLoopbackIp } from '../network/lanNetworkInfo.js';
import { sha256Hex, timingSafeEqualHex } from '../security/crypto.js';
import type { SessionService } from '../services/sessionService.js';
import { AppError, forbidden, unauthorized } from '../utils/errors.js';

/**
 * Restricts Local Wi-Fi Mode traffic strictly to private RFC 1918 LAN and loopback sockets.
 * Never trusts spoofable X-Forwarded-For headers when enforcing local-network isolation.
 */
export function createLanOnlyIpMiddleware(config: AppConfig) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (
      config.DEPLOYMENT_MODE === 'local_wifi' &&
      config.LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN &&
      !isPrivateLanOrLoopbackIp(req.socket.remoteAddress)
    ) {
      next(
        forbidden(
          'LAN_ONLY_ACCESS',
          'PhoneKey Local Wi-Fi Mode only accepts connections from the local private network.',
        ),
      );
      return;
    }
    next();
  };
}

/**
 * Determines whether an incoming HTTP request arrived securely over TLS, either directly
 * via Node's TLS socket or via a configured trusted reverse proxy (TRUST_PROXY_HOPS >= 1).
 */
export function isRequestSecure(req: Request, config: AppConfig): boolean {
  if (req.socket instanceof tls.TLSSocket && req.socket.encrypted) {
    return true;
  }
  if (config.TRUST_PROXY_HOPS > 0) {
    // Express resolves req.secure and req.protocol strictly according to `trust proxy`
    return req.secure || req.protocol === 'https';
  }
  return false;
}

/**
 * Global transport & query-string credential hygiene middleware.
 * - Rejects credentials passed in URL query strings on all routes.
 * - Rejects unencrypted HTTP requests when REQUIRE_HTTPS is true (mandatory in production).
 */
export function createRequireHttpsMiddleware(config: AppConfig) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (
      req.query.token ||
      req.query.sessionToken ||
      req.query.access_token ||
      req.query.enrollmentToken ||
      req.query.enrollment_token ||
      req.query.diagnosticsToken
    ) {
      next(
        unauthorized(
          'CREDENTIAL_IN_URL_PROHIBITED',
          'Secrets and tokens must never be placed in URL query parameters. Use HTTP headers.',
        ),
      );
      return;
    }

    if (config.REQUIRE_HTTPS && !isRequestSecure(req, config)) {
      next(
        new AppError(
          426,
          'HTTPS_REQUIRED',
          'HTTPS is required in production mode. Unencrypted HTTP requests are rejected.',
        ),
      );
      return;
    }

    next();
  };
}

/**
 * Protects detailed diagnostics (`/api/v1/health/details`).
 * - Allowed in development/test when EXPOSE_DETAILED_HEALTH=true.
 * - In production, requires EITHER a valid X-PhoneKey-Diagnostics-Token header matching
 *   HEALTH_DIAGNOSTICS_TOKEN (constant-time comparison) OR a valid authenticated device session.
 */
export function createDiagnosticsAuthMiddleware(
  config: AppConfig,
  sessionService: SessionService,
) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    if (config.EXPOSE_DETAILED_HEALTH && config.DEPLOYMENT_MODE !== 'public_internet') {
      // On shared Local Wi-Fi LANs, restrict unauthenticated detailed health/info endpoints
      // strictly to loopback (host PC); remote LAN peers must authenticate.
      if (config.DEPLOYMENT_MODE !== 'local_wifi' || isLoopbackIp(req.socket.remoteAddress)) {
        next();
        return;
      }
    }

    const diagToken = req.header('x-phonekey-diagnostics-token')?.trim();
    if (diagToken && config.HEALTH_DIAGNOSTICS_TOKEN) {
      const providedHash = sha256Hex(diagToken);
      const expectedHash = sha256Hex(config.HEALTH_DIAGNOSTICS_TOKEN);
      if (timingSafeEqualHex(providedHash, expectedHash)) {
        next();
        return;
      }
      next(forbidden('INVALID_DIAGNOSTICS_TOKEN', 'Invalid diagnostics authorization token.'));
      return;
    }

    const authHeader = req.header('authorization');
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const rawToken = authHeader.slice('Bearer '.length).trim();
      if (rawToken && rawToken.length <= 256) {
        try {
          req.authContext = await sessionService.authenticateToken(rawToken);
          next();
          return;
        } catch (err) {
          next(err);
          return;
        }
      }
    }

    next(
      unauthorized(
        'DIAGNOSTICS_AUTH_REQUIRED',
        'Detailed server diagnostics require an authenticated device session or valid diagnostics token in production.',
      ),
    );
  };
}
