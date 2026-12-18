import type { Device, Owner } from '@prisma/client';
import type { NextFunction, Request, Response } from 'express';
import type { SessionService } from '../services/sessionService.js';
import { unauthorized } from '../utils/errors.js';

export interface AuthenticatedDeviceContext {
  sessionId: string;
  expiresAt: Date;
  device: Device;
  owner: Owner;
}

declare module 'express-serve-static-core' {
  interface Request {
    authContext?: AuthenticatedDeviceContext;
  }
}

export function createRequireDeviceAuth(sessionService: SessionService) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    // Defense-in-depth: strictly reject credentials passed via URL query string
    if (
      req.query.token ||
      req.query.sessionToken ||
      req.query.access_token ||
      req.query.enrollmentToken ||
      req.query.enrollment_token
    ) {
      next(
        unauthorized(
          'CREDENTIAL_IN_URL_PROHIBITED',
          'Session and enrollment credentials must never be placed in URLs. Use HTTP headers.',
        ),
      );
      return;
    }

    const header = req.header('authorization');
    if (!header || !header.startsWith('Bearer ')) {
      next(unauthorized('MISSING_AUTH_TOKEN', 'Missing or malformed Authorization Bearer token.'));
      return;
    }

    const rawToken = header.slice('Bearer '.length).trim();
    if (!rawToken || rawToken.length > 256) {
      next(unauthorized('INVALID_AUTH_TOKEN', 'Invalid session token format.'));
      return;
    }

    try {
      const context = await sessionService.authenticateToken(rawToken);
      req.authContext = context;
      next();
    } catch (err) {
      next(err);
    }
  };
}
