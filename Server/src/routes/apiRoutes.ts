import { Router, type RequestHandler } from 'express';
import type { createApiControllers } from '../controllers/apiControllers.js';

export function createApiRouter(params: {
  controllers: ReturnType<typeof createApiControllers>;
  requireDeviceAuth: RequestHandler;
  authRateLimiter: RequestHandler;
}): Router {
  const { controllers, requireDeviceAuth, authRateLimiter } = params;
  const router = Router();

  // Public health endpoint (non-sensitive liveness/readiness check)
  router.get('/health', controllers.health);

  // Device registration & Proof-of-Possession session authentication (strictly rate limited)
  router.post('/devices/register', authRateLimiter, controllers.registerDevice);
  router.post('/auth/session/challenge', authRateLimiter, controllers.issueSessionChallenge);
  router.post('/auth/session/verify', authRateLimiter, controllers.verifySessionLogin);

  // Authenticated session management
  router.post('/auth/session/rotate', authRateLimiter, requireDeviceAuth, controllers.rotateSession);
  router.post('/auth/session/revoke', requireDeviceAuth, controllers.revokeCurrentSession);

  // Authenticated owner-scoped device management
  router.get('/devices', requireDeviceAuth, controllers.listDevices);
  router.patch('/devices/:deviceId', requireDeviceAuth, controllers.updateDevice);
  router.post('/devices/:deviceId/revoke', requireDeviceAuth, controllers.revokeDevice);

  // Authenticated secure device pairing (Windows creates QR -> Android claims with PoP -> Windows explicitly confirms)
  router.post('/pairing/sessions', authRateLimiter, requireDeviceAuth, controllers.createPairingSession);
  router.post(
    '/pairing/sessions/:pairingId/claim',
    authRateLimiter,
    requireDeviceAuth,
    controllers.claimPairingSession,
  );
  router.post(
    '/pairing/sessions/:pairingId/confirm',
    authRateLimiter,
    requireDeviceAuth,
    controllers.confirmPairingSession,
  );
  router.post(
    '/pairing/sessions/:pairingId/cancel',
    requireDeviceAuth,
    controllers.cancelPairingSession,
  );

  // Authenticated authentication-session status & activity audit trail
  router.get('/auth-sessions/:authSessionId', requireDeviceAuth, controllers.getAuthSessionStatus);
  router.get('/activity', requireDeviceAuth, controllers.listActivity);

  return router;
}
