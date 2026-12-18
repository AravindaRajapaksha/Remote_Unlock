import { Router, type RequestHandler } from 'express';
import type { createApiControllers } from '../controllers/apiControllers.js';

export function createApiRouter(params: {
  controllers: ReturnType<typeof createApiControllers>;
  requireDeviceAuth: RequestHandler;
  authRateLimiter: RequestHandler;
  registrationRateLimiter: RequestHandler;
  deviceRateLimiter: RequestHandler;
  diagnosticsAuth: RequestHandler;
}): Router {
  const {
    controllers,
    requireDeviceAuth,
    authRateLimiter,
    registrationRateLimiter,
    deviceRateLimiter,
    diagnosticsAuth,
  } = params;
  const router = Router();

  // Minimal public liveness/readiness endpoint (strictly bounded in production)
  router.get('/health', controllers.health);
  // Restricted detailed diagnostics (requires authenticated session or diagnostics token in production)
  router.get('/health/details', diagnosticsAuth, controllers.healthDetails);
  // Self-hosted Local Wi-Fi runtime metadata & certificate pin QR payload (LAN-only, 404 when not in local_wifi mode)
  router.get('/local-wifi/info', diagnosticsAuth, controllers.localWifiInfo);

  // Device registration & Proof-of-Possession session authentication (strictly rate limited)
  router.post(
    '/devices/register',
    registrationRateLimiter,
    authRateLimiter,
    controllers.registerDevice,
  );
  router.post('/auth/session/challenge', authRateLimiter, controllers.issueSessionChallenge);
  router.post('/auth/session/verify', authRateLimiter, controllers.verifySessionLogin);

  // Authenticated single-use owner enrollment token minting (securely enrolls additional owner devices)
  router.post(
    '/owners/enrollment-tokens',
    authRateLimiter,
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.createEnrollmentToken,
  );

  // Authenticated session management
  router.post(
    '/auth/session/rotate',
    authRateLimiter,
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.rotateSession,
  );
  router.post(
    '/auth/session/revoke',
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.revokeCurrentSession,
  );

  // Authenticated owner-scoped device management
  router.get('/devices', requireDeviceAuth, deviceRateLimiter, controllers.listDevices);
  router.patch('/devices/:deviceId', requireDeviceAuth, deviceRateLimiter, controllers.updateDevice);
  router.post(
    '/devices/:deviceId/revoke',
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.revokeDevice,
  );

  // Authenticated secure device pairing (Windows creates QR -> Android claims with PoP -> Windows explicitly confirms)
  router.post(
    '/pairing/sessions',
    authRateLimiter,
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.createPairingSession,
  );
  router.post(
    '/pairing/sessions/:pairingId/claim',
    authRateLimiter,
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.claimPairingSession,
  );
  router.post(
    '/pairing/sessions/:pairingId/confirm',
    authRateLimiter,
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.confirmPairingSession,
  );
  router.post(
    '/pairing/sessions/:pairingId/cancel',
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.cancelPairingSession,
  );

  // Authenticated authentication-session status & activity audit trail
  router.get(
    '/auth-sessions/:authSessionId',
    requireDeviceAuth,
    deviceRateLimiter,
    controllers.getAuthSessionStatus,
  );
  router.get('/activity', requireDeviceAuth, deviceRateLimiter, controllers.listActivity);

  return router;
}
