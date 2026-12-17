import type { PrismaClient } from '@prisma/client';
import type { Request, Response } from 'express';
import type { AuthRelayService } from '../authentication/authRelayService.js';
import type { DeviceService } from '../devices/deviceService.js';
import { PROTOCOL_CONSTANTS } from '../models/protocol.js';
import type { PairingService } from '../pairing/pairingService.js';
import type { ActivityService } from '../services/activityService.js';
import type { SessionService } from '../services/sessionService.js';
import { badRequest, unauthorized } from '../utils/errors.js';
import {
  claimPairingSessionSchema,
  confirmPairingSessionSchema,
  createPairingSessionSchema,
  registerDeviceSchema,
  revokeDeviceSchema,
  sessionChallengeSchema,
  sessionVerifySchema,
  updateDeviceSchema,
} from '../validation/schemas.js';

export interface ApiControllerDeps {
  prisma: PrismaClient;
  deviceService: DeviceService;
  sessionService: SessionService;
  pairingService: PairingService;
  authRelayService: AuthRelayService;
  activityService: ActivityService;
  isDeviceOnline: (deviceId: string) => boolean;
  getWsConnectionCount: () => number;
}

function getParam(req: Request, name: string): string {
  const val = req.params[name];
  if (typeof val !== 'string' || !val.trim()) {
    throw badRequest('INVALID_PATH_PARAM', `Missing or invalid path parameter '${name}'.`);
  }
  return val.trim();
}

export function createApiControllers(deps: ApiControllerDeps) {
  return {
    health: async (_req: Request, res: Response): Promise<void> => {
      try {
        await deps.prisma.$queryRaw`SELECT 1`;
        res.status(200).json({
          status: 'ok',
          service: 'phonekey-server',
          version: '1.0.0',
          protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
          database: 'connected',
          databaseProvider: 'sqlite',
          activeWebSocketConnections: deps.getWsConnectionCount(),
          windowsUnlockAuthority: false,
          timestampUtc: new Date().toISOString(),
        });
      } catch {
        res.status(503).json({
          status: 'degraded',
          service: 'phonekey-server',
          database: 'unreachable',
          timestampUtc: new Date().toISOString(),
        });
      }
    },

    registerDevice: async (req: Request, res: Response): Promise<void> => {
      const body = registerDeviceSchema.parse(req.body);
      const result = await deps.deviceService.registerDevice(body);
      res.status(201).json(result);
    },

    issueSessionChallenge: async (req: Request, res: Response): Promise<void> => {
      const body = sessionChallengeSchema.parse(req.body);
      const challenge = await deps.sessionService.issueLoginChallenge(body.deviceId);
      res.status(200).json(challenge);
    },

    verifySessionLogin: async (req: Request, res: Response): Promise<void> => {
      const body = sessionVerifySchema.parse(req.body);
      const session = await deps.sessionService.verifyLoginAndIssueSession(body);
      res.status(200).json(session);
    },

    rotateSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const rotated = await deps.sessionService.rotateSession(req.authContext);
      res.status(200).json(rotated);
    },

    revokeCurrentSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      await deps.sessionService.revokeSession(req.authContext.sessionId);
      res.status(200).json({ revoked: true });
    },

    listDevices: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const devices = await deps.deviceService.listDevices(req.authContext, deps.isDeviceOnline);
      res.status(200).json({ devices });
    },

    updateDevice: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const targetDeviceId = getParam(req, 'deviceId');
      const body = updateDeviceSchema.parse(req.body);
      const updated = await deps.deviceService.updateDevice(req.authContext, targetDeviceId, body);
      res.status(200).json({ device: updated });
    },

    revokeDevice: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const targetDeviceId = getParam(req, 'deviceId');
      const body = revokeDeviceSchema.parse(req.body ?? {});
      const revoked = await deps.deviceService.revokeDevice(
        req.authContext,
        targetDeviceId,
        body.reason,
      );
      res.status(200).json(revoked);
    },

    createPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const body = createPairingSessionSchema.parse(req.body ?? {});
      const session = await deps.pairingService.createPairingSession(
        req.authContext,
        body.expiresInSeconds,
      );
      res.status(201).json(session);
    },

    claimPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const pairingId = getParam(req, 'pairingId');
      const body = claimPairingSessionSchema.parse(req.body);
      const result = await deps.pairingService.claimPairingSession(
        req.authContext,
        pairingId,
        body.pairingSecret,
        body.proofOfPossessionSignatureBase64,
      );
      res.status(200).json(result);
    },

    confirmPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const pairingId = getParam(req, 'pairingId');
      const body = confirmPairingSessionSchema.parse(req.body);
      const result = await deps.pairingService.confirmPairingSession(
        req.authContext,
        pairingId,
        body.androidDeviceId,
        body.androidPublicKeyFingerprint,
        body.approvalSignatureBase64,
      );
      res.status(200).json(result);
    },

    cancelPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const pairingId = getParam(req, 'pairingId');
      const result = await deps.pairingService.cancelPairingSession(req.authContext, pairingId);
      res.status(200).json(result);
    },

    getAuthSessionStatus: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const authSessionId = getParam(req, 'authSessionId');
      const status = await deps.authRelayService.getAuthSessionStatus(
        req.authContext,
        authSessionId,
      );
      res.status(200).json(status);
    },

    listActivity: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const limit = Number(req.query.limit ?? 50);
      const events = await deps.activityService.listForOwner(
        req.authContext.owner.id,
        Number.isFinite(limit) ? limit : 50,
      );
      res.status(200).json({ events });
    },
  };
}
