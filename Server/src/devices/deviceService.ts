import type { DeviceType, PrismaClient } from '@prisma/client';
import type { AppConfig } from '../config/env.js';
import type { AuthenticatedDeviceContext } from '../middleware/authMiddleware.js';
import { PROTOCOL_CONSTANTS, type WindowsSessionStateWire } from '../models/protocol.js';
import { encodeProofOfPossessionPayload } from '../security/challengeCodec.js';
import {
  validateP256PublicKeySpki,
  verifyEcdsaP256DerSignature,
} from '../security/crypto.js';
import { badRequest, conflict, forbidden, notFound } from '../utils/errors.js';
import type { ActivityService } from '../services/activityService.js';
import type { EnrollmentTokenService } from '../services/enrollmentTokenService.js';
import type { IssuedSession, SessionService } from '../services/sessionService.js';

export interface DeviceSummaryDto {
  deviceId: string;
  displayName: string;
  deviceType: DeviceType;
  publicKeyAlgorithm: string;
  publicKeyFormat: string;
  publicKeyFingerprint: string;
  isEnabled: boolean;
  isRevoked: boolean;
  revokedAtUtc: string | null;
  lastSeenAtUtc: string | null;
  registeredAtUtc: string;
  isOnline: boolean;
  windowsSessionState?: WindowsSessionStateWire;
  windowsSessionStateUpdatedAtUtc?: string | null;
  pairedWithDeviceIds: string[];
}

export class DeviceService {
  private onDeviceRevokedCallback?: (
    deviceId: string,
    reason: string,
    affectedPeerDeviceIds: string[],
  ) => void;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly sessionService: SessionService,
    private readonly activity: ActivityService,
    private readonly enrollmentTokens: EnrollmentTokenService,
  ) {}

  setOnDeviceRevokedHandler(
    handler: (deviceId: string, reason: string, affectedPeerDeviceIds: string[]) => void,
  ): void {
    this.onDeviceRevokedCallback = handler;
  }

  async registerDevice(
    input: {
      ownerKey: string;
      ownerDisplayName?: string;
      deviceId: string;
      displayName: string;
      deviceType: DeviceType;
      publicKeySpkiBase64: string;
      timestampUtc: string;
      nonceBase64: string;
      proofOfPossessionSignatureBase64: string;
    },
    enrollmentTokenHeader?: string,
  ): Promise<{ device: DeviceSummaryDto; session: IssuedSession }> {
    // 1. Validate timestamp freshness against replay
    const timestampMs = Date.parse(input.timestampUtc);
    const skewMs = this.config.POP_TIMESTAMP_SKEW_SECONDS * 1000;
    if (Number.isNaN(timestampMs) || Math.abs(Date.now() - timestampMs) > skewMs) {
      throw badRequest(
        'TIMESTAMP_OUT_OF_RANGE',
        'Registration timestamp is outside acceptable clock-skew window.',
      );
    }

    // 2. Validate nonce entropy (>= 32 bytes)
    const nonceBytes = Buffer.from(input.nonceBase64, 'base64');
    if (nonceBytes.length < PROTOCOL_CONSTANTS.MIN_NONCE_BYTES) {
      throw badRequest(
        'WEAK_NONCE',
        `Registration nonce must be at least ${PROTOCOL_CONSTANTS.MIN_NONCE_BYTES} random bytes.`,
      );
    }

    // 3. Validate ECDSA P-256 SPKI public key strictly
    const validatedKey = validateP256PublicKeySpki(input.publicKeySpkiBase64);

    // 4. Verify cryptographic Proof-of-Possession of the corresponding private key
    const canonicalPop = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_REGISTER_DOMAIN, [
      input.ownerKey,
      input.deviceId,
      input.deviceType,
      validatedKey.fingerprintSha256,
      input.timestampUtc,
      input.nonceBase64,
    ]);

    const popValid = verifyEcdsaP256DerSignature(
      validatedKey.spkiBase64,
      canonicalPop,
      input.proofOfPossessionSignatureBase64,
    );

    if (!popValid) {
      throw badRequest(
        'INVALID_POP_SIGNATURE',
        'Proof-of-possession signature verification failed for the submitted public key.',
      );
    }

    // 5. Reject replayed registration nonces before touching database
    this.enrollmentTokens.assertFreshRegistrationNonce(input.nonceBase64);

    // 6. Check existing device / owner state and enforce production enrollment authorization
    const existingById = await this.prisma.device.findUnique({
      where: { deviceId: input.deviceId },
    });
    if (existingById) {
      throw conflict('DEVICE_ALREADY_EXISTS', `Device ID '${input.deviceId}' is already registered.`);
    }

    const existingOwner = await this.prisma.owner.findUnique({
      where: { ownerKey: input.ownerKey },
      select: { id: true },
    });

    await this.enrollmentTokens.authorizeRegistration({
      ownerKey: input.ownerKey,
      deviceId: input.deviceId,
      deviceType: input.deviceType,
      enrollmentTokenHeader,
      existingOwnerId: existingOwner?.id ?? null,
    });

    const created = await this.prisma.$transaction(async (tx) => {
      const owner = await tx.owner.upsert({
        where: { ownerKey: input.ownerKey },
        update: {},
        create: {
          ownerKey: input.ownerKey,
          displayName: input.ownerDisplayName ?? input.ownerKey,
        },
      });

      const duplicateKey = await tx.device.findFirst({
        where: {
          ownerId: owner.id,
          publicKeyFingerprint: validatedKey.fingerprintSha256,
        },
      });
      if (duplicateKey) {
        throw conflict(
          'DUPLICATE_PUBLIC_KEY',
          'A device with this public key fingerprint is already registered under this owner.',
        );
      }

      const device = await tx.device.create({
        data: {
          deviceId: input.deviceId,
          ownerId: owner.id,
          displayName: input.displayName,
          deviceType: input.deviceType,
          publicKeyAlgorithm: validatedKey.algorithm,
          publicKeyFormat: validatedKey.format,
          publicKeySpkiBase64: validatedKey.spkiBase64,
          publicKeyFingerprint: validatedKey.fingerprintSha256,
          isEnabled: true,
          lastSeenAt: new Date(),
        },
      });

      return { owner, device };
    });

    const session = await this.sessionService.createSessionForDevice(created.device.id);

    await this.activity.record({
      ownerId: created.owner.id,
      deviceId: created.device.deviceId,
      category: 'DEVICE',
      outcome: 'SUCCESS',
      eventName: 'Device Registered',
      description: `Registered ${created.device.deviceType} device '${created.device.displayName}' with verified ECDSA P-256 Proof-of-Possession.`,
      metadata: { fingerprint: validatedKey.fingerprintSha256 },
    });

    return {
      device: {
        deviceId: created.device.deviceId,
        displayName: created.device.displayName,
        deviceType: created.device.deviceType,
        publicKeyAlgorithm: created.device.publicKeyAlgorithm,
        publicKeyFormat: created.device.publicKeyFormat,
        publicKeyFingerprint: created.device.publicKeyFingerprint,
        isEnabled: created.device.isEnabled,
        isRevoked: false,
        revokedAtUtc: null,
        lastSeenAtUtc: created.device.lastSeenAt?.toISOString() ?? null,
        registeredAtUtc: created.device.createdAt.toISOString(),
        isOnline: false,
        pairedWithDeviceIds: [],
      },
      session,
    };
  }

  async listDevices(
    context: AuthenticatedDeviceContext,
    isOnlineFn: (deviceId: string) => boolean,
    getWindowsSessionStateFn?: (deviceId: string) => {
      sessionState: WindowsSessionStateWire;
      updatedAtUtc: string | null;
    },
  ): Promise<DeviceSummaryDto[]> {
    const devices = await this.prisma.device.findMany({
      where: { ownerId: context.owner.id },
      orderBy: { createdAt: 'asc' },
      include: {
        windowsLinks: {
          where: { isActive: true },
          include: { androidDevice: { select: { deviceId: true } } },
        },
        androidLinks: {
          where: { isActive: true },
          include: { windowsDevice: { select: { deviceId: true } } },
        },
      },
    });

    return devices.map((d) => {
      const wsSession =
        d.deviceType === 'WINDOWS' && getWindowsSessionStateFn
          ? getWindowsSessionStateFn(d.deviceId)
          : undefined;
      return {
        deviceId: d.deviceId,
        displayName: d.displayName,
        deviceType: d.deviceType,
        publicKeyAlgorithm: d.publicKeyAlgorithm,
        publicKeyFormat: d.publicKeyFormat,
        publicKeyFingerprint: d.publicKeyFingerprint,
        isEnabled: d.isEnabled,
        isRevoked: d.revokedAt !== null,
        revokedAtUtc: d.revokedAt?.toISOString() ?? null,
        lastSeenAtUtc: d.lastSeenAt?.toISOString() ?? null,
        registeredAtUtc: d.createdAt.toISOString(),
        isOnline: isOnlineFn(d.deviceId),
        ...(wsSession
          ? {
              windowsSessionState: wsSession.sessionState,
              windowsSessionStateUpdatedAtUtc: wsSession.updatedAtUtc,
            }
          : {}),
        pairedWithDeviceIds: [
          ...d.windowsLinks.map((l) => l.androidDevice.deviceId),
          ...d.androidLinks.map((l) => l.windowsDevice.deviceId),
        ],
      };
    });
  }

  async updateDevice(
    context: AuthenticatedDeviceContext,
    targetDeviceId: string,
    input: { displayName?: string; isEnabled?: boolean },
  ): Promise<DeviceSummaryDto> {
    const target = await this.prisma.device.findUnique({ where: { deviceId: targetDeviceId } });
    if (!target) {
      throw notFound('DEVICE_NOT_FOUND', 'Target device was not found.');
    }
    if (target.ownerId !== context.owner.id) {
      throw forbidden('OWNERSHIP_MISMATCH', 'You do not have permission to manage this device.');
    }
    if (target.revokedAt) {
      throw forbidden('DEVICE_REVOKED', 'Revoked devices cannot be modified.');
    }

    const updated = await this.prisma.device.update({
      where: { id: target.id },
      data: {
        ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
        ...(input.isEnabled !== undefined ? { isEnabled: input.isEnabled } : {}),
      },
    });

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: updated.deviceId,
      category: 'DEVICE',
      outcome: 'INFO',
      eventName: 'Device Updated',
      description: `Updated device '${updated.displayName}' (enabled=${updated.isEnabled}).`,
    });

    return {
      deviceId: updated.deviceId,
      displayName: updated.displayName,
      deviceType: updated.deviceType,
      publicKeyAlgorithm: updated.publicKeyAlgorithm,
      publicKeyFormat: updated.publicKeyFormat,
      publicKeyFingerprint: updated.publicKeyFingerprint,
      isEnabled: updated.isEnabled,
      isRevoked: false,
      revokedAtUtc: null,
      lastSeenAtUtc: updated.lastSeenAt?.toISOString() ?? null,
      registeredAtUtc: updated.createdAt.toISOString(),
      isOnline: false,
      pairedWithDeviceIds: [],
    };
  }

  async revokeDevice(
    context: AuthenticatedDeviceContext,
    targetDeviceId: string,
    reason?: string,
  ): Promise<{ deviceId: string; revokedAtUtc: string }> {
    const target = await this.prisma.device.findUnique({ where: { deviceId: targetDeviceId } });
    if (!target) {
      throw notFound('DEVICE_NOT_FOUND', 'Target device was not found.');
    }
    if (target.ownerId !== context.owner.id) {
      throw forbidden('OWNERSHIP_MISMATCH', 'You do not have permission to revoke this device.');
    }

    const now = new Date();
    const effectiveReason = reason ?? 'Revoked by device owner';

    const affectedPeerDeviceIds = await this.prisma.$transaction(async (tx) => {
      const existingLinks = await tx.deviceLink.findMany({
        where: {
          OR: [{ windowsDeviceId: target.id }, { androidDeviceId: target.id }],
          isActive: true,
        },
        include: {
          windowsDevice: { select: { id: true, deviceId: true } },
          androidDevice: { select: { id: true, deviceId: true } },
        },
      });
      const peers = existingLinks.map((l) =>
        l.windowsDevice.id === target.id ? l.androidDevice.deviceId : l.windowsDevice.deviceId,
      );

      await tx.device.update({
        where: { id: target.id },
        data: {
          isEnabled: false,
          revokedAt: target.revokedAt ?? now,
          revocationReason: effectiveReason,
        },
      });

      await tx.deviceSession.updateMany({
        where: { deviceId: target.id, revokedAt: null },
        data: { revokedAt: now },
      });

      await tx.deviceLink.updateMany({
        where: {
          OR: [{ windowsDeviceId: target.id }, { androidDeviceId: target.id }],
          isActive: true,
        },
        data: { isActive: false, revokedAt: now },
      });

      await tx.pairingSession.updateMany({
        where: {
          windowsDeviceId: target.id,
          status: { in: ['PENDING', 'APPROVED'] },
        },
        data: { status: 'CANCELLED' },
      });

      await tx.authSession.updateMany({
        where: {
          OR: [{ windowsDeviceId: target.id }, { androidDeviceId: target.id }],
          status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
        },
        data: { status: 'CANCELLED', completedAt: now },
      });

      return peers;
    });

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: target.deviceId,
      category: 'SECURITY',
      outcome: 'WARNING',
      eventName: 'Device Revoked',
      description: `Revoked device '${target.displayName}': ${effectiveReason}`,
    });

    this.onDeviceRevokedCallback?.(target.deviceId, effectiveReason, affectedPeerDeviceIds);

    return {
      deviceId: target.deviceId,
      revokedAtUtc: (target.revokedAt ?? now).toISOString(),
    };
  }
}
