import type { PrismaClient } from '@prisma/client';
import type { AppConfig } from '../config/env.js';
import type { AuthenticatedDeviceContext } from '../middleware/authMiddleware.js';
import { PROTOCOL_CONSTANTS } from '../models/protocol.js';
import { encodeProofOfPossessionPayload } from '../security/challengeCodec.js';
import {
  generateOpaqueToken,
  generatePrefixedId,
  sha256Hex,
  timingSafeEqualHex,
  verifyEcdsaP256DerSignature,
} from '../security/crypto.js';
import type { ActivityService } from '../services/activityService.js';
import { badRequest, conflict, forbidden, gone, notFound, tooManyRequests } from '../utils/errors.js';

export interface PairingNotificationEvent {
  event: 'PAIRING_CLAIM_RECEIVED' | 'PAIRING_CONFIRMED' | 'PAIRING_CANCELLED';
  pairingId: string;
  windowsDeviceId: string;
  androidDeviceId?: string;
  androidDisplayName?: string;
  androidPublicKeySpkiBase64?: string;
  androidPublicKeyFingerprint?: string;
  windowsPublicKeyFingerprint?: string;
}

export class PairingService {
  private notifyDeviceHandler?: (deviceId: string, event: PairingNotificationEvent) => void;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly activity: ActivityService,
  ) {}

  setNotifyDeviceHandler(
    handler: (deviceId: string, event: PairingNotificationEvent) => void,
  ): void {
    this.notifyDeviceHandler = handler;
  }

  /**
   * Step 1: Authenticated Windows computer creates a short-lived QR pairing session
   * containing a single-use 32-byte cryptographically random secret (only SHA-256 stored on server).
   */
  async createPairingSession(
    context: AuthenticatedDeviceContext,
    expiresInSeconds?: number,
  ): Promise<{
    pairingId: string;
    pairingSecret: string;
    expiresAtUtc: string;
    qrPayload: {
      protocolVersion: number;
      pairingId: string;
      pairingSecret: string;
      windowsDeviceId: string;
      windowsDisplayName: string;
      windowsPublicKeyFingerprint: string;
      expiresAtUtc: string;
    };
  }> {
    if (context.device.deviceType !== 'WINDOWS') {
      throw forbidden(
        'WINDOWS_DEVICE_REQUIRED',
        'Only registered Windows computers may initiate QR pairing sessions.',
      );
    }

    const ttlSec = Math.min(
      Math.max(expiresInSeconds ?? this.config.PAIRING_SESSION_TTL_SECONDS, 30),
      600,
    );
    const pairingId = generatePrefixedId('pair', 12);
    const pairingSecret = generateOpaqueToken('psec', 32);
    const secretHash = sha256Hex(pairingSecret);
    const expiresAt = new Date(Date.now() + ttlSec * 1000);

    await this.prisma.pairingSession.create({
      data: {
        pairingId,
        ownerId: context.owner.id,
        windowsDeviceId: context.device.id,
        secretHash,
        status: 'PENDING',
        expiresAt,
      },
    });

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: context.device.deviceId,
      category: 'PAIRING',
      outcome: 'INFO',
      eventName: 'Pairing Session Created',
      description: `Windows device '${context.device.displayName}' created short-lived pairing session ${pairingId}.`,
    });

    const expiresAtUtc = expiresAt.toISOString();
    return {
      pairingId,
      pairingSecret,
      expiresAtUtc,
      qrPayload: {
        protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
        pairingId,
        pairingSecret,
        windowsDeviceId: context.device.deviceId,
        windowsDisplayName: context.device.displayName,
        windowsPublicKeyFingerprint: context.device.publicKeyFingerprint,
        expiresAtUtc,
      },
    };
  }

  /**
   * Step 2: Authenticated Android smartphone scans QR / enters secret and proves possession
   * of its registered ECDSA P-256 private key. Does NOT trust/pair yet — waits for explicit Windows approval.
   */
  async claimPairingSession(
    context: AuthenticatedDeviceContext,
    pairingId: string,
    pairingSecret: string,
    proofOfPossessionSignatureBase64: string,
  ): Promise<{
    pairingId: string;
    status: string;
    windowsDeviceId: string;
    windowsPublicKeyFingerprint: string;
    awaitingWindowsApproval: boolean;
  }> {
    if (context.device.deviceType !== 'ANDROID') {
      throw forbidden(
        'ANDROID_DEVICE_REQUIRED',
        'Only registered Android smartphones may claim a Windows pairing session.',
      );
    }

    const session = await this.prisma.pairingSession.findUnique({
      where: { pairingId },
      include: { windowsDevice: true },
    });

    if (!session) {
      throw notFound('PAIRING_NOT_FOUND', 'Pairing session does not exist.');
    }

    if (session.ownerId !== context.owner.id) {
      throw forbidden('OWNERSHIP_MISMATCH', 'Pairing session belongs to a different owner.');
    }

    if (session.windowsDevice.revokedAt || !session.windowsDevice.isEnabled) {
      throw forbidden('TARGET_DEVICE_UNAVAILABLE', 'Target Windows device is disabled or revoked.');
    }

    const now = new Date();
    if (session.status === 'CONSUMED') {
      throw conflict('PAIRING_ALREADY_CONSUMED', 'Pairing session has already been used.');
    }
    if (session.status === 'CANCELLED') {
      throw gone('PAIRING_CANCELLED', 'Pairing session was cancelled.');
    }
    if (session.status === 'LOCKED') {
      throw tooManyRequests(
        'PAIRING_LOCKED',
        'Pairing session locked due to excessive failed attempts.',
      );
    }
    if (session.expiresAt <= now) {
      await this.prisma.pairingSession.updateMany({
        where: { id: session.id, status: { in: ['PENDING', 'APPROVED'] } },
        data: { status: 'EXPIRED' },
      });
      throw gone('PAIRING_EXPIRED', 'Pairing session has expired.');
    }
    if (session.status !== 'PENDING') {
      throw conflict('PAIRING_ALREADY_CLAIMED', 'Pairing session has already been claimed.');
    }

    const submittedHash = sha256Hex(pairingSecret.trim());
    if (!timingSafeEqualHex(submittedHash, session.secretHash)) {
      const incremented = await this.prisma.pairingSession.update({
        where: { id: session.id },
        data: { failedAttempts: { increment: 1 } },
        select: { failedAttempts: true },
      });
      const nextAttempts = incremented.failedAttempts;
      const shouldLock = nextAttempts >= PROTOCOL_CONSTANTS.MAX_PAIRING_FAILED_ATTEMPTS;

      if (shouldLock) {
        await this.prisma.pairingSession.updateMany({
          where: { id: session.id, status: 'PENDING' },
          data: { status: 'LOCKED' },
        });
      }

      await this.activity.record({
        ownerId: context.owner.id,
        deviceId: context.device.deviceId,
        category: 'SECURITY',
        outcome: 'FAILURE',
        eventName: shouldLock ? 'Pairing Session Locked' : 'Invalid Pairing Secret',
        description: `Invalid pairing secret attempt ${nextAttempts}/${PROTOCOL_CONSTANTS.MAX_PAIRING_FAILED_ATTEMPTS} for ${pairingId}.`,
      });

      if (shouldLock) {
        throw tooManyRequests(
          'PAIRING_LOCKED',
          'Pairing session locked due to too many invalid secret attempts.',
        );
      }
      throw badRequest('INVALID_PAIRING_SECRET', 'Invalid one-time pairing secret.');
    }

    // Verify Android Proof-of-Possession binding pairingId, secretHash, androidDeviceId, windowsDeviceId, fingerprint
    const popPayload = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
      session.pairingId,
      session.secretHash,
      context.device.deviceId,
      session.windowsDevice.deviceId,
      context.device.publicKeyFingerprint,
    ]);

    const popValid = verifyEcdsaP256DerSignature(
      context.device.publicKeySpkiBase64,
      popPayload,
      proofOfPossessionSignatureBase64,
    );

    if (!popValid) {
      throw badRequest(
        'INVALID_POP_SIGNATURE',
        'Android key proof-of-possession signature failed verification.',
      );
    }

    const updated = await this.prisma.pairingSession.updateMany({
      where: {
        id: session.id,
        status: 'PENDING',
        expiresAt: { gt: now },
      },
      data: {
        status: 'APPROVED',
        pendingAndroidDeviceId: context.device.deviceId,
        pendingAndroidPubKeySpki: context.device.publicKeySpkiBase64,
        pendingAndroidPubKeyFp: context.device.publicKeyFingerprint,
      },
    });

    if (updated.count !== 1) {
      throw conflict('PAIRING_STATE_CONFLICT', 'Pairing session could not be claimed (expired or already claimed).');
    }

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: context.device.deviceId,
      category: 'PAIRING',
      outcome: 'INFO',
      eventName: 'Pairing Claimed by Android',
      description: `Android device '${context.device.displayName}' claimed ${pairingId}; awaiting explicit Windows approval.`,
    });

    this.notifyDeviceHandler?.(session.windowsDevice.deviceId, {
      event: 'PAIRING_CLAIM_RECEIVED',
      pairingId: session.pairingId,
      windowsDeviceId: session.windowsDevice.deviceId,
      androidDeviceId: context.device.deviceId,
      androidDisplayName: context.device.displayName,
      androidPublicKeySpkiBase64: context.device.publicKeySpkiBase64,
      androidPublicKeyFingerprint: context.device.publicKeyFingerprint,
    });

    return {
      pairingId: session.pairingId,
      status: 'AWAITING_WINDOWS_CONFIRMATION',
      windowsDeviceId: session.windowsDevice.deviceId,
      windowsPublicKeyFingerprint: session.windowsDevice.publicKeyFingerprint,
      awaitingWindowsApproval: true,
    };
  }

  /**
   * Step 3: Windows computer explicitly approves pairing with cryptographic proof binding the
   * Android device identity and SHA-256 public key fingerprint (prevents silent key substitution).
   */
  async confirmPairingSession(
    context: AuthenticatedDeviceContext,
    pairingId: string,
    androidDeviceId: string,
    androidPublicKeyFingerprint: string,
    approvalSignatureBase64: string,
  ): Promise<{
    pairingId: string;
    linkId: string;
    windowsDeviceId: string;
    androidDeviceId: string;
    androidPublicKeySpkiBase64: string;
    androidPublicKeyFingerprint: string;
    pairedAtUtc: string;
  }> {
    if (context.device.deviceType !== 'WINDOWS') {
      throw forbidden('WINDOWS_DEVICE_REQUIRED', 'Only the initiating Windows computer can confirm pairing.');
    }

    const session = await this.prisma.pairingSession.findUnique({
      where: { pairingId },
    });

    if (!session) {
      throw notFound('PAIRING_NOT_FOUND', 'Pairing session does not exist.');
    }
    if (session.ownerId !== context.owner.id || session.windowsDeviceId !== context.device.id) {
      throw forbidden('OWNERSHIP_MISMATCH', 'Only the originating Windows device may approve this pairing.');
    }

    const now = new Date();
    if (session.status === 'CONSUMED') {
      throw conflict('PAIRING_ALREADY_CONSUMED', 'Pairing session has already been consumed (single-use).');
    }
    if (session.status === 'CANCELLED') {
      throw gone('PAIRING_CANCELLED', 'Pairing session was cancelled.');
    }
    if (session.expiresAt <= now) {
      await this.prisma.pairingSession.updateMany({
        where: { id: session.id, status: { in: ['PENDING', 'APPROVED'] } },
        data: { status: 'EXPIRED' },
      });
      throw gone('PAIRING_EXPIRED', 'Pairing session has expired.');
    }
    if (session.status !== 'APPROVED' || !session.pendingAndroidDeviceId || !session.pendingAndroidPubKeyFp) {
      throw conflict('PAIRING_NOT_CLAIMED', 'Pairing session has not been claimed by an Android device yet.');
    }

    if (
      session.pendingAndroidDeviceId !== androidDeviceId ||
      session.pendingAndroidPubKeyFp !== androidPublicKeyFingerprint
    ) {
      throw badRequest(
        'PUBLIC_KEY_SUBSTITUTION_BLOCKED',
        'Submitted Android device ID or public key fingerprint does not match the claimed device.',
      );
    }

    const androidDevice = await this.prisma.device.findUnique({
      where: { deviceId: androidDeviceId },
    });
    if (
      !androidDevice ||
      androidDevice.ownerId !== context.owner.id ||
      androidDevice.revokedAt ||
      !androidDevice.isEnabled ||
      androidDevice.publicKeyFingerprint !== androidPublicKeyFingerprint
    ) {
      throw forbidden('ANDROID_DEVICE_INVALID', 'Claimed Android device is no longer valid or key mismatch detected.');
    }

    // Verify Windows explicit cryptographic approval signature
    const confirmPayload = encodeProofOfPossessionPayload(
      PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN,
      [
        session.pairingId,
        context.device.deviceId,
        androidDevice.deviceId,
        androidDevice.publicKeyFingerprint,
      ],
    );

    const approvalValid = verifyEcdsaP256DerSignature(
      context.device.publicKeySpkiBase64,
      confirmPayload,
      approvalSignatureBase64,
    );
    if (!approvalValid) {
      throw badRequest(
        'INVALID_APPROVAL_SIGNATURE',
        'Windows pairing approval signature verification failed.',
      );
    }

    // Atomic single-use consume + DeviceLink creation
    const link = await this.prisma.$transaction(async (tx) => {
      const consumed = await tx.pairingSession.updateMany({
        where: {
          id: session.id,
          status: 'APPROVED',
          expiresAt: { gt: now },
        },
        data: {
          status: 'CONSUMED',
          consumedAt: now,
        },
      });

      if (consumed.count !== 1) {
        throw conflict('PAIRING_ALREADY_CONSUMED', 'Pairing session was already consumed or expired.');
      }

      return tx.deviceLink.upsert({
        where: {
          windowsDeviceId_androidDeviceId: {
            windowsDeviceId: context.device.id,
            androidDeviceId: androidDevice.id,
          },
        },
        update: {
          isActive: true,
          revokedAt: null,
          pairedAt: now,
          windowsPublicKeyFp: context.device.publicKeyFingerprint,
          androidPublicKeyFp: androidDevice.publicKeyFingerprint,
        },
        create: {
          ownerId: context.owner.id,
          windowsDeviceId: context.device.id,
          androidDeviceId: androidDevice.id,
          windowsPublicKeyFp: context.device.publicKeyFingerprint,
          androidPublicKeyFp: androidDevice.publicKeyFingerprint,
          isActive: true,
          pairedAt: now,
        },
      });
    });

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: context.device.deviceId,
      category: 'PAIRING',
      outcome: 'SUCCESS',
      eventName: 'Devices Paired',
      description: `Windows '${context.device.displayName}' explicitly approved pairing with Android '${androidDevice.displayName}'.`,
      metadata: {
        pairingId: session.pairingId,
        windowsFingerprint: context.device.publicKeyFingerprint,
        androidFingerprint: androidDevice.publicKeyFingerprint,
      },
    });

    const notification: PairingNotificationEvent = {
      event: 'PAIRING_CONFIRMED',
      pairingId: session.pairingId,
      windowsDeviceId: context.device.deviceId,
      androidDeviceId: androidDevice.deviceId,
      androidDisplayName: androidDevice.displayName,
      androidPublicKeySpkiBase64: androidDevice.publicKeySpkiBase64,
      androidPublicKeyFingerprint: androidDevice.publicKeyFingerprint,
      windowsPublicKeyFingerprint: context.device.publicKeyFingerprint,
    };

    this.notifyDeviceHandler?.(androidDevice.deviceId, notification);
    this.notifyDeviceHandler?.(context.device.deviceId, notification);

    return {
      pairingId: session.pairingId,
      linkId: link.id,
      windowsDeviceId: context.device.deviceId,
      androidDeviceId: androidDevice.deviceId,
      androidPublicKeySpkiBase64: androidDevice.publicKeySpkiBase64,
      androidPublicKeyFingerprint: androidDevice.publicKeyFingerprint,
      pairedAtUtc: link.pairedAt.toISOString(),
    };
  }

  async cancelPairingSession(
    context: AuthenticatedDeviceContext,
    pairingId: string,
  ): Promise<{ pairingId: string; status: string }> {
    const session = await this.prisma.pairingSession.findUnique({
      where: { pairingId },
      include: { windowsDevice: { select: { deviceId: true } } },
    });
    if (!session) {
      throw notFound('PAIRING_NOT_FOUND', 'Pairing session does not exist.');
    }
    if (session.ownerId !== context.owner.id) {
      throw forbidden('OWNERSHIP_MISMATCH', 'You do not have permission to cancel this pairing session.');
    }

    const updated = await this.prisma.pairingSession.updateMany({
      where: {
        id: session.id,
        status: { in: ['PENDING', 'APPROVED'] },
      },
      data: { status: 'CANCELLED' },
    });

    if (updated.count === 0) {
      throw conflict('PAIRING_CANNOT_CANCEL', `Pairing session is already in terminal state '${session.status}'.`);
    }

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: context.device.deviceId,
      category: 'PAIRING',
      outcome: 'WARNING',
      eventName: 'Pairing Session Cancelled',
      description: `Pairing session ${pairingId} cancelled by '${context.device.displayName}'.`,
    });

    const cancelPayload: PairingNotificationEvent = {
      event: 'PAIRING_CANCELLED',
      pairingId: session.pairingId,
      windowsDeviceId: session.windowsDevice.deviceId,
      ...(session.pendingAndroidDeviceId ? { androidDeviceId: session.pendingAndroidDeviceId } : {}),
    };

    if (context.device.deviceType === 'ANDROID') {
      // Notify originating Windows computer when Android cancels a claimed pairing session
      this.notifyDeviceHandler?.(session.windowsDevice.deviceId, cancelPayload);
    } else if (session.pendingAndroidDeviceId) {
      // Notify claiming Android device when Windows cancels/rejects
      this.notifyDeviceHandler?.(session.pendingAndroidDeviceId, cancelPayload);
    }

    return { pairingId: session.pairingId, status: 'CANCELLED' };
  }
}
