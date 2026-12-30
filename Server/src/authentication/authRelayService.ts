import type { AuthPurpose, AuthSessionStatus, PrismaClient } from '@prisma/client';
import type { AppConfig } from '../config/env.js';
import type { AuthenticatedDeviceContext } from '../middleware/authMiddleware.js';
import {
  PROTOCOL_CONSTANTS,
  type AuthChallengeWire,
  type AuthResponseWire,
} from '../models/protocol.js';
import { encodeCanonicalAuthChallenge } from '../security/challengeCodec.js';
import { generatePrefixedId, sha256Hex } from '../security/crypto.js';
import type { ActivityService } from '../services/activityService.js';
import { badRequest, conflict, forbidden, gone, notFound } from '../utils/errors.js';

export interface AuthSessionStatusDto {
  authSessionId: string;
  windowsDeviceId: string;
  androidDeviceId: string;
  protocolVersion: number;
  purpose: AuthPurpose;
  status: AuthSessionStatus;
  challengeId: string | null;
  verificationOutcome: string | null;
  verificationMessage: string | null;
  expiresAtUtc: string;
  completedAtUtc: string | null;
  createdAtUtc: string;
}

export class AuthRelayService {
  constructor(
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly activity: ActivityService,
  ) {}

  /**
   * Step 1 of remote auth workflow: Authenticated Android requests an authentication session
   * for its paired Windows computer. Strictly enforces active pairing, owner match, and pinned keys.
   */
  async createAuthSessionRequest(
    androidContext: AuthenticatedDeviceContext,
    targetWindowsDeviceId: string,
    purpose: AuthPurpose,
  ): Promise<{
    authSessionId: string;
    windowsDeviceId: string;
    androidDeviceId: string;
    androidDisplayName: string;
    purpose: AuthPurpose;
    expiresAtUtc: string;
  }> {
    if (androidContext.device.deviceType !== 'ANDROID') {
      throw forbidden(
        'ANDROID_DEVICE_REQUIRED',
        'Only paired Android smartphones may initiate remote authentication requests.',
      );
    }

    if (this.config.NODE_ENV === 'production' && purpose === 'DEVELOPMENT_SIMULATION') {
      throw forbidden(
        'SIMULATOR_PROHIBITED_IN_PRODUCTION',
        'Development simulation authentication purposes are strictly disabled in production.',
      );
    }

    const windowsDevice = await this.prisma.device.findUnique({
      where: { deviceId: targetWindowsDeviceId },
    });
    if (!windowsDevice || windowsDevice.deviceType !== 'WINDOWS') {
      throw notFound('WINDOWS_DEVICE_NOT_FOUND', 'Target Windows computer was not found.');
    }
    if (windowsDevice.ownerId !== androidContext.owner.id) {
      throw forbidden('CROSS_OWNER_DENIED', 'Target Windows computer does not belong to this owner.');
    }
    if (windowsDevice.revokedAt || !windowsDevice.isEnabled) {
      throw forbidden('TARGET_DEVICE_UNAVAILABLE', 'Target Windows computer is disabled or revoked.');
    }

    const link = await this.prisma.deviceLink.findUnique({
      where: {
        windowsDeviceId_androidDeviceId: {
          windowsDeviceId: windowsDevice.id,
          androidDeviceId: androidContext.device.id,
        },
      },
    });

    if (!link || !link.isActive || link.revokedAt) {
      throw forbidden(
        'DEVICES_NOT_PAIRED',
        'Android device is not actively paired with the target Windows computer.',
      );
    }

    // Verify pinned key fingerprints still match registered devices (prevents key substitution)
    if (
      link.androidPublicKeyFp !== androidContext.device.publicKeyFingerprint ||
      link.windowsPublicKeyFp !== windowsDevice.publicKeyFingerprint
    ) {
      throw forbidden(
        'PINNED_KEY_MISMATCH',
        'Device public key fingerprint no longer matches the approved pairing link.',
      );
    }

    const authSessionId = generatePrefixedId('auth', 12);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.config.AUTH_SESSION_TTL_SECONDS * 1000);

    await this.prisma.$transaction(async (tx) => {
      const conflicting = await tx.authSession.findFirst({
        where: {
          windowsDeviceId: windowsDevice.id,
          androidDeviceId: androidContext.device.id,
          status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
          expiresAt: { gt: now },
        },
      });
      if (conflicting) {
        throw conflict(
          'CONFLICTING_AUTH_SESSION',
          'Another active authentication request is already in progress for this device pair.',
        );
      }

      await tx.authSession.create({
        data: {
          authSessionId,
          ownerId: androidContext.owner.id,
          deviceLinkId: link.id,
          windowsDeviceId: windowsDevice.id,
          androidDeviceId: androidContext.device.id,
          protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
          purpose,
          status: 'REQUESTED',
          expiresAt,
        },
      });
    });

    await this.activity.record({
      ownerId: androidContext.owner.id,
      deviceId: androidContext.device.deviceId,
      category: 'AUTH',
      outcome: 'INFO',
      eventName: 'Remote Authentication Requested',
      description: `Android '${androidContext.device.displayName}' requested ${purpose} session ${authSessionId} for Windows '${windowsDevice.displayName}'.`,
    });

    return {
      authSessionId,
      windowsDeviceId: windowsDevice.deviceId,
      androidDeviceId: androidContext.device.deviceId,
      androidDisplayName: androidContext.device.displayName,
      purpose,
      expiresAtUtc: expiresAt.toISOString(),
    };
  }

  /**
   * Step 2: Paired Windows computer generates a fresh cryptographic challenge and submits it
   * for relay to its paired Android smartphone.
   *
   * Supports BOTH:
   * - Android-initiated sessions (existing AuthSession in REQUESTED state), and
   * - Windows-initiated sessions (creates a new AuthSession directly in CHALLENGE_FORWARDED
   *   state after validating ownership, active pairing, pinned key fingerprints, and no
   *   conflicting active request for the device pair).
   */
  async attachAndForwardChallenge(
    windowsContext: AuthenticatedDeviceContext,
    authSessionId: string,
    challenge: AuthChallengeWire,
  ): Promise<{ androidDeviceId: string; expiresAtUtc: string; windowsInitiated: boolean }> {
    if (windowsContext.device.deviceType !== 'WINDOWS') {
      throw forbidden('WINDOWS_DEVICE_REQUIRED', 'Only the paired Windows computer may submit authentication challenges.');
    }

    if (this.config.NODE_ENV === 'production' && challenge.purpose === 'DEVELOPMENT_SIMULATION') {
      throw forbidden(
        'SIMULATOR_PROHIBITED_IN_PRODUCTION',
        'Development simulation challenges are strictly disabled in production.',
      );
    }

    const nonceBytes = Buffer.from(challenge.nonceBase64, 'base64');
    if (
      nonceBytes.length < PROTOCOL_CONSTANTS.MIN_NONCE_BYTES ||
      nonceBytes.length > PROTOCOL_CONSTANTS.MAX_NONCE_BYTES
    ) {
      throw badRequest('INVALID_CHALLENGE_NONCE', 'Challenge nonce must be between 32 and 64 random bytes.');
    }

    const now = new Date();
    const issuedMs = Date.parse(challenge.issuedAtUtc);
    const expiresMs = Date.parse(challenge.expiresAtUtc);
    const lifetimeSec = (expiresMs - issuedMs) / 1000;
    if (
      Number.isNaN(issuedMs) ||
      Number.isNaN(expiresMs) ||
      expiresMs <= now.getTime() ||
      lifetimeSec < PROTOCOL_CONSTANTS.MIN_CHALLENGE_LIFETIME_SECONDS ||
      lifetimeSec > PROTOCOL_CONSTANTS.MAX_CHALLENGE_LIFETIME_SECONDS
    ) {
      throw badRequest(
        'INVALID_CHALLENGE_LIFETIME',
        `Challenge must be unexpired with a lifetime between ${PROTOCOL_CONSTANTS.MIN_CHALLENGE_LIFETIME_SECONDS}s and ${PROTOCOL_CONSTANTS.MAX_CHALLENGE_LIFETIME_SECONDS}s.`,
      );
    }

    const canonicalBytes = encodeCanonicalAuthChallenge(challenge);
    const challengeHash = sha256Hex(canonicalBytes);

    const session = await this.prisma.authSession.findUnique({
      where: { authSessionId },
      include: { windowsDevice: true, androidDevice: true },
    });

    if (!session) {
      return this.createWindowsInitiatedChallengeSession(
        windowsContext,
        authSessionId,
        challenge,
        challengeHash,
        now,
        new Date(expiresMs),
      );
    }

    if (session.windowsDeviceId !== windowsContext.device.id || session.ownerId !== windowsContext.owner.id) {
      throw forbidden('UNAUTHORIZED_SESSION_PARTICIPANT', 'This Windows device is not authorized for this session.');
    }

    if (session.expiresAt <= now) {
      await this.markExpiredIfActive(session.id);
      throw gone('AUTH_SESSION_EXPIRED', 'Authentication session has expired.');
    }

    // Validate strict challenge bindings against the authorized session
    if (challenge.laptopDeviceId !== session.windowsDevice.deviceId) {
      throw badRequest('CHALLENGE_DEVICE_MISMATCH', 'Challenge laptopDeviceId does not match the issuing Windows device.');
    }
    if (challenge.smartphoneDeviceId !== session.androidDevice.deviceId) {
      throw badRequest('CHALLENGE_DEVICE_MISMATCH', 'Challenge smartphoneDeviceId does not match the paired Android device.');
    }
    if (challenge.purpose !== session.purpose) {
      throw badRequest('CHALLENGE_PURPOSE_MISMATCH', 'Challenge purpose does not match the requested session purpose.');
    }

    const effectiveExpiresAt = new Date(Math.min(session.expiresAt.getTime(), expiresMs));

    const updated = await this.prisma.$transaction(async (tx) => {
      const existingChallenge = await tx.authSession.findUnique({
        where: { challengeId: challenge.challengeId },
      });
      if (existingChallenge) {
        throw conflict('DUPLICATE_CHALLENGE_ID', 'Challenge ID has already been used.');
      }

      return tx.authSession.updateMany({
        where: {
          id: session.id,
          status: 'REQUESTED',
          challengeId: null,
          expiresAt: { gt: now },
        },
        data: {
          status: 'CHALLENGE_FORWARDED',
          challengeId: challenge.challengeId,
          challengeHash,
          expiresAt: effectiveExpiresAt,
        },
      });
    });

    if (updated.count !== 1) {
      throw conflict(
        'INVALID_SESSION_TRANSITION',
        'Challenge could not be attached because session is expired, cancelled, or already has a challenge.',
      );
    }

    await this.activity.record({
      ownerId: session.ownerId,
      deviceId: session.windowsDevice.deviceId,
      category: 'AUTH',
      outcome: 'INFO',
      eventName: 'Challenge Forwarded',
      description: `Forwarded single-use challenge ${challenge.challengeId} for session ${authSessionId} to Android '${session.androidDevice.displayName}'.`,
    });

    return {
      androidDeviceId: session.androidDevice.deviceId,
      expiresAtUtc: effectiveExpiresAt.toISOString(),
      windowsInitiated: false,
    };
  }

  private async createWindowsInitiatedChallengeSession(
    windowsContext: AuthenticatedDeviceContext,
    authSessionId: string,
    challenge: AuthChallengeWire,
    challengeHash: string,
    now: Date,
    challengeExpiresAt: Date,
  ): Promise<{ androidDeviceId: string; expiresAtUtc: string; windowsInitiated: boolean }> {
    if (challenge.laptopDeviceId !== windowsContext.device.deviceId) {
      throw badRequest('CHALLENGE_DEVICE_MISMATCH', 'Challenge laptopDeviceId does not match the issuing Windows device.');
    }

    const androidDevice = await this.prisma.device.findUnique({
      where: { deviceId: challenge.smartphoneDeviceId },
    });
    if (!androidDevice || androidDevice.deviceType !== 'ANDROID') {
      throw notFound('ANDROID_DEVICE_NOT_FOUND', 'Target Android smartphone was not found.');
    }
    if (androidDevice.ownerId !== windowsContext.owner.id) {
      throw forbidden('CROSS_OWNER_DENIED', 'Target Android smartphone does not belong to this owner.');
    }
    if (androidDevice.revokedAt || !androidDevice.isEnabled) {
      throw forbidden('TARGET_DEVICE_UNAVAILABLE', 'Target Android smartphone is disabled or revoked.');
    }

    const link = await this.prisma.deviceLink.findUnique({
      where: {
        windowsDeviceId_androidDeviceId: {
          windowsDeviceId: windowsContext.device.id,
          androidDeviceId: androidDevice.id,
        },
      },
    });
    if (!link || !link.isActive || link.revokedAt) {
      throw forbidden(
        'DEVICES_NOT_PAIRED',
        'Windows computer is not actively paired with the target Android smartphone.',
      );
    }

    if (
      link.windowsPublicKeyFp !== windowsContext.device.publicKeyFingerprint ||
      link.androidPublicKeyFp !== androidDevice.publicKeyFingerprint
    ) {
      throw forbidden(
        'PINNED_KEY_MISMATCH',
        'Device public key fingerprint no longer matches the approved pairing link.',
      );
    }

    const maxSessionExpiry = new Date(now.getTime() + this.config.AUTH_SESSION_TTL_SECONDS * 1000);
    const effectiveExpiresAt = new Date(Math.min(challengeExpiresAt.getTime(), maxSessionExpiry.getTime()));

    await this.prisma.$transaction(async (tx) => {
      const existingChallenge = await tx.authSession.findUnique({
        where: { challengeId: challenge.challengeId },
      });
      if (existingChallenge) {
        throw conflict('DUPLICATE_CHALLENGE_ID', 'Challenge ID has already been used.');
      }

      const conflicting = await tx.authSession.findFirst({
        where: {
          windowsDeviceId: windowsContext.device.id,
          androidDeviceId: androidDevice.id,
          status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
          expiresAt: { gt: now },
        },
      });
      if (conflicting) {
        throw conflict(
          'CONFLICTING_AUTH_SESSION',
          'Another active authentication request is already in progress for this device pair.',
        );
      }

      await tx.authSession.create({
        data: {
          authSessionId,
          ownerId: windowsContext.owner.id,
          deviceLinkId: link.id,
          windowsDeviceId: windowsContext.device.id,
          androidDeviceId: androidDevice.id,
          protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
          purpose: challenge.purpose,
          status: 'CHALLENGE_FORWARDED',
          challengeId: challenge.challengeId,
          challengeHash,
          expiresAt: effectiveExpiresAt,
        },
      });
    });

    await this.activity.record({
      ownerId: windowsContext.owner.id,
      deviceId: windowsContext.device.deviceId,
      category: 'AUTH',
      outcome: 'INFO',
      eventName: 'Windows-Initiated Challenge Forwarded',
      description: `Windows '${windowsContext.device.displayName}' initiated ${challenge.purpose} session ${authSessionId} (challenge ${challenge.challengeId}) to Android '${androidDevice.displayName}'.`,
    });

    return {
      androidDeviceId: androidDevice.deviceId,
      expiresAtUtc: effectiveExpiresAt.toISOString(),
      windowsInitiated: true,
    };
  }

  /**
   * Step 3: Paired Android device submits its signed response for relay back to Windows.
   * Atomically consumes the CHALLENGE_FORWARDED -> RESPONSE_FORWARDED transition in PostgreSQL
   * so duplicate or concurrent replay submissions are strictly rejected.
   */
  async recordAndForwardResponse(
    androidContext: AuthenticatedDeviceContext,
    authSessionId: string,
    response: AuthResponseWire,
  ): Promise<{ windowsDeviceId: string }> {
    if (androidContext.device.deviceType !== 'ANDROID') {
      throw forbidden('ANDROID_DEVICE_REQUIRED', 'Only the paired Android smartphone may submit signed responses.');
    }

    const session = await this.prisma.authSession.findUnique({
      where: { authSessionId },
      include: { windowsDevice: true, androidDevice: true },
    });

    if (!session) {
      throw notFound('AUTH_SESSION_NOT_FOUND', 'Authentication session not found.');
    }
    if (session.androidDeviceId !== androidContext.device.id || session.ownerId !== androidContext.owner.id) {
      throw forbidden('UNAUTHORIZED_SESSION_PARTICIPANT', 'This Android device is not authorized for this session.');
    }

    if (response.smartphoneDeviceId !== androidContext.device.deviceId) {
      throw badRequest('RESPONSE_DEVICE_MISMATCH', 'Response smartphoneDeviceId does not match the authenticated Android device.');
    }

    if (!session.challengeId || response.challengeId !== session.challengeId) {
      throw badRequest('CHALLENGE_ID_MISMATCH', 'Response challengeId does not match the active challenge.');
    }

    const sigBytes = Buffer.from(response.signatureBase64, 'base64');
    if (sigBytes.length === 0 || sigBytes.length > PROTOCOL_CONSTANTS.MAX_SIGNATURE_BYTES) {
      throw badRequest('INVALID_SIGNATURE_SIZE', 'Signature byte length is invalid for ECDSA P-256 DER.');
    }

    const now = new Date();
    const atomicConsume = await this.prisma.$transaction(async (tx) => {
      return tx.authSession.updateMany({
        where: {
          id: session.id,
          status: 'CHALLENGE_FORWARDED',
          challengeId: response.challengeId,
          responseReceivedAt: null,
          expiresAt: { gt: now },
        },
        data: {
          status: 'RESPONSE_FORWARDED',
          responseReceivedAt: now,
        },
      });
    });

    if (atomicConsume.count !== 1) {
      const latest = await this.prisma.authSession.findUnique({ where: { id: session.id } });
      if (!latest || latest.expiresAt <= now || latest.status === 'EXPIRED') {
        await this.markExpiredIfActive(session.id);
        throw gone('AUTH_SESSION_EXPIRED', 'Authentication challenge expired before response was accepted.');
      }
      if (latest.status === 'CANCELLED') {
        throw gone('AUTH_SESSION_CANCELLED', 'Authentication session was cancelled.');
      }

      await this.activity.record({
        ownerId: session.ownerId,
        deviceId: androidContext.device.deviceId,
        category: 'SECURITY',
        outcome: 'FAILURE',
        eventName: 'Duplicate/Replay Response Rejected',
        description: `Rejected duplicate or concurrent replay response for session ${authSessionId} (challenge ${response.challengeId}).`,
      });
      throw conflict('REPLAY_RESPONSE_REJECTED', 'A response has already been processed for this single-use challenge.');
    }

    await this.activity.record({
      ownerId: session.ownerId,
      deviceId: androidContext.device.deviceId,
      category: 'AUTH',
      outcome: 'INFO',
      eventName: 'Signed Response Forwarded',
      description: `Forwarded signed response for challenge ${response.challengeId} to Windows '${session.windowsDevice.displayName}' for independent cryptographic verification.`,
    });

    return { windowsDeviceId: session.windowsDevice.deviceId };
  }

  /**
   * Step 4: Paired Windows computer reports the outcome of its independent cryptographic verification.
   * The server NEVER fabricates a verified result on behalf of Windows or Android.
   */
  async recordVerificationResult(
    windowsContext: AuthenticatedDeviceContext,
    authSessionId: string,
    verified: boolean,
    status: string,
    message: string,
  ): Promise<{ androidDeviceId: string; finalStatus: AuthSessionStatus }> {
    if (windowsContext.device.deviceType !== 'WINDOWS') {
      throw forbidden('WINDOWS_DEVICE_REQUIRED', 'Only the paired Windows computer may report verification outcomes.');
    }

    const session = await this.prisma.authSession.findUnique({
      where: { authSessionId },
      include: { androidDevice: true },
    });

    if (!session) {
      throw notFound('AUTH_SESSION_NOT_FOUND', 'Authentication session not found.');
    }
    if (session.windowsDeviceId !== windowsContext.device.id || session.ownerId !== windowsContext.owner.id) {
      throw forbidden('UNAUTHORIZED_SESSION_PARTICIPANT', 'Not authorized to finalize this authentication session.');
    }

    const now = new Date();
    const finalStatus: AuthSessionStatus = verified ? 'VERIFIED' : 'REJECTED';

    // A session can ONLY be finalized as VERIFIED after an AUTH_RESPONSE has actually been received
    // and forwarded; REJECTED may occur earlier (e.g., Windows rejecting an untrusted/disabled device).
    const allowedPriorStatuses: AuthSessionStatus[] = verified
      ? ['RESPONSE_FORWARDED']
      : ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'];

    const updated = await this.prisma.authSession.updateMany({
      where: {
        id: session.id,
        status: { in: allowedPriorStatuses },
      },
      data: {
        status: finalStatus,
        verificationOutcome: status.slice(0, 64),
        verificationMessage: message.slice(0, 512),
        completedAt: now,
      },
    });

    if (updated.count !== 1) {
      if (verified && (session.status === 'REQUESTED' || session.status === 'CHALLENGE_FORWARDED')) {
        throw conflict(
          'AUTH_RESPONSE_REQUIRED_BEFORE_VERIFY',
          'Cannot mark authentication session VERIFIED before a signed AUTH_RESPONSE has been forwarded.',
        );
      }
      throw conflict('AUTH_SESSION_ALREADY_FINALIZED', 'Authentication session has already been finalized.');
    }

    await this.activity.record({
      ownerId: session.ownerId,
      deviceId: windowsContext.device.deviceId,
      category: 'AUTH',
      outcome: verified ? 'SUCCESS' : 'FAILURE',
      eventName: verified ? 'Authorization Verified by Windows' : 'Authorization Rejected by Windows',
      description: `Session ${authSessionId} finalized as ${finalStatus} (${status}): ${message}`,
    });

    return {
      androidDeviceId: session.androidDevice.deviceId,
      finalStatus,
    };
  }

  async cancelAuthSession(
    actorContext: AuthenticatedDeviceContext,
    authSessionId: string,
    reason?: string,
  ): Promise<{ peerDeviceId: string }> {
    const session = await this.prisma.authSession.findUnique({
      where: { authSessionId },
      include: { windowsDevice: true, androidDevice: true },
    });

    if (!session) {
      throw notFound('AUTH_SESSION_NOT_FOUND', 'Authentication session not found.');
    }

    const isWindows = session.windowsDeviceId === actorContext.device.id;
    const isAndroid = session.androidDeviceId === actorContext.device.id;
    if ((!isWindows && !isAndroid) || session.ownerId !== actorContext.owner.id) {
      throw forbidden('UNAUTHORIZED_SESSION_PARTICIPANT', 'Not authorized to cancel this authentication session.');
    }

    const now = new Date();
    const updated = await this.prisma.authSession.updateMany({
      where: {
        id: session.id,
        status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
      },
      data: {
        status: 'CANCELLED',
        verificationOutcome: 'CANCELLED',
        verificationMessage: (reason ?? 'Cancelled by participant').slice(0, 512),
        completedAt: now,
      },
    });

    if (updated.count !== 1) {
      throw conflict('AUTH_SESSION_ALREADY_FINALIZED', 'Authentication session is already completed or expired.');
    }

    await this.activity.record({
      ownerId: session.ownerId,
      deviceId: actorContext.device.deviceId,
      category: 'AUTH',
      outcome: 'WARNING',
      eventName: 'Authentication Session Cancelled',
      description: `Session ${authSessionId} cancelled by '${actorContext.device.displayName}': ${reason ?? 'User cancelled'}`,
    });

    return {
      peerDeviceId: isWindows ? session.androidDevice.deviceId : session.windowsDevice.deviceId,
    };
  }

  async getAuthSessionStatus(
    actorContext: AuthenticatedDeviceContext,
    authSessionId: string,
  ): Promise<AuthSessionStatusDto> {
    const session = await this.prisma.authSession.findUnique({
      where: { authSessionId },
      include: { windowsDevice: true, androidDevice: true },
    });

    if (!session) {
      throw notFound('AUTH_SESSION_NOT_FOUND', 'Authentication session not found.');
    }
    if (session.ownerId !== actorContext.owner.id) {
      throw forbidden('OWNERSHIP_MISMATCH', 'You do not have permission to inspect this authentication session.');
    }

    let currentStatus = session.status;
    if (
      session.expiresAt <= new Date() &&
      (currentStatus === 'REQUESTED' ||
        currentStatus === 'CHALLENGE_FORWARDED' ||
        currentStatus === 'RESPONSE_FORWARDED')
    ) {
      await this.markExpiredIfActive(session.id);
      currentStatus = 'EXPIRED';
    }

    return {
      authSessionId: session.authSessionId,
      windowsDeviceId: session.windowsDevice.deviceId,
      androidDeviceId: session.androidDevice.deviceId,
      protocolVersion: session.protocolVersion,
      purpose: session.purpose,
      status: currentStatus,
      challengeId: session.challengeId,
      verificationOutcome: session.verificationOutcome,
      verificationMessage: session.verificationMessage,
      expiresAtUtc: session.expiresAt.toISOString(),
      completedAtUtc: session.completedAt?.toISOString() ?? null,
      createdAtUtc: session.createdAt.toISOString(),
    };
  }

  async expireStaleAuthSessions(): Promise<
    Array<{ authSessionId: string; windowsDeviceId: string; androidDeviceId: string }>
  > {
    const now = new Date();
    const stale = await this.prisma.authSession.findMany({
      where: {
        status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
        expiresAt: { lte: now },
      },
      include: {
        windowsDevice: { select: { deviceId: true } },
        androidDevice: { select: { deviceId: true } },
      },
      take: 100,
    });

    const expired: Array<{ authSessionId: string; windowsDeviceId: string; androidDeviceId: string }> =
      [];

    for (const s of stale) {
      const updated = await this.prisma.authSession.updateMany({
        where: {
          id: s.id,
          status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
        },
        data: {
          status: 'EXPIRED',
          verificationOutcome: 'EXPIRED',
          verificationMessage: 'Authentication session expired before completion.',
          completedAt: now,
        },
      });
      if (updated.count === 1) {
        expired.push({
          authSessionId: s.authSessionId,
          windowsDeviceId: s.windowsDevice.deviceId,
          androidDeviceId: s.androidDevice.deviceId,
        });
      }
    }

    return expired;
  }

  private async markExpiredIfActive(id: string): Promise<void> {
    await this.prisma.authSession.updateMany({
      where: {
        id,
        status: { in: ['REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED'] },
      },
      data: {
        status: 'EXPIRED',
        verificationOutcome: 'EXPIRED',
        verificationMessage: 'Authentication session expired.',
        completedAt: new Date(),
      },
    });
  }
}
