import { z } from 'zod';
import { PROTOCOL_CONSTANTS } from '../models/protocol.js';

const safeIdSchema = z
  .string()
  .trim()
  .min(3)
  .max(128)
  .regex(/^[a-zA-Z0-9._:-]+$/, 'Identifier contains invalid characters.');

const displayNameSchema = z.string().trim().min(1).max(128);
const isoDateSchema = z.iso.datetime({ offset: true });
const base64Schema = z
  .string()
  .trim()
  .min(16)
  .max(512)
  .regex(/^[A-Za-z0-9+/=]+$/, 'Must be valid Base64.');

export const authPurposeSchema = z.enum([
  'WORKSTATION_UNLOCK',
  'SESSION_VERIFICATION',
  'DEVICE_PAIRING_CONFIRMATION',
  'DEVELOPMENT_SIMULATION',
]);

export const windowsSessionStateSchema = z.enum([
  'LOCKED',
  'UNLOCKED',
  'DISCONNECTED',
  'UNKNOWN',
]);

export const registerDeviceSchema = z.object({
  ownerKey: safeIdSchema,
  ownerDisplayName: displayNameSchema.optional(),
  deviceId: safeIdSchema,
  displayName: displayNameSchema,
  deviceType: z.enum(['ANDROID', 'WINDOWS']),
  publicKeySpkiBase64: base64Schema,
  timestampUtc: isoDateSchema,
  nonceBase64: base64Schema,
  proofOfPossessionSignatureBase64: base64Schema,
});

export const sessionChallengeSchema = z.object({
  deviceId: safeIdSchema,
});

export const sessionVerifySchema = z.object({
  deviceId: safeIdSchema,
  nonceId: safeIdSchema,
  signatureBase64: base64Schema,
});

export const updateDeviceSchema = z
  .object({
    displayName: displayNameSchema.optional(),
    isEnabled: z.boolean().optional(),
  })
  .refine((v) => v.displayName !== undefined || v.isEnabled !== undefined, {
    message: 'At least one field (displayName or isEnabled) must be provided.',
  });

export const revokeDeviceSchema = z.object({
  reason: z.string().trim().min(1).max(256).optional(),
});

export const createEnrollmentTokenSchema = z.object({
  allowedDeviceType: z.enum(['ANDROID', 'WINDOWS']).optional(),
  expiresInSeconds: z.number().int().min(60).max(900).optional(),
});

export const createPairingSessionSchema = z.object({
  expiresInSeconds: z.number().int().min(30).max(600).optional(),
});

export const claimPairingSessionSchema = z.object({
  pairingSecret: z.string().trim().min(16).max(256),
  proofOfPossessionSignatureBase64: base64Schema,
});

export const confirmPairingSessionSchema = z.object({
  androidDeviceId: safeIdSchema,
  androidPublicKeyFingerprint: z.string().trim().min(32).max(128),
  approvalSignatureBase64: base64Schema,
});

export const authChallengeWireSchema = z.object({
  protocolVersion: z.literal(PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION),
  challengeId: safeIdSchema,
  nonceBase64: base64Schema,
  laptopDeviceId: safeIdSchema,
  smartphoneDeviceId: safeIdSchema,
  purpose: authPurposeSchema,
  issuedAtUtc: isoDateSchema,
  expiresAtUtc: isoDateSchema,
});

export const authResponseWireSchema = z.object({
  protocolVersion: z.literal(PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION),
  challengeId: safeIdSchema,
  smartphoneDeviceId: safeIdSchema,
  signatureAlgorithm: z.literal(PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM),
  signatureBase64: base64Schema,
  respondedAtUtc: isoDateSchema.optional(),
});

// WebSocket Message Schemas
const wsBaseSchema = z.object({
  protocolVersion: z.literal(PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION),
  correlationId: safeIdSchema,
  timestampUtc: isoDateSchema.optional(),
});

export const wsIncomingMessageSchema = z.discriminatedUnion('type', [
  wsBaseSchema.extend({
    type: z.literal('DEVICE_AUTH'),
    payload: z.object({
      sessionToken: z.string().trim().min(20).max(256),
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('SESSION_REFRESH'),
    payload: z.object({
      sessionToken: z.string().trim().min(20).max(256),
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('HEARTBEAT'),
    payload: z
      .object({
        clientTimeUtc: isoDateSchema.optional(),
      })
      .default({}),
  }),
  wsBaseSchema.extend({
    type: z.literal('WINDOWS_SESSION_STATE'),
    payload: z.object({
      sessionState: windowsSessionStateSchema,
      observedAtUtc: isoDateSchema.optional(),
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('AUTH_SESSION_REQUEST'),
    payload: z.object({
      targetWindowsDeviceId: safeIdSchema,
      purpose: authPurposeSchema,
      isSimulated: z.boolean().optional(),
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('AUTH_CHALLENGE'),
    payload: z.object({
      authSessionId: safeIdSchema,
      challenge: authChallengeWireSchema,
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('AUTH_RESPONSE'),
    payload: z.object({
      authSessionId: safeIdSchema,
      response: authResponseWireSchema,
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('AUTH_VERIFICATION_RESULT'),
    payload: z.object({
      authSessionId: safeIdSchema,
      verified: z.boolean(),
      status: z.string().trim().min(1).max(64),
      message: z.string().trim().min(1).max(512),
    }),
  }),
  wsBaseSchema.extend({
    type: z.literal('AUTH_CANCEL'),
    payload: z.object({
      authSessionId: safeIdSchema,
      reason: z.string().trim().min(1).max(256).optional(),
    }),
  }),
]);

export type WsIncomingMessage = z.infer<typeof wsIncomingMessageSchema>;
