export const PROTOCOL_CONSTANTS = {
  CURRENT_PROTOCOL_VERSION: 1,
  SUPPORTED_PUBLIC_KEY_ALGORITHM: 'EC-P256',
  SUPPORTED_PUBLIC_KEY_FORMAT: 'X.509-SPKI-DER',
  SUPPORTED_SIGNATURE_ALGORITHM: 'ECDSA-P256-SHA256-DER',
  CHALLENGE_DOMAIN_SEPARATOR: 'PHONEKEY-AUTH-CHALLENGE-V1',
  POP_REGISTER_DOMAIN: 'PHONEKEY-DEVICE-REGISTER-V1',
  POP_SESSION_LOGIN_DOMAIN: 'PHONEKEY-SESSION-LOGIN-V1',
  POP_PAIRING_CLAIM_DOMAIN: 'PHONEKEY-PAIRING-CLAIM-V1',
  POP_PAIRING_CONFIRM_DOMAIN: 'PHONEKEY-PAIRING-CONFIRM-V1',
  MIN_NONCE_BYTES: 32,
  MAX_NONCE_BYTES: 64,
  MAX_SIGNATURE_BYTES: 128,
  MAX_PAIRING_FAILED_ATTEMPTS: 5,
  MIN_CHALLENGE_LIFETIME_SECONDS: 15,
  MAX_CHALLENGE_LIFETIME_SECONDS: 120,
} as const;

export type DeviceTypeWire = 'ANDROID' | 'WINDOWS';

export type WindowsSessionStateWire = 'LOCKED' | 'UNLOCKED' | 'DISCONNECTED' | 'UNKNOWN';

export type AuthPurposeWire =
  | 'WORKSTATION_UNLOCK'
  | 'SESSION_VERIFICATION'
  | 'DEVICE_PAIRING_CONFIRMATION'
  | 'DEVELOPMENT_SIMULATION';

export interface AuthChallengeWire {
  protocolVersion: number;
  challengeId: string;
  nonceBase64: string;
  laptopDeviceId: string;
  smartphoneDeviceId: string;
  purpose: AuthPurposeWire;
  issuedAtUtc: string;
  expiresAtUtc: string;
}

export interface AuthResponseWire {
  protocolVersion: number;
  challengeId: string;
  smartphoneDeviceId: string;
  signatureAlgorithm: string;
  signatureBase64: string;
  respondedAtUtc?: string;
}

export type WsMessageType =
  | 'DEVICE_CONNECT'
  | 'DEVICE_AUTH'
  | 'DEVICE_AUTH_ACK'
  | 'SESSION_REFRESH'
  | 'SESSION_REFRESH_ACK'
  | 'HEARTBEAT'
  | 'HEARTBEAT_ACK'
  | 'DEVICE_STATUS'
  | 'WINDOWS_SESSION_STATE'
  | 'PAIRING_NOTIFICATION'
  | 'AUTH_SESSION_REQUEST'
  | 'AUTH_CHALLENGE'
  | 'AUTH_RESPONSE'
  | 'AUTH_VERIFICATION_RESULT'
  | 'AUTH_CANCEL'
  | 'AUTH_EXPIRED'
  | 'ERROR';

export interface WsEnvelope<TPayload = unknown> {
  protocolVersion: number;
  correlationId: string;
  type: WsMessageType;
  timestampUtc: string;
  payload: TPayload;
}
