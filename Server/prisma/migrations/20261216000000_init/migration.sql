-- CreateEnum
CREATE TYPE "DeviceType" AS ENUM ('ANDROID', 'WINDOWS');

-- CreateEnum
CREATE TYPE "PairingStatus" AS ENUM ('PENDING', 'APPROVED', 'CONSUMED', 'CANCELLED', 'EXPIRED', 'LOCKED');

-- CreateEnum
CREATE TYPE "AuthPurpose" AS ENUM ('WORKSTATION_UNLOCK', 'SESSION_VERIFICATION', 'DEVICE_PAIRING_CONFIRMATION', 'DEVELOPMENT_SIMULATION');

-- CreateEnum
CREATE TYPE "AuthSessionStatus" AS ENUM ('REQUESTED', 'CHALLENGE_FORWARDED', 'RESPONSE_FORWARDED', 'VERIFIED', 'REJECTED', 'CANCELLED', 'EXPIRED');

-- CreateEnum
CREATE TYPE "SecurityEventCategory" AS ENUM ('SYSTEM', 'DEVICE', 'PAIRING', 'AUTH', 'WEBSOCKET', 'SECURITY');

-- CreateEnum
CREATE TYPE "SecurityEventOutcome" AS ENUM ('INFO', 'SUCCESS', 'WARNING', 'FAILURE');

-- CreateTable
CREATE TABLE "Owner" (
    "id" TEXT NOT NULL,
    "ownerKey" VARCHAR(128) NOT NULL,
    "displayName" VARCHAR(128) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Owner_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Device" (
    "id" TEXT NOT NULL,
    "deviceId" VARCHAR(128) NOT NULL,
    "ownerId" TEXT NOT NULL,
    "displayName" VARCHAR(128) NOT NULL,
    "deviceType" "DeviceType" NOT NULL,
    "publicKeyAlgorithm" VARCHAR(32) NOT NULL DEFAULT 'EC-P256',
    "publicKeyFormat" VARCHAR(32) NOT NULL DEFAULT 'X.509-SPKI-DER',
    "publicKeySpkiBase64" VARCHAR(512) NOT NULL,
    "publicKeyFingerprint" VARCHAR(128) NOT NULL,
    "isEnabled" BOOLEAN NOT NULL DEFAULT true,
    "revokedAt" TIMESTAMP(3),
    "revocationReason" VARCHAR(256),
    "lastSeenAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Device_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DeviceLink" (
    "id" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "windowsDeviceId" TEXT NOT NULL,
    "androidDeviceId" TEXT NOT NULL,
    "windowsPublicKeyFp" VARCHAR(128) NOT NULL,
    "androidPublicKeyFp" VARCHAR(128) NOT NULL,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "pairedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "DeviceLink_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PairingSession" (
    "id" TEXT NOT NULL,
    "pairingId" VARCHAR(128) NOT NULL,
    "ownerId" TEXT NOT NULL,
    "windowsDeviceId" TEXT NOT NULL,
    "secretHash" VARCHAR(128) NOT NULL,
    "status" "PairingStatus" NOT NULL DEFAULT 'PENDING',
    "failedAttempts" INTEGER NOT NULL DEFAULT 0,
    "pendingAndroidDeviceId" VARCHAR(128),
    "pendingAndroidPubKeySpki" VARCHAR(512),
    "pendingAndroidPubKeyFp" VARCHAR(128),
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PairingSession_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DeviceSession" (
    "id" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "tokenHash" VARCHAR(128) NOT NULL,
    "refreshFamilyId" VARCHAR(64) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "revokedAt" TIMESTAMP(3),
    "lastUsedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DeviceSession_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SessionAuthChallenge" (
    "id" TEXT NOT NULL,
    "nonceId" VARCHAR(128) NOT NULL,
    "deviceId" TEXT NOT NULL,
    "nonceBase64" VARCHAR(128) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SessionAuthChallenge_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuthSession" (
    "id" TEXT NOT NULL,
    "authSessionId" VARCHAR(128) NOT NULL,
    "ownerId" TEXT NOT NULL,
    "deviceLinkId" TEXT NOT NULL,
    "windowsDeviceId" TEXT NOT NULL,
    "androidDeviceId" TEXT NOT NULL,
    "protocolVersion" INTEGER NOT NULL DEFAULT 1,
    "purpose" "AuthPurpose" NOT NULL,
    "status" "AuthSessionStatus" NOT NULL DEFAULT 'REQUESTED',
    "challengeId" VARCHAR(128),
    "challengeHash" VARCHAR(128),
    "responseReceivedAt" TIMESTAMP(3),
    "verificationOutcome" VARCHAR(64),
    "verificationMessage" VARCHAR(512),
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "completedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AuthSession_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityEvent" (
    "id" TEXT NOT NULL,
    "ownerId" VARCHAR(64),
    "deviceId" VARCHAR(128),
    "category" "SecurityEventCategory" NOT NULL,
    "outcome" "SecurityEventOutcome" NOT NULL,
    "eventName" VARCHAR(128) NOT NULL,
    "description" VARCHAR(512) NOT NULL,
    "metadataJson" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Owner_ownerKey_key" ON "Owner"("ownerKey");
CREATE INDEX "Owner_ownerKey_idx" ON "Owner"("ownerKey");

CREATE UNIQUE INDEX "Device_deviceId_key" ON "Device"("deviceId");
CREATE UNIQUE INDEX "Device_ownerId_publicKeyFingerprint_key" ON "Device"("ownerId", "publicKeyFingerprint");
CREATE INDEX "Device_ownerId_deviceType_idx" ON "Device"("ownerId", "deviceType");
CREATE INDEX "Device_ownerId_revokedAt_idx" ON "Device"("ownerId", "revokedAt");

CREATE UNIQUE INDEX "DeviceLink_windowsDeviceId_androidDeviceId_key" ON "DeviceLink"("windowsDeviceId", "androidDeviceId");
CREATE INDEX "DeviceLink_ownerId_isActive_idx" ON "DeviceLink"("ownerId", "isActive");

CREATE UNIQUE INDEX "PairingSession_pairingId_key" ON "PairingSession"("pairingId");
CREATE INDEX "PairingSession_windowsDeviceId_status_idx" ON "PairingSession"("windowsDeviceId", "status");
CREATE INDEX "PairingSession_expiresAt_idx" ON "PairingSession"("expiresAt");

CREATE UNIQUE INDEX "DeviceSession_tokenHash_key" ON "DeviceSession"("tokenHash");
CREATE INDEX "DeviceSession_deviceId_revokedAt_idx" ON "DeviceSession"("deviceId", "revokedAt");
CREATE INDEX "DeviceSession_expiresAt_idx" ON "DeviceSession"("expiresAt");

CREATE UNIQUE INDEX "SessionAuthChallenge_nonceId_key" ON "SessionAuthChallenge"("nonceId");
CREATE INDEX "SessionAuthChallenge_deviceId_expiresAt_idx" ON "SessionAuthChallenge"("deviceId", "expiresAt");
CREATE INDEX "SessionAuthChallenge_expiresAt_idx" ON "SessionAuthChallenge"("expiresAt");

CREATE UNIQUE INDEX "AuthSession_authSessionId_key" ON "AuthSession"("authSessionId");
CREATE UNIQUE INDEX "AuthSession_challengeId_key" ON "AuthSession"("challengeId");
CREATE INDEX "AuthSession_windowsDeviceId_status_idx" ON "AuthSession"("windowsDeviceId", "status");
CREATE INDEX "AuthSession_androidDeviceId_status_idx" ON "AuthSession"("androidDeviceId", "status");
CREATE INDEX "AuthSession_expiresAt_idx" ON "AuthSession"("expiresAt");

CREATE INDEX "SecurityEvent_ownerId_createdAt_idx" ON "SecurityEvent"("ownerId", "createdAt");
CREATE INDEX "SecurityEvent_createdAt_idx" ON "SecurityEvent"("createdAt");

-- AddForeignKey
ALTER TABLE "Device" ADD CONSTRAINT "Device_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "DeviceLink" ADD CONSTRAINT "DeviceLink_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "DeviceLink" ADD CONSTRAINT "DeviceLink_windowsDeviceId_fkey" FOREIGN KEY ("windowsDeviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "DeviceLink" ADD CONSTRAINT "DeviceLink_androidDeviceId_fkey" FOREIGN KEY ("androidDeviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "PairingSession" ADD CONSTRAINT "PairingSession_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "PairingSession" ADD CONSTRAINT "PairingSession_windowsDeviceId_fkey" FOREIGN KEY ("windowsDeviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "DeviceSession" ADD CONSTRAINT "DeviceSession_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "SessionAuthChallenge" ADD CONSTRAINT "SessionAuthChallenge_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "AuthSession" ADD CONSTRAINT "AuthSession_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AuthSession" ADD CONSTRAINT "AuthSession_deviceLinkId_fkey" FOREIGN KEY ("deviceLinkId") REFERENCES "DeviceLink"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AuthSession" ADD CONSTRAINT "AuthSession_windowsDeviceId_fkey" FOREIGN KEY ("windowsDeviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AuthSession" ADD CONSTRAINT "AuthSession_androidDeviceId_fkey" FOREIGN KEY ("androidDeviceId") REFERENCES "Device"("id") ON DELETE CASCADE ON UPDATE CASCADE;
