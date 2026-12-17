-- CreateTable
CREATE TABLE "Owner" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "ownerKey" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE "Device" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "deviceId" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "deviceType" TEXT NOT NULL,
    "publicKeyAlgorithm" TEXT NOT NULL DEFAULT 'EC-P256',
    "publicKeyFormat" TEXT NOT NULL DEFAULT 'X.509-SPKI-DER',
    "publicKeySpkiBase64" TEXT NOT NULL,
    "publicKeyFingerprint" TEXT NOT NULL,
    "isEnabled" BOOLEAN NOT NULL DEFAULT true,
    "revokedAt" DATETIME,
    "revocationReason" TEXT,
    "lastSeenAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "Device_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "DeviceLink" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "ownerId" TEXT NOT NULL,
    "windowsDeviceId" TEXT NOT NULL,
    "androidDeviceId" TEXT NOT NULL,
    "windowsPublicKeyFp" TEXT NOT NULL,
    "androidPublicKeyFp" TEXT NOT NULL,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "pairedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" DATETIME,
    CONSTRAINT "DeviceLink_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "DeviceLink_windowsDeviceId_fkey" FOREIGN KEY ("windowsDeviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "DeviceLink_androidDeviceId_fkey" FOREIGN KEY ("androidDeviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "PairingSession" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "pairingId" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "windowsDeviceId" TEXT NOT NULL,
    "secretHash" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'PENDING',
    "failedAttempts" INTEGER NOT NULL DEFAULT 0,
    "pendingAndroidDeviceId" TEXT,
    "pendingAndroidPubKeySpki" TEXT,
    "pendingAndroidPubKeyFp" TEXT,
    "expiresAt" DATETIME NOT NULL,
    "consumedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "PairingSession_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "PairingSession_windowsDeviceId_fkey" FOREIGN KEY ("windowsDeviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "DeviceSession" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "deviceId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "refreshFamilyId" TEXT NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    "revokedAt" DATETIME,
    "lastUsedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "DeviceSession_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "SessionAuthChallenge" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "nonceId" TEXT NOT NULL,
    "deviceId" TEXT NOT NULL,
    "nonceBase64" TEXT NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    "consumedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SessionAuthChallenge_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "AuthSession" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "authSessionId" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "deviceLinkId" TEXT NOT NULL,
    "windowsDeviceId" TEXT NOT NULL,
    "androidDeviceId" TEXT NOT NULL,
    "protocolVersion" INTEGER NOT NULL DEFAULT 1,
    "purpose" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'REQUESTED',
    "challengeId" TEXT,
    "challengeHash" TEXT,
    "responseReceivedAt" DATETIME,
    "verificationOutcome" TEXT,
    "verificationMessage" TEXT,
    "expiresAt" DATETIME NOT NULL,
    "completedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "AuthSession_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "AuthSession_deviceLinkId_fkey" FOREIGN KEY ("deviceLinkId") REFERENCES "DeviceLink" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "AuthSession_windowsDeviceId_fkey" FOREIGN KEY ("windowsDeviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "AuthSession_androidDeviceId_fkey" FOREIGN KEY ("androidDeviceId") REFERENCES "Device" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateTable
CREATE TABLE "SecurityEvent" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "ownerId" TEXT,
    "deviceId" TEXT,
    "category" TEXT NOT NULL,
    "outcome" TEXT NOT NULL,
    "eventName" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "metadataJson" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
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
