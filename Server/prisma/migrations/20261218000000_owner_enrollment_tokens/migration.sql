-- CreateTable: OwnerEnrollmentToken (Phase 08 single-use owner-scoped device enrollment tokens)
CREATE TABLE "OwnerEnrollmentToken" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "tokenId" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "allowedDeviceType" TEXT,
    "createdByDeviceId" TEXT NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    "consumedAt" DATETIME,
    "consumedByDeviceId" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "OwnerEnrollmentToken_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "Owner" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateIndex
CREATE UNIQUE INDEX "OwnerEnrollmentToken_tokenId_key" ON "OwnerEnrollmentToken"("tokenId");

-- CreateIndex
CREATE UNIQUE INDEX "OwnerEnrollmentToken_tokenHash_key" ON "OwnerEnrollmentToken"("tokenHash");

-- CreateIndex
CREATE INDEX "OwnerEnrollmentToken_ownerId_expiresAt_idx" ON "OwnerEnrollmentToken"("ownerId", "expiresAt");

-- CreateIndex
CREATE INDEX "OwnerEnrollmentToken_expiresAt_idx" ON "OwnerEnrollmentToken"("expiresAt");
