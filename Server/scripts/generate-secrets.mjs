#!/usr/bin/env node
/**
 * Generates cryptographically secure random secrets for PhoneKey Server production deployment.
 * Never commit generated values to Git. Store strictly in root/service-user-only env files (chmod 600).
 */
import crypto from 'node:crypto';

const enrollmentSecret = `pks_enr_${crypto.randomBytes(32).toString('base64url')}`;
const diagnosticsToken = `pkd_diag_${crypto.randomBytes(24).toString('base64url')}`;
const suggestedOwnerKey = `owner_${crypto.randomBytes(8).toString('hex')}`;

console.log('# Generated high-entropy secrets for PhoneKey Server (.env / /etc/phonekey/phonekey.env)');
console.log('# Store securely with chmod 600 and NEVER commit to version control.\n');
console.log(`REGISTRATION_ENROLLMENT_SECRET="${enrollmentSecret}"`);
console.log(`HEALTH_DIAGNOSTICS_TOKEN="${diagnosticsToken}"`);
console.log(`\n# Suggested non-predictable ownerKey namespace label (enter identically on Windows & Android):`);
console.log(`# OWNER_KEY="${suggestedOwnerKey}"`);
