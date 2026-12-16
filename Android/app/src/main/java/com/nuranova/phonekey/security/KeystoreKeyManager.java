package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;

/**
 * Phase 02 contract for Android Keystore hardware-backed asymmetric key lifecycle management.
 *
 * <p>Implementations in Phase 02 will generate non-exportable EC or RSA private keys inside the
 * Android Keystore (TEE / StrongBox), bind private-key signing operations to Class 3 strong
 * biometric authentication, and export X.509 SubjectPublicKeyInfo public keys for pairing with
 * the Lenovo V14 Windows 11 companion service.
 *
 * <p>No placeholder key generation is implemented in Phase 01.
 */
public interface KeystoreKeyManager {

    /**
     * Checks whether a hardware signing key exists under the specified alias.
     */
    boolean hasSigningKey(@NonNull String keyAlias);

    /**
     * Generates a new biometric-bound asymmetric key pair inside Android Keystore.
     */
    void generateBiometricBoundKeyPair(@NonNull KeyPairSpec spec) throws KeystoreOperationException;

    /**
     * Returns the X.509-encoded public key bytes suitable for registration with the Windows host.
     */
    @NonNull
    byte[] getEncodedPublicKey(@NonNull String keyAlias) throws KeystoreOperationException;

    /**
     * Permanently deletes the key pair associated with the given alias.
     */
    void deleteKey(@NonNull String keyAlias) throws KeystoreOperationException;

    /**
     * Reports whether the stored key is backed by a dedicated StrongBox hardware security module.
     */
    boolean isStrongBoxBacked(@NonNull String keyAlias);
}
