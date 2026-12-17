package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.biometric.BiometricPrompt;

import com.nuranova.phonekey.protocol.PublicKeyUtils;

import java.security.Signature;
import java.util.Objects;

/**
 * Production {@link CryptoOperationProvider} backed by the per-operation biometric-bound ECDSA
 * P-256 key in {@code AndroidKeyStore}.
 *
 * <p>NEVER signs using an unprotected fallback key and NEVER signs without an explicitly unlocked
 * {@link BiometricPrompt.CryptoObject} returned from {@code BiometricPrompt.AuthenticationResult}.
 */
public final class AndroidBiometricCryptoProvider implements CryptoOperationProvider {

    private final AndroidKeystoreKeyManager keyManager;
    private final String keyAlias;

    public AndroidBiometricCryptoProvider(@NonNull AndroidKeystoreKeyManager keyManager) {
        this(keyManager, AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
    }

    public AndroidBiometricCryptoProvider(
            @NonNull AndroidKeystoreKeyManager keyManager,
            @NonNull String keyAlias
    ) {
        this.keyManager = Objects.requireNonNull(keyManager, "keyManager must not be null");
        this.keyAlias = Objects.requireNonNull(keyAlias, "keyAlias must not be null");
    }

    @Override
    public boolean isCryptoBindingEnabled() {
        return true;
    }

    @NonNull
    @Override
    public BiometricPrompt.CryptoObject prepareCryptoObject() throws KeystoreOperationException {
        keyManager.ensureBiometricAuthKeyExists();
        Signature signature = keyManager.initBiometricSignature(keyAlias);
        return new BiometricPrompt.CryptoObject(signature);
    }

    @NonNull
    @Override
    public byte[] signChallenge(
            @Nullable BiometricPrompt.CryptoObject unlockedCryptoObject,
            @NonNull byte[] canonicalBytes
    ) throws KeystoreOperationException {
        if (unlockedCryptoObject == null || unlockedCryptoObject.getSignature() == null) {
            throw new KeystoreOperationException(
                    "Refused to sign: BiometricPrompt did not return an unlocked CryptoObject Signature."
            );
        }
        if (canonicalBytes.length == 0) {
            throw new KeystoreOperationException("Canonical payload to sign cannot be empty.");
        }

        try {
            Signature signature = unlockedCryptoObject.getSignature();
            signature.update(canonicalBytes);
            byte[] derSignature = signature.sign();

            if (!PublicKeyUtils.isValidDerEcdsaSignatureStructure(derSignature)) {
                throw new KeystoreOperationException("Generated signature failed RFC 3279 ASN.1 DER structural validation.");
            }
            return derSignature;
        } catch (KeystoreOperationException e) {
            throw e;
        } catch (Exception e) {
            throw new KeystoreOperationException("Biometric cryptographic signing failed: " + e.getMessage(), e);
        }
    }
}
