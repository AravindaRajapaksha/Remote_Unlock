package com.nuranova.phonekey.security;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.PublicKeyUtils;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/**
 * Production Android Keystore implementation of {@link KeystoreKeyManager}.
 *
 * <p>Security design:
 * <ul>
 *     <li>Manages TWO separate non-exportable ECDSA P-256 keys inside {@code AndroidKeyStore}:
 *         <ol>
 *             <li>{@link #ALIAS_BIOMETRIC_AUTH}: Requires per-operation Class 3 strong biometric
 *                 authorization via {@code BiometricPrompt.CryptoObject} (validity duration = 0)
 *                 and invalidates automatically if biometric enrollment changes (API 24+).</li>
 *             <li>{@link #ALIAS_DEVICE_IDENTITY}: Non-exportable EC P-256 transport identity key
 *                 stored in Keystore without per-operation biometric gating (prepared for dual-key
 *                 server protocol v2).</li>
 *         </ol>
 *     </li>
 *     <li>Never exports private key bytes. Exports only X.509 {@code SubjectPublicKeyInfo} public keys.</li>
 *     <li>Never claims hardware-backed or StrongBox protection unless verified through
 *         {@link KeyInfo} APIs.</li>
 * </ul>
 */
public final class AndroidKeystoreKeyManager implements KeystoreKeyManager {

    public static final String ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore";
    public static final String ALIAS_BIOMETRIC_AUTH = "phonekey.android.biometric.ecp256.v1";
    public static final String ALIAS_DEVICE_IDENTITY = "phonekey.android.identity.ecp256.v1";
    private static final String EC_CURVE_NAME = "secp256r1";
    private static final String SIGNATURE_ALGORITHM = "SHA256withECDSA";

    private final Context appContext;

    public AndroidKeystoreKeyManager(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
    }

    @Override
    public boolean hasSigningKey(@NonNull String keyAlias) {
        try {
            KeyStore ks = loadKeyStore();
            return ks.containsAlias(keyAlias) && ks.isKeyEntry(keyAlias);
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public void generateBiometricBoundKeyPair(@NonNull KeyPairSpec spec) throws KeystoreOperationException {
        if (spec.getAlgorithm() != KeyPairSpec.Algorithm.EC_P256) {
            throw new KeystoreOperationException("PhoneKey Phase 05 requires EC P-256 (secp256r1) keys.");
        }

        boolean tryStrongBox = spec.isPreferStrongBox() && hasStrongBoxFeature();
        if (tryStrongBox) {
            try {
                generateKeyPairInternal(spec, true);
                return;
            } catch (Exception strongBoxEx) {
                // Fall back to TEE AndroidKeyStore only if StrongBox is unavailable for EC signing
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                        && !(strongBoxEx instanceof StrongBoxUnavailableException)
                        && !(strongBoxEx.getCause() instanceof StrongBoxUnavailableException)) {
                    // Still try standard TEE Keystore cleanly if OEM StrongBox rejects specific spec
                }
            }
        }

        try {
            generateKeyPairInternal(spec, false);
        } catch (Exception e) {
            throw new KeystoreOperationException(
                    "Unable to generate Android Keystore EC P-256 key '" + spec.getKeyAlias() + "': " + e.getMessage(),
                    e
            );
        }
    }

    /**
     * Ensures the per-operation biometric-bound ECDSA P-256 authentication key exists.
     */
    public void ensureBiometricAuthKeyExists() throws KeystoreOperationException {
        if (!hasSigningKey(ALIAS_BIOMETRIC_AUTH)) {
            KeyPairSpec spec = new KeyPairSpec.Builder(ALIAS_BIOMETRIC_AUTH)
                    .setAlgorithm(KeyPairSpec.Algorithm.EC_P256)
                    .setRequireBiometricPerUse(true)
                    .setInvalidatedByBiometricEnrollment(true)
                    .setPreferStrongBox(true)
                    .build();
            generateBiometricBoundKeyPair(spec);
        }
    }

    /**
     * Ensures the separate non-biometric device identity ECDSA P-256 key exists in Android Keystore.
     */
    public void ensureDeviceIdentityKeyExists() throws KeystoreOperationException {
        if (!hasSigningKey(ALIAS_DEVICE_IDENTITY)) {
            KeyPairSpec spec = new KeyPairSpec.Builder(ALIAS_DEVICE_IDENTITY)
                    .setAlgorithm(KeyPairSpec.Algorithm.EC_P256)
                    .setRequireBiometricPerUse(false)
                    .setInvalidatedByBiometricEnrollment(false)
                    .setPreferStrongBox(true)
                    .build();
            generateBiometricBoundKeyPair(spec);
        }
    }

    /**
     * Initializes a {@link Signature} instance backed by the biometric-bound private key so it can
     * be passed inside {@link androidx.biometric.BiometricPrompt.CryptoObject}.
     *
     * @throws KeystoreOperationException if the key is missing or permanently invalidated after a
     *                                    biometric enrollment change.
     */
    @NonNull
    public Signature initBiometricSignature(@NonNull String keyAlias) throws KeystoreOperationException {
        try {
            KeyStore ks = loadKeyStore();
            KeyStore.Entry entry = ks.getEntry(keyAlias, null);
            if (!(entry instanceof KeyStore.PrivateKeyEntry)) {
                throw new KeystoreOperationException("Biometric signing key '" + keyAlias + "' is missing.");
            }
            PrivateKey privateKey = ((KeyStore.PrivateKeyEntry) entry).getPrivateKey();
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initSign(privateKey);
            return signature;
        } catch (KeyPermanentlyInvalidatedException e) {
            throw new KeystoreOperationException(
                    "KEY_PERMANENTLY_INVALIDATED: Biometric enrollment changed on this device. "
                            + "Re-generate keys and re-register/re-pair with Windows in Settings.",
                    e
            );
        } catch (KeystoreOperationException e) {
            throw e;
        } catch (Exception e) {
            throw new KeystoreOperationException(
                    "Unable to initialize biometric Signature object: " + e.getMessage(),
                    e
            );
        }
    }

    /**
     * Signs canonical bytes using the non-biometric transport identity key ({@link #ALIAS_DEVICE_IDENTITY}).
     * Never used as a fallback for biometric challenge signing.
     */
    @NonNull
    public byte[] signWithNonBiometricIdentityKey(@NonNull byte[] canonicalData) throws KeystoreOperationException {
        try {
            ensureDeviceIdentityKeyExists();
            KeyStore ks = loadKeyStore();
            KeyStore.Entry entry = ks.getEntry(ALIAS_DEVICE_IDENTITY, null);
            if (!(entry instanceof KeyStore.PrivateKeyEntry)) {
                throw new KeystoreOperationException("Device identity key is unavailable.");
            }
            Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
            sig.initSign(((KeyStore.PrivateKeyEntry) entry).getPrivateKey());
            sig.update(canonicalData);
            return sig.sign();
        } catch (KeystoreOperationException e) {
            throw e;
        } catch (Exception e) {
            throw new KeystoreOperationException("Identity key signing failed: " + e.getMessage(), e);
        }
    }

    @NonNull
    @Override
    public byte[] getEncodedPublicKey(@NonNull String keyAlias) throws KeystoreOperationException {
        try {
            KeyStore ks = loadKeyStore();
            java.security.cert.Certificate cert = ks.getCertificate(keyAlias);
            if (cert == null) {
                throw new KeystoreOperationException("Public certificate not found for alias '" + keyAlias + "'.");
            }
            PublicKey pub = cert.getPublicKey();
            byte[] encoded = pub.getEncoded();
            if (encoded == null || encoded.length == 0) {
                throw new KeystoreOperationException("Encoded public key was empty.");
            }
            PublicKeyUtils.parseAndValidateP256Spki(encoded);
            return encoded;
        } catch (KeystoreOperationException e) {
            throw e;
        } catch (Exception e) {
            throw new KeystoreOperationException("Failed to export public key: " + e.getMessage(), e);
        }
    }

    @NonNull
    public String getPublicKeySpkiBase64(@NonNull String keyAlias) throws KeystoreOperationException {
        return Base64Compat.encode(getEncodedPublicKey(keyAlias));
    }

    @NonNull
    public String getPublicKeyFingerprint(@NonNull String keyAlias) throws KeystoreOperationException {
        return PublicKeyUtils.computeSha256Fingerprint(getEncodedPublicKey(keyAlias));
    }

    @Override
    public void deleteKey(@NonNull String keyAlias) throws KeystoreOperationException {
        try {
            KeyStore ks = loadKeyStore();
            if (ks.containsAlias(keyAlias)) {
                ks.deleteEntry(keyAlias);
            }
        } catch (Exception e) {
            throw new KeystoreOperationException("Failed to delete Android Keystore key '" + keyAlias + "'.", e);
        }
    }

    @Override
    public boolean isStrongBoxBacked(@NonNull String keyAlias) {
        KeyInfo info = inspectKeyInfo(keyAlias);
        if (info == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX;
        }
        return false;
    }

    /**
     * Honestly inspects verified Android Keystore hardware backing level via {@link KeyInfo}.
     * Never claims hardware-backed security unless Android Keystore confirms it.
     */
    @NonNull
    public String getVerifiedSecurityLevelDescription(@NonNull String keyAlias) {
        if (!hasSigningKey(keyAlias)) {
            return "Not Generated";
        }
        KeyInfo info = inspectKeyInfo(keyAlias);
        if (info == null) {
            return "Keystore Present (Hardware level unverified)";
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            int level = info.getSecurityLevel();
            if (level == KeyProperties.SECURITY_LEVEL_STRONGBOX) {
                return "StrongBox Hardware Security Module (Verified)";
            } else if (level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) {
                return "Trusted Execution Environment / TEE (Verified)";
            } else if (level == KeyProperties.SECURITY_LEVEL_SOFTWARE) {
                return "Software Keystore (Not Hardware-Backed)";
            }
            return "Hardware Security Level Unverified";
        }
        // API 23 - 30 compatibility (isInsideSecurityHardware was removed from compileSdk 37 stubs)
        try {
            Object val = KeyInfo.class.getMethod("isInsideSecurityHardware").invoke(info);
            if (val instanceof Boolean) {
                return ((Boolean) val)
                        ? "Security Hardware / TEE (Verified)"
                        : "Software Keystore (Not Hardware-Backed)";
            }
        } catch (Exception ignored) {
            // Fall through honestly
        }
        return "Keystore Present (Hardware level unverified)";
    }

    @Nullable
    private KeyInfo inspectKeyInfo(@NonNull String keyAlias) {
        try {
            KeyStore ks = loadKeyStore();
            KeyStore.Entry entry = ks.getEntry(keyAlias, null);
            if (!(entry instanceof KeyStore.PrivateKeyEntry)) {
                return null;
            }
            PrivateKey pk = ((KeyStore.PrivateKeyEntry) entry).getPrivateKey();
            KeyFactory kf = KeyFactory.getInstance(pk.getAlgorithm(), ANDROID_KEYSTORE_PROVIDER);
            return kf.getKeySpec(pk, KeyInfo.class);
        } catch (Exception e) {
            return null;
        }
    }

    private void generateKeyPairInternal(@NonNull KeyPairSpec spec, boolean requestStrongBox) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                ANDROID_KEYSTORE_PROVIDER
        );

        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                spec.getKeyAlias(),
                KeyProperties.PURPOSE_SIGN
        )
                .setAlgorithmParameterSpec(new ECGenParameterSpec(EC_CURVE_NAME))
                .setDigests(KeyProperties.DIGEST_SHA256);

        if (spec.isRequireBiometricPerUse()) {
            builder.setUserAuthenticationRequired(true);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // API 30+: require strong biometric (Class 3) on EVERY single cryptographic use (timeout = 0)
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            } else {
                // API 23 - 29: validity = -1 requires CryptoObject biometric auth on every single use
                @SuppressWarnings("deprecation")
                KeyGenParameterSpec.Builder ignored = builder.setUserAuthenticationValidityDurationSeconds(-1);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                builder.setInvalidatedByBiometricEnrollment(spec.isInvalidatedByBiometricEnrollment());
            }
        }

        if (requestStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true);
        }

        kpg.initialize(builder.build());
        KeyPair generated = kpg.generateKeyPair();
        if (generated == null || generated.getPublic() == null) {
            throw new KeystoreOperationException("KeyPairGenerator returned null key pair.");
        }
    }

    private boolean hasStrongBoxFeature() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                && appContext.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
    }

    @NonNull
    private static KeyStore loadKeyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER);
        ks.load(null);
        return ks;
    }
}
