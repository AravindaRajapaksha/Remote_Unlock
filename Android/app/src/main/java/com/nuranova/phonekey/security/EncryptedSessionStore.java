package com.nuranova.phonekey.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.protocol.Base64Compat;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Stores short-lived backend session tokens encrypted at rest using an Android Keystore-backed
 * AES-256-GCM symmetric key ({@link #ALIAS_SESSION_AES}).
 *
 * <p>Plaintext session tokens are NEVER written to SharedPreferences or logs.
 */
public final class EncryptedSessionStore {

    private static final String PREFS_NAME = "phonekey_secure_session";
    private static final String KEY_IV = "session_iv_b64";
    private static final String KEY_CIPHERTEXT = "session_ct_b64";
    private static final String ALIAS_SESSION_AES = "phonekey.android.session.aes256.v1";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;

    @Nullable private final SharedPreferences prefs;
    @Nullable private DeviceSession inMemorySession;

    public EncryptedSessionStore(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** Pure-JVM in-memory constructor for unit testing only (never used in production). */
    public EncryptedSessionStore() {
        this.prefs = null;
    }

    public synchronized void save(@NonNull DeviceSession session) {
        if (prefs == null) {
            this.inMemorySession = session;
            return;
        }
        try {
            JSONObject json = new JSONObject();
            json.put("sessionId", session.getSessionId());
            json.put("sessionToken", session.getSessionToken());
            json.put("expiresAtUtcMillis", session.getExpiresAtUtcMillis());
            json.put("expiresAtUtcIso", session.getExpiresAtUtcIso());
            if (session.getServerUrl() != null) {
                json.put("serverUrl", session.getServerUrl());
            }

            byte[] plaintext = json.toString().getBytes(StandardCharsets.UTF_8);
            SecretKey aesKey = getOrCreateAesKey();
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey);
            byte[] iv = cipher.getIV();
            byte[] ciphertext = cipher.doFinal(plaintext);

            prefs.edit()
                    .putString(KEY_IV, Base64Compat.encode(iv))
                    .putString(KEY_CIPHERTEXT, Base64Compat.encode(ciphertext))
                    .apply();
        } catch (Exception e) {
            // Fail closed: do not fall back to plaintext storage
            clear();
        }
    }

    @Nullable
    public synchronized DeviceSession load() {
        if (prefs == null) {
            return inMemorySession;
        }
        String ivB64 = prefs.getString(KEY_IV, null);
        String ctB64 = prefs.getString(KEY_CIPHERTEXT, null);
        if (ivB64 == null || ctB64 == null) {
            return null;
        }

        try {
            byte[] iv = Base64Compat.decode(ivB64);
            byte[] ciphertext = Base64Compat.decode(ctB64);
            SecretKey aesKey = getOrCreateAesKey();

            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);

            JSONObject json = new JSONObject(new String(plaintext, StandardCharsets.UTF_8));
            String sessionId = json.optString("sessionId", "").trim();
            String sessionToken = json.optString("sessionToken", "").trim();
            long expiresMs = json.optLong("expiresAtUtcMillis", 0L);
            String expiresIso = json.optString("expiresAtUtcIso", "").trim();
            String serverUrl = json.has("serverUrl") ? json.optString("serverUrl", null) : null;

            if (sessionId.isEmpty() || sessionToken.isEmpty() || expiresMs <= 0L) {
                return null;
            }
            return new DeviceSession(sessionId, sessionToken, expiresMs, expiresIso, serverUrl);
        } catch (Exception e) {
            // Corrupted or key-invalidated encrypted store -> fail closed
            clear();
            return null;
        }
    }

    public synchronized void clear() {
        if (prefs == null) {
            inMemorySession = null;
            return;
        }
        prefs.edit().clear().apply();
    }

    @NonNull
    private static SecretKey getOrCreateAesKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(AndroidKeystoreKeyManager.ANDROID_KEYSTORE_PROVIDER);
        ks.load(null);
        if (ks.containsAlias(ALIAS_SESSION_AES)) {
            KeyStore.Entry entry = ks.getEntry(ALIAS_SESSION_AES, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }

        KeyGenerator keyGen = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                AndroidKeystoreKeyManager.ANDROID_KEYSTORE_PROVIDER
        );
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                ALIAS_SESSION_AES,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        keyGen.init(spec);
        return keyGen.generateKey();
    }
}
