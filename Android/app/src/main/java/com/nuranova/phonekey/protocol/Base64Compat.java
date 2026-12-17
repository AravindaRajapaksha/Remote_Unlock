package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * Pure-Java RFC 4648 Base64 codec (no-wrap standard alphabet) that runs identically on
 * Android API 23+ AND local JVM JUnit tests without depending on stubbed android.util.Base64
 * or API 26+ java.util.Base64.
 */
public final class Base64Compat {

    private static final char[] ENCODE_TABLE =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    private static final int[] DECODE_TABLE = new int[128];

    static {
        Arrays.fill(DECODE_TABLE, -1);
        for (int i = 0; i < ENCODE_TABLE.length; i++) {
            DECODE_TABLE[ENCODE_TABLE[i]] = i;
        }
    }

    private Base64Compat() {}

    @NonNull
    public static String encode(@NonNull byte[] input) {
        if (input.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(((input.length + 2) / 3) * 4);
        int i = 0;
        while (i < input.length) {
            int b0 = input[i++] & 0xFF;
            int b1 = i < input.length ? (input[i++] & 0xFF) : -1;
            int b2 = i < input.length ? (input[i++] & 0xFF) : -1;

            sb.append(ENCODE_TABLE[b0 >>> 2]);
            if (b1 < 0) {
                sb.append(ENCODE_TABLE[(b0 & 0x03) << 4]);
                sb.append("==");
            } else if (b2 < 0) {
                sb.append(ENCODE_TABLE[((b0 & 0x03) << 4) | (b1 >>> 4)]);
                sb.append(ENCODE_TABLE[(b1 & 0x0F) << 2]);
                sb.append('=');
            } else {
                sb.append(ENCODE_TABLE[((b0 & 0x03) << 4) | (b1 >>> 4)]);
                sb.append(ENCODE_TABLE[((b1 & 0x0F) << 2) | (b2 >>> 6)]);
                sb.append(ENCODE_TABLE[b2 & 0x3F]);
            }
        }
        return sb.toString();
    }

    @NonNull
    public static byte[] decode(@NonNull String base64) {
        String cleaned = base64.trim();
        if (cleaned.isEmpty()) {
            return new byte[0];
        }
        if (cleaned.length() % 4 != 0) {
            throw new IllegalArgumentException("Invalid Base64 length.");
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream((cleaned.length() / 4) * 3);
        int len = cleaned.length();
        for (int i = 0; i < len; i += 4) {
            char c0 = cleaned.charAt(i);
            char c1 = cleaned.charAt(i + 1);
            char c2 = cleaned.charAt(i + 2);
            char c3 = cleaned.charAt(i + 3);

            int v0 = decodeChar(c0);
            int v1 = decodeChar(c1);
            if (v0 < 0 || v1 < 0) {
                throw new IllegalArgumentException("Invalid Base64 character.");
            }

            if (c2 == '=' && c3 == '=') {
                if (i + 4 != len) {
                    throw new IllegalArgumentException("Unexpected Base64 padding.");
                }
                out.write((v0 << 2) | (v1 >>> 4));
            } else if (c3 == '=') {
                if (i + 4 != len) {
                    throw new IllegalArgumentException("Unexpected Base64 padding.");
                }
                int v2 = decodeChar(c2);
                if (v2 < 0) {
                    throw new IllegalArgumentException("Invalid Base64 character.");
                }
                out.write((v0 << 2) | (v1 >>> 4));
                out.write(((v1 & 0x0F) << 4) | (v2 >>> 2));
            } else {
                int v2 = decodeChar(c2);
                int v3 = decodeChar(c3);
                if (v2 < 0 || v3 < 0) {
                    throw new IllegalArgumentException("Invalid Base64 character.");
                }
                out.write((v0 << 2) | (v1 >>> 4));
                out.write(((v1 & 0x0F) << 4) | (v2 >>> 2));
                out.write(((v2 & 0x03) << 6) | v3);
            }
        }
        return out.toByteArray();
    }

    private static int decodeChar(char c) {
        return c < 128 ? DECODE_TABLE[c] : -1;
    }
}
