package com.nuranova.phonekey.ui;

import org.junit.Test;

import java.nio.ByteBuffer;

import static org.junit.Assert.assertArrayEquals;

/**
 * Verifies Camera2 padded rowStride luminance extraction for ZXing QR decoding.
 */
public class QrScannerLuminanceTest {

    @Test
    public void extractTightLuminance_stripsRowStridePaddingCleanly() {
        // 4x3 image with rowStride=8 (4 padding bytes per row)
        byte[] padded = new byte[]{
                1, 2, 3, 4, 99, 99, 99, 99,
                5, 6, 7, 8, 99, 99, 99, 99,
                9, 10, 11, 12, 99, 99, 99, 99
        };
        byte[] tight = QrScannerActivity.extractTightLuminance(
                ByteBuffer.wrap(padded), 4, 3, 8, 1
        );
        assertArrayEquals(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, tight);
    }

    @Test
    public void extractTightLuminance_handlesLastRowWithoutTrailingPadding() {
        // Camera2 commonly omits padding bytes after the final row (size = rowStride * (h - 1) + width)
        byte[] paddedShortLast = new byte[]{
                10, 20, 30, 88, 88,
                40, 50, 60
        };
        byte[] tight = QrScannerActivity.extractTightLuminance(
                ByteBuffer.wrap(paddedShortLast), 3, 2, 5, 1
        );
        assertArrayEquals(new byte[]{10, 20, 30, 40, 50, 60}, tight);
    }
}
