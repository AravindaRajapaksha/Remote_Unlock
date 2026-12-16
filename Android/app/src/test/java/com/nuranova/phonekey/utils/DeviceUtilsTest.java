package com.nuranova.phonekey.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.nuranova.phonekey.security.KeyPairSpec;

import org.junit.Test;

/**
 * Unit tests for {@link DeviceUtils} formatting helpers and Phase 02 {@link KeyPairSpec} defaults.
 */
public class DeviceUtilsTest {

    @Test
    public void formatDeviceDisplayName_handlesSamsungGalaxyS21FeCleanly() {
        assertEquals(
                "Samsung SM-G990E",
                DeviceUtils.formatDeviceDisplayName("samsung", "SM-G990E")
        );
    }

    @Test
    public void formatDeviceDisplayName_avoidsDuplicateManufacturerPrefix() {
        assertEquals(
                "Samsung SM-G990B",
                DeviceUtils.formatDeviceDisplayName("Samsung", "samsung SM-G990B")
        );
    }

    @Test
    public void formatDeviceDisplayName_handlesNullAndBlankInputsGracefully() {
        assertEquals("Android Device", DeviceUtils.formatDeviceDisplayName(null, null));
        assertEquals("Android Device", DeviceUtils.formatDeviceDisplayName("  ", ""));
        assertEquals("Pixel 9", DeviceUtils.formatDeviceDisplayName("", "Pixel 9"));
        assertEquals("Samsung", DeviceUtils.formatDeviceDisplayName("samsung", " "));
    }

    @Test
    public void keyPairSpec_defaultsToSecureEcP256PerUseBiometricBinding() {
        KeyPairSpec spec = new KeyPairSpec.Builder("phonekey_host_lenovo_v14").build();

        assertEquals("phonekey_host_lenovo_v14", spec.getKeyAlias());
        assertEquals(KeyPairSpec.Algorithm.EC_P256, spec.getAlgorithm());
        assertEquals("EC", spec.getAlgorithm().getKeyAlgorithm());
        assertEquals("SHA256withECDSA", spec.getAlgorithm().getSignatureAlgorithm());
        assertTrue(spec.isRequireBiometricPerUse());
        assertTrue(spec.isInvalidatedByBiometricEnrollment());
        assertTrue(spec.isPreferStrongBox());
    }
}
